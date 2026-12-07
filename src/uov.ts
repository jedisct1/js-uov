/**
 * UOV (Unbalanced Oil and Vinegar) signatures, classic variant, from the Round 3 specification.
 *
 * Each matrix entry is a vector of m field elements, one per equation, padded to whole words.
 */

import { loadVectors, storeVectors, wordsFor } from "./gf.js";
import { constantTimeEqual } from "./utils.js";
import { type Rows, rowStarts } from "./verify.js";

const SEED_LEN = 32;
const SALT_LEN = 16;

/**
 * What went wrong:
 * - `InvalidLength`: the key, seed or signature doesn't have the right size for this variant
 * - `InvalidSignature`: the signature doesn't match the message and the public key, so don't trust the message
 */
export type UovErrorCode = "InvalidLength" | "InvalidSignature";

/**
 * The error thrown when a key or a signature isn't valid.
 */
export class UovError extends Error {
	readonly code: UovErrorCode;

	constructor(code: UovErrorCode, message: string) {
		super(message);
		this.name = "UovError";
		this.code = code;
	}
}

/**
 * A variant of UOV. Pick one of the ones defined here, usually `UOV_IS`.
 */
class Params {
	/** The official name, such as `OV(16,160,64)-classic`. */
	readonly name: string;
	/** @internal Bits per field element: 4 or 8. */
	readonly bits: number;
	/** @internal Number of variables. */
	readonly n: number;
	/** @internal Number of equations, and of oil variables. */
	readonly m: number;
	/** @internal Number of vinegar variables. */
	readonly v: number;
	/** @internal Words per entry. */
	readonly words: number;
	/** @internal Bytes per entry, once packed. */
	readonly vectorBytes: number;
	/** @internal Words per column of O. */
	readonly vinegarWords: number;
	/** @internal Bytes per column of O, once packed. */
	readonly vinegarBytes: number;
	/** @internal Entries in P1. */
	readonly p1Entries: number;
	/** @internal Entries in P1 and P2. */
	readonly p12Entries: number;
	/** @internal Entries in P1, P2 and P3. */
	readonly entries: number;
	/** @internal Where each row of P1, P2 and P3 starts. */
	readonly rows: Rows;

	readonly publicKeyLen: number;
	readonly secretKeyLen: number;
	readonly signatureLen: number;

	/** @internal */
	constructor(name: string, bits: number, n: number, m: number) {
		const v = n - m;
		this.name = name;
		this.bits = bits;
		this.n = n;
		this.m = m;
		this.v = v;
		this.words = wordsFor(bits, m);
		this.vectorBytes = (m * bits) / 8;
		this.vinegarWords = wordsFor(bits, v);
		this.vinegarBytes = (v * bits) / 8;
		this.p1Entries = (v * (v + 1)) / 2;
		this.p12Entries = this.p1Entries + v * m;
		this.entries = (n * (n + 1)) / 2;
		this.rows = rowStarts(n, v, this.words);
		const p12Len = this.vectorBytes * this.p12Entries;
		this.publicKeyLen = this.vectorBytes * this.entries;
		this.secretKeyLen = SEED_LEN + this.vinegarBytes * m + p12Len;
		this.signatureLen = (n * bits) / 8 + SALT_LEN;
	}
}

/**
 * The key that verifies signatures. You can share it with anyone.
 *
 * Load it once and keep it: loading takes longer than verifying a signature.
 */
export class PublicKey {
	/** The variant this key is for. */
	readonly params: Params;
	readonly #entries: Int32Array;

	private constructor(params: Params, entries: Int32Array) {
		this.params = params;
		this.#entries = entries;
	}

	/**
	 * Loads a public key that was saved with `toBytes()`.
	 *
	 * Only the size is checked, so make sure that you got the key from someone you trust.
	 * @throws UovError with the code `InvalidLength` if the key has the wrong size for this variant
	 */
	static fromBytes(params: Params, bytes: Uint8Array): PublicKey {
		if (bytes.length !== params.publicKeyLen) {
			throw new UovError(
				"InvalidLength",
				`A ${params.name} public key must be ${params.publicKeyLen} bytes long, not ${bytes.length}`,
			);
		}
		const { words, vectorBytes, entries } = params;
		const pk = new Int32Array(entries * words);
		loadVectors(bytes, 0, entries, vectorBytes, pk, 0, words);
		return new PublicKey(params, pk);
	}

	/**
	 * The whole key as bytes, in the same format as the `pqov` reference code.
	 */
	toBytes(): Uint8Array {
		const p = this.params;
		const out = new Uint8Array(p.publicKeyLen);
		storeVectors(this.#entries, 0, p.entries, p.words, out, 0, p.vectorBytes);
		return out;
	}

	/**
	 * Returns true if both keys are the same.
	 */
	equals(other: PublicKey): boolean {
		return (
			this.params === other.params &&
			constantTimeEqual(this.#entries, other.#entries)
		);
	}
}

/**
 * The key that signs messages. Keep it private.
 */
export class SecretKey {
	/** The variant this key is for. */
	readonly params: Params;
	readonly #seed: Uint8Array;
	readonly #oColumns: Int32Array;
	readonly #p1: Int32Array;
	readonly #s: Int32Array;

	private constructor(
		params: Params,
		seed: Uint8Array,
		oBytes: Uint8Array,
		p1: Int32Array,
		s: Int32Array,
	) {
		const { m, vinegarBytes, vinegarWords } = params;
		this.params = params;
		// Not seed.slice(), which doesn't copy a Node Buffer.
		this.#seed = new Uint8Array(seed);
		this.#oColumns = new Int32Array(m * vinegarWords);
		loadVectors(oBytes, 0, m, vinegarBytes, this.#oColumns, 0, vinegarWords);
		this.#p1 = p1;
		this.#s = s;
	}

	/**
	 * Loads a secret key that was saved with `toBytes()`.
	 *
	 * Only the size is checked, not that the key works.
	 * @throws UovError with the code `InvalidLength` if the key has the wrong size for this variant
	 */
	static fromBytes(params: Params, bytes: Uint8Array): SecretKey {
		if (bytes.length !== params.secretKeyLen) {
			throw new UovError(
				"InvalidLength",
				`A ${params.name} secret key must be ${params.secretKeyLen} bytes long, not ${bytes.length}`,
			);
		}
		const { words, vectorBytes, m, v, p1Entries } = params;
		const oEnd = SEED_LEN + params.vinegarBytes * m;
		const p1 = new Int32Array(p1Entries * words);
		const s = new Int32Array(v * m * words);
		loadVectors(bytes, oEnd, p1Entries, vectorBytes, p1, 0, words);
		const sOff = oEnd + p1Entries * vectorBytes;
		loadVectors(bytes, sOff, v * m, vectorBytes, s, 0, words);
		return new SecretKey(
			params,
			bytes.subarray(0, SEED_LEN),
			bytes.subarray(SEED_LEN, oEnd),
			p1,
			s,
		);
	}

	/**
	 * The whole key as bytes, in the same format as expanded keys in the `pqov` reference code.
	 */
	toBytes(): Uint8Array {
		const { m, v, words, vectorBytes, vinegarBytes, vinegarWords, p1Entries } =
			this.params;
		const out = new Uint8Array(this.params.secretKeyLen);
		out.set(this.#seed);
		storeVectors(
			this.#oColumns,
			0,
			m,
			vinegarWords,
			out,
			SEED_LEN,
			vinegarBytes,
		);
		const p1Off = SEED_LEN + vinegarBytes * m;
		storeVectors(this.#p1, 0, p1Entries, words, out, p1Off, vectorBytes);
		const sOff = p1Off + p1Entries * vectorBytes;
		storeVectors(this.#s, 0, v * m, words, out, sOff, vectorBytes);
		return out;
	}
}

export type { Params };

/** NIST level 1, with the smallest signatures: 96 bytes. Use this one if you're not sure. */
export const UOV_IS = new Params("OV(16,160,64)-classic", 4, 160, 64);
/** NIST level 1, with a smaller public key than `UOV_IS`, but signatures are 135 bytes, and it's slower in JavaScript. */
export const UOV_IP = new Params("OV(256,119,45)-classic", 8, 119, 45);
/** NIST level 3. Slower, with much larger keys, so only use it if you need that level. */
export const UOV_III = new Params("OV(256,193,72)-classic", 8, 193, 72);
/** NIST level 5. The slowest, with the largest keys, so only use it if you need that level. */
export const UOV_V = new Params("OV(256,259,96)-classic", 8, 259, 96);
