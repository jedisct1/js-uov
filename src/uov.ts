/**
 * UOV (Unbalanced Oil and Vinegar) signatures, classic variant, from the Round 3 specification.
 *
 * Each matrix entry is a vector of m field elements, one per equation, padded to whole words.
 */

import { aes128CtrKeystream } from "./aes-ctr.js";
import {
	bytesOf,
	loadVectors,
	mulAdd,
	mulAddRow,
	pack,
	solve,
	storeVectors,
	unpack,
	wordsFor,
} from "./gf.js";
import { randomBytes } from "./random.js";
import { Shake256 } from "./shake256.js";
import { constantTimeEqual } from "./utils.js";
import { type Rows, rowStarts, verifyMap } from "./verify.js";

const SEED_LEN = 32;
const PK_SEED_LEN = 16;
const SALT_LEN = 16;

/**
 * What went wrong:
 * - `InvalidLength`: the key, seed or signature doesn't have the right size for this variant
 * - `InvalidSignature`: the signature doesn't match the message and the public key, so don't trust the message
 * - `SigningFailed`: none of the 255 signing attempts worked, which only happens with a corrupted secret key
 */
export type UovErrorCode =
	"InvalidLength" | "InvalidSignature" | "SigningFailed";

/**
 * The error thrown when a key or a signature isn't valid, or when signing failed.
 */
export class UovError extends Error {
	/** Why it failed. */
	readonly code: UovErrorCode;

	/**
	 * Creates an error with the given code and message.
	 */
	constructor(code: UovErrorCode, message: string) {
		super(message);
		this.name = "UovError";
		this.code = code;
	}
}

/**
 * A hash function with an output of any size (a XOF), to use instead of SHAKE256.
 *
 * It also hashes the secret seed, so it has to be a cryptographic one that runs in constant time.
 *
 * BLAKE3, KT128, SHAKE128 and TurboSHAKE128 are strong enough for NIST level 1.
 * For levels 3 and 5, use TurboSHAKE256 or KT256.
 */
export interface Xof {
	/**
	 * Hashes more data, without changing it.
	 */
	update(data: Uint8Array): void;

	/**
	 * Returns an independent copy of the current state.
	 */
	clone(): Xof;

	/**
	 * Fills the whole buffer with the hash. The XOF isn't used after that.
	 */
	finalize(out: Uint8Array): void;
}

/**
 * Returns a new XOF every time it's called.
 */
export type XofFactory = () => Xof;

/**
 * Returns `length` secure random bytes.
 */
export type RandomSource = (length: number) => Uint8Array;

const shake256: XofFactory = () => new Shake256();

function random(rng: RandomSource, length: number): Uint8Array {
	const bytes = rng(length);
	if (bytes.length !== length) {
		throw new Error(
			`The random source returned ${bytes.length} bytes instead of ${length}`,
		);
	}
	return bytes;
}

let rowsOf: (params: Params) => Rows;
let newPublicKey: (params: Params, entries: Int32Array) => PublicKey;
let newSecretKey: (
	params: Params,
	seed: Uint8Array,
	oBytes: Uint8Array,
	p1: Int32Array,
	s: Int32Array,
) => SecretKey;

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
	readonly #rows: Rows;

	/** Public key size, in bytes. */
	readonly publicKeyLen: number;
	/** Compressed public key size, in bytes. */
	readonly compressedPublicKeyLen: number;
	/** Secret key size, in bytes. */
	readonly secretKeyLen: number;
	/** Signature size, in bytes. */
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
		this.#rows = rowStarts(n, v, this.words);
		const p12Len = this.vectorBytes * this.p12Entries;
		this.publicKeyLen = this.vectorBytes * this.entries;
		this.compressedPublicKeyLen = PK_SEED_LEN + this.publicKeyLen - p12Len;
		this.secretKeyLen = SEED_LEN + this.vinegarBytes * m + p12Len;
		this.signatureLen = (n * bits) / 8 + SALT_LEN;
		Object.freeze(this);
	}

	static {
		rowsOf = (params) => params.#rows;
	}

	/**
	 * Serializes a variant as its name.
	 */
	toJSON(): string {
		return this.name;
	}

	/**
	 * @internal
	 * Expands P1 and P2 from the public seed, into a buffer that has room for P3.
	 */
	expandP12(pkSeed: Uint8Array): Int32Array {
		const pk = new Int32Array(this.entries * this.words);
		const p12 = new Uint8Array(this.vectorBytes * this.p12Entries);
		aes128CtrKeystream(pkSeed, p12);
		loadVectors(p12, 0, this.p12Entries, this.vectorBytes, pk, 0, this.words);
		return pk;
	}

	/**
	 * @internal
	 * Computes the public key from a 32-byte seed, and returns what the secret key also needs.
	 */
	expandSeed(seed: Uint8Array): {
		pkSeed: Uint8Array;
		oBytes: Uint8Array;
		oElems: Uint8Array;
		pk: Int32Array;
		a: Int32Array;
	} {
		const { bits, v, m: o, words } = this;
		const rows = this.#rows;
		const h = new Uint8Array(PK_SEED_LEN + this.vinegarBytes * o);
		const xof = new Shake256();
		xof.update(seed);
		xof.finalize(h);
		const pkSeed = h.subarray(0, PK_SEED_LEN);
		const oBytes = h.subarray(PK_SEED_LEN);
		const oElems = unpack(bits, oBytes, 0, v * o); // column by column
		const pk = this.expandP12(pkSeed);
		const p1 = pk.subarray(0, this.p1Entries * words);
		const p2 = pk.subarray(p1.length, this.p12Entries * words);
		const p3 = pk.subarray(this.p12Entries * words);

		// a = P1 * O + P2
		const a = p2.slice();
		for (let i = 0; i < v; i++) {
			const row = rows.p1[i]! + i * words;
			mulAdd(
				bits,
				oElems,
				i,
				v,
				v - i,
				p1,
				row,
				words,
				a,
				i * o * words,
				words,
				o,
				words,
			);
		}

		// P3 = UT(O^T * a)
		const ota = new Int32Array(o * o * words);
		for (let j = 0; j < o; j++) {
			mulAdd(
				bits,
				oElems,
				0,
				v,
				v,
				a,
				j * words,
				o * words,
				ota,
				j * o * words,
				words,
				o,
				words,
			);
		}
		for (let r = 0, at = 0; r < o; r++) {
			for (let c = r; c < o; c++, at += words) {
				const rc = (r * o + c) * words;
				const cr = (c * o + r) * words;
				for (let w = 0; w < words; w++) {
					p3[at + w] = r === c ? ota[rc + w]! : ota[rc + w]! ^ ota[cr + w]!;
				}
			}
		}
		return { pkSeed, oBytes, oElems, pk, a };
	}

	/**
	 * Creates a new key pair.
	 * @param rng - Source of random bytes (default: Web Crypto)
	 */
	keypair(rng: RandomSource = randomBytes): {
		publicKey: PublicKey;
		secretKey: SecretKey;
	} {
		return this.keypairFromSeed(random(rng, SEED_LEN));
	}

	/**
	 * Creates the key pair that belongs to a seed: the same seed always gives the same keys.
	 *
	 * Get the seed from a secure random generator, and keep it private: anyone who has it can sign.
	 * @param seed - 32-byte secret seed
	 */
	keypairFromSeed(seed: Uint8Array): {
		publicKey: PublicKey;
		secretKey: SecretKey;
	} {
		if (seed.length !== SEED_LEN) {
			throw new UovError(
				"InvalidLength",
				`The seed must be ${SEED_LEN} bytes long, not ${seed.length}`,
			);
		}
		const { bits, v, m: o, words } = this;
		const rows = this.#rows;
		const { oBytes, oElems, pk, a } = this.expandSeed(seed);
		const p1 = pk.slice(0, this.p1Entries * words);

		// S = a + P1^T * O
		const s = a;
		const column = new Int32Array(v * words);
		for (let k = 0; k < v; k++) {
			for (let i = 0; i <= k; i++) {
				const at = rows.p1[i]! + k * words;
				column.set(p1.subarray(at, at + words), i * words);
			}
			mulAdd(
				bits,
				oElems,
				0,
				v,
				k + 1,
				column,
				0,
				words,
				s,
				k * o * words,
				words,
				o,
				words,
			);
		}

		return {
			publicKey: newPublicKey(this, pk),
			secretKey: newSecretKey(this, seed, oBytes, p1, s),
		};
	}
}

/**
 * The key that verifies signatures. You can share it with anyone.
 *
 * Load it once and keep it: loading takes longer than verifying a signature, especially if it's compressed.
 */
export class PublicKey {
	/** The variant this key is for. */
	readonly params: Params;
	readonly #entries: Int32Array;

	static {
		newPublicKey = (params, entries) => new PublicKey(params, entries);
	}

	private constructor(params: Params, entries: Int32Array) {
		this.params = params;
		this.#entries = entries;
	}

	/**
	 * Loads a public key, compressed or not.
	 *
	 * Only the size is checked, so make sure that you got the key from someone you trust.
	 * @throws UovError with the code `InvalidLength` if the key has the wrong size for this variant
	 */
	static fromBytes(params: Params, bytes: Uint8Array): PublicKey {
		const { words, vectorBytes, entries, p12Entries } = params;
		if (bytes.length === params.publicKeyLen) {
			const pk = new Int32Array(entries * words);
			loadVectors(bytes, 0, entries, vectorBytes, pk, 0, words);
			return new PublicKey(params, pk);
		}
		if (bytes.length === params.compressedPublicKeyLen) {
			const pk = params.expandP12(bytes.subarray(0, PK_SEED_LEN));
			const p3 = entries - p12Entries;
			loadVectors(
				bytes,
				PK_SEED_LEN,
				p3,
				vectorBytes,
				pk,
				p12Entries * words,
				words,
			);
			return new PublicKey(params, pk);
		}
		throw new UovError(
			"InvalidLength",
			`A ${params.name} public key must be ${params.publicKeyLen} bytes long, or ${params.compressedPublicKeyLen} bytes if it's compressed, not ${bytes.length}`,
		);
	}

	/**
	 * The whole key as bytes, in the same format as the `pqov` reference code.
	 *
	 * Use `SecretKey.compressedPublicKey()` if you want something smaller.
	 */
	toBytes(): Uint8Array {
		const p = this.params;
		const out = new Uint8Array(p.publicKeyLen);
		storeVectors(this.#entries, 0, p.entries, p.words, out, 0, p.vectorBytes);
		return out;
	}

	/**
	 * Checks the signature of a message. Only trust the message if this doesn't throw.
	 * @throws UovError with the code `InvalidSignature` if the signature doesn't match, or `InvalidLength` if it has the wrong size
	 */
	verify(msg: Uint8Array, sig: Uint8Array): void {
		this.verifyWithXof(msg, sig, shake256);
	}

	/**
	 * Checks a signature made by `SecretKey.signWithXof()` with the same XOF.
	 * @throws UovError with the code `InvalidSignature` if the signature doesn't match, or `InvalidLength` if it has the wrong size
	 */
	verifyWithXof(msg: Uint8Array, sig: Uint8Array, xof: XofFactory): void {
		const p = this.params;
		if (sig.length !== p.signatureLen) {
			throw new UovError(
				"InvalidLength",
				`A ${p.name} signature must be ${p.signatureLen} bytes long, not ${sig.length}`,
			);
		}
		const w = unpack(p.bits, sig, 0, p.n);
		const y = verifyMap(p.bits, p.n, p.v, p.words, rowsOf(p), this.#entries, w);

		const h = xof();
		h.update(msg);
		h.update(sig.subarray(p.signatureLen - SALT_LEN));
		const digest = new Uint8Array(p.vectorBytes);
		h.finalize(digest);
		if (!constantTimeEqual(bytesOf(y).subarray(0, p.vectorBytes), digest)) {
			throw new UovError(
				"InvalidSignature",
				"The signature doesn't match the message and the public key",
			);
		}
	}

	/**
	 * Returns true if both keys are the same, compressed or not.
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
 *
 * It's large, but you can save only its `seed()`, which is 32 bytes.
 */
export class SecretKey {
	/** The variant this key is for. */
	readonly params: Params;
	readonly #seed: Uint8Array;
	readonly #oColumns: Int32Array;
	readonly #p1: Int32Array;
	readonly #s: Int32Array;

	static {
		newSecretKey = (params, seed, oBytes, p1, s) =>
			new SecretKey(params, seed, oBytes, p1, s);
	}

	private constructor(
		params: Params,
		seed: Uint8Array,
		oBytes: Uint8Array,
		p1: Int32Array,
		s: Int32Array,
	) {
		const { m, vinegarBytes, vinegarWords } = params;
		this.params = params;
		this.#seed = new Uint8Array(seed); // not seed.slice(), which doesn't copy a Node Buffer
		this.#oColumns = new Int32Array(m * vinegarWords);
		loadVectors(oBytes, 0, m, vinegarBytes, this.#oColumns, 0, vinegarWords);
		this.#p1 = p1;
		this.#s = s;
	}

	/**
	 * Loads a secret key that was saved with `toBytes()`.
	 *
	 * Only the size is checked, not that the key works.
	 * If the seed doesn't match the rest of the key, signing still works, but `seed()` and `compressedPublicKey()` belong to another key pair.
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

	/**
	 * 32 bytes that you can save instead of the whole key. Keep them private too.
	 *
	 * To get both keys back, use `keypairFromSeed()` with the same variant.
	 */
	seed(): Uint8Array {
		return this.#seed.slice();
	}

	/**
	 * Only shows the variant, so that logging a key doesn't reveal it.
	 */
	toString(): string {
		return `SecretKey { params: ${this.params.name} }`;
	}

	/**
	 * Only shows the variant, so that a key turned into JSON doesn't reveal it.
	 */
	toJSON(): { params: string } {
		return { params: this.params.name };
	}

	[Symbol.for("nodejs.util.inspect.custom")](): string {
		return this.toString();
	}

	/**
	 * The public key in a much smaller format, that `PublicKey.fromBytes()` can load.
	 *
	 * It's computed again from the seed every time, so call this once and keep the result.
	 */
	compressedPublicKey(): Uint8Array {
		const p = this.params;
		const { pkSeed, pk } = p.expandSeed(this.#seed);
		const out = new Uint8Array(p.compressedPublicKeyLen);
		out.set(pkSeed);
		const p3 = p.entries - p.p12Entries;
		storeVectors(
			pk,
			p.p12Entries * p.words,
			p3,
			p.words,
			out,
			PK_SEED_LEN,
			p.vectorBytes,
		);
		return out;
	}

	/**
	 * Signs a message, and returns only the signature.
	 *
	 * Signing the same message twice gives different signatures, and both are valid.
	 * @param rng - Source of random bytes (default: Web Crypto)
	 * @throws UovError with the code `SigningFailed` if the secret key is corrupted
	 */
	sign(msg: Uint8Array, rng: RandomSource = randomBytes): Uint8Array {
		return this.signWithXof(msg, shake256, rng);
	}

	/**
	 * Signs a message with another XOF than SHAKE256, such as BLAKE3 or KT128.
	 *
	 * Only `PublicKey.verifyWithXof()` with the same XOF can verify the signature.
	 * @param rng - Source of random bytes (default: Web Crypto)
	 * @throws UovError with the code `SigningFailed` if the secret key is corrupted
	 */
	signWithXof(
		msg: Uint8Array,
		xof: XofFactory,
		rng: RandomSource = randomBytes,
	): Uint8Array {
		const p = this.params;
		const { bits, v, m: o, words, vinegarWords, vinegarBytes } = p;
		const rows = rowsOf(p);
		const salt = random(rng, SALT_LEN);

		const h = xof();
		h.update(msg);
		h.update(salt.slice()); // a copy, so that a custom XOF can't change the signature
		const y = new Uint8Array(p.vectorBytes);
		h.clone().finalize(y);
		h.update(this.#seed.slice()); // a copy, so that a custom XOF can't change the key

		const vinegar = new Int32Array(vinegarWords);
		const vinegarBytesView = bytesOf(vinegar).subarray(0, vinegarBytes);
		const l = new Int32Array((o + 1) * words);
		const rhs = o * words;
		const px = new Int32Array(v * words);
		// pqov also tries ctr = 255, but then fails even if it worked.
		for (let ctr = 0; ctr < 255; ctr++) {
			const hv = h.clone();
			hv.update(Uint8Array.of(ctr));
			hv.finalize(vinegarBytesView);
			const vin = unpack(bits, vinegarBytesView, 0, v);

			// L * x = y - v^T * P1 * v, where L = v^T * S
			l.fill(0);
			mulAddRow(bits, vin, 0, v, this.#s, 0, rhs, l, 0, rhs);
			bytesOf(l).set(y, rhs * 4);
			px.fill(0);
			for (let i = 0; i < v; i++) {
				const row = rows.p1[i]! + i * words;
				mulAddRow(
					bits,
					vin,
					i,
					v - i,
					this.#p1,
					row,
					words,
					px,
					i * words,
					words,
				);
			}
			mulAddRow(bits, vin, 0, v, px, 0, words, l, rhs, words);
			const x = solve(bits, l, words, o);
			if (x === null) continue;

			mulAddRow(
				bits,
				x,
				0,
				o,
				this.#oColumns,
				0,
				vinegarWords,
				vinegar,
				0,
				vinegarWords,
			);
			const sig = new Uint8Array(p.signatureLen);
			sig.set(vinegarBytesView);
			pack(bits, x, sig, vinegarBytes);
			sig.set(salt, p.signatureLen - SALT_LEN);
			return sig;
		}
		throw new UovError(
			"SigningFailed",
			"Signing failed after 255 attempts, so the secret key is probably corrupted",
		);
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
