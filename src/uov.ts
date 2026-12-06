/**
 * UOV (Unbalanced Oil and Vinegar) signatures, classic variant, from the Round 3 specification.
 *
 * Each matrix entry is a vector of m field elements, one per equation, padded to whole words.
 */

import { wordsFor } from "./gf.js";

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
		const p12Len = this.vectorBytes * this.p12Entries;
		this.publicKeyLen = this.vectorBytes * this.entries;
		this.secretKeyLen = SEED_LEN + this.vinegarBytes * m + p12Len;
		this.signatureLen = (n * bits) / 8 + SALT_LEN;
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
