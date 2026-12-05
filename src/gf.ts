/**
 * Math over GF(16) and GF(256), on vectors packed in 32-bit words.
 *
 * GF(16) uses x^4 + x + 1, and GF(256) uses the AES polynomial x^8 + x^4 + x^3 + x + 1.
 * GF(16) elements are packed two per byte, low nibble first.
 *
 * Elements can be secret, so nothing here branches on them or uses them as an index.
 *
 * Single elements are always read through a byte view, and the word operations never cross a byte, so the CPU's byte order doesn't matter.
 */

import { MUL_ADD4, MUL_ADD8HI, MUL_ADD8LO } from "./gf-backend.js";

const MUL_ADD = { 4: [MUL_ADD4], 8: [MUL_ADD8LO, MUL_ADD8HI] };

export function bytesOf(words: Int32Array): Uint8Array {
	return new Uint8Array(words.buffer, words.byteOffset, words.byteLength);
}

/**
 * Returns a copy of `count` packed elements, one per byte.
 */
export function unpack(
	bits: number,
	packed: Uint8Array,
	off: number,
	count: number,
): Uint8Array {
	if (bits === 8) return new Uint8Array(packed.subarray(off, off + count));
	const out = new Uint8Array(count);
	for (let i = 0; i < count; i++) {
		out[i] = (packed[off + (i >>> 1)]! >>> ((i & 1) << 2)) & 15;
	}
	return out;
}

export function pack(
	bits: number,
	elems: Uint8Array,
	out: Uint8Array,
	off: number,
): void {
	if (bits === 8) {
		out.set(elems, off);
		return;
	}
	for (let i = 0; i < elems.length; i += 2) {
		out[off + (i >>> 1)] = elems[i]! | (elems[i + 1]! << 4);
	}
}

export function wordsFor(bits: number, count: number): number {
	return Math.ceil((count * bits) / 32);
}

/**
 * Copies `count` packed vectors into words, so that each one starts on a word boundary.
 *
 * The padding is cleared, and the source and the destination must not overlap.
 */
export function loadVectors(
	src: Uint8Array,
	srcOff: number,
	count: number,
	vectorBytes: number,
	dst: Int32Array,
	dstOff: number,
	words: number,
): void {
	const out = bytesOf(dst);
	if (vectorBytes === words * 4) {
		out.set(src.subarray(srcOff, srcOff + count * vectorBytes), dstOff * 4);
		return;
	}
	for (let i = 0; i < count; i++) {
		const from = srcOff + i * vectorBytes;
		const to = (dstOff + i * words) * 4;
		out.set(src.subarray(from, from + vectorBytes), to);
		out.fill(0, to + vectorBytes, to + words * 4);
	}
}

export function storeVectors(
	src: Int32Array,
	srcOff: number,
	count: number,
	words: number,
	dst: Uint8Array,
	dstOff: number,
	vectorBytes: number,
): void {
	const bytes = bytesOf(src);
	if (vectorBytes === words * 4) {
		const from = srcOff * 4;
		dst.set(bytes.subarray(from, from + count * vectorBytes), dstOff);
		return;
	}
	for (let i = 0; i < count; i++) {
		const from = (srcOff + i * words) * 4;
		dst.set(bytes.subarray(from, from + vectorBytes), dstOff + i * vectorBytes);
	}
}

/**
 * Computes `C += A * B`, where `A[r][k]` is `e[eOff + r * eStride + k]`.
 *
 * B has `inner` rows and C has `rows` rows, `bStride` and `cStride` words apart, and only their first `words` words are used.
 */
export function mulAdd(
	bits: number,
	e: Uint8Array,
	eOff: number,
	eStride: number,
	inner: number,
	b: Int32Array,
	bOff: number,
	bStride: number,
	c: Int32Array,
	cOff: number,
	cStride: number,
	rows: number,
	words: number,
): void {
	for (const byWidth of MUL_ADD[bits as 4 | 8]) {
		const wide = byWidth[3]!;
		let w = 0;
		for (; w + 4 <= words; w += 4) {
			wide(
				e,
				eOff,
				eStride,
				inner,
				b,
				bOff + w,
				bStride,
				c,
				cOff + w,
				cStride,
				rows,
			);
		}
		if (w < words) {
			const narrow = byWidth[words - w - 1]!;
			narrow(
				e,
				eOff,
				eStride,
				inner,
				b,
				bOff + w,
				bStride,
				c,
				cOff + w,
				cStride,
				rows,
			);
		}
	}
}

/**
 * Same as mulAdd, for a single row of C.
 */
export function mulAddRow(
	bits: number,
	e: Uint8Array,
	eOff: number,
	inner: number,
	b: Int32Array,
	bOff: number,
	bStride: number,
	c: Int32Array,
	cOff: number,
	words: number,
): void {
	mulAdd(bits, e, eOff, 0, inner, b, bOff, bStride, c, cOff, 0, 1, words);
}

/**
 * Multiplies every element of a word by x.
 */
export function double(bits: number, t: number): number {
	if (bits === 4) {
		const h = (t >>> 3) & 0x11111111;
		return ((t & 0x77777777) << 1) ^ h ^ (h << 1);
	}
	const h = (t >>> 7) & 0x01010101;
	return ((t & 0x7f7f7f7f) << 1) ^ h ^ (h << 1) ^ (h << 3) ^ (h << 4);
}

export function mul(bits: number, a: number, b: number): number {
	const top = bits - 1;
	const reduce = bits === 4 ? 0x03 : 0x1b;
	const full = (1 << bits) - 1;
	let r = 0;
	for (let i = 0; i < bits; i++) {
		r ^= a & ((b << (31 - i)) >> 31);
		a = ((a << 1) & full) ^ (reduce & ((a << (31 - top)) >> 31));
	}
	return r;
}

/**
 * Returns the inverse of an element, or 0 for 0.
 */
export function inverse(bits: number, a: number): number {
	const a3 = mul(bits, mul(bits, a, a), a);
	const a6 = mul(bits, a3, a3);
	if (bits === 4) {
		const a7 = mul(bits, a6, a);
		return mul(bits, a7, a7);
	}
	const a15 = mul(bits, mul(bits, a6, a6), a3);
	const a30 = mul(bits, a15, a15);
	const a63 = mul(bits, mul(bits, a30, a30), a3);
	const a127 = mul(bits, mul(bits, a63, a63), a);
	return mul(bits, a127, a127);
}
