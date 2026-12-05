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
