/**
 * Evaluation of the public map, for verification.
 *
 * Everything here is public, so unlike signing, the elements of the signature can be used as indexes.
 */

/**
 * Where each row of P1, P2 and P3 starts in the public key, in words.
 *
 * Each offset is where the row's column 0 would be, even if the row starts later.
 * `p3[0]` is row v.
 */
export interface Rows {
	p1: Int32Array;
	p2: Int32Array;
	p3: Int32Array;
}

export function rowStarts(n: number, v: number, words: number): Rows {
	const p1 = new Int32Array(v);
	const p2 = new Int32Array(v);
	const p3 = new Int32Array(n - v);
	let p = 0;
	for (let i = 0; i < v; i++) {
		p1[i] = p - i * words;
		p += (v - i) * words;
	}
	for (let i = 0; i < v; i++) {
		p2[i] = p - v * words;
		p += (n - v) * words;
	}
	for (let i = v; i < n; i++) {
		p3[i - v] = p - i * words;
		p += (n - i) * words;
	}
	return { p1, p2, p3 };
}
