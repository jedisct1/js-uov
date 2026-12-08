/**
 * Evaluation of the public map, for verification.
 *
 * Everything here is public, so unlike signing, the elements of the signature can be used as indexes.
 */

import { double, mul } from "./gf.js";
import {
	addRows8x1,
	addRows12x1,
	addRows18x1,
	addRows24x1,
} from "./gf-backend.js";

const ADD_ROWS: Record<number, typeof addRows8x1> = {
	8: addRows8x1,
	12: addRows12x1,
	18: addRows18x1,
	24: addRows24x1,
};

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

const productTables = new Map<number, Uint8Array>();

/**
 * Returns the multiplication table of the field: `a * b` is at `(a << bits) | b`.
 */
function products(bits: number): Uint8Array {
	let table = productTables.get(bits);
	if (table === undefined) {
		const size = 1 << bits;
		table = new Uint8Array(size * size);
		for (let a = 0; a < size; a++) {
			for (let b = 0; b < size; b++) table[(a << bits) | b] = mul(bits, a, b);
		}
		productTables.set(bits, table);
	}
	return table;
}

/**
 * Computes `y = sum over i <= j of w_i * w_j * P_ij`.
 *
 * Each entry goes to a bucket picked by its coefficient, and the buckets are combined at the end.
 */
export function verifyMap(
	bits: number,
	n: number,
	v: number,
	words: number,
	rows: Rows,
	entries: Int32Array,
	w: Uint8Array,
): Int32Array {
	const table = products(bits);
	const buckets = new Int32Array((1 << bits) * words);
	const addRows = ADD_ROWS[words]!;
	const rowOf = (i: number) =>
		table.subarray(w[i]! << bits, (w[i]! + 1) << bits);
	for (let i = 0; i < v; i++) {
		addRows(entries, rows.p1[i]!, rowOf(i), w, i, v, buckets);
	}
	for (let i = 0; i < v; i++) {
		addRows(entries, rows.p2[i]!, rowOf(i), w, v, n, buckets);
	}
	for (let i = v; i < n; i++) {
		addRows(entries, rows.p3[i - v]!, rowOf(i), w, i, n, buckets);
	}
	return combine(bits, buckets, words);
}

/**
 * Returns `sum over c of c * buckets[c]`, doubling the partial sum for each bit of c, from the top one.
 */
function combine(bits: number, buckets: Int32Array, words: number): Int32Array {
	const y = new Int32Array(words);
	const size = 1 << bits;
	for (let b = bits - 1; b >= 0; b--) {
		for (let k = 0; k < words; k++) {
			let r = double(bits, y[k]!);
			for (let c = 1 << b; c < size; c = (c + 1) | (1 << b)) {
				r ^= buckets[c * words + k]!;
			}
			y[k] = r;
		}
	}
	return y;
}
