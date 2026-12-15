/**
 * Evaluation of the public map, for verification.
 *
 * Everything here is public, so unlike signing, the elements of the signature can be used as indexes.
 */

import { double, mul } from "./gf.js";
import {
	addRows8x1,
	addRows8x2,
	addRows8x4,
	addRows12x1,
	addRows18x1,
	addRows24x1,
} from "./gf-backend.js";

const ADD_ROWS: Record<number, typeof addRows12x1> = {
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
	if (bits === 4) {
		addGrouped(n, v, rows, entries, w, table, buckets);
	} else {
		const addRows = ADD_ROWS[words]!;
		const rowOf = (i: number) => table.subarray(w[i]! << 8, (w[i]! + 1) << 8);
		for (let i = 0; i < v; i++) {
			addRows(entries, rows.p1[i]!, rowOf(i), w, i, v, buckets);
		}
		for (let i = 0; i < v; i++) {
			addRows(entries, rows.p2[i]!, rowOf(i), w, v, n, buckets);
		}
		for (let i = v; i < n; i++) {
			addRows(entries, rows.p3[i - v]!, rowOf(i), w, i, n, buckets);
		}
	}
	return combine(bits, buckets, words);
}

/**
 * The GF(16) version of verifyMap, for 8 words per entry.
 *
 * With only 16 values, many rows have the same coefficient, so their entries are added together before going to a bucket.
 * That's 4 rows at a time in P2, and 2 at a time in the triangles P1 and P3.
 */
function addGrouped(
	n: number,
	v: number,
	rows: Rows,
	entries: Int32Array,
	w: Uint8Array,
	table: Uint8Array,
	buckets: Int32Array,
): void {
	const order = new Uint16Array(n);
	const vStarts = sortRows(w, 0, v, order);
	const oStarts = sortRows(w, v, n, order);
	const p2 = rows.p2;

	for (let c = 1; c < 16; c++) {
		const coefs = table.subarray(c << 4, (c + 1) << 4);
		const vEnd = vStarts[c + 1]!;
		let t = vStarts[c]!;
		for (; t + 3 < vEnd; t += 4) {
			const [a, b, d, e] = [
				order[t]!,
				order[t + 1]!,
				order[t + 2]!,
				order[t + 3]!,
			];
			addRows8x4(
				entries,
				p2[a]!,
				p2[b]!,
				p2[d]!,
				p2[e]!,
				coefs,
				w,
				v,
				n,
				buckets,
			);
		}
		for (; t + 1 < vEnd; t += 2) {
			const [a, b] = [order[t]!, order[t + 1]!];
			addRows8x2(entries, p2[a]!, p2[b]!, coefs, w, v, n, buckets);
		}
		if (t < vEnd) {
			addRows8x1(entries, p2[order[t]!]!, coefs, w, v, n, buckets);
		}

		addTriangle(
			entries,
			rows.p1,
			0,
			order,
			vStarts[c]!,
			vEnd,
			v,
			coefs,
			w,
			buckets,
		);
		addTriangle(
			entries,
			rows.p3,
			v,
			order,
			oStarts[c]!,
			oStarts[c + 1]!,
			n,
			coefs,
			w,
			buckets,
		);
	}
}

/**
 * Sorts rows `from..to` by coefficient into `order`, and returns where each coefficient starts.
 */
function sortRows(
	w: Uint8Array,
	from: number,
	to: number,
	order: Uint16Array,
): Uint16Array {
	const starts = new Uint16Array(17);
	for (let i = from; i < to; i++) starts[w[i]! + 1]!++;
	starts[0] = from;
	for (let c = 0; c < 16; c++) starts[c + 1]! += starts[c]!;
	const next = starts.slice(0, 16);
	for (let i = from; i < to; i++) order[next[w[i]!]!++] = i;
	return starts;
}

/**
 * Adds the triangle rows `order[from..to]` two at a time, from the column where both of them start.
 */
function addTriangle(
	entries: Int32Array,
	starts: Int32Array,
	first: number,
	order: Uint16Array,
	from: number,
	to: number,
	end: number,
	coefs: Uint8Array,
	w: Uint8Array,
	buckets: Int32Array,
): void {
	let t = from;
	for (; t + 1 < to; t += 2) {
		const i = order[t]!;
		const k = order[t + 1]!;
		const pi = starts[i - first]!;
		const pk = starts[k - first]!;
		addRows8x1(entries, pi, coefs, w, i, k, buckets);
		addRows8x2(entries, pi, pk, coefs, w, k, end, buckets);
	}
	if (t < to) {
		const i = order[t]!;
		addRows8x1(entries, starts[i - first]!, coefs, w, i, end, buckets);
	}
}

/**
 * Returns `sum over c of c * buckets[c]`, overwriting the buckets.
 */
function combine(bits: number, buckets: Int32Array, words: number): Int32Array {
	const y = new Int32Array(words);
	for (let b = bits - 1; b >= 0; b--) {
		for (let k = 0; k < words; k++) y[k] = double(bits, y[k]!);
		// The upper half has bit b set: add it, then fold it into the lower half for the lower bits.
		const half = (1 << b) * words;
		for (let at = 0; at < half; at += words) {
			for (let k = 0; k < words; k++) {
				const u = buckets[at + half + k]!;
				y[k]! ^= u;
				buckets[at + k]! ^= u;
			}
		}
	}
	return y;
}
