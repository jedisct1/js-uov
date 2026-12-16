import { describe, expect, test } from "bun:test";
import { bytesOf, inverse, mulAdd, pack, solve, wordsFor } from "../src/gf.ts";
import { rowStarts, verifyMap } from "../src/verify.ts";

function mulRef(bits: number, a: number, b: number): number {
	const poly = bits === 4 ? 0x13 : 0x11b;
	let r = 0;
	for (let i = 0; i < bits; i++) {
		if ((b >> i) & 1) r ^= a << i;
	}
	for (let i = 2 * bits - 2; i >= bits; i--) {
		if ((r >> i) & 1) r ^= poly << (i - bits);
	}
	return r;
}

function getElem(bits: number, bytes: Uint8Array, off: number, i: number) {
	if (bits === 8) return bytes[off + i]!;
	return (bytes[off + (i >> 1)]! >> ((i & 1) * 4)) & 15;
}

function setElem(
	bits: number,
	bytes: Uint8Array,
	off: number,
	i: number,
	x: number,
) {
	if (bits === 8) {
		bytes[off + i] = x;
		return;
	}
	const at = off + (i >> 1);
	const shift = (i & 1) * 4;
	bytes[at] = (bytes[at]! & ~(15 << shift)) | (x << shift);
}

function randomElems(bits: number, count: number): Uint8Array {
	const out = crypto.getRandomValues(new Uint8Array(count));
	return bits === 8 ? out : out.map((x) => x & 15);
}

function randomWords(count: number): Int32Array {
	return crypto.getRandomValues(new Int32Array(count));
}

describe("field arithmetic", () => {
	test("inverse of every element", () => {
		for (const bits of [4, 8]) {
			expect(inverse(bits, 0)).toBe(0);
			for (let a = 1; a < 1 << bits; a++) {
				expect(mulRef(bits, a, inverse(bits, a))).toBe(1);
			}
		}
	});

	test("mulAdd matches a naive product", () => {
		for (const bits of [4, 8]) {
			for (const words of [1, 2, 3, 4, 5, 7, 8, 12, 18, 19]) {
				const count = (words * 32) / bits;
				const [rows, inner, eStride, bStride, cStride] = [
					5,
					9,
					11,
					words + 2,
					words + 1,
				];
				const e = randomElems(bits, rows * eStride + inner);
				const b = randomWords(inner * bStride);
				const c = randomWords(rows * cStride);
				const expected = bytesOf(new Int32Array(c));
				const bb = bytesOf(b);
				for (let r = 0; r < rows; r++) {
					for (let i = 0; i < count; i++) {
						let sum = getElem(bits, expected, r * cStride * 4, i);
						for (let k = 0; k < inner; k++) {
							const a = e[2 + r * eStride + k]!;
							sum ^= mulRef(bits, a, getElem(bits, bb, k * bStride * 4, i));
						}
						setElem(bits, expected, r * cStride * 4, i, sum);
					}
				}
				mulAdd(
					bits,
					e,
					2,
					eStride,
					inner,
					b,
					0,
					bStride,
					c,
					0,
					cStride,
					rows,
					words,
				);
				expect(bytesOf(c)).toEqual(expected);
			}
		}
	});
});

describe("solve", () => {
	for (const [bits, unknowns] of [
		[4, 64],
		[8, 45],
		[8, 72],
		[8, 96],
		[4, 3],
		[8, 1],
	] as const) {
		test(`${bits} bits, ${unknowns} unknowns`, () => {
			const words = wordsFor(bits, unknowns);
			let solved = 0;
			for (let round = 0; round < 64; round++) {
				const l = new Int32Array((unknowns + 1) * words);
				const bytes = bytesOf(l);
				for (let c = 0; c <= unknowns; c++) {
					pack(bits, randomElems(bits, unknowns), bytes, c * words * 4);
				}
				const singular = round % 8 === 7 && unknowns > 5;
				if (singular) l.copyWithin(5 * words, 0, words);
				// Zero pivots, so that the solver has to look further down.
				if (round % 2 === 0) {
					for (let i = 0; i < Math.min(3, unknowns - 1); i++) {
						setElem(bits, bytes, 0, i, 0);
					}
				}
				const original = new Uint8Array(bytes);
				const x = solve(bits, l, words, unknowns);
				if (x === null) continue;
				expect(singular).toBe(false);
				for (let i = 0; i < unknowns; i++) {
					let sum = getElem(bits, original, unknowns * words * 4, i);
					for (let c = 0; c < unknowns; c++) {
						sum ^= mulRef(
							bits,
							x[c]!,
							getElem(bits, original, c * words * 4, i),
						);
					}
					expect(sum).toBe(0);
				}
				solved++;
			}
			expect(solved).toBeGreaterThan(20);
		});
	}
});

/**
 * Evaluates the public map one element at a time.
 */
function naiveMap(
	bits: number,
	n: number,
	v: number,
	m: number,
	entries: Int32Array,
	w: Uint8Array,
): Uint8Array {
	const words = wordsFor(bits, m);
	const bytes = bytesOf(entries);
	const y = new Uint8Array(words * 4);
	let e = 0;
	const add = (i: number, j: number) => {
		const c = mulRef(bits, w[i]!, w[j]!);
		for (let k = 0; k < m; k++) {
			const x = getElem(bits, bytes, e * words * 4, k);
			setElem(bits, y, 0, k, getElem(bits, y, 0, k) ^ mulRef(bits, c, x));
		}
		e++;
	};
	for (let i = 0; i < v; i++) for (let j = i; j < v; j++) add(i, j);
	for (let i = 0; i < v; i++) for (let j = v; j < n; j++) add(i, j);
	for (let i = v; i < n; i++) for (let j = i; j < n; j++) add(i, j);
	return y;
}

describe("public map", () => {
	const sizes = [
		[4, 2, 2, 64],
		[4, 3, 1, 64],
		[4, 10, 6, 64],
		[4, 160, 96, 64],
		[8, 5, 3, 45],
		[8, 119, 74, 45],
		[8, 30, 20, 72],
		[8, 30, 20, 96],
	];
	for (const [bits, n, v, m] of sizes) {
		test(`${bits} bits, n = ${n}, v = ${v}, m = ${m}`, () => {
			const words = wordsFor(bits!, m!);
			const entries = new Int32Array(((n! * (n! + 1)) / 2) * words);
			const view = bytesOf(entries);
			const used = (m! * bits!) / 8;
			for (let e = 0; e < entries.length / words; e++) {
				crypto.getRandomValues(
					view.subarray(e * words * 4, e * words * 4 + used),
				);
			}
			const mask = (1 << bits!) - 1;
			const patterns = [
				crypto.getRandomValues(new Uint8Array(n!)).map((x) => x & mask),
				new Uint8Array(n!).fill(1),
				Uint8Array.from({ length: n! }, (_, i) => 1 + ((i >> 1) % mask)),
				Uint8Array.from({ length: n! }, (_, i) => (i % 3 === 0 ? 0 : mask)),
			];
			for (const w of patterns) {
				const rows = rowStarts(n!, v!, words);
				const y = verifyMap(bits!, n!, v!, words, rows, entries, w);
				expect(bytesOf(y)).toEqual(naiveMap(bits!, n!, v!, m!, entries, w));
			}
		});
	}
});
