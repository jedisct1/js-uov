import { describe, expect, test } from "bun:test";
import { bytesOf, inverse, mulAdd } from "../src/gf.ts";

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
