import { describe, expect, test } from "bun:test";
import { inverse } from "../src/gf.ts";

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

describe("field arithmetic", () => {
	test("inverse of every element", () => {
		for (const bits of [4, 8]) {
			expect(inverse(bits, 0)).toBe(0);
			for (let a = 1; a < 1 << bits; a++) {
				expect(mulRef(bits, a, inverse(bits, a))).toBe(1);
			}
		}
	});
});
