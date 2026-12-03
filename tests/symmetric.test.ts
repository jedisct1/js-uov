import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { randomBytes } from "../src/random.ts";
import { Shake256 } from "../src/shake256.ts";

function shake256(data: Uint8Array, outputLength: number) {
	return new Uint8Array(
		createHash("shake256", { outputLength }).update(data).digest(),
	);
}

describe("SHAKE256", () => {
	test("matches node:crypto, with the data split anywhere and cloned states", () => {
		const data = randomBytes(700);
		for (let i = 0; i < 300; i++) {
			const h = new Shake256();
			h.update(data.subarray(0, i));
			const copy = h.clone();
			h.update(data.subarray(i, 2 * i));
			h.update(data.subarray(2 * i));
			const out = new Uint8Array(1 + ((i * 7) % 500));
			h.finalize(out);
			expect(out).toEqual(shake256(data, out.length));
			copy.finalize(out);
			expect(out).toEqual(shake256(data.subarray(0, i), out.length));
		}
	});
});
