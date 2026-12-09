import { describe, expect, test } from "bun:test";
import {
	type Params,
	UOV_III,
	UOV_IP,
	UOV_IS,
	UOV_V,
	UovError,
} from "../src/index.ts";

function errorCode(fn: () => unknown): string | undefined {
	try {
		fn();
	} catch (e) {
		expect(e).toBeInstanceOf(UovError);
		return (e as UovError).code;
	}
	return undefined;
}

const variants: Params[] = [UOV_IS, UOV_IP, UOV_III, UOV_V];

for (const p of variants) {
	describe(p.name, () => {
		const { publicKey, secretKey } = p.keypair();
		const msg = new TextEncoder().encode("hello");

		test("signatures only verify for the right message and key", () => {
			const sig = secretKey.sign(msg);
			publicKey.verify(msg, sig);
			expect(secretKey.sign(msg)).not.toEqual(sig);
			const invalid = [
				() => publicKey.verify(new Uint8Array(), sig),
				() => p.keypair().publicKey.verify(msg, sig),
			];
			for (const i of [0, sig.length - 1]) {
				const tampered = sig.slice();
				tampered[i]! ^= 1;
				invalid.push(() => publicKey.verify(msg, tampered));
			}
			for (const fn of invalid) expect(errorCode(fn)).toBe("InvalidSignature");
		});
	});
}
