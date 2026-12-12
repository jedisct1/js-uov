import { describe, expect, test } from "bun:test";
import {
	type Params,
	PublicKey,
	SecretKey,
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

		test("keys can be saved and loaded again", () => {
			// Buffers that the caller changes afterwards.
			const seed = Buffer.from(secretKey.seed());
			const bytes = Buffer.from(secretKey.toBytes());
			const loaded = [
				p.keypairFromSeed(seed).secretKey,
				SecretKey.fromBytes(p, bytes),
			];
			seed.fill(0);
			bytes.fill(0);
			for (const sk of loaded) {
				expect(sk.toBytes()).toEqual(secretKey.toBytes());
				publicKey.verify(msg, sk.sign(msg));
			}
			for (const pk of [publicKey.toBytes(), secretKey.compressedPublicKey()]) {
				expect(PublicKey.fromBytes(p, pk).equals(publicKey)).toBe(true);
			}
			expect(p.keypair().publicKey.equals(publicKey)).toBe(false);
			const otherVariant = p === UOV_IS ? UOV_IP : UOV_IS;
			expect(otherVariant.keypair().publicKey.equals(publicKey)).toBe(false);
		});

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

		test("wrong sizes are rejected", () => {
			for (const diff of [-1, 1]) {
				const wrong = (len: number) => new Uint8Array(len + diff);
				const calls = [
					() => publicKey.verify(msg, wrong(p.signatureLen)),
					() => PublicKey.fromBytes(p, wrong(p.publicKeyLen)),
					() => PublicKey.fromBytes(p, wrong(p.compressedPublicKeyLen)),
					() => SecretKey.fromBytes(p, wrong(p.secretKeyLen)),
					() => p.keypairFromSeed(wrong(32)),
				];
				for (const fn of calls) expect(errorCode(fn)).toBe("InvalidLength");
			}
		});

		test("a corrupted secret key can't sign", () => {
			const zero = SecretKey.fromBytes(p, new Uint8Array(p.secretKeyLen));
			expect(errorCode(() => zero.sign(msg))).toBe("SigningFailed");
		});
	});
}
