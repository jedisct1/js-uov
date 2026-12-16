import { describe, expect, test } from "bun:test";
import { blake3 } from "@noble/hashes/blake3.js";
import {
	type Params,
	PublicKey,
	SecretKey,
	UOV_III,
	UOV_IP,
	UOV_IS,
	UOV_V,
	UovError,
	type Xof,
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

class Blake3Xof implements Xof {
	constructor(private hasher = blake3.create()) {}

	update(data: Uint8Array): void {
		this.hasher.update(data);
	}

	clone(): Xof {
		return new Blake3Xof(this.hasher.clone());
	}

	finalize(out: Uint8Array): void {
		this.hasher.xofInto(out);
	}
}

// Clears everything it's given, after hashing it.
class ClearingXof extends Blake3Xof {
	override update(data: Uint8Array): void {
		super.update(data);
		data.fill(0);
	}
}

const variants: Params[] = [UOV_IS, UOV_IP, UOV_III, UOV_V];

test("variants can't be modified", () => {
	for (const p of variants) expect(Object.isFrozen(p)).toBe(true);
});

for (const p of variants) {
	describe(p.name, () => {
		const { publicKey, secretKey } = p.keypair();
		const msg = new TextEncoder().encode("hello");

		test("keys can be saved and loaded again", () => {
			const seed = Buffer.from(secretKey.seed());
			const bytes = Buffer.from(secretKey.toBytes());
			const loaded = [
				p.keypairFromSeed(seed).secretKey,
				SecretKey.fromBytes(p, bytes),
			];
			// Keys don't share memory with what they're given or what they return.
			for (const b of [seed, bytes, secretKey.seed(), secretKey.toBytes()]) {
				b.fill(0);
			}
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

				const rng = (length: number) => new Uint8Array(length + diff);
				expect(() => secretKey.sign(msg, rng)).toThrow("random source");
				expect(() => p.keypair(rng)).toThrow("random source");
			}
		});

		test("a corrupted secret key can't sign", () => {
			const zero = SecretKey.fromBytes(p, new Uint8Array(p.secretKeyLen));
			expect(errorCode(() => zero.sign(msg))).toBe("SigningFailed");
		});

		test("another XOF can be used, even one that clears what it hashes", () => {
			const xof = () => new Blake3Xof();
			const sig = secretKey.signWithXof(msg, xof);
			publicKey.verifyWithXof(msg, sig, xof);
			expect(errorCode(() => publicKey.verify(msg, sig))).toBe(
				"InvalidSignature",
			);

			const seed = secretKey.seed();
			const zeros = new Uint8Array(8);
			const cleared = secretKey.signWithXof(zeros, () => new ClearingXof());
			publicKey.verifyWithXof(zeros, cleared, xof);
			expect(secretKey.seed()).toEqual(seed);
		});

		test("logging a secret key doesn't show it", () => {
			const hex = Buffer.from(secretKey.seed()).toString("hex");
			for (const text of [
				String(secretKey),
				JSON.stringify(secretKey),
				JSON.stringify({ ...secretKey }),
				Bun.inspect(secretKey),
			]) {
				expect(text).toContain(p.name);
				expect(text).not.toContain(hex);
				expect(text.length).toBeLessThan(300);
			}
		});
	});
}
