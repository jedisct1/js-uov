/**
 * Reproduces the output of `PQCgenKAT_sign`, and compares its digest with the official test vectors, for both public key formats.
 */

import { describe, expect, test } from "bun:test";
import { createCipheriv, createHash } from "node:crypto";
import { type Params, UOV_III, UOV_IP, UOV_IS, UOV_V } from "../src/index.ts";

/**
 * The NIST AES-256 CTR DRBG.
 */
class Drbg {
	private key = new Uint8Array(32);
	private v = new Uint8Array(16);

	constructor(seed: Uint8Array) {
		this.update(seed);
	}

	private nextBlock(): Uint8Array {
		for (let i = 15; i >= 0; i--) {
			this.v[i] = (this.v[i]! + 1) & 0xff;
			if (this.v[i] !== 0) break;
		}
		const aes = createCipheriv("aes-256-ecb", this.key, null);
		return new Uint8Array(aes.update(this.v));
	}

	private update(data: Uint8Array): void {
		const t = new Uint8Array(48);
		for (let i = 0; i < 3; i++) t.set(this.nextBlock(), 16 * i);
		for (let i = 0; i < 48; i++) t[i]! ^= data[i]!;
		this.key = t.slice(0, 32);
		this.v = t.slice(32);
	}

	randomBytes(length: number): Uint8Array {
		const out = new Uint8Array(length);
		for (let i = 0; i < length; i += 16) {
			out.set(this.nextBlock().subarray(0, Math.min(16, length - i)), i);
		}
		this.update(new Uint8Array(48));
		return out;
	}
}

function hex(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("hex").toUpperCase();
}

function rspDigests(p: Params): string[] {
	const rsps = ["classic", "pkc"].map((variant) =>
		createHash("sha256").update(`# ${p.name.replace("classic", variant)}\n\n`),
	);
	const entropy = new Drbg(Uint8Array.from({ length: 48 }, (_, i) => i));
	for (let count = 0; count < 100; count++) {
		const seed = entropy.randomBytes(48);
		const msg = entropy.randomBytes(33 * (count + 1));

		const drbg = new Drbg(seed);
		const rng = (length: number) => drbg.randomBytes(length);
		const { publicKey, secretKey } = p.keypair(rng);
		const sig = secretKey.sign(msg, rng);
		publicKey.verify(msg, sig);
		const sm = new Uint8Array(msg.length + sig.length);
		sm.set(msg);
		sm.set(sig, msg.length);
		const sk = hex(secretKey.toBytes());
		const pks = [publicKey.toBytes(), secretKey.compressedPublicKey()];
		rsps.forEach((rsp, i) => {
			rsp.update(
				`count = ${count}\nseed = ${hex(seed)}\nmlen = ${msg.length}\nmsg = ${hex(msg)}\npk = ${hex(pks[i]!)}\nsk = ${sk}\nsmlen = ${sm.length}\nsm = ${hex(sm)}\n\n`,
			);
		});
	}
	return rsps.map((rsp) => rsp.digest("hex"));
}

describe("Known answer tests", () => {
	const cases: [Params, string, string][] = [
		[
			UOV_IS,
			"009a5a002c1e385055e596cb1d2a5100718770378255a15fa08884f6cb84e00d",
			"5a8219aaed55759825e86b78991fcb25d09985aaa9ffbb0001b2e6e0c9c5a944",
		],
		[
			UOV_IP,
			"0ff65c2284215009dfecf873128d6dafa35d4b73d1873da27c9eb87a36a478dd",
			"cf1de4ef6b4ec3476b36889b355423fa1dc01f18853d239fea5925028153f592",
		],
		[
			UOV_III,
			"908facfe4f24e549693cbb67507c14a07fab8f0f8cf5d654998a19d27567eecc",
			"a03105ede4ed28ab5fea8d477768066022da2a5fc81341b1b300c791ef7ac288",
		],
		[
			UOV_V,
			"5bb6ce23a48242e941ed39a28df90d600f5c7b8a00f4150eba04a778d6f2eda9",
			"7f15d71bafdf154dbd2fe2daacf1307179d905434a21f58009e5dc4deb17bdcd",
		],
	];
	for (const [p, classic, pkc] of cases) {
		test(p.name, () => {
			expect(rspDigests(p)).toEqual([classic, pkc]);
		}, 300_000);
	}
});
