import { ed25519 } from "@noble/curves/ed25519.js";
import { p256, p384 } from "@noble/curves/nist.js";
import { falcon512, falcon1024 } from "@noble/post-quantum/falcon.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { type Params, UOV_III, UOV_IP, UOV_IS, UOV_V } from "../src/index.ts";

const MSG = new Uint8Array(256);
const only = process.argv[2];

const WARMUP_MS = 200;
const RUN_MS = 1000;

function opsPerSecond(fn: () => void): number {
	const warmupEnd = performance.now() + WARMUP_MS;
	while (performance.now() < warmupEnd) {
		fn();
	}

	let ops = 0;
	const start = performance.now();
	const end = start + RUN_MS;
	while (performance.now() < end) {
		fn();
		ops++;
	}
	return (ops / (performance.now() - start)) * 1000;
}

function formatRate(opsPerSec: number): string {
	if (opsPerSec >= 1000) return `${(opsPerSec / 1000).toFixed(2)} K/s`;
	return `${opsPerSec.toFixed(1)} /s`;
}

function skipped(name: string): boolean {
	return only !== undefined && !name.toLowerCase().includes(only.toLowerCase());
}

function report(
	name: string,
	pkLen: number,
	sign: () => Uint8Array,
	verify: (sig: Uint8Array) => boolean,
): void {
	const sig = sign();
	if (!verify(sig))
		throw new Error(`${name} doesn't verify its own signatures`);
	const signRate = formatRate(opsPerSecond(sign));
	const verifyRate = formatRate(opsPerSecond(() => verify(sig)));
	console.log(
		`| ${name.padEnd(11)} | ${String(pkLen).padStart(10)} | ${String(sig.length).padStart(9)} | ${signRate.padStart(11)} | ${verifyRate.padStart(11)} |`,
	);
}

function uov(name: string, params: Params): void {
	if (skipped(name)) return;
	const { publicKey, secretKey } = params.keypair();
	report(
		name,
		params.publicKeyLen,
		() => secretKey.sign(MSG),
		(sig) => {
			publicKey.verify(MSG, sig);
			return true;
		},
	);
}

type Signer = {
	keygen: () => { secretKey: Uint8Array; publicKey: Uint8Array };
	sign: (msg: Uint8Array, secretKey: Uint8Array) => Uint8Array;
	verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
};

function noble(name: string, scheme: Signer): void {
	if (skipped(name)) return;
	const { secretKey, publicKey } = scheme.keygen();
	report(
		name,
		publicKey.length,
		() => scheme.sign(MSG, secretKey),
		(sig) => scheme.verify(sig, MSG, publicKey),
	);
}

const line =
	"+-------------+------------+-----------+-------------+-------------+";
console.log(line);
console.log(
	"| Algorithm   | Public key | Signature |        Sign |      Verify |",
);
console.log(line);
uov("UOV_IS", UOV_IS);
uov("UOV_IP", UOV_IP);
noble("FN-DSA-512", falcon512 as unknown as Signer);
noble("ML-DSA-44", ml_dsa44 as unknown as Signer);
noble("ECDSA-P256", p256 as unknown as Signer);
noble("Ed25519", ed25519 as unknown as Signer);
console.log(line);
uov("UOV_III", UOV_III);
noble("ML-DSA-65", ml_dsa65 as unknown as Signer);
noble("ECDSA-P384", p384 as unknown as Signer);
console.log(line);
uov("UOV_V", UOV_V);
noble("FN-DSA-1024", falcon1024 as unknown as Signer);
noble("ML-DSA-87", ml_dsa87 as unknown as Signer);
console.log(line);
