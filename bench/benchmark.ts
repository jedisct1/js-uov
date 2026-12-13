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

const line =
	"+-------------+------------+-----------+-------------+-------------+";
console.log(line);
console.log(
	"| Algorithm   | Public key | Signature |        Sign |      Verify |",
);
console.log(line);
uov("UOV_IS", UOV_IS);
uov("UOV_IP", UOV_IP);
uov("UOV_III", UOV_III);
uov("UOV_V", UOV_V);
console.log(line);
