/**
 * AES-128 in counter mode, to expand the public seed of a key.
 *
 * It uses lookup tables, so it doesn't run in constant time.
 * That's fine for a public key, but don't use it with a secret key.
 */

const SBOX = new Uint8Array(256);
const T0 = new Uint32Array(256);
const T1 = new Uint32Array(256);
const T2 = new Uint32Array(256);
const T3 = new Uint32Array(256);

function double(a: number): number {
	return ((a << 1) ^ ((a >>> 7) * 0x11b)) & 0xff;
}

for (let i = 0, p = 1, q = 1; i < 255; i++) {
	// p goes through all the nonzero elements, and q is always its inverse.
	p ^= double(p);
	q ^= q << 1;
	q ^= q << 2;
	q ^= q << 4;
	q &= 0xff;
	if (q & 0x80) q ^= 0x09;
	const r = q * 0x101;
	SBOX[p] = (q ^ (r >>> 7) ^ (r >>> 6) ^ (r >>> 5) ^ (r >>> 4) ^ 0x63) & 0xff;
}
SBOX[0] = 0x63;

for (let i = 0; i < 256; i++) {
	const s = SBOX[i]!;
	const s2 = double(s);
	const t = (s2 << 24) | (s << 16) | (s << 8) | (s2 ^ s);
	T0[i] = t;
	T1[i] = (t >>> 8) | (t << 24);
	T2[i] = (t >>> 16) | (t << 16);
	T3[i] = (t >>> 24) | (t << 8);
}

function subWord(w: number): number {
	return (
		(SBOX[w >>> 24]! << 24) |
		(SBOX[(w >>> 16) & 0xff]! << 16) |
		(SBOX[(w >>> 8) & 0xff]! << 8) |
		SBOX[w & 0xff]!
	);
}

function expandKey(key: Uint8Array): Uint32Array {
	const rk = new Uint32Array(44);
	for (let i = 0; i < 4; i++) {
		rk[i] =
			(key[4 * i]! << 24) |
			(key[4 * i + 1]! << 16) |
			(key[4 * i + 2]! << 8) |
			key[4 * i + 3]!;
	}
	for (let i = 4, rcon = 1; i < 44; i++) {
		let t = rk[i - 1]!;
		if (i % 4 === 0) {
			t = subWord((t << 8) | (t >>> 24)) ^ (rcon << 24);
			rcon = double(rcon);
		}
		rk[i] = rk[i - 4]! ^ t;
	}
	return rk;
}

/**
 * Fills a buffer with the AES-128-CTR keystream, for a big-endian counter that starts at zero.
 */
export function aes128CtrKeystream(key: Uint8Array, out: Uint8Array): void {
	const rk = expandKey(key);
	const block = new Uint8Array(16);
	const len = out.length;

	for (let ctr = 0, off = 0; off < len; ctr++, off += 16) {
		let s0 = rk[0]!;
		let s1 = rk[1]!;
		let s2 = rk[2]!;
		let s3 = rk[3]! ^ ctr;
		for (let r = 4; r < 40; r += 4) {
			const t0 =
				T0[s0 >>> 24]! ^
				T1[(s1 >>> 16) & 0xff]! ^
				T2[(s2 >>> 8) & 0xff]! ^
				T3[s3 & 0xff]! ^
				rk[r]!;
			const t1 =
				T0[s1 >>> 24]! ^
				T1[(s2 >>> 16) & 0xff]! ^
				T2[(s3 >>> 8) & 0xff]! ^
				T3[s0 & 0xff]! ^
				rk[r + 1]!;
			const t2 =
				T0[s2 >>> 24]! ^
				T1[(s3 >>> 16) & 0xff]! ^
				T2[(s0 >>> 8) & 0xff]! ^
				T3[s1 & 0xff]! ^
				rk[r + 2]!;
			s3 =
				T0[s3 >>> 24]! ^
				T1[(s0 >>> 16) & 0xff]! ^
				T2[(s1 >>> 8) & 0xff]! ^
				T3[s2 & 0xff]! ^
				rk[r + 3]!;
			s0 = t0;
			s1 = t1;
			s2 = t2;
		}
		const full = off + 16 <= len;
		const dst = full ? out : block;
		const o = full ? off : 0;
		const k0 = rk[40]!;
		const k1 = rk[41]!;
		const k2 = rk[42]!;
		const k3 = rk[43]!;
		dst[o] = SBOX[s0 >>> 24]! ^ (k0 >>> 24);
		dst[o + 1] = SBOX[(s1 >>> 16) & 0xff]! ^ (k0 >>> 16);
		dst[o + 2] = SBOX[(s2 >>> 8) & 0xff]! ^ (k0 >>> 8);
		dst[o + 3] = SBOX[s3 & 0xff]! ^ k0;
		dst[o + 4] = SBOX[s1 >>> 24]! ^ (k1 >>> 24);
		dst[o + 5] = SBOX[(s2 >>> 16) & 0xff]! ^ (k1 >>> 16);
		dst[o + 6] = SBOX[(s3 >>> 8) & 0xff]! ^ (k1 >>> 8);
		dst[o + 7] = SBOX[s0 & 0xff]! ^ k1;
		dst[o + 8] = SBOX[s2 >>> 24]! ^ (k2 >>> 24);
		dst[o + 9] = SBOX[(s3 >>> 16) & 0xff]! ^ (k2 >>> 16);
		dst[o + 10] = SBOX[(s0 >>> 8) & 0xff]! ^ (k2 >>> 8);
		dst[o + 11] = SBOX[s1 & 0xff]! ^ k2;
		dst[o + 12] = SBOX[s3 >>> 24]! ^ (k3 >>> 24);
		dst[o + 13] = SBOX[(s0 >>> 16) & 0xff]! ^ (k3 >>> 16);
		dst[o + 14] = SBOX[(s1 >>> 8) & 0xff]! ^ (k3 >>> 8);
		dst[o + 15] = SBOX[s2 & 0xff]! ^ k3;
		if (!full) out.set(block.subarray(0, len - off), off);
	}
}
