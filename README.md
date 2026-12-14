# UOV signatures for JavaScript

Need to migrate from P-256 or Ed25519 to post-quantum signatures without bloated sizes and high CPU usage? [UOV](https://www.uovsig.org) might be for you.

This package implements UOV (Unbalanced Oil and Vinegar), a post-quantum signature scheme, in pure TypeScript, with no dependencies.

It follows the [Round 3 specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) from the [NIST competition](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) for additional signature schemes.

Introduced in 1999, UOV is one of the oldest post-quantum signature schemes and has been studied for over 25 years.

Recent cryptanalysis has sharpened attack estimates, but no practical break of the current parameter sets is known.

UOV is fast at both signing and verification, and its signatures are tiny.

With `UOV_IS`, a signature is just **96 bytes**, only 32 bytes more than an ECDSA signature over P-256.

That makes a big difference for [JWTs sent with every HTTP request](https://00f.net/2026/12/09/post-quantum-jwt/), and anywhere tokens have to be signed and verified on the fly.
After base64url encoding, a `UOV_IS` signature takes up 128 characters, compared to 3,227 for ML-DSA-44.

The trade-off is a large public key: 66,576 bytes for `UOV_IS`, once compressed.
But a verifier only has to load it once, and can reuse it until the key rotates.

In JavaScript, `UOV_IS` also signs and verifies faster than the [noble](https://paulmillr.com/noble/) implementations of ML-DSA-44, FN-DSA-512, Ed25519 and ECDSA.

## Table of Contents

- [UOV signatures for JavaScript](#uov-signatures-for-javascript)
  - [Table of Contents](#table-of-contents)
  - [Installation](#installation)
  - [Quickstart](#quickstart)
  - [Choosing a variant](#choosing-a-variant)
  - [Usage](#usage)
    - [Saving keys](#saving-keys)
    - [Compressed public keys](#compressed-public-keys)
    - [Errors](#errors)
    - [Large messages](#large-messages)
  - [Browser example](#browser-example)

## Installation

```bash
bun add uov-signatures
# or
npm install uov-signatures
```

## Quickstart

```typescript
import { UOV_IS } from "uov-signatures";

const { publicKey, secretKey } = UOV_IS.keypair();
const msg = new TextEncoder().encode("hello");

const sig = secretKey.sign(msg);

// Throws a UovError if the signature isn't valid
publicKey.verify(msg, sig);
```

Randomness comes from the Web Crypto API by default.
To use something else, pass `keypair()` or `sign()` a function that takes a length and returns that many secure random bytes.

## Choosing a variant

| Name      | Security level |      Public key | Compressed public key | Signature |
| --------- | :------------: | --------------: | --------------------: | --------: |
| `UOV_IS`  |  NIST level 1  |   412,160 bytes |          66,576 bytes |  96 bytes |
| `UOV_IP`  |  NIST level 1  |   321,300 bytes |          46,591 bytes | 135 bytes |
| `UOV_III` |  NIST level 3  | 1,347,912 bytes |         189,232 bytes | 209 bytes |
| `UOV_V`   |  NIST level 5  | 3,232,320 bytes |         446,992 bytes | 275 bytes |

`UOV_IS` is generally the only variant you need.

`UOV_IP` has a smaller public key, but larger signatures, and it's slower in JavaScript.

## Usage

### Saving keys

Keys can be exported with `toBytes()` and imported with `PublicKey.fromBytes()` and `SecretKey.fromBytes()`:

```typescript
import { PublicKey, SecretKey, UOV_IS } from "uov-signatures";

const { publicKey, secretKey } = UOV_IS.keypair();

const pk = PublicKey.fromBytes(UOV_IS, publicKey.toBytes());
const sk = SecretKey.fromBytes(UOV_IS, secretKey.toBytes());
```

Secret keys are large, but you can store only the 32 bytes returned by `secretKey.seed()`, and get the same key pair back with `keypairFromSeed()`.
Keep the seed as private as the secret key: anyone who has it can sign.

```typescript
const seed = secretKey.seed();

const again = UOV_IS.keypairFromSeed(seed);
console.log(again.publicKey.equals(publicKey)); // true
```

Logging a secret key, or turning it into JSON, only shows its variant.

### Compressed public keys

Compressed public keys are 6 to 7 times smaller, and you get exactly the same key back when you load them:

```typescript
import { PublicKey, UOV_IS } from "uov-signatures";

const { publicKey, secretKey } = UOV_IS.keypair();
const compressed = secretKey.compressedPublicKey();

const restored = PublicKey.fromBytes(UOV_IS, compressed);
console.log(restored.equals(publicKey)); // true
```

This is the `pkc` format from the specification, and `PublicKey.fromBytes()` accepts both formats.

Decompressing takes time, so load a compressed key once and keep the `PublicKey` object.

### Errors

Bad keys, bad signatures and failed signing all throw a `UovError`.
Its `code` says what went wrong:

| Code               | Meaning                                                                          |
| ------------------ | -------------------------------------------------------------------------------- |
| `InvalidLength`    | The key, seed or signature doesn't have the right size for this variant          |
| `InvalidSignature` | The signature doesn't match the message and the public key                       |
| `SigningFailed`    | None of the 255 signing attempts worked, which only happens with a corrupted key |

`verify()` doesn't return anything.
So if you forget to catch the error, an invalid signature stops your code instead of being silently accepted.

If you'd rather have a boolean:

```typescript
import { type PublicKey, UovError } from "uov-signatures";

function isValid(publicKey: PublicKey, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    publicKey.verify(msg, sig);
    return true;
  } catch (e) {
    if (e instanceof UovError) return false; // wrong signature, or wrong size
    throw e;
  }
}
```

Other errors, such as a missing Web Crypto API or a random source that returns the wrong number of bytes, aren't `UovError`s.

### Large messages

When a message is large, most of the time is spent hashing it with SHAKE256.

So you can use a faster hash function instead, such as BLAKE3 or KT128.
There's almost nothing to gain with short messages.

Pass a function that returns a new hasher every time it's called, with `update()`, `clone()` and `finalize()` methods.

Here's an example with BLAKE3 from the `@noble/hashes` package:

```typescript
import { blake3 } from "@noble/hashes/blake3.js";
import { UOV_IS, type Xof } from "uov-signatures";

class Blake3 implements Xof {
  constructor(private hasher = blake3.create()) {}

  update(data: Uint8Array): void {
    this.hasher.update(data);
  }

  clone(): Xof {
    return new Blake3(this.hasher.clone());
  }

  finalize(out: Uint8Array): void {
    this.hasher.xofInto(out);
  }
}

const xof = () => new Blake3();
const { publicKey, secretKey } = UOV_IS.keypair();
const msg = new TextEncoder().encode("hello");

const sig = secretKey.signWithXof(msg, xof);
publicKey.verifyWithXof(msg, sig, xof);
```

BLAKE3 and KT128 are strong enough for `UOV_IS` and `UOV_IP`. With `UOV_III` and `UOV_V`, use TurboSHAKE256 or KT256.

The hash function also sees the secret seed.
So it has to be a cryptographic one that runs in constant time, and you have to trust its code.

You can keep the same keys, but these signatures can only be verified with the same hash function, so other UOV libraries won't accept them.

## Browser example

A browser demo is included in the repository:

```bash
bun run build:example
open examples/index.html
```
