/**
 * Returns random bytes from the Web Crypto API.
 */
export function randomBytes(length: number): Uint8Array {
	return crypto.getRandomValues(new Uint8Array(length));
}
