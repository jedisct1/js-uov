/**
 * Compares two arrays without leaking where they differ.
 */
export function constantTimeEqual(
	a: ArrayLike<number>,
	b: ArrayLike<number>,
): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a[i]! ^ b[i]!;
	}
	return diff === 0;
}
