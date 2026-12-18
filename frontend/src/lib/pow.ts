/**
 * Pure Web Crypto SHA-256 Proof-of-Work solver matching `idwick_crypto::verify_pow_solution`.
 *
 * Computes `SHA-256("idwick-pow:v1:{challenge}:{nonce}")` until `difficultyBits` leading zero bits
 * are found. Yields to the browser event loop every 256 iterations to keep the UI responsive.
 */

function hasLeadingZeroBits(bytes: Uint8Array, bits: number): boolean {
  const fullBytes = Math.floor(bits / 8)
  const remBits = bits % 8
  if (fullBytes > bytes.length) return false
  for (let i = 0; i < fullBytes; i += 1) {
    if (bytes[i] !== 0) return false
  }
  if (remBits === 0) return true
  const boundaryByte = bytes[fullBytes]
  if (boundaryByte === undefined) return false
  const mask = (0xff << (8 - remBits)) & 0xff
  return (boundaryByte & mask) === 0
}

export async function solvePowChallenge(
  challenge: string,
  difficultyBits: number,
  signal?: AbortSignal,
): Promise<string> {
  const encoder = new TextEncoder()
  let nonce = 0

  while (true) {
    if (signal?.aborted) {
      throw new DOMException('Proof-of-work aborted', 'AbortError')
    }
    const candidate = String(nonce)
    const input = encoder.encode(`idwick-pow:v1:${challenge}:${candidate}`)
    const digest = await crypto.subtle.digest('SHA-256', input)
    if (hasLeadingZeroBits(new Uint8Array(digest), difficultyBits)) {
      return candidate
    }
    nonce += 1
    if (nonce % 256 === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0))
    }
  }
}
