import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { solvePowChallenge } from './pow.ts'

describe('solvePowChallenge', () => {
  it('finds a nonce whose SHA-256 digest satisfies the required leading zero bits', async () => {
    const challenge = 'test-challenge-42'
    const difficultyBits = 10
    const nonce = await solvePowChallenge(challenge, difficultyBits)

    assert.match(nonce, /^\d+$/)

    const input = new TextEncoder().encode(`idwick-pow:v1:${challenge}:${nonce}`)
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input))
    assert.equal(digest[0], 0)
    assert.equal((digest[1] ?? 0xff) & 0xc0, 0)
  })

  it('aborts promptly when AbortSignal is already aborted', async () => {
    const controller = new AbortController()
    controller.abort()

    await assert.rejects(
      () => solvePowChallenge('abort-test', 24, controller.signal),
      (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
    )
  })
})
