import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { computeS256Challenge, generateRandomToken } from './pkce.ts'

describe('PKCE S256 helpers', () => {
  it('generates URL-safe base64url tokens of expected length without padding', () => {
    const token1 = generateRandomToken(32)
    const token2 = generateRandomToken(32)
    assert.equal(token1.length, 43)
    assert.match(token1, /^[A-Za-z0-9_-]+$/)
    assert.notEqual(token1, token2)
  })

  it('computes the exact RFC 7636 Appendix B S256 challenge vector', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    const expectedChallenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
    const challenge = await computeS256Challenge(verifier)
    assert.equal(challenge, expectedChallenge)
  })
})
