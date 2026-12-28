import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decodeJwt } from './jwt.ts'

function encodeSegment(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')
}

describe('decodeJwt', () => {
  it('decodes valid header, payload, UTF-8 claims, and timestamps', () => {
    const iat = Math.floor(Date.now() / 1000) - 60
    const exp = Math.floor(Date.now() / 1000) + 3600
    const token = `${encodeSegment({ alg: 'EdDSA', typ: 'JWT' })}.${encodeSegment({
      sub: 'user-1',
      name: 'Анна Тест',
      iat,
      exp,
    })}.sig_part`

    const decoded = decodeJwt(token)
    assert.ok(!('error' in decoded))
    assert.equal(decoded.header.alg, 'EdDSA')
    assert.equal(decoded.payload.sub, 'user-1')
    assert.equal(decoded.payload.name, 'Анна Тест')
    assert.equal(decoded.signature, 'sig_part')
    assert.equal(decoded.issuedAt?.getTime(), iat * 1000)
    assert.equal(decoded.expiresAt?.getTime(), exp * 1000)
    assert.equal(decoded.isExpired, false)
  })

  it('marks tokens with past exp claim as expired', () => {
    const token = `${encodeSegment({ alg: 'RS256' })}.${encodeSegment({ exp: 1_000_000 })}.sig`
    const decoded = decodeJwt(token)
    assert.ok(!('error' in decoded))
    assert.equal(decoded.isExpired, true)
  })

  it('rejects empty, malformed, non-object, and corrupt base64 tokens', () => {
    assert.deepEqual(decodeJwt('   '), { error: 'empty' })
    assert.deepEqual(decodeJwt('only.two'), { error: 'invalid_format' })
    assert.deepEqual(decodeJwt('a..c'), { error: 'invalid_format' })
    assert.deepEqual(decodeJwt(`${encodeSegment([1, 2])}.${encodeSegment({ sub: 'x' })}.sig`), {
      error: 'invalid_format',
    })
    assert.deepEqual(decodeJwt('!!!not-base64!!!.!!!not-base64!!!.sig'), {
      error: 'decode_failed',
    })
  })
})
