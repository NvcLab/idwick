import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { formatRedirectHost, safeHttpsUrl, safeReturnTo } from './security.ts'

describe('safeHttpsUrl', () => {
  it('accepts valid https URLs and normalizes them', () => {
    assert.equal(safeHttpsUrl('https://example.com/avatar.png'), 'https://example.com/avatar.png')
    assert.equal(
      safeHttpsUrl('  https://cdn.example.org/img?size=64#top  '),
      'https://cdn.example.org/img?size=64#top',
    )
  })

  it('rejects empty, non-https, credentialed, malformed, and overly long URLs', () => {
    assert.equal(safeHttpsUrl(null), null)
    assert.equal(safeHttpsUrl(undefined), null)
    assert.equal(safeHttpsUrl('   '), null)
    assert.equal(safeHttpsUrl('http://example.com/logo.png'), null)
    assert.equal(safeHttpsUrl('javascript:alert(1)'), null)
    assert.equal(safeHttpsUrl('data:image/svg+xml,<svg/>'), null)
    assert.equal(safeHttpsUrl('https://user:pass@example.com/a.png'), null)
    assert.equal(safeHttpsUrl('https://user@example.com/a.png'), null)
    assert.equal(safeHttpsUrl('not a url'), null)
    assert.equal(safeHttpsUrl(`https://example.com/${'a'.repeat(2040)}`), null)
  })
})

describe('safeReturnTo', () => {
  it('accepts clean relative paths starting with a single slash', () => {
    assert.equal(safeReturnTo('/profile'), '/profile')
    assert.equal(safeReturnTo('  /oauth/authorize?client_id=abc&state=123  '), '/oauth/authorize?client_id=abc&state=123')
    assert.equal(safeReturnTo('/'), '/')
  })

  it('rejects protocol-relative URLs, external URLs, backslashes, and control characters', () => {
    assert.equal(safeReturnTo(null), null)
    assert.equal(safeReturnTo(undefined), null)
    assert.equal(safeReturnTo(''), null)
    assert.equal(safeReturnTo('https://evil.example/'), null)
    assert.equal(safeReturnTo('//evil.example/path'), null)
    assert.equal(safeReturnTo('/\\evil.example'), null)
    assert.equal(safeReturnTo('relative/path'), null)
    assert.equal(safeReturnTo('/profile\r\nSet-Cookie: a=b'), null)
    assert.equal(safeReturnTo('/profile\u0000'), null)
    assert.equal(safeReturnTo('/profile\u007f'), null)
  })
})

describe('formatRedirectHost', () => {
  it('formats origin and pathname while stripping query and fragment', () => {
    assert.equal(
      formatRedirectHost('https://app.example.com:8443/oauth/callback?code=123#frag'),
      'https://app.example.com:8443/oauth/callback',
    )
  })

  it('returns the raw string when URL parsing fails', () => {
    assert.equal(formatRedirectHost('not-a-url'), 'not-a-url')
  })
})
