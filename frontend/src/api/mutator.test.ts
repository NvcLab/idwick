import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { customFetch, readCookie, setCsrfCookieName } from './mutator.ts'

const originalDocument = globalThis.document
const originalFetch = globalThis.fetch

function setMockCookie(cookieString: string): void {
  Object.defineProperty(globalThis, 'document', {
    configurable: true,
    value: { cookie: cookieString },
  })
}

afterEach(() => {
  setCsrfCookieName('idwick_csrf')
  if (originalDocument === undefined) {
    Reflect.deleteProperty(globalThis, 'document')
  } else {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: originalDocument,
    })
  }
  globalThis.fetch = originalFetch
})

describe('readCookie', () => {
  it('extracts and URI-decodes matching cookies', () => {
    setMockCookie('foo=bar; idwick_csrf=tok%2B123%3D; other=baz')
    assert.equal(readCookie('idwick_csrf'), 'tok+123=')
    assert.equal(readCookie('foo'), 'bar')
    assert.equal(readCookie('missing'), null)
  })

  it('returns raw value when percent-encoding is malformed', () => {
    setMockCookie('broken=%E0%A4%A')
    assert.equal(readCookie('broken'), '%E0%A4%A')
  })
})

describe('customFetch', () => {
  it('injects X-CSRF-Token on mutating methods and omits it on GET', async () => {
    setMockCookie('idwick_csrf=secret-csrf-token')
    const captured: Array<{ method: string; csrf: string | null; credentials: RequestCredentials | undefined }> = []

    globalThis.fetch = (async (_input: URL | RequestInfo, init?: RequestInit) => {
      const headers = new Headers(init?.headers)
      captured.push({
        method: (init?.method ?? 'GET').toUpperCase(),
        csrf: headers.get('X-CSRF-Token'),
        credentials: init?.credentials,
      })
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }) as typeof fetch

    const getRes = await customFetch<{ data: { ok: boolean }; status: number }>('/api/v1/profile')
    assert.equal(getRes.status, 200)
    assert.deepEqual(getRes.data, { ok: true })

    await customFetch('/api/v1/profile', { method: 'POST' })
    await customFetch('/api/v1/profile', { method: 'PATCH' })
    await customFetch('/api/v1/profile', { method: 'DELETE' })

    assert.deepEqual(captured, [
      { method: 'GET', csrf: null, credentials: 'same-origin' },
      { method: 'POST', csrf: 'secret-csrf-token', credentials: 'same-origin' },
      { method: 'PATCH', csrf: 'secret-csrf-token', credentials: 'same-origin' },
      { method: 'DELETE', csrf: 'secret-csrf-token', credentials: 'same-origin' },
    ])
  })

  it('respects custom CSRF cookie name and preserves explicit X-CSRF-Token header', async () => {
    setCsrfCookieName('custom_csrf')
    setMockCookie('custom_csrf=from-cookie')
    const seenTokens: Array<string | null> = []

    globalThis.fetch = (async (_input: URL | RequestInfo, init?: RequestInit) => {
      seenTokens.push(new Headers(init?.headers).get('X-CSRF-Token'))
      return new Response(null, { status: 204 })
    }) as typeof fetch

    const res1 = await customFetch<{ data: unknown; status: number }>('/api/v1/test', {
      method: 'PUT',
    })
    assert.equal(res1.status, 204)
    assert.equal(res1.data, undefined)

    await customFetch('/api/v1/test', {
      method: 'POST',
      headers: { 'X-CSRF-Token': 'explicit-token' },
    })

    assert.deepEqual(seenTokens, ['from-cookie', 'explicit-token'])
  })

  it('parses problem+json errors and falls back to raw text on invalid JSON', async () => {
    setMockCookie('')

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ status: 400, code: 'bad_req', title: 'Bad', detail: 'Nope' }), {
        status: 400,
        headers: { 'content-type': 'application/problem+json' },
      })) as typeof fetch

    const problemRes = await customFetch<{ data: Record<string, unknown>; status: number }>(
      '/api/v1/fail',
    )
    assert.equal(problemRes.status, 400)
    assert.equal(problemRes.data.code, 'bad_req')

    globalThis.fetch = (async () =>
      new Response('<html>502 Bad Gateway</html>', {
        status: 502,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch

    const brokenJsonRes = await customFetch<{ data: unknown; status: number }>('/api/v1/bad-json')
    assert.equal(brokenJsonRes.status, 502)
    assert.equal(brokenJsonRes.data, '<html>502 Bad Gateway</html>')
  })
})
