import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, it } from 'node:test'
import { getLastLoginMethod, setLastLoginMethod } from './last-login.ts'

describe('last-login UI hint storage', () => {
  const store = new Map<string, string>()
  const originalWindow = globalThis.window

  beforeEach(() => {
    store.clear()
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: {
        localStorage: {
          getItem: (key: string) => store.get(key) ?? null,
          setItem: (key: string, value: string) => {
            store.set(key, value)
          },
        },
      },
    })
  })

  afterEach(() => {
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: originalWindow,
    })
  })

  it('stores and retrieves valid public provider slugs', () => {
    setLastLoginMethod('passkey')
    assert.equal(getLastLoginMethod(), 'passkey')

    setLastLoginMethod('  github_enterprise-1  ')
    assert.equal(getLastLoginMethod(), 'github_enterprise-1')
  })

  it('refuses to store sensitive or malformed values such as emails, JWTs, or long strings', () => {
    setLastLoginMethod('user@example.com')
    assert.equal(getLastLoginMethod(), null)

    setLastLoginMethod('eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.sig')
    assert.equal(getLastLoginMethod(), null)

    setLastLoginMethod('a'.repeat(33))
    assert.equal(getLastLoginMethod(), null)

    store.set('idwick.last_login_method', 'secret=token')
    assert.equal(getLastLoginMethod(), null)
  })
})
