import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { normalizeApiError } from './error.ts'

describe('normalizeApiError', () => {
  it('preserves Error.message instead of swallowing Error instances into generic object fallback', () => {
    const normalized = normalizeApiError(new Error('Network offline'), 503)
    assert.deepEqual(normalized, {
      status: 503,
      code: 'unknown_error',
      title: 'Request failed',
      detail: 'Network offline',
    })
  })

  it('handles TypeError and Error with empty message cleanly', () => {
    assert.equal(normalizeApiError(new TypeError('Failed to fetch')).detail, 'Failed to fetch')
    assert.equal(normalizeApiError(new Error('')).detail, 'An unexpected error occurred.')
  })

  it('extracts fields from ApiProblem / NormalizedApiError objects', () => {
    const problem = {
      status: 409,
      code: 'email_identity_already_linked',
      title: 'Conflict',
      detail: 'This email is already linked.',
    }
    assert.deepEqual(normalizeApiError(problem, 500), problem)
  })

  it('preserves optional account suspension extensions when present', () => {
    assert.deepEqual(
      normalizeApiError(
        {
          status: 403,
          code: 'account_suspended',
          title: 'Forbidden',
          detail: 'your account is temporarily suspended',
          suspended_until: '2026-12-31T00:00:00Z',
          suspended_reason: 'Cool-off period',
        },
        500,
      ),
      {
        status: 403,
        code: 'account_suspended',
        title: 'Forbidden',
        detail: 'your account is temporarily suspended',
        suspendedUntil: '2026-12-31T00:00:00Z',
        suspendedReason: 'Cool-off period',
      },
    )
  })

  it('fills missing fields on partial objects using fallbackStatus', () => {
    assert.deepEqual(normalizeApiError({ code: 'rate_limited' }, 429), {
      status: 429,
      code: 'rate_limited',
      title: 'Request failed',
      detail: 'An unexpected error occurred.',
    })
  })

  it('falls back cleanly for primitives, null, and undefined', () => {
    for (const input of [null, undefined, 'boom', 42, true]) {
      assert.deepEqual(normalizeApiError(input, 502), {
        status: 502,
        code: 'unknown_error',
        title: 'Request failed',
        detail: 'An unexpected error occurred.',
      })
    }
  })
})
