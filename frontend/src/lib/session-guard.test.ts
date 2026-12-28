import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import {
  broadcastSessionEvent,
  buildLoginRedirectUrl,
  configureSessionGuard,
  isProtectedPath,
  isPublicAuthEndpoint,
  registerSseCloser,
  resetSessionGuardForTests,
  SESSION_BROADCAST_CHANNEL,
  shouldTriggerKickoutForResponse,
  subscribeCrossTabSessionSync,
  triggerInstantKickout,
  type SessionSyncMessage,
} from './session-guard.ts'

afterEach(() => {
  resetSessionGuardForTests()
})

describe('session-guard route & endpoint classification', () => {
  it('identifies protected SPA routes and excludes public login/recovery routes', () => {
    assert.equal(isProtectedPath('/profile'), true)
    assert.equal(isProtectedPath('/profile/sessions'), true)
    assert.equal(isProtectedPath('/admin'), true)
    assert.equal(isProtectedPath('/admin/users'), true)
    assert.equal(isProtectedPath('/consent'), true)
    assert.equal(isProtectedPath('/device'), true)

    assert.equal(isProtectedPath('/login'), false)
    assert.equal(isProtectedPath('/login/magic-link'), false)
    assert.equal(isProtectedPath('/reset-password'), false)
    assert.equal(isProtectedPath('/verify-email'), false)
    assert.equal(isProtectedPath('/'), false)
  })

  it('excludes public auth endpoints from global 401 kickout interception', () => {
    assert.equal(isPublicAuthEndpoint('/api/v1/ui/config'), true)
    assert.equal(isPublicAuthEndpoint('/api/v1/auth/providers'), true)
    assert.equal(isPublicAuthEndpoint('/api/v1/auth/password/login'), true)
    assert.equal(isPublicAuthEndpoint('/api/v1/auth/mfa/verify'), true)
    assert.equal(isPublicAuthEndpoint('/api/v1/auth/google/callback?code=123'), true)
    assert.equal(isPublicAuthEndpoint('/api/v1/auth/logout'), true)

    assert.equal(isPublicAuthEndpoint('/api/v1/profile'), false)
    assert.equal(isPublicAuthEndpoint('/api/v1/sessions'), false)
    assert.equal(isPublicAuthEndpoint('/api/v1/admin/users'), false)
  })
})

describe('shouldTriggerKickoutForResponse & buildLoginRedirectUrl', () => {
  it('triggers kickout on 401 and 403 account_suspended/account_banned only on protected routes', () => {
    assert.equal(shouldTriggerKickoutForResponse('/api/v1/profile', 401, null, '/login'), null)
    assert.equal(
      shouldTriggerKickoutForResponse('/api/v1/auth/password/login', 401, null, '/profile'),
      null,
    )
    assert.equal(
      shouldTriggerKickoutForResponse(
        '/api/v1/admin/users',
        403,
        { code: 'admin_required' },
        '/admin',
      ),
      null,
    )

    assert.deepEqual(
      shouldTriggerKickoutForResponse(
        '/api/v1/profile',
        401,
        { code: 'session_invalid' },
        '/profile/sessions',
      ),
      { code: 'session_invalid', reason: 'revoked' },
    )

    assert.deepEqual(
      shouldTriggerKickoutForResponse(
        '/api/v1/profile',
        403,
        {
          code: 'account_suspended',
          suspended_until: '2026-12-31T00:00:00Z',
          suspended_reason: 'Policy review',
        },
        '/profile',
      ),
      {
        code: 'account_suspended',
        reason: 'suspended',
        suspendedUntil: '2026-12-31T00:00:00Z',
        suspendedReason: 'Policy review',
      },
    )
  })

  it('builds localized login redirect URLs for revocation and moderation reasons', () => {
    assert.equal(buildLoginRedirectUrl({ reason: 'revoked' }), '/login?reason=revoked')
    assert.equal(
      buildLoginRedirectUrl({ reason: 'password_changed' }),
      '/login?reason=password_changed',
    )
    assert.equal(
      buildLoginRedirectUrl({ reason: 'impersonation_ended' }),
      '/login?reason=impersonation_ended',
    )
    assert.equal(
      buildLoginRedirectUrl({
        code: 'account_suspended',
        suspendedUntil: '2026-12-31T00:00:00Z',
        suspendedReason: 'Abuse',
      }),
      '/login?error=account_suspended&until=2026-12-31T00%3A00%3A00Z&reason=Abuse',
    )
    assert.equal(
      buildLoginRedirectUrl({ code: 'account_banned' }),
      '/login?error=account_banned',
    )
    assert.equal(buildLoginRedirectUrl({}), '/login')
  })
})

describe('triggerInstantKickout & cross-tab sync', () => {
  it('cancels queries, clears session caches, closes SSE, navigates once, and deduplicates bursts', () => {
    let cancelCalls = 0
    let clearCalls = 0
    let sseClosed = 0
    const navigated: string[] = []

    configureSessionGuard({
      cancelQueries: () => {
        cancelCalls += 1
      },
      clearSessionQueries: () => {
        clearCalls += 1
      },
      navigateToLogin: (target) => {
        navigated.push(target)
      },
      getPathname: () => '/profile/sessions',
    })
    registerSseCloser(() => {
      sseClosed += 1
    })

    assert.equal(triggerInstantKickout({ reason: 'revoked', broadcast: false }), true)
    // Concurrent duplicate 401 within cooldown must be suppressed.
    assert.equal(triggerInstantKickout({ reason: 'revoked', broadcast: false }), false)

    assert.equal(cancelCalls, 1)
    assert.equal(clearCalls, 1)
    assert.equal(sseClosed, 1)
    assert.deepEqual(navigated, ['/login?reason=revoked'])
  })

  it('clears cache without redirecting when already on /login', () => {
    let clearCalls = 0
    const navigated: string[] = []

    configureSessionGuard({
      cancelQueries: () => {},
      clearSessionQueries: () => {
        clearCalls += 1
      },
      navigateToLogin: (target) => {
        navigated.push(target)
      },
      getPathname: () => '/login',
    })

    assert.equal(triggerInstantKickout({ reason: 'revoked', broadcast: false }), false)
    assert.equal(clearCalls, 1)
    assert.deepEqual(navigated, [])
  })

  it('propagates kickout and logout events across sibling tabs via BroadcastChannel', async () => {
    const received: SessionSyncMessage[] = []
    const unsubscribe = subscribeCrossTabSessionSync((msg) => {
      received.push(msg)
    })

    // Simulate a sibling tab posting directly onto BroadcastChannel with a distinct message id.
    const siblingChannel = new BroadcastChannel(SESSION_BROADCAST_CHANNEL)
    siblingChannel.postMessage({
      id: 'sibling-tab-msg-1',
      type: 'kickout',
      reason: 'password_changed',
      timestamp: Date.now(),
    })

    await new Promise((resolve) => setTimeout(resolve, 25))
    siblingChannel.close()
    unsubscribe()

    assert.equal(received.length, 1)
    assert.equal(received[0]?.type, 'kickout')
    assert.equal(received[0]?.reason, 'password_changed')

    // Local self-broadcast does not throw in Node environments without localStorage.
    assert.doesNotThrow(() => {
      broadcastSessionEvent({ type: 'logout' })
    })
  })
})
