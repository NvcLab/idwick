import { describe, expect, it } from 'vitest'
import {
  buildAuthorizationUrl,
  computePkceChallengeS256,
  exchangeAuthorizationCode,
  exchangeDeviceCode,
  fetchDiscovery,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
  IdwickApiError,
  IdwickClient,
  IdwickConfigError,
  introspectToken,
  requestClientCredentialsToken,
  requestDeviceAuthorization,
} from '../src/index.js'

const BASE_URL = 'https://auth.example.com'

describe('OIDC PKCE helpers and IdwickClient internal APIs', () => {
  it('computes RFC 7636 PKCE S256 test vector and builds authorization URL', async () => {
    // RFC 7636 Appendix B test vector
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    const expectedChallenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
    expect(await computePkceChallengeS256(verifier)).toBe(expectedChallenge)

    const pair = await generatePkcePair()
    expect(pair.codeChallengeMethod).toBe('S256')
    expect(pair.codeVerifier.length).toBeGreaterThanOrEqual(43)
    expect(await computePkceChallengeS256(pair.codeVerifier)).toBe(pair.codeChallenge)

    const state = generateRandomState()
    const nonce = generateRandomNonce()
    const url = new URL(
      buildAuthorizationUrl({
        authorizationEndpoint: `${BASE_URL}/oauth/authorize`,
        clientId: 'client-1',
        redirectUri: 'https://app.example.com/callback',
        state,
        nonce,
        codeChallenge: pair.codeChallenge,
      }),
    )
    expect(url.searchParams.get('response_type')).toBe('code')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('code_challenge')).toBe(pair.codeChallenge)
    expect(url.searchParams.get('state')).toBe(state)
    expect(url.searchParams.get('nonce')).toBe(nonce)
  })

  it('validates discovery issuer match and exchanges authorization codes', async () => {
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.endsWith('/.well-known/openid-configuration')) {
        return new Response(
          JSON.stringify({
            issuer: BASE_URL,
            authorization_endpoint: `${BASE_URL}/oauth/authorize`,
            token_endpoint: `${BASE_URL}/oauth/token`,
            userinfo_endpoint: `${BASE_URL}/oauth/userinfo`,
            jwks_uri: `${BASE_URL}/.well-known/jwks.json`,
            revocation_endpoint: `${BASE_URL}/oauth/revoke`,
            end_session_endpoint: `${BASE_URL}/oauth/logout`,
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['EdDSA'],
            scopes_supported: ['openid', 'profile', 'email'],
            token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
            revocation_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
            grant_types_supported: ['authorization_code', 'refresh_token'],
            code_challenge_methods_supported: ['S256'],
            claims_supported: ['sub', 'email', 'role'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/oauth/token')) {
        expect(init?.method).toBe('POST')
        return new Response(
          JSON.stringify({
            access_token: 'at-123',
            token_type: 'Bearer',
            expires_in: 900,
            id_token: 'id-123',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(null, { status: 404 })
    }

    const discovery = await fetchDiscovery(BASE_URL, { fetch: mockFetch })
    expect(discovery.token_endpoint).toBe(`${BASE_URL}/oauth/token`)

    const tokens = await exchangeAuthorizationCode(
      {
        tokenEndpoint: discovery.token_endpoint,
        clientId: 'client-1',
        redirectUri: 'https://app.example.com/callback',
        code: 'code-abc',
        codeVerifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
      },
      { fetch: mockFetch },
    )
    expect(tokens.access_token).toBe('at-123')
  })

  it('calls /internal/users/batch and /internal/auth/telegram-miniapp with Bearer key and parses RFC 9457 errors', async () => {
    const requests: Array<{ url: string; auth: string | null; body: unknown }> = []

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const headers = new Headers(init?.headers)
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null
      requests.push({ url, auth: headers.get('authorization'), body })

      if (url === `${BASE_URL}/internal/users/batch`) {
        return new Response(
          JSON.stringify({
            users: [
              {
                id: '01955555-5555-7555-8555-000000000001',
                username: 'alice',
                display_name: 'Alice',
                avatar_url: null,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url === `${BASE_URL}/internal/auth/telegram-miniapp`) {
        if ((body as { init_data?: string })?.init_data === 'bad-init-data') {
          return new Response(
            JSON.stringify({
              type: 'about:blank',
              title: 'Unauthorized',
              status: 401,
              code: 'telegram_init_data_invalid',
              detail: 'forged initData signature',
            }),
            { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
          )
        }
        return new Response(
          JSON.stringify({
            user: {
              id: '01955555-5555-7555-8555-000000000001',
              username: 'alice_tg',
              display_name: 'Alice TG',
              avatar_url: null,
              email: null,
              email_verified: false,
              role: 'user',
              locale: 'en',
              zoneinfo: null,
              preferences: {},
              identities: [],
              created_at: '2026-01-01T00:00:00Z',
              updated_at: '2026-01-01T00:00:00Z',
            },
            session_id: '01955555-5555-7555-8555-000000000099',
            session_token: 'opaque-session-token',
            session_expires_at: '2026-01-02T00:00:00Z',
            created: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      return new Response(null, { status: 404 })
    }

    const client = new IdwickClient({
      baseUrl: BASE_URL,
      internalApiKey: 'test-internal-service-key',
      fetch: mockFetch,
    })

    const batch = await client.getUsersBatch(['01955555-5555-7555-8555-000000000001'])
    expect(batch.users).toHaveLength(1)
    expect(batch.users[0]?.username).toBe('alice')
    expect(requests[0]?.auth).toBe('Bearer test-internal-service-key')

    const tg = await client.exchangeTelegramMiniApp('main-bot', 'query_id=1&hash=abc')
    expect(tg.created).toBe(true)
    expect(tg.user.username).toBe('alice_tg')

    await expect(client.exchangeTelegramMiniApp('main-bot', 'bad-init-data')).rejects.toMatchObject(
      {
        status: 401,
        code: 'telegram_init_data_invalid',
      },
    )
    await expect(
      client.exchangeTelegramMiniApp('main-bot', 'bad-init-data'),
    ).rejects.toBeInstanceOf(IdwickApiError)

    await expect(client.getUsersBatch([])).rejects.toBeInstanceOf(IdwickConfigError)
  })

  it('fetches public /api/v1/ui/config and /api/v1/auth/providers including passkeys_enabled', async () => {
    const mockFetch: typeof globalThis.fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url === `${BASE_URL}/api/v1/ui/config`) {
        return new Response(
          JSON.stringify({
            brand_name: 'idwick',
            logo_url: null,
            primary_color: '#f9631b',
            default_theme: 'dark',
            languages: [
              { code: 'en', label: 'English' },
              { code: 'ru', label: 'Русский' },
            ],
            issuer: BASE_URL,
            oidc_discovery_url: `${BASE_URL}/.well-known/openid-configuration`,
            csrf_cookie_name: 'idwick_csrf',
            passkeys_enabled: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url === `${BASE_URL}/api/v1/auth/providers`) {
        return new Response(
          JSON.stringify({
            providers: [
              {
                id: 'github',
                display_name: 'GitHub',
                kind: 'oauth2',
                login_url: '/api/v1/auth/github/login',
              },
            ],
            passkeys_enabled: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(null, { status: 404 })
    }

    const client = new IdwickClient({ baseUrl: BASE_URL, fetch: mockFetch })

    const uiConfig = await client.getUiConfig()
    expect(uiConfig.passkeys_enabled).toBe(true)
    expect(uiConfig.brand_name).toBe('idwick')

    const authProviders = await client.getAuthProviders()
    expect(authProviders.passkeys_enabled).toBe(true)
    expect(authProviders.providers).toHaveLength(1)
    expect(authProviders.providers[0]?.id).toBe('github')
  })

  it('supports client_credentials, introspect, and device authorization/polling helpers', async () => {
    const calls: Array<{ url: string; auth: string | null; form: Record<string, string> }> = []
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const headers = new Headers(init?.headers)
      const params = new URLSearchParams(
        init?.body instanceof URLSearchParams ? init.body.toString() : String(init?.body ?? ''),
      )
      const form: Record<string, string> = {}
      params.forEach((v, k) => {
        form[k] = v
      })
      calls.push({ url, auth: headers.get('authorization'), form })

      if (url === `${BASE_URL}/oauth/token` && form.grant_type === 'client_credentials') {
        return new Response(
          JSON.stringify({
            access_token: 'm2m-at-1',
            token_type: 'Bearer',
            expires_in: 600,
            scope: 'metrics:read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url === `${BASE_URL}/oauth/introspect`) {
        if (form.token === 'revoked-token') {
          return new Response(JSON.stringify({ active: false }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        }
        return new Response(
          JSON.stringify({
            active: true,
            sub: 'svc-client',
            client_id: 'svc-client',
            scope: 'metrics:read',
            token_type: 'Bearer',
            exp: 1_900_000_000,
            iat: 1_899_999_400,
            iss: BASE_URL,
            aud: 'svc-client',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url === `${BASE_URL}/oauth/device_authorization`) {
        return new Response(
          JSON.stringify({
            device_code: 'dev-code-123',
            user_code: 'ABCD-EFGH',
            verification_uri: `${BASE_URL}/device`,
            verification_uri_complete: `${BASE_URL}/device?user_code=ABCD-EFGH`,
            expires_in: 600,
            interval: 5,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (
        url === `${BASE_URL}/oauth/token` &&
        form.grant_type === 'urn:ietf:params:oauth:grant-type:device_code'
      ) {
        if (form.device_code === 'pending-code') {
          return new Response(
            JSON.stringify({
              error: 'authorization_pending',
              error_description: 'user has not completed authorization yet',
            }),
            { status: 400, headers: { 'Content-Type': 'application/json' } },
          )
        }
        return new Response(
          JSON.stringify({
            access_token: 'device-at-1',
            token_type: 'Bearer',
            expires_in: 900,
            id_token: 'device-id-1',
            refresh_token: 'device-rt-1',
            scope: 'openid profile',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      return new Response(null, { status: 404 })
    }

    const m2m = await requestClientCredentialsToken(
      {
        tokenEndpoint: `${BASE_URL}/oauth/token`,
        clientId: 'svc-client',
        clientSecret: 'svc-secret',
        scope: 'metrics:read',
      },
      { fetch: mockFetch },
    )
    expect(m2m.access_token).toBe('m2m-at-1')
    expect(calls[0]?.form).toMatchObject({
      grant_type: 'client_credentials',
      client_id: 'svc-client',
      client_secret: 'svc-secret',
      scope: 'metrics:read',
    })

    const active = await introspectToken(
      {
        introspectionEndpoint: `${BASE_URL}/oauth/introspect`,
        token: 'm2m-at-1',
        tokenTypeHint: 'access_token',
        clientId: 'svc-client',
        clientSecret: 'svc-secret',
      },
      { fetch: mockFetch },
    )
    expect(active.active).toBe(true)
    expect(active.sub).toBe('svc-client')

    const inactive = await introspectToken(
      {
        introspectionEndpoint: `${BASE_URL}/oauth/introspect`,
        token: 'revoked-token',
        internalApiKey: 'test-key',
      },
      { fetch: mockFetch },
    )
    expect(inactive.active).toBe(false)
    expect(calls[2]?.auth).toBe('Bearer test-key')

    const deviceAuth = await requestDeviceAuthorization(
      {
        deviceAuthorizationEndpoint: `${BASE_URL}/oauth/device_authorization`,
        clientId: 'cli-app',
        scope: 'openid profile',
      },
      { fetch: mockFetch },
    )
    expect(deviceAuth.user_code).toBe('ABCD-EFGH')
    expect(deviceAuth.interval).toBe(5)

    await expect(
      exchangeDeviceCode(
        {
          tokenEndpoint: `${BASE_URL}/oauth/token`,
          clientId: 'cli-app',
          deviceCode: 'pending-code',
        },
        { fetch: mockFetch },
      ),
    ).rejects.toMatchObject({ status: 400, code: 'authorization_pending' })

    const deviceTokens = await exchangeDeviceCode(
      {
        tokenEndpoint: `${BASE_URL}/oauth/token`,
        clientId: 'cli-app',
        deviceCode: deviceAuth.device_code,
      },
      { fetch: mockFetch },
    )
    expect(deviceTokens.access_token).toBe('device-at-1')
    expect(deviceTokens.refresh_token).toBe('device-rt-1')
  })

  it('deduplicates concurrent fetchDiscovery calls and expires cache after discoveryTtlMs', async () => {
    let calls = 0
    let nowMs = 1_000_000
    let resolveGate!: () => void
    const gatePromise = new Promise<void>((resolve) => {
      resolveGate = resolve
    })

    const mockFetch: typeof globalThis.fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url !== `${BASE_URL}/.well-known/openid-configuration`) {
        return new Response(null, { status: 404 })
      }
      calls += 1
      if (calls === 1) {
        await gatePromise
      }
      return new Response(
        JSON.stringify({
          issuer: BASE_URL,
          authorization_endpoint: `${BASE_URL}/oauth/authorize`,
          token_endpoint: `${BASE_URL}/oauth/token`,
          userinfo_endpoint: `${BASE_URL}/oauth/userinfo`,
          jwks_uri: `${BASE_URL}/.well-known/jwks.json`,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }

    const client = new IdwickClient({
      baseUrl: BASE_URL,
      fetch: mockFetch,
      discoveryTtlMs: 60_000,
      now: () => nowMs,
    })

    // Two concurrent calls coalesce into a single HTTP request (single-flight).
    const p1 = client.fetchDiscovery()
    const p2 = client.fetchDiscovery()
    resolveGate()
    const [d1, d2] = await Promise.all([p1, p2])
    expect(d1).toBe(d2)
    expect(calls).toBe(1)

    // Within TTL -> cached.
    nowMs += 30_000
    const d3 = await client.fetchDiscovery()
    expect(d3).toBe(d1)
    expect(calls).toBe(1)

    // Past TTL -> refetches.
    nowMs += 31_000
    const d4 = await client.fetchDiscovery()
    expect(d4.issuer).toBe(BASE_URL)
    expect(calls).toBe(2)
  })

  it('hardens redirects, non-object 200 JSON, split-horizon discovery, revokeToken, and refreshToken', async () => {
    const seenCalls: Array<{ url: string; redirect?: RequestRedirect; body?: string }> = []

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const bodyStr = init?.body instanceof URLSearchParams ? init.body.toString() : undefined
      seenCalls.push({ url, redirect: init?.redirect, body: bodyStr })

      if (url === 'http://127.0.0.1:8080/.well-known/openid-configuration') {
        return new Response(
          JSON.stringify({
            issuer: 'https://public.auth.example.com',
            authorization_endpoint: 'https://public.auth.example.com/oauth/authorize',
            token_endpoint: 'https://public.auth.example.com/oauth/token',
            userinfo_endpoint: 'https://public.auth.example.com/oauth/userinfo',
            jwks_uri: 'https://public.auth.example.com/.well-known/jwks.json',
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url === 'http://127.0.0.1:8080/oauth/token') {
        return new Response(
          JSON.stringify({
            access_token: 'refreshed-at',
            token_type: 'Bearer',
            expires_in: 600,
            refresh_token: 'refreshed-rt',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url === 'http://127.0.0.1:8080/oauth/revoke') {
        return new Response(null, { status: 200 })
      }
      if (url === 'http://127.0.0.1:8080/null-json') {
        return new Response('null', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      return new Response(null, { status: 404 })
    }

    // Invalid issuer override rejected
    expect(
      () => new IdwickClient({ baseUrl: 'https://auth.example.com', issuer: 'not-a-url' }),
    ).toThrow(IdwickConfigError)

    // Split-horizon: fetch discovery from loopback baseUrl while validating public HTTPS issuer
    const client = new IdwickClient({
      baseUrl: 'http://127.0.0.1:8080',
      issuer: 'https://public.auth.example.com',
      fetch: mockFetch,
    })

    const doc = await client.fetchDiscovery()
    expect(doc.issuer).toBe('https://public.auth.example.com')
    expect(doc.backchannel_logout_supported).toBe(true)
    expect(doc.backchannel_logout_session_supported).toBe(true)

    const refreshed = await client.refreshToken({
      clientId: 'app-1',
      refreshToken: 'rt-old',
      clientSecret: 'sec-1',
      scope: 'openid',
    })
    expect(refreshed.access_token).toBe('refreshed-at')

    await client.revokeToken({
      clientId: 'app-1',
      token: 'rt-old',
      tokenTypeHint: 'refresh_token',
      clientSecret: 'sec-1',
    })

    // Every fetch call must pass redirect: 'error'
    expect(seenCalls.length).toBeGreaterThanOrEqual(3)
    for (const c of seenCalls) {
      expect(c.redirect).toBe('error')
    }

    // 200 OK with `null` JSON body must throw IdwickApiError instead of returning null
    await expect(
      client.refreshToken({
        clientId: 'app-1',
        refreshToken: 'rt-old',
        tokenEndpoint: 'http://127.0.0.1:8080/null-json',
      }),
    ).rejects.toMatchObject({ name: 'IdwickApiError', code: 'invalid_json' })
  })

  it('serializes acr_values and max_age in buildAuthorizationUrl and validates negative maxAge', async () => {
    const pair = await generatePkcePair()
    const url = new URL(
      buildAuthorizationUrl({
        authorizationEndpoint: `${BASE_URL}/oauth/authorize`,
        clientId: 'client-step-up',
        redirectUri: 'https://app.example.com/callback',
        state: 'st-1',
        codeChallenge: pair.codeChallenge,
        acrValues: ['urn:idwick:aal:2', 'urn:idwick:aal:1'],
        maxAge: 0,
      }),
    )
    expect(url.searchParams.get('acr_values')).toBe('urn:idwick:aal:2 urn:idwick:aal:1')
    expect(url.searchParams.get('max_age')).toBe('0')

    const strAcrUrl = new URL(
      buildAuthorizationUrl({
        authorizationEndpoint: `${BASE_URL}/oauth/authorize`,
        clientId: 'client-step-up',
        redirectUri: 'https://app.example.com/callback',
        state: 'st-2',
        codeChallenge: pair.codeChallenge,
        acrValues: 'urn:idwick:aal:2',
        maxAge: 300,
      }),
    )
    expect(strAcrUrl.searchParams.get('acr_values')).toBe('urn:idwick:aal:2')
    expect(strAcrUrl.searchParams.get('max_age')).toBe('300')

    expect(() =>
      buildAuthorizationUrl({
        authorizationEndpoint: `${BASE_URL}/oauth/authorize`,
        clientId: 'client-step-up',
        redirectUri: 'https://app.example.com/callback',
        state: 'st-3',
        codeChallenge: pair.codeChallenge,
        maxAge: -1,
      }),
    ).toThrow(IdwickConfigError)
  })

  it('strips arbitrary numbers of trailing slashes in linear time without regex backtracking', () => {
    const start = performance.now()
    const client = new IdwickClient({
      baseUrl: `${BASE_URL}${'/'.repeat(50_000)}`,
      issuer: `${BASE_URL}${'/'.repeat(50_000)}`,
    })
    const elapsedMs = performance.now() - start

    expect(client.baseUrl).toBe(BASE_URL)
    expect(client.issuer).toBe(BASE_URL)
    expect(elapsedMs).toBeLessThan(500)
  })
})
