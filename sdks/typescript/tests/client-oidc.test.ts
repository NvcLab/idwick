import { describe, expect, it } from 'vitest'
import {
  buildAuthorizationUrl,
  computePkceChallengeS256,
  exchangeAuthorizationCode,
  fetchDiscovery,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
  IdwickApiError,
  IdwickClient,
  IdwickConfigError,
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
})
