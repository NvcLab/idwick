import { SignJWT, exportJWK, generateKeyPair } from 'jose'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  AudienceMismatchError,
  AuthFlow,
  DiscoveryCache,
  IdwickClient,
  IdwickConfigError,
  IdwickTokenError,
  InsufficientScopeError,
  InvalidSignatureError,
  JwksCache,
  TokenExpiredError,
  buildAuthorizationUrl,
  buildAuthorizeUrlWithRequestUri,
  buildProtectedResourceMetadata,
  buildWwwAuthenticateHeader,
  createBearerAuthGuard,
  exchangeAuthorizationCode,
  expressAuthMiddleware,
  generatePkcePair,
  honoAuthMiddleware,
  isPersonalAccessTokenIntrospection,
  parsePersonalAccessTokenIntrospection,
  pushAuthorizationRequest,
  requireScopes,
  verifyAccessToken,
  verifyBearerRequest,
  type ExpressRequestLike,
  type ExpressResponseLike,
  type HonoContextLike,
} from '../src/index.js'

const ISSUER = 'https://auth.example.com'
const RESOURCE_A = 'https://mcp-a.example.com'
const RESOURCE_B = 'https://mcp-b.example.com'
const RESOURCE_METADATA_URL = `${RESOURCE_A}/.well-known/oauth-protected-resource`

interface KeyBundle {
  privateKey: CryptoKey
  publicJwk: Record<string, unknown>
}

let keyA: KeyBundle
let keyWrong: KeyBundle

beforeAll(async () => {
  const pairA = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true })
  const jwkA = await exportJWK(pairA.publicKey)
  jwkA.kid = 'kid-v09-a'
  jwkA.use = 'sig'
  jwkA.alg = 'EdDSA'
  keyA = { privateKey: pairA.privateKey, publicJwk: jwkA }

  const pairWrong = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true })
  const jwkWrong = await exportJWK(pairWrong.publicKey)
  jwkWrong.kid = 'kid-v09-a'
  jwkWrong.use = 'sig'
  jwkWrong.alg = 'EdDSA'
  keyWrong = { privateKey: pairWrong.privateKey, publicJwk: jwkWrong }
})

async function signJwt(
  bundle: KeyBundle,
  claims: Record<string, unknown>,
  expiresIn = '5m',
): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'EdDSA', kid: String(bundle.publicJwk.kid) })
    .setIssuedAt()
    .setExpirationTime(expiresIn)
    .sign(bundle.privateKey)
}

function makeJwksFetch(jwks: { keys: Record<string, unknown>[] }): typeof globalThis.fetch {
  return async (input) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
      return new Response(
        JSON.stringify({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/oauth/authorize`,
          token_endpoint: `${ISSUER}/oauth/token`,
          userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
          jwks_uri: `${ISSUER}/.well-known/jwks.json`,
          pushed_authorization_request_endpoint: `${ISSUER}/oauth/par`,
          require_pushed_authorization_requests: false,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url === `${ISSUER}/.well-known/jwks.json`) {
      return new Response(JSON.stringify(jwks), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=60' },
      })
    }
    return new Response(null, { status: 404 })
  }
}

describe('v0.9 PAR, RFC 8707, RFC 9728, and PAT helpers (#173)', () => {
  it('pushes authorization requests with Basic auth and builds request_uri authorize URL', async () => {
    const seen: Array<{ url: string; auth: string | null; body: string }> = []
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const headers = new Headers(init?.headers)
      const body = init?.body instanceof URLSearchParams ? init.body.toString() : ''
      seen.push({ url, auth: headers.get('authorization'), body })
      return new Response(
        JSON.stringify({
          request_uri: 'urn:ietf:params:oauth:request_uri:par-12345',
          expires_in: 60,
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      )
    }

    const pkce = await generatePkcePair()
    const par = await pushAuthorizationRequest(
      {
        parEndpoint: `${ISSUER}/oauth/par`,
        clientId: 'mcp-client',
        clientSecret: 'super-secret',
        redirectUri: 'https://app.example.com/callback',
        scope: 'openid mcp:read',
        state: 'st-1',
        nonce: 'nc-1',
        codeChallenge: pkce.codeChallenge,
        resource: RESOURCE_A,
        acrValues: ['urn:idwick:aal:2'],
        maxAge: 300,
      },
      { fetch: mockFetch },
    )

    expect(par.request_uri).toBe('urn:ietf:params:oauth:request_uri:par-12345')
    expect(par.expires_in).toBe(60)
    expect(seen).toHaveLength(1)
    expect(seen[0]?.auth).toMatch(/^Basic /)
    const params = new URLSearchParams(seen[0]?.body)
    expect(params.get('code_challenge_method')).toBe('S256')
    expect(params.get('resource')).toBe(RESOURCE_A)
    expect(params.get('acr_values')).toBe('urn:idwick:aal:2')
    expect(params.get('max_age')).toBe('300')
    expect(params.get('client_secret')).toBeNull()

    const authorizeUrl = new URL(
      buildAuthorizeUrlWithRequestUri(`${ISSUER}/oauth/authorize`, 'mcp-client', par.request_uri),
    )
    expect(authorizeUrl.searchParams.get('client_id')).toBe('mcp-client')
    expect(authorizeUrl.searchParams.get('request_uri')).toBe(par.request_uri)
  })

  it('includes RFC 8707 resource in buildAuthorizationUrl and exchangeAuthorizationCode', async () => {
    const pkce = await generatePkcePair()
    const authUrl = new URL(
      buildAuthorizationUrl({
        authorizationEndpoint: `${ISSUER}/oauth/authorize`,
        clientId: 'mcp-client',
        redirectUri: 'https://app.example.com/cb',
        state: 'st-r',
        codeChallenge: pkce.codeChallenge,
        resource: RESOURCE_A,
      }),
    )
    expect(authUrl.searchParams.get('resource')).toBe(RESOURCE_A)

    let capturedBody = ''
    const mockFetch: typeof globalThis.fetch = async (_input, init) => {
      capturedBody = init?.body instanceof URLSearchParams ? init.body.toString() : ''
      return new Response(
        JSON.stringify({ access_token: 'at-1', token_type: 'Bearer', expires_in: 300 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }

    await exchangeAuthorizationCode(
      {
        tokenEndpoint: `${ISSUER}/oauth/token`,
        clientId: 'mcp-client',
        redirectUri: 'https://app.example.com/cb',
        code: 'code-1',
        codeVerifier: pkce.codeVerifier,
        resource: RESOURCE_A,
      },
      { fetch: mockFetch },
    )
    expect(new URLSearchParams(capturedBody).get('resource')).toBe(RESOURCE_A)
  })

  it('builds RFC 9728 Protected Resource Metadata and WWW-Authenticate headers safely', () => {
    const meta = buildProtectedResourceMetadata({
      resource: `${RESOURCE_A}/`,
      authorizationServers: [`${ISSUER}/`],
      scopesSupported: ['mcp:read', 'mcp:write'],
      resourceName: 'Example MCP Server',
    })
    expect(meta).toEqual({
      resource: RESOURCE_A,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp:read', 'mcp:write'],
      resource_name: 'Example MCP Server',
    })

    const header = buildWwwAuthenticateHeader({
      resourceMetadataUrl: RESOURCE_METADATA_URL,
      scope: ['mcp:read', 'mcp:write'],
      error: 'invalid_token',
    })
    expect(header).toBe(
      `Bearer resource_metadata="${RESOURCE_METADATA_URL}", error="invalid_token", scope="mcp:read mcp:write"`,
    )

    expect(() =>
      buildWwwAuthenticateHeader({
        resourceMetadataUrl: `${RESOURCE_METADATA_URL}\r\nX-Injected: 1`,
      }),
    ).toThrow(IdwickConfigError)
  })

  it('parses personal_access_token introspection results and enforces requireScopes', () => {
    const patResp = {
      active: true,
      token_type: 'personal_access_token',
      sub: 'user-42',
      username: 'alice',
      email: 'alice@example.com',
      scope: 'mcp:read profile',
      exp: 1_900_000_000,
      iat: 1_700_000_000,
      jti: 'pat-id-1',
      iss: ISSUER,
    }
    expect(isPersonalAccessTokenIntrospection(patResp)).toBe(true)
    const parsed = parsePersonalAccessTokenIntrospection(patResp)
    expect(parsed).toMatchObject({
      active: true,
      token_type: 'personal_access_token',
      sub: 'user-42',
      username: 'alice',
      email: 'alice@example.com',
      scopes: ['mcp:read', 'profile'],
    })

    // Non-PAT or inactive tokens return null
    expect(parsePersonalAccessTokenIntrospection({ active: false })).toBeNull()
    expect(
      parsePersonalAccessTokenIntrospection({ active: true, token_type: 'Bearer', sub: 'u1' }),
    ).toBeNull()

    // requireScopes passes when satisfied and throws InsufficientScopeError when missing
    expect(() => requireScopes(parsed, ['mcp:read'])).not.toThrow()
    try {
      requireScopes(parsed, ['mcp:read', 'mcp:write'])
      expect.unreachable('should have thrown InsufficientScopeError')
    } catch (err) {
      expect(err).toBeInstanceOf(InsufficientScopeError)
      expect(err).toBeInstanceOf(IdwickTokenError)
      const scopeErr = err as InsufficientScopeError
      expect(scopeErr.code).toBe('insufficient_scope')
      expect(scopeErr.missingScopes).toEqual(['mcp:write'])
      expect(scopeErr.requiredScopes).toEqual(['mcp:read', 'mcp:write'])
      expect(scopeErr.grantedScopes).toEqual(['mcp:read', 'profile'])
    }
  })
})

describe('v0.9 typed verification errors, cross-resource aud rejection, and auto-discovery (#173, #224)', () => {
  it('enforces strict expectedResource and throws typed AudienceMismatchError on cross-resource token', async () => {
    const fetchImpl = makeJwksFetch({ keys: [keyA.publicJwk] })
    const jwksCache = JwksCache.fromIssuer(ISSUER, { fetch: fetchImpl })

    const tokenForB = await signJwt(keyA, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_B,
      jti: 'jti-1',
      scope: 'mcp:read',
      token_use: 'access',
    })

    await expect(
      verifyAccessToken(tokenForB, {
        issuer: ISSUER,
        expectedResource: RESOURCE_A,
        jwksCache,
      }),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(AudienceMismatchError)
      expect(err).toBeInstanceOf(IdwickTokenError)
      const audErr = err as AudienceMismatchError
      expect(audErr.code).toBe('invalid_audience')
      expect(audErr.expected).toEqual([RESOURCE_A])
      expect(audErr.actual).toBe(RESOURCE_B)
      return true
    })

    const tokenForA = await signJwt(keyA, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_A,
      jti: 'jti-2',
      scope: 'mcp:read',
      token_use: 'access',
    })
    const claims = await verifyAccessToken(tokenForA, {
      issuer: ISSUER,
      expectedResource: RESOURCE_A,
      jwksCache,
    })
    expect(claims.aud).toBe(RESOURCE_A)
    expect(jwksCache.jwksUri).toBe(`${ISSUER}/.well-known/jwks.json`)
  })

  it('throws TokenExpiredError and InvalidSignatureError as subclasses of IdwickTokenError', async () => {
    const jwksCache = new JwksCache({
      jwksUri: `${ISSUER}/.well-known/jwks.json`,
      fetch: makeJwksFetch({ keys: [keyA.publicJwk] }),
    })

    const expired = await new SignJWT({
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_A,
      jti: 'jti-exp',
      scope: 'mcp:read',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'kid-v09-a' })
      .setIssuedAt(Math.floor(Date.now() / 1000) - 600)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(keyA.privateKey)

    await expect(
      verifyAccessToken(expired, { issuer: ISSUER, expectedResource: RESOURCE_A, jwksCache }),
    ).rejects.toBeInstanceOf(TokenExpiredError)

    const badSig = await signJwt(keyWrong, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_A,
      jti: 'jti-sig',
      scope: 'mcp:read',
      token_use: 'access',
    })
    await expect(
      verifyAccessToken(badSig, { issuer: ISSUER, expectedResource: RESOURCE_A, jwksCache }),
    ).rejects.toBeInstanceOf(InvalidSignatureError)
  })

  it('supports DiscoveryCache with TTL and issuer-only IdwickClient', async () => {
    let calls = 0
    let nowMs = 10_000
    const mockFetch: typeof globalThis.fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
        calls += 1
        return new Response(
          JSON.stringify({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/oauth/authorize`,
            token_endpoint: `${ISSUER}/oauth/token`,
            userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
            jwks_uri: `${ISSUER}/.well-known/jwks.json`,
            pushed_authorization_request_endpoint: `${ISSUER}/oauth/par`,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(null, { status: 404 })
    }

    const cache = new DiscoveryCache({
      issuer: ISSUER,
      fetch: mockFetch,
      ttlMs: 30_000,
      now: () => nowMs,
    })
    const doc1 = await cache.get()
    const doc2 = await cache.get()
    expect(doc1).toBe(doc2)
    expect(calls).toBe(1)

    nowMs += 31_000
    await cache.get()
    expect(calls).toBe(2)

    const client = new IdwickClient({
      issuer: ISSUER,
      expectedResource: RESOURCE_A,
      fetch: makeJwksFetch({ keys: [keyA.publicJwk] }),
    })
    expect(client.baseUrl).toBe(ISSUER)
    expect(client.issuer).toBe(ISSUER)
  })
})

describe('v0.9 AuthFlow and zero-dependency TS middleware (#224)', () => {
  it('runs end-to-end AuthFlow with PAR, resource, state check, and ID token verification', async () => {
    let capturedParBody = ''
    let capturedTokenBody = ''
    let capturedNonce = ''

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
        return new Response(
          JSON.stringify({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/oauth/authorize`,
            token_endpoint: `${ISSUER}/oauth/token`,
            userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
            jwks_uri: `${ISSUER}/.well-known/jwks.json`,
            pushed_authorization_request_endpoint: `${ISSUER}/oauth/par`,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url === `${ISSUER}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [keyA.publicJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      if (url === `${ISSUER}/oauth/par`) {
        capturedParBody = init?.body instanceof URLSearchParams ? init.body.toString() : ''
        capturedNonce = new URLSearchParams(capturedParBody).get('nonce') ?? ''
        return new Response(
          JSON.stringify({
            request_uri: 'urn:ietf:params:oauth:request_uri:flow-1',
            expires_in: 60,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url === `${ISSUER}/oauth/token`) {
        capturedTokenBody = init?.body instanceof URLSearchParams ? init.body.toString() : ''
        const idToken = await signJwt(keyA, {
          iss: ISSUER,
          sub: 'user-99',
          aud: 'web-app',
          azp: 'web-app',
          nonce: capturedNonce,
        })
        const accessToken = await signJwt(keyA, {
          iss: ISSUER,
          sub: 'user-99',
          aud: RESOURCE_A,
          jti: 'jti-flow',
          scope: 'openid mcp:read',
          token_use: 'access',
        })
        return new Response(
          JSON.stringify({
            access_token: accessToken,
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 300,
            scope: 'openid mcp:read',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      return new Response(null, { status: 404 })
    }

    const flow = new AuthFlow({
      issuer: ISSUER,
      clientId: 'web-app',
      clientSecret: 'web-secret',
      redirectUri: 'https://app.example.com/callback',
      scope: 'openid mcp:read',
      resource: RESOURCE_A,
      usePar: true,
      fetch: mockFetch,
    })

    const login = await flow.startLogin()
    expect(login.requestUri).toBe('urn:ietf:params:oauth:request_uri:flow-1')
    expect(login.authorizationUrl).toContain('request_uri=')
    expect(new URLSearchParams(capturedParBody).get('resource')).toBe(RESOURCE_A)

    // State mismatch must be rejected
    await expect(
      flow.handleCallback({
        callbackUrl: 'https://app.example.com/callback?code=abc&state=wrong-state',
        expectedState: login.state,
        codeVerifier: login.codeVerifier,
        expectedNonce: login.nonce,
      }),
    ).rejects.toBeInstanceOf(IdwickTokenError)

    const result = await flow.handleCallback({
      callbackUrl: `https://app.example.com/callback?code=abc&state=${encodeURIComponent(login.state)}`,
      expectedState: login.state,
      codeVerifier: login.codeVerifier,
      expectedNonce: login.nonce,
      verifyAccessToken: true,
    })
    expect(new URLSearchParams(capturedTokenBody).get('resource')).toBe(RESOURCE_A)
    expect(result.idTokenClaims?.sub).toBe('user-99')
    expect(result.accessTokenClaims?.aud).toBe(RESOURCE_A)
  })

  it('protects Web Request, Hono, and Express endpoints with JWT, PAT, aud, scopes, and RFC 9728 401/403', async () => {
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url === `${ISSUER}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [keyA.publicJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      if (url === `${ISSUER}/oauth/introspect`) {
        const body = init?.body instanceof URLSearchParams ? init.body.toString() : ''
        const token = new URLSearchParams(body).get('token')
        if (token === 'idw_pat_valid_token') {
          return new Response(
            JSON.stringify({
              active: true,
              token_type: 'personal_access_token',
              sub: 'pat-user-7',
              username: 'bot',
              scope: 'mcp:read mcp:write',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          )
        }
        return new Response(JSON.stringify({ active: false }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      return new Response(null, { status: 404 })
    }

    const guardOptions = {
      issuer: ISSUER,
      expectedResource: RESOURCE_A,
      requiredScopes: ['mcp:read'],
      resourceMetadataUrl: RESOURCE_METADATA_URL,
      patIntrospection: {
        internalApiKey: 'internal-key-1',
      },
      fetch: mockFetch,
    }
    const guard = createBearerAuthGuard(guardOptions)

    // 1. Missing token -> 401 with RFC 9728 WWW-Authenticate
    const missing = await guard(new Request(`${RESOURCE_A}/mcp`))
    expect(missing.ok).toBe(false)
    if (!missing.ok) {
      expect(missing.response.status).toBe(401)
      expect(missing.response.headers.get('www-authenticate')).toContain(
        `resource_metadata="${RESOURCE_METADATA_URL}"`,
      )
      expect(missing.response.headers.get('www-authenticate')).toContain('scope="mcp:read"')
    }

    // 2. Cross-resource JWT -> 401
    const wrongAudJwt = await signJwt(keyA, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_B,
      jti: 'jti-wrong',
      scope: 'mcp:read',
      token_use: 'access',
    })
    const wrongAudRes = await guard(
      new Request(`${RESOURCE_A}/mcp`, {
        headers: { Authorization: `Bearer ${wrongAudJwt}` },
      }),
    )
    expect(wrongAudRes.ok).toBe(false)
    if (!wrongAudRes.ok) {
      expect(wrongAudRes.response.status).toBe(401)
    }

    // 3. Valid JWT missing required scope -> 403 with insufficient_scope
    const missingScopeJwt = await signJwt(keyA, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_A,
      jti: 'jti-scope',
      scope: 'openid',
      token_use: 'access',
    })
    const missingScopeRes = await guard(
      new Request(`${RESOURCE_A}/mcp`, {
        headers: { Authorization: `Bearer ${missingScopeJwt}` },
      }),
    )
    expect(missingScopeRes.ok).toBe(false)
    if (!missingScopeRes.ok) {
      expect(missingScopeRes.response.status).toBe(403)
      expect(missingScopeRes.response.headers.get('www-authenticate')).toContain(
        'error="insufficient_scope"',
      )
    }

    // 4. Valid JWT -> ok
    const validJwt = await signJwt(keyA, {
      iss: ISSUER,
      sub: 'user-1',
      aud: RESOURCE_A,
      jti: 'jti-ok',
      scope: 'mcp:read',
      token_use: 'access',
    })
    const okJwt = await guard(
      new Request(`${RESOURCE_A}/mcp`, {
        headers: { Authorization: `Bearer ${validJwt}` },
      }),
    )
    expect(okJwt.ok).toBe(true)
    if (okJwt.ok) {
      expect(okJwt.principal.tokenType).toBe('jwt')
      expect(okJwt.principal.sub).toBe('user-1')
    }

    // 5. Valid PAT via verifyBearerRequest + Hono + Express
    const patPrincipal = await verifyBearerRequest(
      new Request(`${RESOURCE_A}/mcp`, {
        headers: { Authorization: 'Bearer idw_pat_valid_token' },
      }),
      guardOptions,
    )
    expect(patPrincipal.tokenType).toBe('personal_access_token')
    expect(patPrincipal.sub).toBe('pat-user-7')

    const honoState = new Map<string, unknown>()
    const honoCtx: HonoContextLike = {
      req: {
        raw: new Request(`${RESOURCE_A}/mcp`, {
          headers: { Authorization: `Bearer ${validJwt}` },
        }),
      },
      set: (k, v) => {
        honoState.set(k, v)
      },
    }
    let honoNextCalled = false
    const honoMw = honoAuthMiddleware(guardOptions)
    await honoMw(honoCtx, async () => {
      honoNextCalled = true
    })
    expect(honoNextCalled).toBe(true)
    expect(honoState.get('idwickPrincipal')).toMatchObject({ sub: 'user-1' })

    const expressReq: ExpressRequestLike = {
      headers: { authorization: 'Bearer idw_pat_valid_token' },
    }
    let expressStatus = 200
    let expressJsonBody: unknown = null
    const expressHeaders: Record<string, string> = {}
    const expressRes: ExpressResponseLike = {
      status(code) {
        expressStatus = code
        return this
      },
      setHeader(name, value) {
        expressHeaders[name.toLowerCase()] = value
      },
      json(body) {
        expressJsonBody = body
      },
    }
    let expressNextCalled = false
    const expressMw = expressAuthMiddleware(guardOptions)
    await expressMw(expressReq, expressRes, () => {
      expressNextCalled = true
    })
    expect(expressNextCalled).toBe(true)
    expect(expressReq.idwickPrincipal?.sub).toBe('pat-user-7')
    expect(expressStatus).toBe(200)
    expect(expressJsonBody).toBeNull()
    expect(expressHeaders).toEqual({})
  })
})
