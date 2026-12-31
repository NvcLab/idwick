import {
  IdwickConfigError,
  IdwickTokenError,
  InsufficientScopeError,
} from './errors.js'
import { stripTrailingSlashes } from './http.js'
import { JwksCache, type FetchLike } from './jwks.js'
import { verifyAccessToken, type AccessTokenClaims } from './jwt.js'
import {
  PAT_TOKEN_PREFIX,
  buildWwwAuthenticateHeader,
  parsePersonalAccessTokenIntrospection,
  parseScopes,
  requireScopes,
  type PersonalAccessTokenInfo,
} from './mcp.js'
import { introspectToken } from './oidc.js'

export interface PatIntrospectionOptions {
  /** Explicit introspection endpoint URL (defaults to `<issuer>/oauth/introspect`). */
  introspectionEndpoint?: string
  /** Confidential OAuth2 client ID for `/oauth/introspect`. */
  clientId?: string
  /** Confidential OAuth2 client secret for `/oauth/introspect`. */
  clientSecret?: string
  /** Pre-shared `INTERNAL_API_KEY` for `/oauth/introspect`. */
  internalApiKey?: string
}

export interface BearerAuthOptions {
  /** Expected OIDC/OAuth2 issuer URL. */
  issuer: string
  /** Expected JWT audience(s). Optional when `expectedResource` is set. */
  audience?: string | string[]
  /** Strict RFC 8707 expected resource URI enforced against the JWT `aud` claim. */
  expectedResource?: string
  /** OAuth2 scopes required on every authenticated request. */
  requiredScopes?: readonly string[]
  /** RFC 9728 Protected Resource Metadata URL emitted in `WWW-Authenticate` on `401`. */
  resourceMetadataUrl?: string
  /** Optional `realm` value for `WWW-Authenticate`. */
  realm?: string
  /** Optional reusable `JwksCache` instance. */
  jwksCache?: JwksCache
  /** Optional explicit JWKS URI. */
  jwksUri?: string
  /** Explicit JWT signing algorithm allowlist. */
  algorithms?: readonly string[]
  /** Allowed clock skew in seconds (default: `0`). */
  clockToleranceSeconds?: number
  /** Optional Personal Access Token (`idw_pat_...`) introspection configuration. */
  patIntrospection?: PatIntrospectionOptions
  /** Custom `fetch` implementation. */
  fetch?: FetchLike
  /** Allow plain `http://` for non-loopback hosts (default: `false`). */
  allowInsecureHttp?: boolean
  /** Strict HTTP timeout in milliseconds (default: 10_000). */
  timeoutMs?: number
  /** Injectable wall-clock returning epoch milliseconds. */
  now?: () => number
}

export interface VerifiedBearerPrincipal {
  readonly tokenType: 'jwt' | 'personal_access_token'
  readonly sub: string
  readonly scopes: readonly string[]
  readonly token: string
  readonly claims?: AccessTokenClaims
  readonly pat?: PersonalAccessTokenInfo
}

export type RequestLike =
  | Request
  | {
      headers: Headers | Record<string, string | string[] | undefined>
    }

function extractAuthorizationHeader(request: RequestLike): string | null {
  const { headers } = request
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.get('authorization')
  }
  const record = headers as Record<string, string | string[] | undefined>
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() === 'authorization') {
      if (Array.isArray(value)) {
        return value.length === 1 ? (value[0] ?? null) : null
      }
      return value ?? null
    }
  }
  return null
}

function extractBearerToken(request: RequestLike): string | null {
  const raw = extractAuthorizationHeader(request)
  if (!raw) return null
  const spaceIdx = raw.indexOf(' ')
  if (spaceIdx <= 0) return null
  const scheme = raw.slice(0, spaceIdx)
  if (scheme.toLowerCase() !== 'bearer') return null
  const token = raw.slice(spaceIdx + 1).trim()
  return token.length > 0 ? token : null
}

/**
 * Verifies an incoming HTTP request's `Authorization: Bearer <token>` header against idwick.
 * Supports JWT access tokens (with strict `expectedResource` / `aud` enforcement) and optional
 * Personal Access Token (`idw_pat_...`) introspection, plus `requiredScopes` enforcement.
 */
export async function verifyBearerRequest(
  request: RequestLike,
  options: BearerAuthOptions,
): Promise<VerifiedBearerPrincipal> {
  if (!options.issuer) {
    throw new IdwickConfigError('issuer is required for bearer authentication')
  }
  const token = extractBearerToken(request)
  if (!token) {
    throw new IdwickTokenError('malformed_token', 'Missing or malformed Authorization Bearer token')
  }

  let principal: VerifiedBearerPrincipal

  if (token.startsWith(PAT_TOKEN_PREFIX)) {
    if (!options.patIntrospection) {
      throw new IdwickTokenError(
        'malformed_token',
        'Personal Access Tokens are not enabled on this resource server',
      )
    }
    const introspectionEndpoint =
      options.patIntrospection.introspectionEndpoint ??
      `${stripTrailingSlashes(options.issuer)}/oauth/introspect`

    const result = await introspectToken(
      {
        introspectionEndpoint,
        token,
        tokenTypeHint: 'access_token',
        clientId: options.patIntrospection.clientId,
        clientSecret: options.patIntrospection.clientSecret,
        internalApiKey: options.patIntrospection.internalApiKey,
      },
      {
        fetch: options.fetch,
        timeoutMs: options.timeoutMs,
        allowInsecureHttp: options.allowInsecureHttp,
      },
    )

    const pat = parsePersonalAccessTokenIntrospection(result)
    if (!pat) {
      throw new IdwickTokenError('invalid_token_use', 'Personal Access Token is inactive or invalid')
    }

    principal = {
      tokenType: 'personal_access_token',
      sub: pat.sub,
      scopes: pat.scopes,
      token,
      pat,
    }
  } else {
    const claims = await verifyAccessToken(token, {
      issuer: options.issuer,
      audience: options.audience,
      expectedResource: options.expectedResource,
      jwksCache: options.jwksCache,
      jwksUri: options.jwksUri,
      algorithms: options.algorithms,
      clockToleranceSeconds: options.clockToleranceSeconds,
      fetch: options.fetch,
      timeoutMs: options.timeoutMs,
      allowInsecureHttp: options.allowInsecureHttp,
      now: options.now,
    })

    principal = {
      tokenType: 'jwt',
      sub: claims.sub,
      scopes: parseScopes(claims.scope),
      token,
      claims,
    }
  }

  if (options.requiredScopes && options.requiredScopes.length > 0) {
    requireScopes(principal.scopes, options.requiredScopes)
  }

  return principal
}

function buildAuthErrorResponse(
  error: unknown,
  options: BearerAuthOptions,
): { status: number; body: Record<string, unknown>; wwwAuthenticate?: string } {
  if (error instanceof InsufficientScopeError) {
    return {
      status: 403,
      body: {
        error: 'insufficient_scope',
        error_description: error.message,
        required_scopes: error.requiredScopes,
        missing_scopes: error.missingScopes,
      },
      wwwAuthenticate: buildWwwAuthenticateHeader({
        realm: options.realm,
        resourceMetadataUrl: options.resourceMetadataUrl,
        error: 'insufficient_scope',
        scope: options.requiredScopes,
      }),
    }
  }
  if (error instanceof IdwickTokenError) {
    if (error.code === 'jwks_fetch_failed') {
      return {
        status: 503,
        body: {
          error: 'temporarily_unavailable',
          error_description: 'Identity provider JWKS temporarily unavailable',
        },
      }
    }
    const isMissing = error.message.startsWith('Missing or malformed Authorization')
    return {
      status: 401,
      body: {
        error: isMissing ? 'missing_token' : 'invalid_token',
        error_description: error.message,
      },
      wwwAuthenticate: buildWwwAuthenticateHeader({
        realm: options.realm,
        resourceMetadataUrl: options.resourceMetadataUrl,
        error: isMissing ? undefined : 'invalid_token',
        scope: options.requiredScopes,
      }),
    }
  }
  return {
    status: 401,
    body: {
      error: 'invalid_token',
      error_description: 'Bearer authentication failed',
    },
    wwwAuthenticate: buildWwwAuthenticateHeader({
      realm: options.realm,
      resourceMetadataUrl: options.resourceMetadataUrl,
      error: 'invalid_token',
      scope: options.requiredScopes,
    }),
  }
}

export type BearerAuthGuardResult =
  | { readonly ok: true; readonly principal: VerifiedBearerPrincipal }
  | { readonly ok: false; readonly response: Response }

/**
 * Creates a zero-dependency Web Standard `Request` guard suitable for Cloudflare Workers,
 * Deno, Bun, Next.js Route Handlers, and Node 20+ Fetch servers.
 */
export function createBearerAuthGuard(
  options: BearerAuthOptions,
): (request: RequestLike) => Promise<BearerAuthGuardResult> {
  const sharedJwksCache =
    options.jwksCache ??
    (options.jwksUri
      ? new JwksCache({
          jwksUri: options.jwksUri,
          fetch: options.fetch,
          timeoutMs: options.timeoutMs,
          allowInsecureHttp: options.allowInsecureHttp,
          now: options.now,
        })
      : undefined)
  const effectiveOptions: BearerAuthOptions = sharedJwksCache
    ? { ...options, jwksCache: sharedJwksCache }
    : options

  return async (request: RequestLike): Promise<BearerAuthGuardResult> => {
    try {
      const principal = await verifyBearerRequest(request, effectiveOptions)
      return { ok: true, principal }
    } catch (error) {
      const { status, body, wwwAuthenticate } = buildAuthErrorResponse(error, effectiveOptions)
      const headers = new Headers({ 'Content-Type': 'application/json' })
      if (wwwAuthenticate) {
        headers.set('WWW-Authenticate', wwwAuthenticate)
      }
      return {
        ok: false,
        response: new Response(JSON.stringify(body), { status, headers }),
      }
    }
  }
}

/** Minimal structural Hono context interface (zero dependency on `hono`). */
export interface HonoContextLike {
  req: { raw: Request }
  set(key: string, value: unknown): void
}

/**
 * Creates a zero-dependency Hono middleware that verifies Bearer JWT/PAT tokens, stores the
 * verified principal on `c.set('idwickPrincipal', principal)`, and returns RFC 9728 `401`/`403`
 * responses on failure.
 */
export function honoAuthMiddleware(
  options: BearerAuthOptions,
): (c: HonoContextLike, next: () => Promise<void>) => Promise<Response | void> {
  const guard = createBearerAuthGuard(options)
  return async (c, next) => {
    const result = await guard(c.req.raw)
    if (!result.ok) {
      return result.response
    }
    c.set('idwickPrincipal', result.principal)
    await next()
  }
}

/** Minimal structural Express request/response interfaces (zero dependency on `express`). */
export interface ExpressRequestLike {
  headers: Record<string, string | string[] | undefined>
  idwickPrincipal?: VerifiedBearerPrincipal
}

export interface ExpressResponseLike {
  status(code: number): ExpressResponseLike
  setHeader(name: string, value: string): unknown
  json(body: unknown): unknown
}

export type ExpressNextFunction = (err?: unknown) => void

/**
 * Creates a zero-dependency Express middleware that verifies Bearer JWT/PAT tokens, attaches
 * `req.idwickPrincipal`, and sends RFC 9728 `401`/`403` JSON responses on failure.
 */
export function expressAuthMiddleware(
  options: BearerAuthOptions,
): (req: ExpressRequestLike, res: ExpressResponseLike, next: ExpressNextFunction) => Promise<void> {
  const sharedJwksCache =
    options.jwksCache ??
    (options.jwksUri
      ? new JwksCache({
          jwksUri: options.jwksUri,
          fetch: options.fetch,
          timeoutMs: options.timeoutMs,
          allowInsecureHttp: options.allowInsecureHttp,
          now: options.now,
        })
      : undefined)
  const effectiveOptions: BearerAuthOptions = sharedJwksCache
    ? { ...options, jwksCache: sharedJwksCache }
    : options

  return async (req, res, next) => {
    try {
      req.idwickPrincipal = await verifyBearerRequest(req, effectiveOptions)
      next()
    } catch (error) {
      const { status, body, wwwAuthenticate } = buildAuthErrorResponse(error, effectiveOptions)
      if (wwwAuthenticate) {
        res.setHeader('WWW-Authenticate', wwwAuthenticate)
      }
      res.status(status).json(body)
    }
  }
}
