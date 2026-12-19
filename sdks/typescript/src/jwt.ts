import {
  createLocalJWKSet,
  decodeProtectedHeader,
  errors as joseErrors,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
} from 'jose'
import { IdwickConfigError, IdwickTokenError } from './errors.js'
import { JwksCache, type FetchLike } from './jwks.js'

export const DEFAULT_ALLOWED_ALGORITHMS = ['EdDSA', 'ES256', 'RS256'] as const
const SUPPORTED_ASYMMETRIC_ALGORITHMS = new Set([
  'EdDSA',
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
])

/** RFC 8693 §4.1 actor claim present on tokens issued during admin impersonation. */
export interface ActorClaim {
  sub: string
}

export interface AccessTokenClaims extends JWTPayload {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  iat: number
  jti: string
  scope: string
  token_use: 'access'
  role?: string
  roles?: string[]
  act?: ActorClaim
  [claim: string]: unknown
}

export interface IdTokenClaims extends JWTPayload {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  iat: number
  auth_time?: number
  nonce?: string
  at_hash?: string
  preferred_username?: string
  name?: string
  picture?: string
  locale?: string
  zoneinfo?: string
  role?: string
  roles?: string[]
  act?: ActorClaim
  email?: string
  email_verified?: boolean
  [claim: string]: unknown
}

export interface VerifyTokenOptions {
  /** Expected `iss` claim (exact match against idwick's configured issuer). */
  issuer: string
  /** Expected `aud` claim (OAuth2 `client_id` or list of accepted audiences). */
  audience: string | string[]
  /** Reusable `JwksCache` instance (recommended for production services). */
  jwksCache?: JwksCache
  /** Explicit JWKS URI (defaults to `<issuer>/.well-known/jwks.json` when `jwksCache` is omitted). */
  jwksUri?: string
  /** Explicit asymmetric algorithm allowlist (default: `["EdDSA", "ES256", "RS256"]`). */
  algorithms?: readonly string[]
  /** Allowed clock skew in seconds (default: `0`). */
  clockToleranceSeconds?: number
  /** Custom `fetch` implementation used when creating an ad-hoc `JwksCache`. */
  fetch?: FetchLike
  /** Strict HTTP timeout in ms when creating an ad-hoc `JwksCache`. */
  timeoutMs?: number
  /** Injectable wall-clock returning epoch milliseconds (for deterministic tests). */
  now?: () => number
}

export interface VerifyIdTokenOptions extends VerifyTokenOptions {
  /** Expected `nonce` claim when verifying an OIDC `id_token`. */
  nonce?: string
}

function validateAllowedAlgorithms(algorithms: readonly string[] | undefined): string[] {
  const list = algorithms ? [...algorithms] : [...DEFAULT_ALLOWED_ALGORITHMS]
  if (list.length === 0) {
    throw new IdwickConfigError('algorithms allowlist must not be empty')
  }
  for (const alg of list) {
    if (!alg || !SUPPORTED_ASYMMETRIC_ALGORITHMS.has(alg)) {
      throw new IdwickConfigError(`Algorithm "${alg}" is not permitted for asymmetric JWT verification`)
    }
  }
  return list
}

function resolveJwksCache(options: VerifyTokenOptions): JwksCache {
  if (options.jwksCache) {
    return options.jwksCache
  }
  const normalizedIssuer = options.issuer.replace(/\/+$/, '')
  const jwksUri = options.jwksUri ?? `${normalizedIssuer}/.well-known/jwks.json`
  return new JwksCache({
    jwksUri,
    fetch: options.fetch,
    timeoutMs: options.timeoutMs,
    now: options.now,
  })
}

function mapJoseError(error: unknown): IdwickTokenError {
  if (error instanceof IdwickTokenError) {
    return error
  }
  if (error instanceof joseErrors.JWTExpired) {
    return new IdwickTokenError('token_expired', 'JWT has expired', { cause: error })
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') {
      return new IdwickTokenError('invalid_issuer', 'JWT issuer mismatch', { cause: error })
    }
    if (error.claim === 'aud') {
      return new IdwickTokenError('invalid_audience', 'JWT audience mismatch', { cause: error })
    }
    if (error.claim === 'nbf') {
      return new IdwickTokenError('token_not_yet_valid', 'JWT is not yet valid', { cause: error })
    }
    return new IdwickTokenError('malformed_token', `JWT claim validation failed: ${error.claim}`, {
      cause: error,
    })
  }
  if (error instanceof joseErrors.JWKSNoMatchingKey) {
    return new IdwickTokenError('unknown_kid', 'No matching key found in JWKS', { cause: error })
  }
  if (error instanceof joseErrors.JOSEAlgNotAllowed) {
    return new IdwickTokenError('invalid_algorithm', 'JWT signing algorithm is not allowed', {
      cause: error,
    })
  }
  if (error instanceof joseErrors.JWSSignatureVerificationFailed) {
    return new IdwickTokenError('invalid_signature', 'JWT signature verification failed', {
      cause: error,
    })
  }
  return new IdwickTokenError('malformed_token', 'JWT verification failed', { cause: error })
}

function assertJwkAlgorithmMatch(
  jwks: JSONWebKeySet,
  kid: string | undefined,
  headerAlg: string,
): void {
  const sigKeys = jwks.keys.filter((k) => k.use === undefined || k.use === 'sig')
  const matched =
    kid !== undefined
      ? sigKeys.find((k) => k.kid === kid)
      : sigKeys.length === 1
        ? sigKeys[0]
        : undefined
  if (matched && typeof matched.alg === 'string' && matched.alg !== headerAlg) {
    throw new IdwickTokenError(
      'invalid_algorithm',
      `JWT algorithm "${headerAlg}" does not match JWK algorithm "${matched.alg}"`,
    )
  }
}

async function verifyJwtWithJwks(
  token: string,
  options: VerifyTokenOptions,
): Promise<JWTPayload> {
  if (!token || typeof token !== 'string') {
    throw new IdwickTokenError('malformed_token', 'JWT must be a non-empty string')
  }
  if (!options.issuer) {
    throw new IdwickConfigError('issuer is required for JWT verification')
  }
  if (
    !options.audience ||
    (Array.isArray(options.audience) && options.audience.length === 0)
  ) {
    throw new IdwickConfigError('audience is required for JWT verification')
  }

  const allowedAlgorithms = validateAllowedAlgorithms(options.algorithms)

  let header: ReturnType<typeof decodeProtectedHeader>
  try {
    header = decodeProtectedHeader(token)
  } catch (error) {
    throw new IdwickTokenError('malformed_token', 'Malformed JWT header', { cause: error })
  }

  if (!header.alg || !allowedAlgorithms.includes(header.alg)) {
    throw new IdwickTokenError(
      'invalid_algorithm',
      `JWT algorithm "${header.alg ?? 'missing'}" is not allowed`,
    )
  }

  const headerAlg = header.alg
  const jwksCache = resolveJwksCache(options)
  const kid = typeof header.kid === 'string' && header.kid.length > 0 ? header.kid : undefined

  const verifyWithSet = async (jwks: JSONWebKeySet): Promise<JWTPayload> => {
    assertJwkAlgorithmMatch(jwks, kid, headerAlg)
    const { payload } = await jwtVerify(token, createLocalJWKSet(jwks), {
      issuer: options.issuer,
      audience: options.audience,
      algorithms: [headerAlg],
      clockTolerance: options.clockToleranceSeconds ?? 0,
      currentDate: options.now ? new Date(options.now()) : undefined,
      requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat'],
    })
    return payload
  }

  let didRefresh = false
  let jwks = await jwksCache.getKeySet()
  if (kid && !jwksCache.hasKeyId(kid)) {
    didRefresh = true
    jwks = await jwksCache.getKeySet({ forceRefresh: true, reason: 'unknown_kid' })
  }

  try {
    return await verifyWithSet(jwks)
  } catch (error) {
    if (!didRefresh && error instanceof joseErrors.JWKSNoMatchingKey) {
      const refreshed = await jwksCache.getKeySet({ forceRefresh: true, reason: 'unknown_kid' })
      try {
        return await verifyWithSet(refreshed)
      } catch (retryError) {
        throw mapJoseError(retryError)
      }
    }
    throw mapJoseError(error)
  }
}

/**
 * Verifies an idwick JWT `access_token` using `jose` with strict asymmetric algorithm pinning
 * (`EdDSA`, `ES256`, `RS256` by default), `iss`, `aud`, `exp`, and `token_use === "access"` enforcement.
 */
export async function verifyAccessToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<AccessTokenClaims> {
  const payload = await verifyJwtWithJwks(token, options)

  if (payload.token_use !== 'access') {
    throw new IdwickTokenError(
      'invalid_token_use',
      'JWT is not an access token (expected token_use="access")',
    )
  }
  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    throw new IdwickTokenError('malformed_token', 'JWT is missing a valid sub claim')
  }

  return payload as AccessTokenClaims
}

/**
 * Verifies an idwick OIDC `id_token` using `jose`, rejecting access tokens (`token_use` present)
 * to prevent JWT type confusion and optionally enforcing `nonce`.
 */
export async function verifyIdToken(
  token: string,
  options: VerifyIdTokenOptions,
): Promise<IdTokenClaims> {
  const payload = await verifyJwtWithJwks(token, options)

  if (payload.token_use !== undefined) {
    throw new IdwickTokenError(
      'invalid_token_use',
      'JWT has token_use set and is not an OIDC id_token',
    )
  }
  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    throw new IdwickTokenError('malformed_token', 'JWT is missing a valid sub claim')
  }
  if (options.nonce !== undefined && payload.nonce !== options.nonce) {
    throw new IdwickTokenError('invalid_nonce', 'ID token nonce mismatch')
  }

  return payload as IdTokenClaims
}
