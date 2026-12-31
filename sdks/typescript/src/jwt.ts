import {
  decodeJwt,
  decodeProtectedHeader,
  errors as joseErrors,
  jwtVerify,
  type JWTPayload,
} from 'jose'
import {
  AudienceMismatchError,
  IdwickConfigError,
  IdwickTokenError,
  InvalidSignatureError,
  TokenExpiredError,
} from './errors.js'
import { stripTrailingSlashes } from './http.js'
import { JwksCache, type CachedKeySet, type FetchLike } from './jwks.js'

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
  sid?: string
  client_id?: string
  acr?: string
  amr?: string[]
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
  sid?: string
  azp?: string
  client_id?: string
  acr?: string
  amr?: string[]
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
  /** Expected `aud` claim (OAuth2 `client_id` or list of accepted audiences). Optional when `expectedResource` is set. */
  audience?: string | string[]
  /**
   * Strict RFC 8707 expected resource URI enforced against the JWT `aud` claim.
   * When set, tokens minted for any other resource are rejected with `AudienceMismatchError`.
   */
  expectedResource?: string
  /** Reusable `JwksCache` instance (recommended for production services). */
  jwksCache?: JwksCache
  /** Explicit JWKS URI (defaults to `<issuer>/.well-known/jwks.json` when `jwksCache` is omitted). */
  jwksUri?: string
  /** Allow plain `http://` for non-loopback hosts when creating an ad-hoc `JwksCache`. */
  allowInsecureHttp?: boolean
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
  /** Expected `azp` (authorized party) claim per OIDC Core §3.1.3.7. */
  authorizedParty?: string
  /** Maximum permitted elapsed seconds since `auth_time` per OIDC Core §3.1.2.1. */
  maxAgeSeconds?: number
  /** Acceptable OIDC `acr` values (e.g. `['urn:idwick:aal:2']`). */
  requiredAcrValues?: readonly string[]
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
  const normalizedIssuer = stripTrailingSlashes(options.issuer)
  const jwksUri = options.jwksUri ?? `${normalizedIssuer}/.well-known/jwks.json`
  return new JwksCache({
    jwksUri,
    fetch: options.fetch,
    allowInsecureHttp: options.allowInsecureHttp,
    timeoutMs: options.timeoutMs,
    now: options.now,
  })
}

function mapJoseError(
  error: unknown,
  token: string,
  expectedAudiences: readonly string[],
): IdwickTokenError {
  if (error instanceof IdwickTokenError) {
    return error
  }
  if (error instanceof joseErrors.JWTExpired) {
    let expiredAt: number | undefined
    try {
      const unverified = decodeJwt(token)
      if (typeof unverified.exp === 'number') {
        expiredAt = unverified.exp
      }
    } catch {
      // ignore
    }
    return new TokenExpiredError('JWT has expired', { cause: error, expiredAt })
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') {
      return new IdwickTokenError('invalid_issuer', 'JWT issuer mismatch', { cause: error })
    }
    if (error.claim === 'aud') {
      let actualAud: string | string[] | undefined
      try {
        const unverified = decodeJwt(token)
        if (typeof unverified.aud === 'string' || Array.isArray(unverified.aud)) {
          actualAud = unverified.aud
        }
      } catch {
        // ignore
      }
      return new AudienceMismatchError(
        { expected: expectedAudiences, actual: actualAud },
        { cause: error },
      )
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
    return new InvalidSignatureError('JWT signature verification failed', { cause: error })
  }
  return new IdwickTokenError('malformed_token', 'JWT verification failed', { cause: error })
}

function resolveEffectiveAudiences(options: VerifyTokenOptions): {
  audiences: string[]
  expectedResource?: string
} {
  const expectedResource = options.expectedResource?.trim() || undefined
  const rawAud = options.audience
  const audList = rawAud === undefined ? [] : Array.isArray(rawAud) ? rawAud : [rawAud]
  const cleanedAud = audList.map((a) => a.trim()).filter((a) => a.length > 0)

  if (expectedResource) {
    // Strict RFC 8707 resource enforcement: the token MUST carry expectedResource in `aud`.
    return { audiences: [expectedResource], expectedResource }
  }
  if (cleanedAud.length === 0) {
    throw new IdwickConfigError('audience or expectedResource is required for JWT verification')
  }
  return { audiences: cleanedAud }
}

function assertJwkAlgorithmMatch(
  entry: CachedKeySet,
  kid: string | undefined,
  headerAlg: string,
): void {
  const matched = kid !== undefined ? entry.sigKeysByKid.get(kid) : entry.singleSigKey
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
): Promise<{ header: ReturnType<typeof decodeProtectedHeader>; payload: JWTPayload }> {
  if (!token || typeof token !== 'string') {
    throw new IdwickTokenError('malformed_token', 'JWT must be a non-empty string')
  }
  if (!options.issuer) {
    throw new IdwickConfigError('issuer is required for JWT verification')
  }
  const { audiences: effectiveAudiences } = resolveEffectiveAudiences(options)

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

  const verifyWithSet = async (entry: CachedKeySet): Promise<JWTPayload> => {
    assertJwkAlgorithmMatch(entry, kid, headerAlg)
    const { payload } = await jwtVerify(token, entry.localJwkSet, {
      issuer: options.issuer,
      audience: effectiveAudiences.length === 1 ? effectiveAudiences[0] : effectiveAudiences,
      algorithms: [headerAlg],
      clockTolerance: options.clockToleranceSeconds ?? 0,
      currentDate: options.now ? new Date(options.now()) : undefined,
      requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat'],
    })
    return payload
  }

  let didRefresh = false
  let entry = await jwksCache.getCachedKeySet()
  if (kid && !jwksCache.hasKeyId(kid)) {
    didRefresh = true
    entry = await jwksCache.getCachedKeySet({ forceRefresh: true, reason: 'unknown_kid' })
  }

  try {
    const payload = await verifyWithSet(entry)
    return { header, payload }
  } catch (error) {
    if (!didRefresh && error instanceof joseErrors.JWKSNoMatchingKey) {
      const refreshed = await jwksCache.getCachedKeySet({
        forceRefresh: true,
        reason: 'unknown_kid',
      })
      try {
        const payload = await verifyWithSet(refreshed)
        return { header, payload }
      } catch (retryError) {
        throw mapJoseError(retryError, token, effectiveAudiences)
      }
    }
    throw mapJoseError(error, token, effectiveAudiences)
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
  const { payload } = await verifyJwtWithJwks(token, options)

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
 * and back-channel logout tokens (`typ: "logout+jwt"` or `events` claim), enforcing OIDC Core
 * §3.1.3.7 `azp` rules, and optionally validating `nonce`.
 */
export async function verifyIdToken(
  token: string,
  options: VerifyIdTokenOptions,
): Promise<IdTokenClaims> {
  const { header, payload } = await verifyJwtWithJwks(token, options)

  // OIDC Back-Channel Logout 1.0 §2.4 & §2.8: reject logout+jwt and any non-JWT typ header.
  if (
    header.typ !== undefined &&
    (typeof header.typ !== 'string' || header.typ.toLowerCase() !== 'jwt')
  ) {
    throw new IdwickTokenError(
      'invalid_token_use',
      `ID token has disallowed typ header "${String(header.typ)}"`,
    )
  }

  if (payload.token_use !== undefined) {
    throw new IdwickTokenError(
      'invalid_token_use',
      'JWT has token_use set and is not an OIDC id_token',
    )
  }

  if (Object.prototype.hasOwnProperty.call(payload, 'events')) {
    throw new IdwickTokenError(
      'invalid_token_use',
      'JWT has events claim and is not an OIDC id_token',
    )
  }

  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    throw new IdwickTokenError('malformed_token', 'JWT is missing a valid sub claim')
  }

  // OIDC Core 1.0 §3.1.3.7 rules 4 & 5: azp validation.
  const { audiences: expectedAudiences } = resolveEffectiveAudiences(options)
  const expectedAzp =
    options.authorizedParty ??
    (expectedAudiences.length === 1 ? expectedAudiences[0] : undefined)
  const hasMultipleAud = Array.isArray(payload.aud) && payload.aud.length > 1
  const hasAzp =
    Object.prototype.hasOwnProperty.call(payload, 'azp') && payload.azp !== undefined

  if (hasAzp) {
    if (typeof payload.azp !== 'string' || payload.azp.length === 0) {
      throw new AudienceMismatchError({
        expected: expectedAzp ? [expectedAzp] : expectedAudiences,
        actual: undefined,
        message: 'ID token azp claim must be a non-empty string',
      })
    }
    if (expectedAzp !== undefined) {
      if (payload.azp !== expectedAzp) {
        throw new AudienceMismatchError({
          expected: [expectedAzp],
          actual: payload.azp,
          message: 'ID token azp claim mismatch',
        })
      }
    } else if (!expectedAudiences.includes(payload.azp)) {
      throw new AudienceMismatchError({
        expected: expectedAudiences,
        actual: payload.azp,
        message: 'ID token azp claim is not in the allowed audiences',
      })
    }
  } else if (hasMultipleAud) {
    throw new AudienceMismatchError({
      expected: expectedAudiences,
      actual: payload.aud,
      message: 'ID token with multiple audiences must include an azp claim',
    })
  }

  if (options.nonce !== undefined && payload.nonce !== options.nonce) {
    throw new IdwickTokenError('invalid_nonce', 'ID token nonce mismatch')
  }

  if (options.maxAgeSeconds !== undefined) {
    if (!Number.isInteger(options.maxAgeSeconds) || options.maxAgeSeconds < 0) {
      throw new IdwickConfigError('maxAgeSeconds must be a non-negative integer')
    }
    if (typeof payload.auth_time !== 'number' || !Number.isFinite(payload.auth_time)) {
      throw new IdwickTokenError(
        'max_age_exceeded',
        'ID token is missing auth_time claim required by maxAgeSeconds',
      )
    }
    const nowSeconds = Math.floor((options.now ? options.now() : Date.now()) / 1000)
    const tolerance = options.clockToleranceSeconds ?? 0
    if (nowSeconds - payload.auth_time > options.maxAgeSeconds + tolerance) {
      throw new IdwickTokenError(
        'max_age_exceeded',
        'ID token auth_time exceeds configured maxAgeSeconds',
      )
    }
  }

  if (options.requiredAcrValues !== undefined && options.requiredAcrValues.length > 0) {
    if (typeof payload.acr !== 'string' || !options.requiredAcrValues.includes(payload.acr)) {
      throw new IdwickTokenError(
        'invalid_acr',
        'ID token acr claim does not satisfy requiredAcrValues',
      )
    }
  }

  return payload as IdTokenClaims
}
