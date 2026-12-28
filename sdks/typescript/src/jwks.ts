import { createLocalJWKSet, type JWK, type JSONWebKeySet } from 'jose'
import { IdwickTokenError } from './errors.js'
import {
  MAX_RESPONSE_BYTES,
  ResponseTooLargeError,
  readBoundedJson,
  validateHttpUrl,
} from './http.js'

export type FetchLike = typeof globalThis.fetch

export interface JwksCacheOptions {
  /** Full URL to the JWKS endpoint (e.g. `https://auth.example.com/.well-known/jwks.json`). */
  jwksUri: string
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: FetchLike
  /** Allow plain `http://` for non-loopback hosts (loopback is always allowed; default: `false`). */
  allowInsecureHttp?: boolean
  /** Strict HTTP timeout in milliseconds (default: 10_000). */
  timeoutMs?: number
  /** Fallback TTL in milliseconds when `Cache-Control` omits `max-age` (default: 300_000). */
  defaultTtlMs?: number
  /** Minimum cache TTL in milliseconds (default: 10_000). */
  minTtlMs?: number
  /** Maximum cache TTL in milliseconds (default: 3_600_000). */
  maxTtlMs?: number
  /** Minimum interval between forced refreshes caused by unknown `kid` values (default: 30_000). */
  unknownKidCooldownMs?: number
  /** Injectable wall-clock returning epoch milliseconds (defaults to `Date.now`). */
  now?: () => number
}

export interface GetKeySetOptions {
  forceRefresh?: boolean
  reason?: 'expired' | 'unknown_kid'
}

/**
 * Pre-indexed JWKS snapshot with a cached `jose` local JWK set so WebCrypto
 * `CryptoKey` imports are reused across JWT verifications.
 */
export interface CachedKeySet {
  readonly jwks: JSONWebKeySet
  readonly localJwkSet: ReturnType<typeof createLocalJWKSet>
  readonly sigKeysByKid: ReadonlyMap<string, JWK>
  readonly singleSigKey: JWK | undefined
  readonly keyIds: ReadonlySet<string>
}

const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_TTL_MS = 300_000
const DEFAULT_MIN_TTL_MS = 10_000
const DEFAULT_MAX_TTL_MS = 3_600_000
const DEFAULT_UNKNOWN_KID_COOLDOWN_MS = 30_000

function parseMaxAgeMs(cacheControl: string | null): number | null {
  if (!cacheControl) return null
  const match = /(?:^|,)\s*max-age=(\d+)/i.exec(cacheControl)
  if (!match?.[1]) return null
  const seconds = Number.parseInt(match[1], 10)
  if (!Number.isFinite(seconds) || seconds < 0) return null
  return seconds * 1000
}

function isValidJwks(value: unknown): value is JSONWebKeySet {
  if (!value || typeof value !== 'object') return false
  const keys = (value as { keys?: unknown }).keys
  return Array.isArray(keys)
}

function buildCachedKeySet(jwks: JSONWebKeySet): CachedKeySet {
  const keyIds = new Set<string>()
  const sigKeysByKid = new Map<string, JWK>()
  let singleSigKey: JWK | undefined
  let sigKeyCount = 0

  for (const key of jwks.keys) {
    if (key.use === undefined || key.use === 'sig') {
      sigKeyCount += 1
      if (sigKeyCount === 1) {
        singleSigKey = key
      } else {
        singleSigKey = undefined
      }
      if (typeof key.kid === 'string' && key.kid.length > 0) {
        keyIds.add(key.kid)
        if (!sigKeysByKid.has(key.kid)) {
          sigKeysByKid.set(key.kid, key)
        }
      }
    }
  }

  return {
    jwks,
    localJwkSet: createLocalJWKSet(jwks),
    sigKeysByKid,
    singleSigKey,
    keyIds,
  }
}

/**
 * In-memory JWKS cache honoring `Cache-Control` (`max-age`), HTTP `ETag` (`If-None-Match` / `304`),
 * single-flight request deduplication, and bounded unknown-`kid` refresh throttling.
 */
export class JwksCache {
  readonly jwksUri: string
  private readonly fetchImpl: FetchLike
  private readonly timeoutMs: number
  private readonly defaultTtlMs: number
  private readonly minTtlMs: number
  private readonly maxTtlMs: number
  private readonly unknownKidCooldownMs: number
  private readonly now: () => number

  private cached: CachedKeySet | null = null
  private etag: string | null = null
  private expiresAtMs = 0
  private lastUnknownKidRefreshMs = Number.NEGATIVE_INFINITY
  private inFlight: Promise<CachedKeySet> | null = null
  private generation = 0

  constructor(options: JwksCacheOptions) {
    this.jwksUri = validateHttpUrl(options.jwksUri, 'jwksUri', options.allowInsecureHttp ?? false)
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_TTL_MS
    this.minTtlMs = options.minTtlMs ?? DEFAULT_MIN_TTL_MS
    this.maxTtlMs = options.maxTtlMs ?? DEFAULT_MAX_TTL_MS
    this.unknownKidCooldownMs = options.unknownKidCooldownMs ?? DEFAULT_UNKNOWN_KID_COOLDOWN_MS
    this.now = options.now ?? Date.now
  }

  /** Returns `true` if a key with the given `kid` is currently cached. */
  hasKeyId(kid: string): boolean {
    if (!this.cached) return false
    return this.cached.keyIds.has(kid)
  }

  /** Clears the in-memory JWKS and ETag state. */
  clear(): void {
    this.generation += 1
    this.cached = null
    this.etag = null
    this.expiresAtMs = 0
    this.lastUnknownKidRefreshMs = Number.NEGATIVE_INFINITY
    this.inFlight = null
  }

  /** Returns the cached JWKS or fetches/revalidates it from `jwksUri`. */
  async getKeySet(options: GetKeySetOptions = {}): Promise<JSONWebKeySet> {
    return (await this.getCachedKeySet(options)).jwks
  }

  /**
   * Returns the cached JWKS along with its pre-built `jose` local JWK set and
   * `kid` index so callers avoid re-importing `CryptoKey`s on every verification.
   */
  async getCachedKeySet(options: GetKeySetOptions = {}): Promise<CachedKeySet> {
    const nowMs = this.now()
    const forceRefresh = options.forceRefresh ?? false

    if (!forceRefresh && this.cached && nowMs < this.expiresAtMs) {
      return this.cached
    }

    if (
      forceRefresh &&
      options.reason === 'unknown_kid' &&
      this.cached &&
      nowMs - this.lastUnknownKidRefreshMs < this.unknownKidCooldownMs
    ) {
      return this.cached
    }

    if (this.inFlight) {
      return this.inFlight
    }

    if (forceRefresh && options.reason === 'unknown_kid') {
      this.lastUnknownKidRefreshMs = nowMs
    }

    const requestGeneration = this.generation
    const request = this.fetchJwks(requestGeneration)
    this.inFlight = request
    try {
      return await request
    } finally {
      if (this.inFlight === request) {
        this.inFlight = null
      }
    }
  }

  private computeTtlMs(cacheControl: string | null): number {
    const parsed = parseMaxAgeMs(cacheControl)
    const raw = parsed ?? this.defaultTtlMs
    return Math.min(this.maxTtlMs, Math.max(this.minTtlMs, raw))
  }

  private async fetchJwks(requestGeneration: number): Promise<CachedKeySet> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    }
    if (this.etag && this.cached) {
      headers['If-None-Match'] = this.etag
    }

    let response: Response
    try {
      response = await this.fetchImpl(this.jwksUri, {
        method: 'GET',
        headers,
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      })
    } catch (error) {
      throw new IdwickTokenError('jwks_fetch_failed', 'Failed to fetch JWKS endpoint', {
        cause: error,
      })
    }

    const ttlMs = this.computeTtlMs(response.headers.get('cache-control'))
    const responseEtag = response.headers.get('etag')

    if (response.status === 304 && this.cached && requestGeneration === this.generation) {
      if (responseEtag) {
        this.etag = responseEtag
      }
      this.expiresAtMs = this.now() + ttlMs
      return this.cached
    }

    if (!response.ok) {
      throw new IdwickTokenError(
        'jwks_fetch_failed',
        `JWKS endpoint returned HTTP ${response.status}`,
      )
    }

    let payload: unknown
    try {
      payload = await readBoundedJson(response, MAX_RESPONSE_BYTES)
    } catch (error) {
      const msg =
        error instanceof ResponseTooLargeError
          ? error.message
          : 'JWKS endpoint returned invalid JSON'
      throw new IdwickTokenError('jwks_fetch_failed', msg, {
        cause: error,
      })
    }

    if (!isValidJwks(payload)) {
      throw new IdwickTokenError('jwks_fetch_failed', 'JWKS payload is missing a valid keys array')
    }

    const entry = buildCachedKeySet(payload)
    if (requestGeneration === this.generation) {
      this.cached = entry
      this.etag = responseEtag
      this.expiresAtMs = this.now() + ttlMs
    }
    return entry
  }
}
