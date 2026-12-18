import type { components } from './generated/openapi.js'
import { IdwickApiError, IdwickConfigError } from './errors.js'
import { JwksCache, type FetchLike } from './jwks.js'
import {
  verifyAccessToken,
  verifyIdToken,
  type AccessTokenClaims,
  type IdTokenClaims,
  type VerifyIdTokenOptions,
  type VerifyTokenOptions,
} from './jwt.js'
import { fetchDiscovery, type DiscoveryDocument } from './oidc.js'

export type ApiProblem = components['schemas']['ApiProblem']
export type InternalUsersBatchRequest = components['schemas']['InternalUsersBatchRequest']
export type InternalPublicUserDto = components['schemas']['InternalPublicUserDto']
export type InternalUsersBatchResponse = components['schemas']['InternalUsersBatchResponse']
export type InternalTelegramMiniAppRequest = components['schemas']['InternalTelegramMiniAppRequest']
export type InternalTelegramMiniAppResponse =
  components['schemas']['InternalTelegramMiniAppResponse']
export type ProfileResponse = components['schemas']['ProfileResponse']
export type LinkedIdentityDto = components['schemas']['LinkedIdentityDto']
export type UiConfigResponse = components['schemas']['UiConfigResponse']
export type ProviderInfoDto = components['schemas']['ProviderInfoDto']
export type ProvidersListResponse = components['schemas']['ProvidersListResponse']
export type PasskeyDto = components['schemas']['PasskeyDto']
export type PasskeysListResponse = components['schemas']['PasskeysListResponse']
export type PasskeyAuthResponse = components['schemas']['PasskeyAuthResponse']
export type PasskeyLoginStartRequest = components['schemas']['PasskeyLoginStartRequest']
export type PasskeyLoginStartResponse = components['schemas']['PasskeyLoginStartResponse']
export type PasskeyLoginFinishRequest = components['schemas']['PasskeyLoginFinishRequest']
export type PasskeyRegisterStartRequest = components['schemas']['PasskeyRegisterStartRequest']
export type PasskeyRegisterStartResponse = components['schemas']['PasskeyRegisterStartResponse']
export type PasskeyRegisterFinishRequest = components['schemas']['PasskeyRegisterFinishRequest']
export type UpdatePasskeyLabelRequest = components['schemas']['UpdatePasskeyLabelRequest']
export type DeletePasskeyResponse = components['schemas']['DeletePasskeyResponse']

const DEFAULT_TIMEOUT_MS = 10_000
export const MAX_INTERNAL_BATCH_SIZE = 100

export interface IdwickClientOptions {
  /** Base URL / OIDC issuer of the idwick instance (e.g. `https://auth.example.com`). */
  baseUrl: string
  /** Optional explicit OIDC `iss` override when different from `baseUrl`. */
  issuer?: string
  /** Optional explicit JWKS URL (defaults to `<baseUrl>/.well-known/jwks.json`). */
  jwksUri?: string
  /** Default expected `aud` claim for token verification (OAuth2 `client_id`). */
  audience?: string | string[]
  /** Pre-shared `INTERNAL_API_KEY` for `/internal/*` service-to-service endpoints. */
  internalApiKey?: string
  /** Strict HTTP timeout in milliseconds for all requests (default: 10_000). */
  timeoutMs?: number
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: FetchLike
  /** Optional pre-configured `JwksCache` instance. */
  jwksCache?: JwksCache
  /** Explicit JWT signing algorithm allowlist (default: `["EdDSA"]`). */
  algorithms?: readonly string[]
  /** Injectable wall-clock returning epoch milliseconds. */
  now?: () => number
}

async function parseProblemError(response: Response): Promise<IdwickApiError> {
  const payload = (await response.json().catch(() => null)) as Partial<ApiProblem> | null
  return new IdwickApiError({
    status: typeof payload?.status === 'number' ? payload.status : response.status,
    code: typeof payload?.code === 'string' ? payload.code : 'http_error',
    title: typeof payload?.title === 'string' ? payload.title : 'Request failed',
    detail:
      typeof payload?.detail === 'string'
        ? payload.detail
        : `idwick returned HTTP ${response.status}`,
    instance: typeof payload?.instance === 'string' ? payload.instance : undefined,
  })
}

/**
 * Thin `fetch`-based client for idwick OIDC Discovery, JWKS/JWT verification, and `/internal/*` APIs.
 */
export class IdwickClient {
  readonly baseUrl: string
  readonly issuer: string
  readonly jwksCache: JwksCache

  private readonly audience?: string | string[]
  #internalApiKey?: string
  private readonly timeoutMs: number
  private readonly fetchImpl: FetchLike
  private readonly algorithms?: readonly string[]
  private readonly now?: () => number
  private discoveryCache: DiscoveryDocument | null = null

  constructor(options: IdwickClientOptions) {
    const normalizedBase = options.baseUrl?.replace(/\/+$/, '')
    if (!normalizedBase || !/^https?:\/\//i.test(normalizedBase)) {
      throw new IdwickConfigError('baseUrl must be a valid http(s) URL')
    }
    this.baseUrl = normalizedBase
    this.issuer = (options.issuer ?? normalizedBase).replace(/\/+$/, '')
    this.audience = options.audience
    this.#internalApiKey = options.internalApiKey
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.algorithms = options.algorithms
    this.now = options.now
    this.jwksCache =
      options.jwksCache ??
      new JwksCache({
        jwksUri: options.jwksUri ?? `${this.baseUrl}/.well-known/jwks.json`,
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        now: this.now,
      })
  }

  /** Fetches and caches `/.well-known/openid-configuration`. */
  async fetchDiscovery(options: { forceRefresh?: boolean } = {}): Promise<DiscoveryDocument> {
    if (!options.forceRefresh && this.discoveryCache) {
      return this.discoveryCache
    }
    const doc = await fetchDiscovery(this.issuer, {
      fetch: this.fetchImpl,
      timeoutMs: this.timeoutMs,
    })
    this.discoveryCache = doc
    return doc
  }

  /** Verifies an idwick JWT `access_token` using the client's cached JWKS. */
  async verifyAccessToken(
    token: string,
    overrides: Partial<Omit<VerifyTokenOptions, 'jwksCache'>> = {},
  ): Promise<AccessTokenClaims> {
    const audience = overrides.audience ?? this.audience
    if (!audience) {
      throw new IdwickConfigError('audience must be configured on IdwickClient or passed in options')
    }
    return verifyAccessToken(token, {
      issuer: overrides.issuer ?? this.issuer,
      audience,
      jwksCache: this.jwksCache,
      algorithms: overrides.algorithms ?? this.algorithms,
      clockToleranceSeconds: overrides.clockToleranceSeconds,
      now: overrides.now ?? this.now,
    })
  }

  /** Verifies an idwick OIDC `id_token` using the client's cached JWKS. */
  async verifyIdToken(
    token: string,
    overrides: Partial<Omit<VerifyIdTokenOptions, 'jwksCache'>> = {},
  ): Promise<IdTokenClaims> {
    const audience = overrides.audience ?? this.audience
    if (!audience) {
      throw new IdwickConfigError('audience must be configured on IdwickClient or passed in options')
    }
    return verifyIdToken(token, {
      issuer: overrides.issuer ?? this.issuer,
      audience,
      nonce: overrides.nonce,
      jwksCache: this.jwksCache,
      algorithms: overrides.algorithms ?? this.algorithms,
      clockToleranceSeconds: overrides.clockToleranceSeconds,
      now: overrides.now ?? this.now,
    })
  }

  /** Fetches public UI branding & runtime configuration from `GET /api/v1/ui/config`. */
  async getUiConfig(): Promise<UiConfigResponse> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/v1/ui/config`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return (await response.json()) as UiConfigResponse
  }

  /**
   * Fetches enabled authentication providers and Passkey availability from
   * `GET /api/v1/auth/providers`.
   */
  async getAuthProviders(): Promise<ProvidersListResponse> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/v1/auth/providers`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return (await response.json()) as ProvidersListResponse
  }

  /**
   * Resolves minimal public profiles for 1..100 user UUIDs via `POST /internal/users/batch`.
   * Requires `internalApiKey`.
   */
  async getUsersBatch(userIds: readonly string[]): Promise<InternalUsersBatchResponse> {
    if (userIds.length === 0 || userIds.length > MAX_INTERNAL_BATCH_SIZE) {
      throw new IdwickConfigError(
        `userIds must contain between 1 and ${MAX_INTERNAL_BATCH_SIZE} UUIDs`,
      )
    }
    const body: InternalUsersBatchRequest = { user_ids: [...userIds] }
    return this.postInternal<InternalUsersBatchRequest, InternalUsersBatchResponse>(
      '/internal/users/batch',
      body,
    )
  }

  /**
   * Verifies Telegram Mini App `initData` for a registered `botId` via
   * `POST /internal/auth/telegram-miniapp`. Requires `internalApiKey`.
   */
  async exchangeTelegramMiniApp(
    botId: string,
    initData: string,
  ): Promise<InternalTelegramMiniAppResponse> {
    if (!botId.trim()) {
      throw new IdwickConfigError('botId must not be empty')
    }
    if (!initData.trim()) {
      throw new IdwickConfigError('initData must not be empty')
    }
    const body: InternalTelegramMiniAppRequest = {
      bot_id: botId,
      init_data: initData,
    }
    return this.postInternal<InternalTelegramMiniAppRequest, InternalTelegramMiniAppResponse>(
      '/internal/auth/telegram-miniapp',
      body,
    )
  }

  /** Returns a safe, secret-free JSON representation for structured loggers. */
  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      issuer: this.issuer,
      hasInternalApiKey: Boolean(this.#internalApiKey),
    }
  }

  private async postInternal<TReq, TRes>(path: string, payload: TReq): Promise<TRes> {
    if (!this.#internalApiKey) {
      throw new IdwickConfigError('internalApiKey is required to call /internal/* endpoints')
    }
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.#internalApiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return (await response.json()) as TRes
  }
}
