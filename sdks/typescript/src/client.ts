import type {
  ApiProblem,
  DeletePasskeyResponse,
  InternalPublicUserDto,
  InternalTelegramMiniAppRequest,
  InternalTelegramMiniAppResponse,
  InternalUsersBatchRequest,
  InternalUsersBatchResponse,
  LinkedIdentityDto,
  PasskeyAuthResponse,
  PasskeyDto,
  PasskeyLoginFinishRequest,
  PasskeyLoginStartRequest,
  PasskeyLoginStartResponse,
  PasskeyRegisterFinishRequest,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  PasskeysListResponse,
  ProfileResponse,
  ProviderInfoDto,
  ProvidersListResponse,
  UiConfigResponse,
  UpdatePasskeyLabelRequest,
} from './generated/openapi.js'
import { IdwickApiError, IdwickConfigError, IdwickError } from './errors.js'
import {
  MAX_RESPONSE_BYTES,
  isJsonObject,
  readBoundedJson,
  stripTrailingSlashes,
  validateHttpUrl,
} from './http.js'
import { JwksCache, type FetchLike } from './jwks.js'
import {
  verifyAccessToken,
  verifyIdToken,
  type AccessTokenClaims,
  type IdTokenClaims,
  type VerifyIdTokenOptions,
  type VerifyTokenOptions,
} from './jwt.js'
import {
  buildAuthorizeUrlWithRequestUri as oidcBuildAuthorizeUrlWithRequestUri,
  fetchDiscovery,
  pushAuthorizationRequest as oidcPushAuthorizationRequest,
  refreshToken as oidcRefreshToken,
  revokeToken as oidcRevokeToken,
  type DiscoveryDocument,
  type ParResponse,
  type PushAuthorizationRequestParams,
  type TokenResponse,
} from './oidc.js'

export type {
  ApiProblem,
  DeletePasskeyResponse,
  InternalPublicUserDto,
  InternalTelegramMiniAppRequest,
  InternalTelegramMiniAppResponse,
  InternalUsersBatchRequest,
  InternalUsersBatchResponse,
  LinkedIdentityDto,
  PasskeyAuthResponse,
  PasskeyDto,
  PasskeyLoginFinishRequest,
  PasskeyLoginStartRequest,
  PasskeyLoginStartResponse,
  PasskeyRegisterFinishRequest,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  PasskeysListResponse,
  ProfileResponse,
  ProviderInfoDto,
  ProvidersListResponse,
  UiConfigResponse,
  UpdatePasskeyLabelRequest,
}

const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_DISCOVERY_TTL_MS = 300_000
export const MAX_INTERNAL_BATCH_SIZE = 100

export interface IdwickClientOptions {
  /** Base URL / OIDC issuer of the idwick instance (e.g. `https://auth.example.com`). Optional when `issuer` is set. */
  baseUrl?: string
  /** Canonical OIDC `iss` URL (defaults to `baseUrl`; may be passed alone for auto-discovery). */
  issuer?: string
  /** Optional explicit JWKS URL (defaults to `<baseUrl>/.well-known/jwks.json`). */
  jwksUri?: string
  /** Default expected `aud` claim for token verification (OAuth2 `client_id`). */
  audience?: string | string[]
  /** Default strict RFC 8707 expected resource URI enforced against the JWT `aud` claim. */
  expectedResource?: string
  /** Pre-shared `INTERNAL_API_KEY` for `/internal/*` service-to-service endpoints. */
  internalApiKey?: string
  /** Strict HTTP timeout in milliseconds for all requests (default: 10_000). */
  timeoutMs?: number
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: FetchLike
  /** Optional pre-configured `JwksCache` instance. */
  jwksCache?: JwksCache
  /** Allow plain `http://` for non-loopback hosts (loopback is always allowed; default: `false`). */
  allowInsecureHttp?: boolean
  /** Explicit JWT signing algorithm allowlist (default: `["EdDSA", "ES256", "RS256"]`). */
  algorithms?: readonly string[]
  /** Cache TTL in milliseconds for OIDC discovery document (default: 300_000). */
  discoveryTtlMs?: number
  /** Injectable wall-clock returning epoch milliseconds. */
  now?: () => number
}

async function parseProblemError(response: Response): Promise<IdwickApiError> {
  const raw = await readBoundedJson(response, MAX_RESPONSE_BYTES).catch(() => null)
  const payload = isJsonObject(raw) ? (raw as Partial<ApiProblem>) : null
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

async function readApiJsonObject<T>(response: Response): Promise<T> {
  let raw: unknown
  try {
    raw = await readBoundedJson(response, MAX_RESPONSE_BYTES)
  } catch (error) {
    if (error instanceof IdwickError) {
      throw error
    }
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: 'Request failed',
      detail: 'idwick returned invalid JSON',
    })
  }
  if (!isJsonObject(raw)) {
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: 'Request failed',
      detail: 'idwick returned null or a non-object JSON payload',
    })
  }
  return raw as unknown as T
}

/**
 * Thin `fetch`-based client for idwick OIDC Discovery, JWKS/JWT verification, and `/internal/*` APIs.
 */
export class IdwickClient {
  readonly baseUrl: string
  readonly issuer: string
  readonly jwksCache: JwksCache

  private readonly audience?: string | string[]
  private readonly expectedResource?: string
  #internalApiKey?: string
  private readonly timeoutMs: number
  private readonly fetchImpl: FetchLike
  private readonly allowInsecureHttp: boolean
  private readonly algorithms?: readonly string[]
  private readonly discoveryTtlMs: number
  private readonly now?: () => number
  private discoveryCache: DiscoveryDocument | null = null
  private discoveryExpiresAtMs = 0
  private discoveryInFlight: Promise<DiscoveryDocument> | null = null

  constructor(options: IdwickClientOptions) {
    this.allowInsecureHttp = options.allowInsecureHttp ?? false
    const rawBase = options.baseUrl ?? options.issuer
    if (!rawBase) {
      throw new IdwickConfigError('Either baseUrl or issuer is required to create an IdwickClient')
    }
    const normalizedBase = stripTrailingSlashes(
      validateHttpUrl(rawBase, 'baseUrl', this.allowInsecureHttp),
    )
    this.baseUrl = normalizedBase
    this.issuer =
      options.issuer !== undefined
        ? stripTrailingSlashes(validateHttpUrl(options.issuer, 'issuer', this.allowInsecureHttp))
        : normalizedBase
    this.audience = options.audience
    this.expectedResource = options.expectedResource?.trim() || undefined
    this.#internalApiKey = options.internalApiKey
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.algorithms = options.algorithms
    this.discoveryTtlMs = options.discoveryTtlMs ?? DEFAULT_DISCOVERY_TTL_MS
    this.now = options.now
    this.jwksCache =
      options.jwksCache ??
      new JwksCache({
        jwksUri: options.jwksUri ?? `${this.baseUrl}/.well-known/jwks.json`,
        fetch: this.fetchImpl,
        allowInsecureHttp: this.allowInsecureHttp,
        timeoutMs: this.timeoutMs,
        now: this.now,
      })
  }

  /** Fetches and caches `/.well-known/openid-configuration` with TTL and single-flight deduplication. */
  async fetchDiscovery(options: { forceRefresh?: boolean } = {}): Promise<DiscoveryDocument> {
    const forceRefresh = options.forceRefresh ?? false
    const nowMs = this.now ? this.now() : Date.now()
    if (!forceRefresh && this.discoveryCache && nowMs < this.discoveryExpiresAtMs) {
      return this.discoveryCache
    }
    if (!forceRefresh && this.discoveryInFlight) {
      return this.discoveryInFlight
    }
    const request = fetchDiscovery(this.issuer, {
      discoveryBaseUrl: this.baseUrl,
      fetch: this.fetchImpl,
      timeoutMs: this.timeoutMs,
      allowInsecureHttp: this.allowInsecureHttp,
    }).then((doc) => {
      this.discoveryCache = doc
      this.discoveryExpiresAtMs = (this.now ? this.now() : Date.now()) + this.discoveryTtlMs
      return doc
    })
    this.discoveryInFlight = request
    try {
      return await request
    } finally {
      if (this.discoveryInFlight === request) {
        this.discoveryInFlight = null
      }
    }
  }

  /** Verifies an idwick JWT `access_token` using the client's cached JWKS. */
  async verifyAccessToken(
    token: string,
    overrides: Partial<Omit<VerifyTokenOptions, 'jwksCache'>> = {},
  ): Promise<AccessTokenClaims> {
    const expectedResource = overrides.expectedResource ?? this.expectedResource
    const audience = overrides.audience ?? this.audience
    if (!audience && !expectedResource) {
      throw new IdwickConfigError(
        'audience or expectedResource must be configured on IdwickClient or passed in options',
      )
    }
    return verifyAccessToken(token, {
      issuer: overrides.issuer ?? this.issuer,
      audience,
      expectedResource,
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
      authorizedParty: overrides.authorizedParty,
      maxAgeSeconds: overrides.maxAgeSeconds,
      requiredAcrValues: overrides.requiredAcrValues,
      jwksCache: this.jwksCache,
      algorithms: overrides.algorithms ?? this.algorithms,
      clockToleranceSeconds: overrides.clockToleranceSeconds,
      now: overrides.now ?? this.now,
    })
  }

  /** Pushes an authorization request via RFC 9126 `POST /oauth/par`. */
  async pushAuthorizationRequest(
    params: Omit<PushAuthorizationRequestParams, 'parEndpoint'> & { parEndpoint?: string },
  ): Promise<ParResponse> {
    return oidcPushAuthorizationRequest(
      {
        ...params,
        parEndpoint: params.parEndpoint ?? `${this.baseUrl}/oauth/par`,
      },
      {
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        allowInsecureHttp: this.allowInsecureHttp,
      },
    )
  }

  /** Builds an RFC 9126 authorization URL from a pushed `request_uri`. */
  buildAuthorizeUrlWithRequestUri(
    clientId: string,
    requestUri: string,
    authorizationEndpoint?: string,
  ): string {
    return oidcBuildAuthorizeUrlWithRequestUri(
      authorizationEndpoint ?? `${this.issuer}/oauth/authorize`,
      clientId,
      requestUri,
      this.allowInsecureHttp,
    )
  }

  /** Refreshes tokens using a rotating `refresh_token` at `POST /oauth/token`. */
  async refreshToken(params: {
    clientId: string
    refreshToken: string
    clientSecret?: string
    scope?: string
    resource?: string
    tokenEndpoint?: string
  }): Promise<TokenResponse> {
    return oidcRefreshToken(
      {
        tokenEndpoint: params.tokenEndpoint ?? `${this.baseUrl}/oauth/token`,
        clientId: params.clientId,
        refreshToken: params.refreshToken,
        clientSecret: params.clientSecret,
        scope: params.scope,
        resource: params.resource,
      },
      {
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        allowInsecureHttp: this.allowInsecureHttp,
      },
    )
  }

  /** Revokes an access or refresh token via RFC 7009 `POST /oauth/revoke`. */
  async revokeToken(params: {
    token: string
    clientId: string
    clientSecret?: string
    tokenTypeHint?: 'access_token' | 'refresh_token' | (string & {})
    revocationEndpoint?: string
  }): Promise<void> {
    return oidcRevokeToken(
      {
        revocationEndpoint: params.revocationEndpoint ?? `${this.baseUrl}/oauth/revoke`,
        token: params.token,
        tokenTypeHint: params.tokenTypeHint,
        clientId: params.clientId,
        clientSecret: params.clientSecret,
      },
      {
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        allowInsecureHttp: this.allowInsecureHttp,
      },
    )
  }

  /** Fetches public UI branding & runtime configuration from `GET /api/v1/ui/config`. */
  async getUiConfig(): Promise<UiConfigResponse> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/v1/ui/config`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return readApiJsonObject<UiConfigResponse>(response)
  }

  /**
   * Fetches enabled authentication providers and Passkey availability from
   * `GET /api/v1/auth/providers`.
   */
  async getAuthProviders(): Promise<ProvidersListResponse> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/v1/auth/providers`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return readApiJsonObject<ProvidersListResponse>(response)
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
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!response.ok) {
      throw await parseProblemError(response)
    }
    return readApiJsonObject<TRes>(response)
  }
}
