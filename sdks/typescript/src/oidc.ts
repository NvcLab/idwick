import { IdwickApiError, IdwickConfigError, IdwickError } from './errors.js'
import {
  MAX_RESPONSE_BYTES,
  isJsonObject,
  readBoundedJson,
  stripTrailingSlashes,
  validateHttpUrl,
} from './http.js'
import type { FetchLike } from './jwks.js'
import type { ActorClaim } from './jwt.js'

const DEFAULT_TIMEOUT_MS = 10_000

export interface DiscoveryDocument {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
  jwks_uri: string
  revocation_endpoint: string
  introspection_endpoint?: string
  device_authorization_endpoint?: string
  pushed_authorization_request_endpoint?: string
  require_pushed_authorization_requests?: boolean
  end_session_endpoint: string
  response_types_supported: string[]
  subject_types_supported: string[]
  id_token_signing_alg_values_supported: string[]
  scopes_supported: string[]
  token_endpoint_auth_methods_supported: string[]
  revocation_endpoint_auth_methods_supported: string[]
  introspection_endpoint_auth_methods_supported?: string[]
  grant_types_supported: string[]
  code_challenge_methods_supported: string[]
  acr_values_supported?: string[]
  claims_supported: string[]
  backchannel_logout_supported?: boolean
  backchannel_logout_session_supported?: boolean
}

export interface PkcePair {
  codeVerifier: string
  codeChallenge: string
  codeChallengeMethod: 'S256'
}

export interface BuildAuthorizationUrlParams {
  authorizationEndpoint: string
  clientId: string
  redirectUri: string
  scope?: string
  state: string
  nonce?: string
  codeChallenge: string
  prompt?: string
  acrValues?: string | string[]
  maxAge?: number
  /** Optional RFC 8707 Resource Indicator URI (e.g. an MCP server URL). */
  resource?: string
  /** Allow plain `http://` for non-loopback hosts (default: `false`). */
  allowInsecureHttp?: boolean
}

export interface PushAuthorizationRequestParams {
  /** PAR endpoint URL (e.g. `<issuer>/oauth/par`). */
  parEndpoint: string
  clientId: string
  redirectUri: string
  scope?: string
  state?: string
  nonce?: string
  codeChallenge: string
  prompt?: string
  acrValues?: string | string[]
  maxAge?: number
  /** Optional RFC 8707 Resource Indicator URI (e.g. an MCP server URL). */
  resource?: string
  /** Optional confidential client secret. */
  clientSecret?: string
  /** Client authentication method when `clientSecret` is provided (default: `'client_secret_basic'`). */
  clientAuthMethod?: 'client_secret_basic' | 'client_secret_post'
}

export interface ParResponse {
  request_uri: string
  expires_in: number
}

export interface ExchangeAuthorizationCodeParams {
  tokenEndpoint: string
  clientId: string
  redirectUri: string
  code: string
  codeVerifier: string
  clientSecret?: string
  /** Optional RFC 8707 Resource Indicator URI bound to the access token. */
  resource?: string
}

export interface ClientCredentialsTokenParams {
  tokenEndpoint: string
  clientId: string
  clientSecret: string
  scope?: string
  /** Optional RFC 8707 Resource Indicator URI bound to the access token. */
  resource?: string
}

export interface RefreshTokenParams {
  tokenEndpoint: string
  clientId: string
  refreshToken: string
  clientSecret?: string
  scope?: string
  /** Optional RFC 8707 Resource Indicator URI bound to the refreshed access token. */
  resource?: string
}

export interface RevokeTokenParams {
  revocationEndpoint: string
  token: string
  tokenTypeHint?: 'access_token' | 'refresh_token' | (string & {})
  clientId: string
  clientSecret?: string
}

export interface IntrospectTokenParams {
  introspectionEndpoint: string
  token: string
  tokenTypeHint?: 'access_token' | 'refresh_token' | (string & {})
  clientId?: string
  clientSecret?: string
  internalApiKey?: string
}

export interface IntrospectResponse {
  active: boolean
  scope?: string
  client_id?: string
  token_type?: string
  exp?: number
  iat?: number
  nbf?: number
  sub?: string
  username?: string
  email?: string
  aud?: string | string[]
  iss?: string
  jti?: string
  acr?: string
  act?: ActorClaim
}

export interface DeviceAuthorizationParams {
  deviceAuthorizationEndpoint: string
  clientId: string
  clientSecret?: string
  scope?: string
}

export interface DeviceAuthorizationResponse {
  device_code: string
  user_code: string
  verification_uri: string
  verification_uri_complete: string
  expires_in: number
  interval: number
}

export interface ExchangeDeviceCodeParams {
  tokenEndpoint: string
  clientId: string
  deviceCode: string
  clientSecret?: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_in: number
  refresh_token?: string
  id_token?: string
  scope?: string
}

export interface UserInfoResponse {
  sub: string
  preferred_username?: string
  name?: string
  picture?: string
  email?: string
  email_verified?: boolean
  locale?: string
  zoneinfo?: string
  role?: string
  roles?: string[]
  act?: ActorClaim
  [claim: string]: unknown
}

export interface OidcHttpOptions {
  fetch?: FetchLike
  timeoutMs?: number
  /** Allow plain `http://` for non-loopback hosts (loopback is always allowed; default: `false`). */
  allowInsecureHttp?: boolean
}

export interface FetchDiscoveryOptions extends OidcHttpOptions {
  /** Optional internal base URL to fetch discovery from while still validating `issuer` (split-horizon). */
  discoveryBaseUrl?: string
}

function getWebCrypto(): Crypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new IdwickConfigError('Web Crypto API (crypto.subtle) is not available in this runtime')
  }
  return globalThis.crypto
}

/** Encodes raw bytes as unpadded Base64URL (RFC 4648 §5). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

/** Generates cryptographically random URL-safe bytes encoded as Base64URL. */
export function generateRandomUrlSafe(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 16) {
    throw new IdwickConfigError('byteLength must be an integer >= 16')
  }
  const cryptoApi = getWebCrypto()
  const bytes = new Uint8Array(byteLength)
  cryptoApi.getRandomValues(bytes)
  return base64UrlEncode(bytes)
}

/** Generates a cryptographic OAuth2 `state` value. */
export function generateRandomState(byteLength = 32): string {
  return generateRandomUrlSafe(byteLength)
}

/** Generates a cryptographic OIDC `nonce` value. */
export function generateRandomNonce(byteLength = 32): string {
  return generateRandomUrlSafe(byteLength)
}

/** Computes the RFC 7636 PKCE `S256` code challenge for `codeVerifier`. */
export async function computePkceChallengeS256(codeVerifier: string): Promise<string> {
  if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
    throw new IdwickConfigError('PKCE code_verifier length must be between 43 and 128 characters')
  }
  const cryptoApi = getWebCrypto()
  const data = new TextEncoder().encode(codeVerifier)
  const digest = await cryptoApi.subtle.digest('SHA-256', data)
  return base64UrlEncode(new Uint8Array(digest))
}

/** Generates a fresh RFC 7636 PKCE (`S256`) `codeVerifier` and `codeChallenge` pair. */
export async function generatePkcePair(byteLength = 48): Promise<PkcePair> {
  const codeVerifier = generateRandomUrlSafe(byteLength)
  const codeChallenge = await computePkceChallengeS256(codeVerifier)
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  }
}

/** Builds an OIDC Authorization Code + PKCE (`S256`) authorization URL. */
export function buildAuthorizationUrl(params: BuildAuthorizationUrlParams): string {
  const safeEndpoint = validateHttpUrl(
    params.authorizationEndpoint,
    'authorizationEndpoint',
    params.allowInsecureHttp ?? false,
  )
  const url = new URL(safeEndpoint)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', params.clientId)
  url.searchParams.set('redirect_uri', params.redirectUri)
  url.searchParams.set('scope', params.scope ?? 'openid profile email')
  url.searchParams.set('state', params.state)
  url.searchParams.set('code_challenge', params.codeChallenge)
  url.searchParams.set('code_challenge_method', 'S256')
  if (params.nonce) {
    url.searchParams.set('nonce', params.nonce)
  }
  if (params.prompt) {
    url.searchParams.set('prompt', params.prompt)
  }
  if (params.acrValues !== undefined) {
    const rawAcr = Array.isArray(params.acrValues)
      ? params.acrValues
          .map((v) => v.trim())
          .filter((v) => v.length > 0)
          .join(' ')
      : params.acrValues.trim()
    if (rawAcr.length > 0) {
      url.searchParams.set('acr_values', rawAcr)
    }
  }
  if (params.maxAge !== undefined) {
    if (!Number.isInteger(params.maxAge) || params.maxAge < 0) {
      throw new IdwickConfigError('maxAge must be a non-negative integer')
    }
    url.searchParams.set('max_age', String(params.maxAge))
  }
  if (params.resource !== undefined && params.resource.trim().length > 0) {
    url.searchParams.set('resource', params.resource.trim())
  }
  return url.toString()
}

/**
 * Builds an RFC 9126 authorization redirect URL referencing a previously pushed `request_uri`.
 */
export function buildAuthorizeUrlWithRequestUri(
  authorizationEndpoint: string,
  clientId: string,
  requestUri: string,
  allowInsecureHttp = false,
): string {
  if (!clientId || !clientId.trim()) {
    throw new IdwickConfigError('clientId must not be empty')
  }
  if (!requestUri || !requestUri.trim()) {
    throw new IdwickConfigError('requestUri must not be empty')
  }
  const safeEndpoint = validateHttpUrl(
    authorizationEndpoint,
    'authorizationEndpoint',
    allowInsecureHttp,
  )
  const url = new URL(safeEndpoint)
  url.searchParams.set('client_id', clientId.trim())
  url.searchParams.set('request_uri', requestUri.trim())
  return url.toString()
}

function encodeBasicAuth(clientId: string, clientSecret: string): string {
  const encoded = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`
  const bytes = new TextEncoder().encode(encoded)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0)
  }
  return `Basic ${btoa(binary)}`
}

/**
 * Pushes an authorization request to `POST /oauth/par` (RFC 9126) and returns `{ request_uri, expires_in }`.
 */
export async function pushAuthorizationRequest(
  params: PushAuthorizationRequestParams,
  options: OidcHttpOptions = {},
): Promise<ParResponse> {
  if (!params.clientId || !params.clientId.trim()) {
    throw new IdwickConfigError('clientId is required for pushAuthorizationRequest')
  }
  if (!params.redirectUri || !params.redirectUri.trim()) {
    throw new IdwickConfigError('redirectUri is required for pushAuthorizationRequest')
  }
  if (!params.codeChallenge || !params.codeChallenge.trim()) {
    throw new IdwickConfigError('codeChallenge is required for pushAuthorizationRequest')
  }

  const body = new URLSearchParams({
    response_type: 'code',
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    scope: params.scope ?? 'openid profile email',
    code_challenge: params.codeChallenge,
    code_challenge_method: 'S256',
  })
  if (params.state) {
    body.set('state', params.state)
  }
  if (params.nonce) {
    body.set('nonce', params.nonce)
  }
  if (params.prompt) {
    body.set('prompt', params.prompt)
  }
  if (params.acrValues !== undefined) {
    const rawAcr = Array.isArray(params.acrValues)
      ? params.acrValues
          .map((v) => v.trim())
          .filter((v) => v.length > 0)
          .join(' ')
      : params.acrValues.trim()
    if (rawAcr.length > 0) {
      body.set('acr_values', rawAcr)
    }
  }
  if (params.maxAge !== undefined) {
    if (!Number.isInteger(params.maxAge) || params.maxAge < 0) {
      throw new IdwickConfigError('maxAge must be a non-negative integer')
    }
    body.set('max_age', String(params.maxAge))
  }
  if (params.resource !== undefined && params.resource.trim().length > 0) {
    body.set('resource', params.resource.trim())
  }

  const extraHeaders: Record<string, string> = {}
  if (params.clientSecret) {
    const authMethod = params.clientAuthMethod ?? 'client_secret_basic'
    if (authMethod === 'client_secret_basic') {
      extraHeaders.Authorization = encodeBasicAuth(params.clientId, params.clientSecret)
    } else {
      body.set('client_secret', params.clientSecret)
    }
  }

  return postOAuthForm<ParResponse>(
    params.parEndpoint,
    body,
    extraHeaders,
    'OAuth2 Pushed Authorization Request failed',
    'par_failed',
    options,
  )
}

/**
 * Fetches OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
 * with automatic fallback to `/.well-known/openid-configuration` on HTTP 404, and strictly
 * validates `discovery.issuer`.
 */
export async function fetchDiscovery(
  issuer: string,
  options: FetchDiscoveryOptions = {},
): Promise<DiscoveryDocument> {
  const allowInsecureHttp = options.allowInsecureHttp ?? false
  const normalizedIssuer = stripTrailingSlashes(
    validateHttpUrl(issuer, 'issuer', allowInsecureHttp),
  )
  const fetchBase = options.discoveryBaseUrl
    ? stripTrailingSlashes(
        validateHttpUrl(options.discoveryBaseUrl, 'discoveryBaseUrl', allowInsecureHttp),
      )
    : normalizedIssuer
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  let response = await fetchImpl(`${fetchBase}/.well-known/oauth-authorization-server`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })

  if (response.status === 404) {
    response = await fetchImpl(`${fetchBase}/.well-known/openid-configuration`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    })
  }

  if (!response.ok) {
    throw new IdwickApiError({
      status: response.status,
      code: 'discovery_failed',
      title: 'OIDC Discovery failed',
      detail: `Discovery endpoint returned HTTP ${response.status}`,
    })
  }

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
      title: 'OIDC Discovery failed',
      detail: 'Discovery endpoint returned invalid JSON',
    })
  }

  if (!isJsonObject(raw) || typeof raw.issuer !== 'string') {
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: 'OIDC Discovery failed',
      detail: 'Discovery endpoint returned a non-object JSON payload',
    })
  }

  if (stripTrailingSlashes(raw.issuer) !== normalizedIssuer) {
    throw new IdwickError('OIDC discovery issuer mismatch')
  }
  if (typeof raw.authorization_endpoint === 'string') {
    validateHttpUrl(raw.authorization_endpoint, 'authorization_endpoint', allowInsecureHttp)
  }
  if (typeof raw.token_endpoint === 'string') {
    validateHttpUrl(raw.token_endpoint, 'token_endpoint', allowInsecureHttp)
  }
  if (typeof raw.jwks_uri === 'string') {
    validateHttpUrl(raw.jwks_uri, 'jwks_uri', allowInsecureHttp)
  }
  if (typeof raw.pushed_authorization_request_endpoint === 'string') {
    validateHttpUrl(
      raw.pushed_authorization_request_endpoint,
      'pushed_authorization_request_endpoint',
      allowInsecureHttp,
    )
  }
  return raw as unknown as DiscoveryDocument
}

export interface DiscoveryCacheOptions extends FetchDiscoveryOptions {
  /** Canonical OIDC/OAuth2 issuer URL. */
  issuer: string
  /** Cache TTL in milliseconds (default: 300_000). */
  ttlMs?: number
  /** Injectable wall-clock returning epoch milliseconds. */
  now?: () => number
}

/**
 * In-memory TTL cache with single-flight deduplication for OAuth2 / OIDC Discovery metadata.
 */
export class DiscoveryCache {
  readonly issuer: string
  private readonly options: FetchDiscoveryOptions
  private readonly ttlMs: number
  private readonly now: () => number
  private cached: { doc: DiscoveryDocument; expiresAtMs: number } | null = null
  private inFlight: Promise<DiscoveryDocument> | null = null

  constructor(options: DiscoveryCacheOptions) {
    const allowInsecureHttp = options.allowInsecureHttp ?? false
    this.issuer = stripTrailingSlashes(
      validateHttpUrl(options.issuer, 'issuer', allowInsecureHttp),
    )
    this.options = {
      fetch: options.fetch,
      timeoutMs: options.timeoutMs,
      allowInsecureHttp,
      discoveryBaseUrl: options.discoveryBaseUrl,
    }
    this.ttlMs = options.ttlMs ?? 300_000
    this.now = options.now ?? Date.now
  }

  /** Clears cached discovery metadata. */
  clear(): void {
    this.cached = null
    this.inFlight = null
  }

  /** Returns cached discovery metadata or fetches a fresh copy when expired or forced. */
  async get(options: { forceRefresh?: boolean } = {}): Promise<DiscoveryDocument> {
    const nowMs = this.now()
    if (!options.forceRefresh && this.cached && nowMs < this.cached.expiresAtMs) {
      return this.cached.doc
    }
    if (this.inFlight) {
      return this.inFlight
    }
    const request = fetchDiscovery(this.issuer, this.options).then((doc) => {
      this.cached = { doc, expiresAtMs: this.now() + this.ttlMs }
      return doc
    })
    this.inFlight = request
    try {
      return await request
    } finally {
      if (this.inFlight === request) {
        this.inFlight = null
      }
    }
  }
}

/** Exchanges an OAuth2 authorization code + PKCE verifier at `tokenEndpoint`. */
export async function exchangeAuthorizationCode(
  params: ExchangeAuthorizationCodeParams,
  options: OidcHttpOptions = {},
): Promise<TokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    code: params.code,
    code_verifier: params.codeVerifier,
  })
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret)
  }
  if (params.resource !== undefined && params.resource.trim().length > 0) {
    body.set('resource', params.resource.trim())
  }

  return postOAuthForm<TokenResponse>(
    params.tokenEndpoint,
    body,
    {},
    'OAuth2 token exchange failed',
    'token_exchange_failed',
    options,
  )
}

/** Refreshes tokens using a rotating `refresh_token` at `tokenEndpoint` (RFC 6749 §6). */
export async function refreshToken(
  params: RefreshTokenParams,
  options: OidcHttpOptions = {},
): Promise<TokenResponse> {
  if (!params.clientId || !params.refreshToken) {
    throw new IdwickConfigError('clientId and refreshToken are required for refreshToken')
  }
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: params.clientId,
    refresh_token: params.refreshToken,
  })
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret)
  }
  if (params.scope) {
    body.set('scope', params.scope)
  }
  if (params.resource !== undefined && params.resource.trim().length > 0) {
    body.set('resource', params.resource.trim())
  }
  return postOAuthForm<TokenResponse>(
    params.tokenEndpoint,
    body,
    {},
    'OAuth2 refresh token request failed',
    'token_refresh_failed',
    options,
  )
}

/** Revokes an access or refresh token at `revocationEndpoint` (RFC 7009). */
export async function revokeToken(
  params: RevokeTokenParams,
  options: OidcHttpOptions = {},
): Promise<void> {
  if (!params.clientId || !params.token) {
    throw new IdwickConfigError('clientId and token are required for revokeToken')
  }
  const endpoint = validateHttpUrl(
    params.revocationEndpoint,
    'revocationEndpoint',
    options.allowInsecureHttp ?? false,
  )
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  const body = new URLSearchParams({
    token: params.token,
    client_id: params.clientId,
  })
  if (params.tokenTypeHint) {
    body.set('token_type_hint', params.tokenTypeHint)
  }
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret)
  }

  const response = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })

  if (!response.ok) {
    const raw = await readBoundedJson(response, MAX_RESPONSE_BYTES).catch(() => null)
    const payload = isJsonObject(raw) ? raw : null
    const code = typeof payload?.error === 'string' ? payload.error : 'token_revocation_failed'
    const detail =
      typeof payload?.error_description === 'string'
        ? payload.error_description
        : `Revocation endpoint returned HTTP ${response.status}`
    throw new IdwickApiError({
      status: response.status,
      code,
      title: 'OAuth2 token revocation failed',
      detail,
    })
  }
}

/** Calls `GET /oauth/userinfo` using a Bearer access token. */
export async function fetchUserInfo(
  userInfoEndpoint: string,
  accessToken: string,
  options: OidcHttpOptions = {},
): Promise<UserInfoResponse> {
  if (!accessToken) {
    throw new IdwickConfigError('accessToken must not be empty')
  }
  const endpoint = validateHttpUrl(
    userInfoEndpoint,
    'userInfoEndpoint',
    options.allowInsecureHttp ?? false,
  )
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  const response = await fetchImpl(endpoint, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })

  if (!response.ok) {
    const raw = await readBoundedJson(response, MAX_RESPONSE_BYTES).catch(() => null)
    const payload = isJsonObject(raw) ? raw : null
    const code = typeof payload?.error === 'string' ? payload.error : 'userinfo_failed'
    const detail =
      typeof payload?.error_description === 'string'
        ? payload.error_description
        : `UserInfo endpoint returned HTTP ${response.status}`
    throw new IdwickApiError({
      status: response.status,
      code,
      title: 'OIDC UserInfo request failed',
      detail,
    })
  }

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
      title: 'OIDC UserInfo request failed',
      detail: 'UserInfo endpoint returned invalid JSON',
    })
  }

  if (!isJsonObject(raw)) {
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: 'OIDC UserInfo request failed',
      detail: 'UserInfo endpoint returned a non-object JSON payload',
    })
  }

  return raw as unknown as UserInfoResponse
}

async function postOAuthForm<T>(
  endpoint: string,
  body: URLSearchParams,
  extraHeaders: Record<string, string>,
  errorTitle: string,
  fallbackCode: string,
  options: OidcHttpOptions = {},
): Promise<T> {
  const validatedEndpoint = validateHttpUrl(
    endpoint,
    'endpoint',
    options.allowInsecureHttp ?? false,
  )
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  const response = await fetchImpl(validatedEndpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      ...extraHeaders,
    },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })

  let raw: unknown
  try {
    raw = await readBoundedJson(response, MAX_RESPONSE_BYTES)
  } catch (error) {
    if (!response.ok) {
      throw new IdwickApiError({
        status: response.status,
        code: fallbackCode,
        title: errorTitle,
        detail: `OAuth endpoint returned HTTP ${response.status}`,
      })
    }
    if (error instanceof IdwickError) {
      throw error
    }
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: errorTitle,
      detail: 'OAuth endpoint returned invalid JSON',
    })
  }

  const payload = isJsonObject(raw) ? raw : null
  if (!response.ok) {
    const code = typeof payload?.error === 'string' ? payload.error : fallbackCode
    const detail =
      typeof payload?.error_description === 'string'
        ? payload.error_description
        : `OAuth endpoint returned HTTP ${response.status}`
    throw new IdwickApiError({
      status: response.status,
      code,
      title: errorTitle,
      detail,
    })
  }

  if (!payload) {
    throw new IdwickApiError({
      status: response.status,
      code: 'invalid_json',
      title: errorTitle,
      detail: 'OAuth endpoint returned null or a non-object JSON payload',
    })
  }

  return payload as unknown as T
}

/** Requests an M2M access token via `grant_type=client_credentials` (RFC 6749 §4.4). */
export async function requestClientCredentialsToken(
  params: ClientCredentialsTokenParams,
  options: OidcHttpOptions = {},
): Promise<TokenResponse> {
  if (!params.clientId || !params.clientSecret) {
    throw new IdwickConfigError('clientId and clientSecret are required for client_credentials')
  }
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: params.clientId,
    client_secret: params.clientSecret,
  })
  if (params.scope) {
    body.set('scope', params.scope)
  }
  if (params.resource !== undefined && params.resource.trim().length > 0) {
    body.set('resource', params.resource.trim())
  }
  return postOAuthForm<TokenResponse>(
    params.tokenEndpoint,
    body,
    {},
    'OAuth2 client_credentials request failed',
    'token_exchange_failed',
    options,
  )
}

/** Calls `POST /oauth/introspect` (RFC 7662) using either client credentials or `internalApiKey`. */
export async function introspectToken(
  params: IntrospectTokenParams,
  options: OidcHttpOptions = {},
): Promise<IntrospectResponse> {
  if (!params.token) {
    throw new IdwickConfigError('token must not be empty')
  }
  const hasInternalKey = Boolean(params.internalApiKey)
  const hasClientAuth = Boolean(params.clientId || params.clientSecret)
  if (hasInternalKey && hasClientAuth) {
    throw new IdwickConfigError(
      'Provide either internalApiKey or clientId+clientSecret for introspectToken, not both',
    )
  }
  if (!hasInternalKey && (!params.clientId || !params.clientSecret)) {
    throw new IdwickConfigError(
      'Either internalApiKey or clientId and clientSecret are required for introspectToken',
    )
  }

  const body = new URLSearchParams({ token: params.token })
  if (params.tokenTypeHint) {
    body.set('token_type_hint', params.tokenTypeHint)
  }

  const headers: Record<string, string> = {}
  if (params.internalApiKey) {
    headers.Authorization = `Bearer ${params.internalApiKey}`
  } else if (params.clientId && params.clientSecret) {
    body.set('client_id', params.clientId)
    body.set('client_secret', params.clientSecret)
  }

  return postOAuthForm<IntrospectResponse>(
    params.introspectionEndpoint,
    body,
    headers,
    'OAuth2 token introspection failed',
    'introspect_failed',
    options,
  )
}

/** Initiates an RFC 8628 Device Authorization Grant via `POST /oauth/device_authorization`. */
export async function requestDeviceAuthorization(
  params: DeviceAuthorizationParams,
  options: OidcHttpOptions = {},
): Promise<DeviceAuthorizationResponse> {
  if (!params.clientId) {
    throw new IdwickConfigError('clientId is required for device authorization')
  }
  const body = new URLSearchParams({ client_id: params.clientId })
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret)
  }
  if (params.scope) {
    body.set('scope', params.scope)
  }
  return postOAuthForm<DeviceAuthorizationResponse>(
    params.deviceAuthorizationEndpoint,
    body,
    {},
    'OAuth2 device authorization failed',
    'device_authorization_failed',
    options,
  )
}

/** Polls `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code` (RFC 8628 §3.4). */
export async function exchangeDeviceCode(
  params: ExchangeDeviceCodeParams,
  options: OidcHttpOptions = {},
): Promise<TokenResponse> {
  if (!params.clientId || !params.deviceCode) {
    throw new IdwickConfigError('clientId and deviceCode are required for exchangeDeviceCode')
  }
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: params.clientId,
    device_code: params.deviceCode,
  })
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret)
  }
  return postOAuthForm<TokenResponse>(
    params.tokenEndpoint,
    body,
    {},
    'OAuth2 device code exchange failed',
    'device_token_exchange_failed',
    options,
  )
}
