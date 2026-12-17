import { IdwickApiError, IdwickConfigError, IdwickError } from './errors.js'
import type { FetchLike } from './jwks.js'

const DEFAULT_TIMEOUT_MS = 10_000

export interface DiscoveryDocument {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
  jwks_uri: string
  revocation_endpoint: string
  end_session_endpoint: string
  response_types_supported: string[]
  subject_types_supported: string[]
  id_token_signing_alg_values_supported: string[]
  scopes_supported: string[]
  token_endpoint_auth_methods_supported: string[]
  revocation_endpoint_auth_methods_supported: string[]
  grant_types_supported: string[]
  code_challenge_methods_supported: string[]
  claims_supported: string[]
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
}

export interface ExchangeAuthorizationCodeParams {
  tokenEndpoint: string
  clientId: string
  redirectUri: string
  code: string
  codeVerifier: string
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
  [claim: string]: unknown
}

export interface OidcHttpOptions {
  fetch?: FetchLike
  timeoutMs?: number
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
  const url = new URL(params.authorizationEndpoint)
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
  return url.toString()
}

/** Fetches `/.well-known/openid-configuration` and strictly validates `discovery.issuer`. */
export async function fetchDiscovery(
  issuer: string,
  options: OidcHttpOptions = {},
): Promise<DiscoveryDocument> {
  const normalizedIssuer = issuer.replace(/\/+$/, '')
  if (!normalizedIssuer || !/^https?:\/\//i.test(normalizedIssuer)) {
    throw new IdwickConfigError('issuer must be a valid http(s) URL')
  }
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  const response = await fetchImpl(`${normalizedIssuer}/.well-known/openid-configuration`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  })

  if (!response.ok) {
    throw new IdwickApiError({
      status: response.status,
      code: 'discovery_failed',
      title: 'OIDC Discovery failed',
      detail: `Discovery endpoint returned HTTP ${response.status}`,
    })
  }

  const doc = (await response.json()) as DiscoveryDocument
  if (!doc || typeof doc.issuer !== 'string' || doc.issuer.replace(/\/+$/, '') !== normalizedIssuer) {
    throw new IdwickError('OIDC discovery issuer mismatch')
  }
  return doc
}

/** Exchanges an OAuth2 authorization code + PKCE verifier at `tokenEndpoint`. */
export async function exchangeAuthorizationCode(
  params: ExchangeAuthorizationCodeParams,
  options: OidcHttpOptions = {},
): Promise<TokenResponse> {
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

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

  const response = await fetchImpl(params.tokenEndpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body,
    signal: AbortSignal.timeout(timeoutMs),
  })

  const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null
  if (!response.ok) {
    const code = typeof payload?.error === 'string' ? payload.error : 'token_exchange_failed'
    const detail =
      typeof payload?.error_description === 'string'
        ? payload.error_description
        : `Token endpoint returned HTTP ${response.status}`
    throw new IdwickApiError({
      status: response.status,
      code,
      title: 'OAuth2 token exchange failed',
      detail,
    })
  }

  return payload as unknown as TokenResponse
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
  const fetchImpl = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS

  const response = await fetchImpl(userInfoEndpoint, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(timeoutMs),
  })

  if (!response.ok) {
    const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null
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

  return (await response.json()) as UserInfoResponse
}
