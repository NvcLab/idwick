import { IdwickApiError, IdwickConfigError, IdwickTokenError } from './errors.js'
import { stripTrailingSlashes, validateHttpUrl } from './http.js'
import { JwksCache, type FetchLike } from './jwks.js'
import {
  verifyAccessToken,
  verifyIdToken,
  type AccessTokenClaims,
  type IdTokenClaims,
} from './jwt.js'
import {
  DiscoveryCache,
  buildAuthorizationUrl,
  buildAuthorizeUrlWithRequestUri,
  exchangeAuthorizationCode,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
  pushAuthorizationRequest,
  type DiscoveryDocument,
  type TokenResponse,
} from './oidc.js'

export interface AuthFlowOptions {
  /** Canonical OIDC/OAuth2 issuer URL (e.g. `https://auth.example.com`). */
  issuer: string
  /** OAuth2 client ID. */
  clientId: string
  /** Exact registered redirect URI. */
  redirectUri: string
  /** Optional confidential client secret. */
  clientSecret?: string
  /** Default OAuth2 scopes (default: `'openid profile email'`). */
  scope?: string
  /** Optional default RFC 8707 resource URI (e.g. MCP server URL). */
  resource?: string
  /** When `true`, push authorization parameters via RFC 9126 `POST /oauth/par` by default. */
  usePar?: boolean
  /** Client authentication method for PAR when `clientSecret` is provided. */
  parClientAuthMethod?: 'client_secret_basic' | 'client_secret_post'
  /** Optional internal base URL for split-horizon discovery. */
  discoveryBaseUrl?: string
  /** Optional pre-configured `JwksCache`. */
  jwksCache?: JwksCache
  /** Custom `fetch` implementation. */
  fetch?: FetchLike
  /** Allow plain `http://` for non-loopback hosts (default: `false`). */
  allowInsecureHttp?: boolean
  /** Strict HTTP timeout in milliseconds (default: 10_000). */
  timeoutMs?: number
  /** Discovery metadata cache TTL in milliseconds (default: 300_000). */
  discoveryTtlMs?: number
  /** Allowed JWT clock skew in seconds (default: `0`). */
  clockToleranceSeconds?: number
  /** Injectable wall-clock returning epoch milliseconds. */
  now?: () => number
}

export interface StartLoginOptions {
  scope?: string
  prompt?: string
  acrValues?: string | string[]
  maxAge?: number
  resource?: string
  usePar?: boolean
}

export interface StartLoginResult {
  authorizationUrl: string
  state: string
  nonce: string
  codeVerifier: string
  resource?: string
  requestUri?: string
  expiresIn?: number
}

export interface HandleCallbackParams {
  /** Full callback URL received at `redirectUri` (alternative to passing `code` + `state`). */
  callbackUrl?: string
  /** Authorization code from callback query string. */
  code?: string
  /** State value from callback query string. */
  state?: string
  /** OAuth2 error code from callback query string. */
  error?: string
  /** OAuth2 error description from callback query string. */
  errorDescription?: string
  /** Expected `state` stored from `startLogin()`. */
  expectedState: string
  /** PKCE `codeVerifier` stored from `startLogin()`. */
  codeVerifier: string
  /** Expected `nonce` stored from `startLogin()` (verified against `id_token` when present). */
  expectedNonce?: string
  /** Optional RFC 8707 resource URI (defaults to the `AuthFlow`'s configured `resource`). */
  resource?: string
  /** Verify returned `id_token` automatically when present (default: `true`). */
  verifyIdToken?: boolean
  /** Verify returned `access_token` automatically (default: `false`). */
  verifyAccessToken?: boolean
  /** Optional `maxAgeSeconds` enforced on `id_token`. */
  maxAgeSeconds?: number
  /** Optional `requiredAcrValues` enforced on `id_token`. */
  requiredAcrValues?: readonly string[]
}

export interface AuthFlowCallbackResult {
  tokens: TokenResponse
  idTokenClaims?: IdTokenClaims
  accessTokenClaims?: AccessTokenClaims
}

/**
 * High-level OIDC Authorization Code + PKCE (`S256`) flow helper with automatic Discovery,
 * optional RFC 9126 PAR, RFC 8707 `resource` binding, state/nonce validation, and ID/access token
 * verification.
 */
export class AuthFlow {
  readonly issuer: string
  readonly clientId: string
  readonly redirectUri: string
  readonly discoveryCache: DiscoveryCache
  readonly jwksCache: JwksCache

  private readonly clientSecret?: string
  private readonly defaultScope: string
  private readonly defaultResource?: string
  private readonly defaultUsePar: boolean
  private readonly parClientAuthMethod?: 'client_secret_basic' | 'client_secret_post'
  private readonly fetchImpl?: FetchLike
  private readonly allowInsecureHttp: boolean
  private readonly timeoutMs?: number
  private readonly clockToleranceSeconds?: number
  private readonly now?: () => number

  constructor(options: AuthFlowOptions) {
    this.allowInsecureHttp = options.allowInsecureHttp ?? false
    this.issuer = stripTrailingSlashes(
      validateHttpUrl(options.issuer, 'issuer', this.allowInsecureHttp),
    )
    if (!options.clientId || !options.clientId.trim()) {
      throw new IdwickConfigError('clientId is required for AuthFlow')
    }
    if (!options.redirectUri || !options.redirectUri.trim()) {
      throw new IdwickConfigError('redirectUri is required for AuthFlow')
    }
    this.clientId = options.clientId.trim()
    this.redirectUri = options.redirectUri.trim()
    this.clientSecret = options.clientSecret
    this.defaultScope = options.scope ?? 'openid profile email'
    this.defaultResource = options.resource?.trim() || undefined
    this.defaultUsePar = options.usePar ?? false
    this.parClientAuthMethod = options.parClientAuthMethod
    this.fetchImpl = options.fetch
    this.timeoutMs = options.timeoutMs
    this.clockToleranceSeconds = options.clockToleranceSeconds
    this.now = options.now

    this.discoveryCache = new DiscoveryCache({
      issuer: this.issuer,
      discoveryBaseUrl: options.discoveryBaseUrl,
      fetch: this.fetchImpl,
      timeoutMs: this.timeoutMs,
      allowInsecureHttp: this.allowInsecureHttp,
      ttlMs: options.discoveryTtlMs,
      now: this.now,
    })

    this.jwksCache =
      options.jwksCache ??
      JwksCache.fromIssuer(this.issuer, {
        discoveryBaseUrl: options.discoveryBaseUrl,
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        allowInsecureHttp: this.allowInsecureHttp,
        now: this.now,
      })
  }

  /** Fetches (or returns cached) OAuth2 / OIDC Discovery metadata for `issuer`. */
  async discover(options?: { forceRefresh?: boolean }): Promise<DiscoveryDocument> {
    return this.discoveryCache.get(options)
  }

  /**
   * Starts a login flow: generates PKCE `S256`, `state`, and `nonce`, discovers endpoints from
   * `issuer`, optionally pushes the authorization request via PAR, and returns the redirect URL
   * along with the ephemeral state/nonce/verifier values to store in the user's session.
   */
  async startLogin(options: StartLoginOptions = {}): Promise<StartLoginResult> {
    const discovery = await this.discover()
    const pkce = await generatePkcePair()
    const state = generateRandomState()
    const nonce = generateRandomNonce()
    const scope = options.scope ?? this.defaultScope
    const resource = options.resource?.trim() || this.defaultResource
    const usePar = options.usePar ?? this.defaultUsePar

    if (usePar) {
      const parEndpoint =
        discovery.pushed_authorization_request_endpoint ?? `${this.issuer}/oauth/par`
      const par = await pushAuthorizationRequest(
        {
          parEndpoint,
          clientId: this.clientId,
          redirectUri: this.redirectUri,
          scope,
          state,
          nonce,
          codeChallenge: pkce.codeChallenge,
          prompt: options.prompt,
          acrValues: options.acrValues,
          maxAge: options.maxAge,
          resource,
          clientSecret: this.clientSecret,
          clientAuthMethod: this.parClientAuthMethod,
        },
        {
          fetch: this.fetchImpl,
          timeoutMs: this.timeoutMs,
          allowInsecureHttp: this.allowInsecureHttp,
        },
      )

      const authorizationUrl = buildAuthorizeUrlWithRequestUri(
        discovery.authorization_endpoint,
        this.clientId,
        par.request_uri,
        this.allowInsecureHttp,
      )

      return {
        authorizationUrl,
        state,
        nonce,
        codeVerifier: pkce.codeVerifier,
        resource,
        requestUri: par.request_uri,
        expiresIn: par.expires_in,
      }
    }

    const authorizationUrl = buildAuthorizationUrl({
      authorizationEndpoint: discovery.authorization_endpoint,
      clientId: this.clientId,
      redirectUri: this.redirectUri,
      scope,
      state,
      nonce,
      codeChallenge: pkce.codeChallenge,
      prompt: options.prompt,
      acrValues: options.acrValues,
      maxAge: options.maxAge,
      resource,
      allowInsecureHttp: this.allowInsecureHttp,
    })

    return {
      authorizationUrl,
      state,
      nonce,
      codeVerifier: pkce.codeVerifier,
      resource,
    }
  }

  /**
   * Handles the OAuth2 redirect callback: validates `error` and `state`, exchanges the
   * authorization `code` + PKCE `codeVerifier` (+ `resource` if set) at `token_endpoint`,
   * and verifies `id_token` (by default) and optionally `access_token`.
   */
  async handleCallback(params: HandleCallbackParams): Promise<AuthFlowCallbackResult> {
    let code = params.code
    let state = params.state
    let error = params.error
    let errorDescription = params.errorDescription

    if (params.callbackUrl) {
      let parsed: URL
      try {
        parsed = new URL(params.callbackUrl)
      } catch (cause) {
        throw new IdwickConfigError(
          `callbackUrl must be a valid URL: ${cause instanceof Error ? cause.message : String(cause)}`,
        )
      }
      code ??= parsed.searchParams.get('code') ?? undefined
      state ??= parsed.searchParams.get('state') ?? undefined
      error ??= parsed.searchParams.get('error') ?? undefined
      errorDescription ??= parsed.searchParams.get('error_description') ?? undefined
    }

    if (error) {
      throw new IdwickApiError({
        status: 400,
        code: error,
        title: 'OAuth2 authorization callback returned an error',
        detail: errorDescription ?? error,
      })
    }

    if (!params.expectedState || !state || state !== params.expectedState) {
      throw new IdwickTokenError(
        'malformed_token',
        'OAuth2 callback state mismatch (possible CSRF or stale login flow)',
      )
    }
    if (!code) {
      throw new IdwickTokenError('malformed_token', 'OAuth2 callback is missing authorization code')
    }

    const discovery = await this.discover()
    const resource = params.resource?.trim() || this.defaultResource
    const tokens = await exchangeAuthorizationCode(
      {
        tokenEndpoint: discovery.token_endpoint,
        clientId: this.clientId,
        redirectUri: this.redirectUri,
        code,
        codeVerifier: params.codeVerifier,
        clientSecret: this.clientSecret,
        resource,
      },
      {
        fetch: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        allowInsecureHttp: this.allowInsecureHttp,
      },
    )

    let idTokenClaims: IdTokenClaims | undefined
    if (tokens.id_token && params.verifyIdToken !== false) {
      idTokenClaims = await verifyIdToken(tokens.id_token, {
        issuer: this.issuer,
        audience: this.clientId,
        nonce: params.expectedNonce,
        authorizedParty: this.clientId,
        maxAgeSeconds: params.maxAgeSeconds,
        requiredAcrValues: params.requiredAcrValues,
        jwksCache: this.jwksCache,
        clockToleranceSeconds: this.clockToleranceSeconds,
        now: this.now,
      })
    }

    let accessTokenClaims: AccessTokenClaims | undefined
    if (params.verifyAccessToken) {
      accessTokenClaims = await verifyAccessToken(tokens.access_token, {
        issuer: this.issuer,
        audience: resource ?? this.clientId,
        expectedResource: resource,
        jwksCache: this.jwksCache,
        clockToleranceSeconds: this.clockToleranceSeconds,
        now: this.now,
      })
    }

    return {
      tokens,
      idTokenClaims,
      accessTokenClaims,
    }
  }
}
