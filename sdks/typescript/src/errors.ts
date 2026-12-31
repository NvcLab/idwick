export type IdwickTokenErrorCode =
  | 'malformed_token'
  | 'invalid_algorithm'
  | 'invalid_issuer'
  | 'invalid_audience'
  | 'invalid_token_use'
  | 'invalid_nonce'
  | 'max_age_exceeded'
  | 'invalid_acr'
  | 'token_expired'
  | 'token_not_yet_valid'
  | 'unknown_kid'
  | 'invalid_signature'
  | 'jwks_fetch_failed'
  | 'insufficient_scope'

/** Base error class for all idwick SDK errors. */
export class IdwickError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'IdwickError'
  }
}

/** Raised when SDK configuration or caller arguments are invalid. */
export class IdwickConfigError extends IdwickError {
  constructor(message: string) {
    super(message)
    this.name = 'IdwickConfigError'
  }
}

/** Raised when an idwick HTTP endpoint returns a non-2xx RFC 9457 Problem Details or OAuth2 error. */
export class IdwickApiError extends IdwickError {
  readonly status: number
  readonly code: string
  readonly title: string
  readonly detail: string
  readonly instance?: string

  constructor(params: {
    status: number
    code: string
    title: string
    detail: string
    instance?: string
  }) {
    super(`${params.title} (${params.status} ${params.code}): ${params.detail}`)
    this.name = 'IdwickApiError'
    this.status = params.status
    this.code = params.code
    this.title = params.title
    this.detail = params.detail
    this.instance = params.instance
  }
}

/** Raised when JWT/JWKS verification fails. */
export class IdwickTokenError extends IdwickError {
  readonly code: IdwickTokenErrorCode

  constructor(code: IdwickTokenErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'IdwickTokenError'
    this.code = code
  }
}

/** Raised when a JWT has passed its `exp` expiration timestamp. */
export class TokenExpiredError extends IdwickTokenError {
  readonly expiredAt?: number

  constructor(message = 'JWT has expired', options?: ErrorOptions & { expiredAt?: number }) {
    super('token_expired', message, options)
    this.name = 'TokenExpiredError'
    this.expiredAt = options?.expiredAt
  }
}

/** Raised when cryptographic JWT signature verification fails. */
export class InvalidSignatureError extends IdwickTokenError {
  constructor(message = 'JWT signature verification failed', options?: ErrorOptions) {
    super('invalid_signature', message, options)
    this.name = 'InvalidSignatureError'
  }
}

/** Raised when a JWT `aud` claim does not match the expected audience or RFC 8707 resource. */
export class AudienceMismatchError extends IdwickTokenError {
  readonly expected: readonly string[]
  readonly actual?: string | readonly string[]

  constructor(
    params: {
      expected: string | readonly string[]
      actual?: string | readonly string[]
      message?: string
    },
    options?: ErrorOptions,
  ) {
    const expectedList = Array.isArray(params.expected) ? [...params.expected] : [params.expected]
    const actualDisplay =
      params.actual === undefined
        ? '<missing>'
        : Array.isArray(params.actual)
          ? JSON.stringify(params.actual)
          : JSON.stringify(params.actual)
    const message =
      params.message ??
      `JWT audience mismatch: expected one of ${JSON.stringify(expectedList)}, got ${actualDisplay}`
    super('invalid_audience', message, options)
    this.name = 'AudienceMismatchError'
    this.expected = expectedList
    this.actual = params.actual
  }
}

/** Raised when a verified JWT or Personal Access Token is missing one or more required scopes. */
export class InsufficientScopeError extends IdwickTokenError {
  readonly requiredScopes: readonly string[]
  readonly grantedScopes: readonly string[]
  readonly missingScopes: readonly string[]

  constructor(
    params: {
      requiredScopes: readonly string[]
      grantedScopes: readonly string[]
      missingScopes: readonly string[]
      message?: string
    },
    options?: ErrorOptions,
  ) {
    const message =
      params.message ??
      `Insufficient token scopes: missing [${params.missingScopes.join(', ')}] ` +
        `(required: [${params.requiredScopes.join(', ')}], granted: [${params.grantedScopes.join(', ')}])`
    super('insufficient_scope', message, options)
    this.name = 'InsufficientScopeError'
    this.requiredScopes = [...params.requiredScopes]
    this.grantedScopes = [...params.grantedScopes]
    this.missingScopes = [...params.missingScopes]
  }
}
