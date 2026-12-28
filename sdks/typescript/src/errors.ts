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
