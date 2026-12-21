import createClient, { type Middleware } from 'openapi-fetch'
import type { components, paths } from './schema'

export type ApiProblem = components['schemas']['ApiProblem']
export type LanguageOptionDto = components['schemas']['LanguageOptionDto']
export type UiConfigResponse = components['schemas']['UiConfigResponse']
export type TelegramUiConfigDto = components['schemas']['TelegramUiConfigDto']
export type ProviderInfoDto = components['schemas']['ProviderInfoDto']
export type ProfileResponse = components['schemas']['ProfileResponse']
export type SessionDto = components['schemas']['SessionDto']
export type ConsentChallengeResponse = components['schemas']['ConsentChallengeResponse']
export type DeviceVerificationInfoResponse = components['schemas']['DeviceVerificationInfoResponse']
export type DeviceDecisionResponse = components['schemas']['DeviceDecisionResponse']
export type AdminClientDto = components['schemas']['AdminClientDto']
export type AdminTelegramBotDto = components['schemas']['AdminTelegramBotDto']
export type AdminWebhookEndpointDto = components['schemas']['AdminWebhookEndpointDto']
export type AdminOutboxEventDto = components['schemas']['AdminOutboxEventDto']
export type AdminOutboxCountsDto = components['schemas']['AdminOutboxCountsDto']
export type AdminUserSummaryDto = components['schemas']['AdminUserSummaryDto']
export type AdminUserDetailResponse = components['schemas']['AdminUserDetailResponse']
export type AuditLogEntryDto = components['schemas']['AuditLogEntryDto']
export type PasskeyDto = components['schemas']['PasskeyDto']
export type PasskeyAuthResponse = components['schemas']['PasskeyAuthResponse']
export type DeletePasskeyResponse = components['schemas']['DeletePasskeyResponse']

let csrfCookieName = 'idwick_csrf'

export function setCsrfCookieName(name: string): void {
  if (name.trim()) {
    csrfCookieName = name.trim()
  }
}

export function readCookie(name: string): string | null {
  const cookies = document.cookie.split(';')
  for (const raw of cookies) {
    const idx = raw.indexOf('=')
    if (idx === -1) continue
    const key = raw.slice(0, idx).trim()
    if (key === name) {
      const rawValue = raw.slice(idx + 1).trim()
      try {
        return decodeURIComponent(rawValue)
      } catch {
        return rawValue
      }
    }
  }
  return null
}

const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE'])

const csrfMiddleware: Middleware = {
  async onRequest({ request }) {
    if (MUTATING_METHODS.has(request.method.toUpperCase())) {
      const token = readCookie(csrfCookieName)
      if (token) {
        request.headers.set('X-CSRF-Token', token)
      }
    }
    return request
  },
}

export const api = createClient<paths>({
  baseUrl: '',
  credentials: 'same-origin',
})

api.use(csrfMiddleware)

export interface NormalizedApiError {
  status: number
  code: string
  title: string
  detail: string
}

export function normalizeApiError(error: unknown, fallbackStatus = 500): NormalizedApiError {
  if (error && typeof error === 'object') {
    const rec = error as Record<string, unknown>
    return {
      status: typeof rec.status === 'number' ? rec.status : fallbackStatus,
      code: typeof rec.code === 'string' ? rec.code : 'unknown_error',
      title: typeof rec.title === 'string' ? rec.title : 'Request failed',
      detail: typeof rec.detail === 'string' ? rec.detail : 'An unexpected error occurred.',
    }
  }
  return {
    status: fallbackStatus,
    code: 'unknown_error',
    title: 'Request failed',
    detail: error instanceof Error ? error.message : 'An unexpected error occurred.',
  }
}
