export { readCookie, setCsrfCookieName } from './mutator'
export type {
  AdminClientDto,
  AdminOutboxCountsDto,
  AdminOutboxEventDto,
  AdminTelegramBotDto,
  AdminUserDetailResponse,
  AdminUserSummaryDto,
  AdminWebhookEndpointDto,
  ApiProblem,
  AuditLogEntryDto,
  ConsentChallengeResponse,
  DeletePasskeyResponse,
  DeviceDecisionResponse,
  DeviceVerificationInfoResponse,
  LanguageOptionDto,
  PasskeyAuthResponse,
  PasskeyDto,
  ProfileResponse,
  ProviderInfoDto,
  SessionDto,
  TelegramUiConfigDto,
  UiConfigResponse,
} from './generated'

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
