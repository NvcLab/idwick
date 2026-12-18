import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import { getCsrfToken, normalizeApiError, type UiConfigResponse } from '@/api/client'
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@/lib/webauthn'

export const PASSKEYS_QUERY_KEY = ['profile-passkeys'] as const

export interface PasskeyDto {
  id: string
  label: string | null
  transports: string[]
  backup_eligible: boolean
  backup_state: boolean
  created_at: string
  last_used_at: string | null
}

export interface PasskeyListResponse {
  passkeys: PasskeyDto[]
}

export interface PasskeyRegisterStartResponse {
  challenge_id: string
  options:
    | PublicKeyCredentialCreationOptionsJSON
    | { publicKey: PublicKeyCredentialCreationOptionsJSON }
}

export interface PasskeyRegisterFinishRequest {
  challenge_id: string
  label?: string
  credential: RegistrationResponseJSON
}

export interface PasskeyRegisterFinishResponse {
  passkey: PasskeyDto
}

export interface PasskeyLoginStartResponse {
  challenge_id: string
  options:
    | PublicKeyCredentialRequestOptionsJSON
    | { publicKey: PublicKeyCredentialRequestOptionsJSON }
}

export interface PasskeyLoginFinishRequest {
  challenge_id: string
  credential: AuthenticationResponseJSON
  return_to?: string | null
}

export interface PasskeyLoginFinishResponse {
  redirect_to?: string | null
}

export function isPasskeysEnabled(config: UiConfigResponse): boolean {
  const extended = config as UiConfigResponse & { passkeys_enabled?: boolean }
  return extended.passkeys_enabled === true
}

async function passkeyFetch<T>(
  url: string,
  init: { method?: 'GET' | 'POST' | 'PATCH' | 'DELETE'; body?: unknown } = {},
): Promise<T> {
  const method = init.method ?? 'GET'
  const headers = new Headers()
  headers.set('Accept', 'application/json')

  if (init.body !== undefined) {
    headers.set('Content-Type', 'application/json')
  }

  if (method !== 'GET') {
    const csrf = getCsrfToken()
    if (csrf) {
      headers.set('X-CSRF-Token', csrf)
    }
  }

  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  })

  if (res.status === 204) {
    return undefined as T
  }

  let parsed: unknown = null
  try {
    parsed = await res.json()
  } catch {
    parsed = null
  }

  if (!res.ok) {
    throw normalizeApiError(parsed, res.status)
  }

  return parsed as T
}

export function listPasskeys(): Promise<PasskeyListResponse> {
  return passkeyFetch<PasskeyListResponse>('/api/v1/profile/passkeys')
}

export function startPasskeyRegister(): Promise<PasskeyRegisterStartResponse> {
  return passkeyFetch<PasskeyRegisterStartResponse>('/api/v1/profile/passkeys/register/start', {
    method: 'POST',
    body: {},
  })
}

export function finishPasskeyRegister(
  payload: PasskeyRegisterFinishRequest,
): Promise<PasskeyRegisterFinishResponse> {
  return passkeyFetch<PasskeyRegisterFinishResponse>('/api/v1/profile/passkeys/register/finish', {
    method: 'POST',
    body: payload,
  })
}

export function renamePasskey(id: string, label: string): Promise<PasskeyRegisterFinishResponse> {
  return passkeyFetch<PasskeyRegisterFinishResponse>(
    `/api/v1/profile/passkeys/${encodeURIComponent(id)}`,
    {
      method: 'PATCH',
      body: { label },
    },
  )
}

export function deletePasskey(id: string): Promise<void> {
  return passkeyFetch<void>(`/api/v1/profile/passkeys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  })
}

export function startPasskeyLogin(username?: string): Promise<PasskeyLoginStartResponse> {
  const trimmed = username?.trim()
  return passkeyFetch<PasskeyLoginStartResponse>('/api/v1/auth/passkey/login/start', {
    method: 'POST',
    body: trimmed ? { username: trimmed } : {},
  })
}

export function finishPasskeyLogin(
  payload: PasskeyLoginFinishRequest,
): Promise<PasskeyLoginFinishResponse> {
  return passkeyFetch<PasskeyLoginFinishResponse>('/api/v1/auth/passkey/login/finish', {
    method: 'POST',
    body: payload,
  })
}
