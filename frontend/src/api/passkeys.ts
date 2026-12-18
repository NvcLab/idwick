import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import {
  api,
  normalizeApiError,
  type DeletePasskeyResponse,
  type PasskeyAuthResponse,
  type PasskeyDto,
  type UiConfigResponse,
} from '@/api/client'
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@/lib/webauthn'

export const PASSKEYS_QUERY_KEY = ['profile-passkeys'] as const

export type { PasskeyDto, PasskeyAuthResponse, DeletePasskeyResponse }

export interface PasskeyRegisterStartResult {
  challenge_id: string
  expires_in_secs: number
  options:
    | PublicKeyCredentialCreationOptionsJSON
    | { publicKey: PublicKeyCredentialCreationOptionsJSON }
}

export interface PasskeyLoginStartResult {
  challenge_id: string
  expires_in_secs: number
  options:
    | PublicKeyCredentialRequestOptionsJSON
    | { publicKey: PublicKeyCredentialRequestOptionsJSON }
}

export function isPasskeysEnabled(config: UiConfigResponse): boolean {
  return config.passkeys_enabled === true
}

export async function listPasskeys(): Promise<PasskeyDto[]> {
  const res = await api.GET('/api/v1/profile/passkeys')
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return res.data.passkeys
}

export async function startPasskeyRegister(label?: string): Promise<PasskeyRegisterStartResult> {
  const trimmed = label?.trim()
  const res = await api.POST('/api/v1/profile/passkeys/register/start', {
    body: { label: trimmed || null },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return {
    challenge_id: res.data.challenge_id,
    expires_in_secs: res.data.expires_in_secs,
    options: res.data.options as unknown as PasskeyRegisterStartResult['options'],
  }
}

export async function finishPasskeyRegister(payload: {
  challenge_id: string
  label?: string
  credential: RegistrationResponseJSON
}): Promise<PasskeyDto> {
  const trimmed = payload.label?.trim()
  const res = await api.POST('/api/v1/profile/passkeys/register/finish', {
    body: {
      challenge_id: payload.challenge_id,
      label: trimmed || null,
      credential: payload.credential as unknown as Record<string, never>,
    },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return res.data
}

export async function renamePasskey(id: string, label: string): Promise<PasskeyDto> {
  const res = await api.PATCH('/api/v1/profile/passkeys/{id}', {
    params: { path: { id } },
    body: { label: label.trim() },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return res.data
}

export async function deletePasskey(id: string): Promise<DeletePasskeyResponse> {
  const res = await api.DELETE('/api/v1/profile/passkeys/{id}', {
    params: { path: { id } },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return res.data
}

export async function startPasskeyLogin(params?: {
  username?: string
  returnTo?: string | null
}): Promise<PasskeyLoginStartResult> {
  const trimmed = params?.username?.trim()
  const res = await api.POST('/api/v1/auth/passkey/login/start', {
    body: {
      username: trimmed || null,
      return_to: params?.returnTo ?? null,
    },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return {
    challenge_id: res.data.challenge_id,
    expires_in_secs: res.data.expires_in_secs,
    options: res.data.options as unknown as PasskeyLoginStartResult['options'],
  }
}

export async function finishPasskeyLogin(payload: {
  challenge_id: string
  credential: AuthenticationResponseJSON
  return_to?: string | null
}): Promise<PasskeyAuthResponse> {
  const res = await api.POST('/api/v1/auth/passkey/login/finish', {
    body: {
      challenge_id: payload.challenge_id,
      credential: payload.credential as unknown as Record<string, never>,
      return_to: payload.return_to ?? null,
    },
  })
  if (res.error || !res.data) {
    throw normalizeApiError(res.error, res.response.status)
  }
  return res.data
}
