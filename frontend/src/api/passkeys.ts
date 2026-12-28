import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import {
  normalizeApiError,
  type DeletePasskeyResponse,
  type PasskeyAuthResponse,
  type PasskeyDto,
  type UiConfigResponse,
} from '@/api/client'
import {
  deletePasskey as deletePasskeyApi,
  listPasskeys as listPasskeysApi,
  loginPasskeyFinish,
  loginPasskeyStart,
  registerPasskeyFinish,
  registerPasskeyStart,
  renamePasskey as renamePasskeyApi,
} from '@/api/generated'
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

export async function listPasskeys(signal?: AbortSignal): Promise<PasskeyDto[]> {
  const res = await listPasskeysApi({ signal })
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
  }
  return res.data.passkeys
}

export async function startPasskeyRegister(label?: string): Promise<PasskeyRegisterStartResult> {
  const trimmed = label?.trim()
  const res = await registerPasskeyStart({ label: trimmed || null })
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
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
  const res = await registerPasskeyFinish({
    challenge_id: payload.challenge_id,
    label: trimmed || null,
    credential: payload.credential as unknown as Record<string, unknown>,
  })
  if (res.status !== 201) {
    throw normalizeApiError(res.data, res.status)
  }
  return res.data
}

export async function renamePasskey(id: string, label: string): Promise<PasskeyDto> {
  const res = await renamePasskeyApi(id, { label: label.trim() })
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
  }
  return res.data
}

export async function deletePasskey(id: string): Promise<DeletePasskeyResponse> {
  const res = await deletePasskeyApi(id)
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
  }
  return res.data
}

export async function startPasskeyLogin(params?: {
  username?: string
  returnTo?: string | null
}): Promise<PasskeyLoginStartResult> {
  const trimmed = params?.username?.trim()
  const res = await loginPasskeyStart({
    username: trimmed || null,
    return_to: params?.returnTo ?? null,
  })
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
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
  const res = await loginPasskeyFinish({
    challenge_id: payload.challenge_id,
    credential: payload.credential as unknown as Record<string, unknown>,
    return_to: payload.return_to ?? null,
  })
  if (res.status !== 200) {
    throw normalizeApiError(res.data, res.status)
  }
  return res.data
}
