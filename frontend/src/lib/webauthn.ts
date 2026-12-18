import {
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  startAuthentication,
  startRegistration,
  WebAuthnAbortService,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/browser'
import { parseUserAgent } from '@/lib/user-agent'

export type { AuthenticationResponseJSON, RegistrationResponseJSON }

export function isWebAuthnSupported(): boolean {
  if (typeof window === 'undefined') return false
  try {
    return browserSupportsWebAuthn()
  } catch {
    return false
  }
}

export async function isConditionalMediationAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false
  try {
    return await browserSupportsWebAuthnAutofill()
  } catch {
    return false
  }
}

export function cancelPendingWebAuthn(): void {
  try {
    WebAuthnAbortService.cancelCeremony()
  } catch {
    // Safe to ignore if no ceremony is currently active.
  }
}

export function isWebAuthnCancellationError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false
  const rec = error as { name?: unknown; code?: unknown; message?: unknown }
  const name = typeof rec.name === 'string' ? rec.name : ''
  const code = typeof rec.code === 'string' ? rec.code : ''
  return (
    name === 'AbortError' ||
    name === 'NotAllowedError' ||
    code === 'ERROR_CEREMONY_ABORTED' ||
    code === 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY'
  )
}

function unwrapPublicKeyOptions<T>(raw: T | { publicKey: T }): T {
  if (raw && typeof raw === 'object' && 'publicKey' in raw) {
    return (raw as { publicKey: T }).publicKey
  }
  return raw
}

export async function performPasskeyRegistration(
  rawOptions:
    | PublicKeyCredentialCreationOptionsJSON
    | { publicKey: PublicKeyCredentialCreationOptionsJSON },
): Promise<RegistrationResponseJSON> {
  const optionsJSON = unwrapPublicKeyOptions(rawOptions)
  return startRegistration({ optionsJSON })
}

export async function performPasskeyAuthentication(
  rawOptions:
    | PublicKeyCredentialRequestOptionsJSON
    | { publicKey: PublicKeyCredentialRequestOptionsJSON },
  useBrowserAutofill = false,
): Promise<AuthenticationResponseJSON> {
  const optionsJSON = unwrapPublicKeyOptions(rawOptions)
  return startAuthentication({ optionsJSON, useBrowserAutofill })
}

export function suggestPasskeyLabel(): string {
  if (typeof navigator === 'undefined') return ''
  const parsed = parseUserAgent(navigator.userAgent)
  return parsed.summary ?? ''
}
