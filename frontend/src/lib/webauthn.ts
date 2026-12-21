import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser'
import { parseUserAgent } from '@/lib/user-agent'

export type { AuthenticationResponseJSON, RegistrationResponseJSON }

type SimpleWebAuthnBrowser = typeof import('@simplewebauthn/browser')

let webAuthnModulePromise: Promise<SimpleWebAuthnBrowser> | null = null

function loadWebAuthn(): Promise<SimpleWebAuthnBrowser> {
  if (!webAuthnModulePromise) {
    webAuthnModulePromise = import('@simplewebauthn/browser')
  }
  return webAuthnModulePromise
}

export function isWebAuthnSupported(): boolean {
  if (typeof window === 'undefined') return false
  return typeof window.PublicKeyCredential === 'function'
}

export async function isConditionalMediationAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false
  try {
    const { browserSupportsWebAuthnAutofill } = await loadWebAuthn()
    return await browserSupportsWebAuthnAutofill()
  } catch {
    return false
  }
}

export function cancelPendingWebAuthn(): void {
  if (!webAuthnModulePromise) return
  void webAuthnModulePromise
    .then(({ WebAuthnAbortService }) => {
      try {
        WebAuthnAbortService.cancelCeremony()
      } catch {
        // Safe to ignore if no ceremony is currently active.
      }
    })
    .catch(() => {
      // Safe to ignore if the dynamic import failed.
    })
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
  const { startRegistration } = await loadWebAuthn()
  const optionsJSON = unwrapPublicKeyOptions(rawOptions)
  return startRegistration({ optionsJSON })
}

export async function performPasskeyAuthentication(
  rawOptions:
    | PublicKeyCredentialRequestOptionsJSON
    | { publicKey: PublicKeyCredentialRequestOptionsJSON },
  useBrowserAutofill = false,
): Promise<AuthenticationResponseJSON> {
  const { startAuthentication } = await loadWebAuthn()
  const optionsJSON = unwrapPublicKeyOptions(rawOptions)
  return startAuthentication({ optionsJSON, useBrowserAutofill })
}

export function suggestPasskeyLabel(): string {
  if (typeof navigator === 'undefined') return ''
  const parsed = parseUserAgent(navigator.userAgent)
  return parsed.summary ?? ''
}
