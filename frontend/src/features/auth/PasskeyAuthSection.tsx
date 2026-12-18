import { useEffect, useRef, useState } from 'react'
import { Fingerprint, KeyRound, Loader2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { finishPasskeyLogin, startPasskeyLogin } from '@/api/passkeys'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  cancelPendingWebAuthn,
  isConditionalMediationAvailable,
  isWebAuthnCancellationError,
  performPasskeyAuthentication,
} from '@/lib/webauthn'

interface PasskeyAuthSectionProps {
  returnTo: string | null
  onAuthenticated: (redirectTo?: string | null) => void
}

export function PasskeyAuthSection({ returnTo, onAuthenticated }: PasskeyAuthSectionProps) {
  const { t } = useTranslation()
  const [usernameHint, setUsernameHint] = useState('')
  const [conditionalSupported, setConditionalSupported] = useState(false)
  const [isPending, setIsPending] = useState(false)
  const [error, setError] = useState<NormalizedApiError | null>(null)
  const explicitActiveRef = useRef(false)

  useEffect(() => {
    let cancelled = false

    async function initConditionalUi() {
      const available = await isConditionalMediationAvailable()
      if (cancelled || !available) return
      setConditionalSupported(true)

      try {
        const { challenge_id, options } = await startPasskeyLogin({ returnTo })
        if (cancelled || explicitActiveRef.current) return

        const credential = await performPasskeyAuthentication(options, true)
        if (cancelled || explicitActiveRef.current) return

        setIsPending(true)
        const result = await finishPasskeyLogin({
          challenge_id,
          credential,
          return_to: returnTo,
        })
        if (!cancelled) {
          onAuthenticated(result.redirect_to)
        }
      } catch (err) {
        if (cancelled || explicitActiveRef.current || isWebAuthnCancellationError(err)) {
          return
        }
        setError(normalizeApiError(err))
      } finally {
        if (!cancelled) {
          setIsPending(false)
        }
      }
    }

    void initConditionalUi()

    return () => {
      cancelled = true
      cancelPendingWebAuthn()
    }
  }, [returnTo, onAuthenticated])

  const handleExplicitSignIn = async () => {
    setError(null)
    explicitActiveRef.current = true
    cancelPendingWebAuthn()
    setIsPending(true)

    try {
      const { challenge_id, options } = await startPasskeyLogin({
        username: usernameHint || undefined,
        returnTo,
      })
      const credential = await performPasskeyAuthentication(options, false)
      const result = await finishPasskeyLogin({
        challenge_id,
        credential,
        return_to: returnTo,
      })
      onAuthenticated(result.redirect_to)
    } catch (err) {
      if (!isWebAuthnCancellationError(err)) {
        setError(normalizeApiError(err))
      }
    } finally {
      explicitActiveRef.current = false
      setIsPending(false)
    }
  }

  return (
    <div className="flex flex-col gap-3 min-w-0">
      <ProblemAlert error={error} />

      <Button
        type="button"
        size="lg"
        disabled={isPending}
        onClick={() => void handleExplicitSignIn()}
        className="w-full h-11 justify-center gap-2.5 active:scale-[0.99] transition-[transform,background-color] duration-150"
      >
        {isPending ? (
          <>
            <Loader2 className="size-4 shrink-0 animate-spin" aria-hidden="true" />
            <span className="truncate">{t('login.passkeyConfirmOnDevice')}</span>
          </>
        ) : (
          <>
            <Fingerprint className="size-4 shrink-0" aria-hidden="true" />
            <span className="truncate">{t('login.passkeySignIn')}</span>
          </>
        )}
      </Button>

      {conditionalSupported ? (
        <div className="relative min-w-0">
          <KeyRound
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 size-3.5 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            type="text"
            name="username"
            autoComplete="username webauthn"
            value={usernameHint}
            onChange={(e) => setUsernameHint(e.target.value)}
            disabled={isPending}
            placeholder={t('login.passkeyAutofillPlaceholder')}
            aria-label={t('login.passkeyAutofillPlaceholder')}
            className="h-9 pl-9 text-xs bg-muted/35"
          />
        </div>
      ) : null}
    </div>
  )
}
