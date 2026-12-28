import { useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { emailMagicLinkVerify, emailVerifyConfirm } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { clearSessionQueries, PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { safeReturnTo } from '@/lib/security'

interface EmailVerifyPageProps {
  mode: 'magic-link' | 'verify-email'
}

export function EmailVerifyPage({ mode }: EmailVerifyPageProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [searchParams] = useSearchParams()
  const startedRef = useRef(false)

  const [initialToken] = useState(() => searchParams.get('token')?.trim() ?? '')
  const [status, setStatus] = useState<'verifying' | 'success' | 'error'>(() =>
    initialToken ? 'verifying' : 'error',
  )
  const [verifiedEmail, setVerifiedEmail] = useState<string | null>(null)
  const [error, setError] = useState<NormalizedApiError | null>(() =>
    initialToken
      ? null
      : {
          status: 400,
          code: mode === 'magic-link' ? 'magic_link_invalid' : 'email_verification_invalid',
          title: t('login.errorTitle'),
          detail: t('login.email.missingToken'),
        },
  )

  useEffect(() => {
    // Immediately strip the single-use token from the browser URL bar/history.
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, document.title, window.location.pathname)
    }

    if (startedRef.current || !initialToken) return
    startedRef.current = true

    void (async () => {
      try {
        if (mode === 'magic-link') {
          const res = await emailMagicLinkVerify({ token: initialToken })
          if (res.status !== 200) {
            throw normalizeApiError(res.data, res.status)
          }
          if (res.data.mfa_required && res.data.mfa_challenge) {
            const params = new URLSearchParams()
            params.set('mfa_challenge', res.data.mfa_challenge)
            const safe = safeReturnTo(res.data.redirect_to)
            if (safe) {
              params.set('return_to', safe)
            }
            void navigate(`/login?${params.toString()}`, { replace: true })
            return
          }
          clearSessionQueries(queryClient)
          if (res.data.user) {
            queryClient.setQueryData(PROFILE_QUERY_KEY, res.data.user)
          }
          setStatus('success')
          const safe = safeReturnTo(res.data.redirect_to)
          if (safe) {
            window.location.assign(safe)
          } else {
            void navigate('/profile', { replace: true })
          }
        } else {
          const res = await emailVerifyConfirm({ token: initialToken })
          if (res.status !== 200) {
            throw normalizeApiError(res.data, res.status)
          }
          setVerifiedEmail(res.data.email)
          setStatus('success')
        }
      } catch (err) {
        setError(normalizeApiError(err))
        setStatus('error')
      }
    })()
  }, [initialToken, mode, navigate, queryClient])

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-5 min-w-0">
        {status === 'verifying' ? (
          <div className="flex flex-col items-center gap-3 py-8 text-center">
            <Loader2 className="size-7 animate-spin text-primary" aria-hidden="true" />
            <h1 className="text-lg font-semibold">
              {mode === 'magic-link'
                ? t('login.email.verifyingMagicLink')
                : t('login.email.verifyingEmail')}
            </h1>
          </div>
        ) : null}

        {status === 'success' ? (
          <div className="flex flex-col gap-4 py-4">
            <div className="flex items-center gap-2.5 text-success">
              <CheckCircle2 className="size-6 shrink-0" aria-hidden="true" />
              <h1 className="text-xl font-semibold text-foreground">
                {mode === 'magic-link'
                  ? t('login.email.magicLinkSuccess')
                  : t('login.email.verifyEmailSuccess')}
              </h1>
            </div>
            {verifiedEmail ? (
              <p className="text-sm text-muted-foreground">
                {t('login.email.verifyEmailSuccessDesc', { email: verifiedEmail })}
              </p>
            ) : null}
            <Button type="button" className="self-start" onClick={() => void navigate('/profile')}>
              {t('login.goToProfile')}
            </Button>
          </div>
        ) : null}

        {status === 'error' ? (
          <div className="flex flex-col gap-4 py-4">
            <div className="flex items-center gap-2.5 text-destructive">
              <XCircle className="size-6 shrink-0" aria-hidden="true" />
              <h1 className="text-xl font-semibold text-foreground">
                {mode === 'magic-link'
                  ? t('login.email.magicLinkFailed')
                  : t('login.email.verifyEmailFailed')}
              </h1>
            </div>
            <ProblemAlert error={error} />
            <div className="flex items-center gap-2">
              <Button type="button" onClick={() => void navigate('/login')}>
                {t('login.email.backToLogin')}
              </Button>
              <Button type="button" variant="outline" onClick={() => void navigate('/profile')}>
                {t('login.goToProfile')}
              </Button>
            </div>
          </div>
        ) : null}
      </div>
    </AuthSplitShell>
  )
}
