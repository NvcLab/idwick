import { useEffect, useRef, useState } from 'react'
import { CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { safeReturnTo } from '@/lib/security'

interface EmailVerifyPageProps {
  mode: 'magic-link' | 'verify-email'
}

export function EmailVerifyPage({ mode }: EmailVerifyPageProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const startedRef = useRef(false)

  const [status, setStatus] = useState<'verifying' | 'success' | 'error'>('verifying')
  const [verifiedEmail, setVerifiedEmail] = useState<string | null>(null)
  const [error, setError] = useState<NormalizedApiError | null>(null)

  useEffect(() => {
    if (startedRef.current) return
    startedRef.current = true

    const token = searchParams.get('token')?.trim() ?? ''
    // Immediately strip the single-use token from the browser URL bar/history.
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, document.title, window.location.pathname)
    }

    if (!token) {
      setStatus('error')
      setError({
        status: 400,
        code: mode === 'magic-link' ? 'magic_link_invalid' : 'email_verification_invalid',
        title: t('login.errorTitle'),
        detail: t('login.email.missingToken'),
      })
      return
    }

    void (async () => {
      try {
        if (mode === 'magic-link') {
          const res = await api.POST('/api/v1/auth/email/magic-link/verify', {
            body: { token },
          })
          if (res.error || !res.data) {
            throw normalizeApiError(res.error, res.response.status)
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
          setStatus('success')
          const safe = safeReturnTo(res.data.redirect_to)
          if (safe) {
            window.location.assign(safe)
          } else {
            void navigate('/profile', { replace: true })
          }
        } else {
          const res = await api.POST('/api/v1/email/verify/confirm', {
            body: { token },
          })
          if (res.error || !res.data) {
            throw normalizeApiError(res.error, res.response.status)
          }
          setVerifiedEmail(res.data.email)
          setStatus('success')
        }
      } catch (err) {
        setError(normalizeApiError(err))
        setStatus('error')
      }
    })()
  }, [mode, navigate, searchParams, t])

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
