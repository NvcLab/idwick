import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { ExternalLink, Info, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { mfaChallengeInfo, validateInvite } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { ForgotPasswordView } from '@/features/auth/ForgotPasswordView'
import { InAppBrowserBanner } from '@/features/auth/InAppBrowserBanner'
import { MfaVerifyStep } from '@/features/auth/MfaVerifyStep'
import { RegisterView } from '@/features/auth/RegisterView'
import { SignInView } from '@/features/auth/SignInView'
import { useOptionalProfile } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'
import { getCurrentInAppBrowser } from '@/lib/inAppBrowser'
import { safeReturnTo } from '@/lib/security'
import { isKnownKickoutReason } from '@/lib/session-guard'

const TelegramAuthDialog = lazy(() =>
  import('@/features/auth/TelegramAuthDialog').then((m) => ({ default: m.TelegramAuthDialog })),
)

type LoginView = 'signin' | 'register' | 'forgot' | 'mfa'

export type InviteValidationState =
  | { status: 'idle' }
  | { status: 'checking' }
  | { status: 'valid'; emailBound: boolean }
  | { status: 'invalid' }

interface PendingMfaState {
  challenge: string
  methods: string[]
  redirectTo: string | null
}

export function LoginPage() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const queryErrorCode = searchParams.get('error')
  const queryErrorDesc = searchParams.get('error_description')
  const queryUntil = searchParams.get('until')
  const queryReason = searchParams.get('reason')

  const [view, setView] = useState<LoginView>('signin')
  const [email, setEmail] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [inviteValidation, setInviteValidation] = useState<InviteValidationState>({
    status: 'idle',
  })
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [telegramModalOpen, setTelegramModalOpen] = useState(false)
  const [pendingMfa, setPendingMfa] = useState<PendingMfaState | null>(null)
  const [inAppBrowser] = useState(() => getCurrentInAppBrowser())
  const [inAppBannerDismissed, setInAppBannerDismissed] = useState(false)
  const urlMfaLoadedRef = useRef(false)
  const urlInviteLoadedRef = useRef(false)

  const profileQuery = useOptionalProfile()

  const completeRedirect = useCallback(
    (redirectTo?: string | null) => {
      const safe = safeReturnTo(redirectTo ?? returnTo)
      if (safe) {
        window.location.assign(safe)
      } else {
        void navigate('/profile')
      }
    },
    [navigate, returnTo],
  )

  const enterMfaStep = useCallback(
    (challenge: string, methods: string[], redirectTo?: string | null) => {
      setTelegramModalOpen(false)
      setFormError(null)
      setPendingMfa({
        challenge,
        methods,
        redirectTo: redirectTo ?? returnTo,
      })
      setView('mfa')
    },
    [returnTo, setTelegramModalOpen, setFormError, setPendingMfa, setView],
  )

  // Handle `?invite=...` on mount: immediately strip from URL via history.replaceState,
  // hold only in React state, and validate via POST /api/v1/auth/invite/validate.
  useEffect(() => {
    if (urlInviteLoadedRef.current) return
    const urlInvite = searchParams.get('invite')?.trim()
    if (!urlInvite) return
    urlInviteLoadedRef.current = true

    if (typeof window !== 'undefined') {
      const cleaned = new URLSearchParams(searchParams)
      cleaned.delete('invite')
      const qs = cleaned.toString()
      window.history.replaceState(
        {},
        document.title,
        qs ? `${window.location.pathname}?${qs}` : window.location.pathname,
      )
    }

    setInviteCode(urlInvite)
    setInviteValidation({ status: 'checking' })

    void (async () => {
      try {
        const res = await validateInvite({ code: urlInvite })
        if (res.status === 200 && res.data.valid) {
          setInviteValidation({ status: 'valid', emailBound: res.data.email_bound })
        } else {
          setInviteValidation({ status: 'invalid' })
        }
      } catch {
        setInviteValidation({ status: 'invalid' })
      }
    })()
  }, [searchParams])

  // Handle `?mfa_challenge=...` redirected from OAuth callback or Magic Link verification.
  useEffect(() => {
    if (urlMfaLoadedRef.current) return
    const urlChallenge = searchParams.get('mfa_challenge')?.trim()
    if (!urlChallenge) return
    urlMfaLoadedRef.current = true

    if (typeof window !== 'undefined') {
      const cleaned = new URLSearchParams(searchParams)
      cleaned.delete('mfa_challenge')
      const qs = cleaned.toString()
      window.history.replaceState(
        {},
        document.title,
        qs ? `${window.location.pathname}?${qs}` : window.location.pathname,
      )
    }

    void (async () => {
      try {
        const res = await mfaChallengeInfo({ mfa_challenge: urlChallenge })
        if (res.status !== 200) {
          setFormError(normalizeApiError(res.data, res.status))
          return
        }
        enterMfaStep(urlChallenge, res.data.mfa_methods, res.data.redirect_to ?? returnTo)
      } catch (err) {
        setFormError(normalizeApiError(err))
      }
    })()
  }, [searchParams, enterMfaStep, returnTo])

  const hasTelegram = Boolean(
    config.telegram?.enabled &&
      ((config.telegram.widget_bot_username && !config.telegram.oidc_enabled) ||
        config.telegram.otp_enabled),
  )

  const handleInviteCodeChange = useCallback((value: string) => {
    setInviteCode(value)
    setInviteValidation({ status: 'idle' })
  }, [])

  const queryError: NormalizedApiError | null = queryErrorCode
    ? {
        status:
          queryErrorCode === 'account_suspended' ||
          queryErrorCode === 'account_banned' ||
          queryErrorCode === 'registration_closed' ||
          queryErrorCode === 'invite_required' ||
          queryErrorCode === 'registration_email_domain_not_allowed' ||
          queryErrorCode === 'invite_email_mismatch'
            ? 403
            : 400,
        code: queryErrorCode,
        title: t('login.errorTitle'),
        detail: queryErrorDesc ?? t(`errors.${queryErrorCode}`, { defaultValue: queryErrorCode }),
        suspendedUntil: queryUntil || undefined,
        suspendedReason: queryReason || undefined,
      }
    : null

  const kickoutReason =
    !queryErrorCode && isKnownKickoutReason(queryReason) ? queryReason : null

  const switchView = (next: LoginView) => {
    setView(next)
    setFormError(null)
  }

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-5 min-w-0">
        {returnTo ? (
          <div className="inline-flex max-w-full min-w-0 items-center gap-2 self-center rounded-full border border-border/80 bg-muted/45 px-3 py-1 text-xs text-muted-foreground">
            <ExternalLink className="size-3 text-primary shrink-0" aria-hidden="true" />
            <span className="truncate min-w-0">{t('login.returnToNotice')}</span>
          </div>
        ) : null}

        {kickoutReason ? (
          <Alert className="border-amber-500/40 bg-amber-500/10 text-foreground">
            <Info className="size-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            <AlertTitle>{t('login.sessionEndedTitle')}</AlertTitle>
            <AlertDescription>
              {t(`login.sessionEndedReasons.${kickoutReason}`, {
                defaultValue: t('login.sessionEndedReasons.revoked'),
              })}
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="flex flex-col gap-5 min-w-0">
          {inAppBrowser.isInApp && !inAppBannerDismissed ? (
            <InAppBrowserBanner
              detection={inAppBrowser}
              onDismiss={() => setInAppBannerDismissed(true)}
            />
          ) : null}

          {view === 'mfa' && pendingMfa ? (
            <MfaVerifyStep
              challenge={pendingMfa.challenge}
              methods={pendingMfa.methods}
              returnTo={pendingMfa.redirectTo}
              onAuthenticated={completeRedirect}
              onCancel={() => {
                setPendingMfa(null)
                switchView('signin')
              }}
            />
          ) : view === 'register' ? (
            <RegisterView
              email={email}
              onEmailChange={setEmail}
              inviteCode={inviteCode}
              onInviteCodeChange={handleInviteCodeChange}
              inviteValidation={inviteValidation}
              returnTo={returnTo}
              onAuthenticated={completeRedirect}
              onBack={() => switchView('signin')}
            />
          ) : view === 'forgot' ? (
            <ForgotPasswordView
              email={email}
              onEmailChange={setEmail}
              returnTo={returnTo}
              onBack={() => switchView('signin')}
            />
          ) : (
            <SignInView
              email={email}
              onEmailChange={setEmail}
              inviteCode={inviteCode}
              onInviteCodeChange={handleInviteCodeChange}
              inviteValidation={inviteValidation}
              returnTo={returnTo}
              hasTelegram={hasTelegram}
              isInAppBrowser={inAppBrowser.isInApp}
              activeProfile={profileQuery.data}
              formError={formError}
              queryError={queryError}
              onFormError={setFormError}
              onAuthenticated={completeRedirect}
              onMfaRequired={enterMfaStep}
              onOpenTelegram={() => setTelegramModalOpen(true)}
              onOpenRegister={() => switchView('register')}
              onOpenForgot={() => switchView('forgot')}
            />
          )}
        </div>

        <p className="flex items-center justify-center gap-2 border-t border-border/60 pt-3.5 text-center text-xs text-muted-foreground min-w-0">
          <ShieldCheck className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
          <span className="text-pretty">{t('login.securityCaption')}</span>
        </p>
      </div>

      {/* Compact Telegram Modal Dialog (lazy-loaded only when opened) */}
      {hasTelegram && telegramModalOpen ? (
        <Suspense fallback={null}>
          <TelegramAuthDialog
            open={telegramModalOpen}
            onOpenChange={setTelegramModalOpen}
            returnTo={returnTo}
            inviteCode={inviteCode}
            onAuthenticated={(target) => {
              setTelegramModalOpen(false)
              completeRedirect(target)
            }}
            onMfaRequired={enterMfaStep}
          />
        </Suspense>
      ) : null}
    </AuthSplitShell>
  )
}
