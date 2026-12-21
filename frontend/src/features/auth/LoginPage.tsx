import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  Fingerprint,
  Loader2,
  Lock,
  ShieldCheck,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { finishPasskeyLogin, isPasskeysEnabled, startPasskeyLogin } from '@/api/passkeys'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { AlreadySignedInCard } from '@/features/auth/AlreadySignedInCard'
import { AntiAbuseWidget } from '@/features/auth/AntiAbuseWidget'
import { InAppBrowserBanner } from '@/features/auth/InAppBrowserBanner'
import { MfaVerifyStep } from '@/features/auth/MfaVerifyStep'
import { TelegramAuthSection } from '@/features/auth/TelegramAuthSection'
import { PROFILE_QUERY_KEY, useOptionalProfile } from '@/hooks/useProfile'
import { authProvidersQueryOptions } from '@/lib/bootstrap-queries'
import { useBranding } from '@/lib/branding-context'
import {
  getCurrentInAppBrowser,
  isWebAuthnSupported as hasPublicKeyCredential,
} from '@/lib/inAppBrowser'
import { getLastLoginMethod, setLastLoginMethod } from '@/lib/last-login'
import { solvePowChallenge } from '@/lib/pow'
import { safeReturnTo } from '@/lib/security'
import { cn } from '@/lib/utils'
import {
  isConditionalMediationAvailable,
  isWebAuthnCancellationError,
  isWebAuthnSupported,
  performPasskeyAuthentication,
} from '@/lib/webauthn'

type LoginView = 'signin' | 'register' | 'forgot' | 'mfa'

interface PendingMfaState {
  challenge: string
  methods: string[]
  redirectTo: string | null
}

export function LoginPage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [searchParams] = useSearchParams()

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const queryErrorCode = searchParams.get('error')
  const queryErrorDesc = searchParams.get('error_description')

  const [view, setView] = useState<LoginView>('signin')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [displayName, setDisplayName] = useState('')
  const [captchaToken, setCaptchaToken] = useState<string | null>(null)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [verificationSent, setVerificationSent] = useState(false)
  const [resetSent, setResetSent] = useState(false)
  const [telegramModalOpen, setTelegramModalOpen] = useState(false)
  const [pendingMfa, setPendingMfa] = useState<PendingMfaState | null>(null)
  const [lastMethod] = useState<string | null>(() => getLastLoginMethod())
  const [inAppBrowser] = useState(() => getCurrentInAppBrowser())
  const [inAppBannerDismissed, setInAppBannerDismissed] = useState(false)
  const conditionalStartedRef = useRef(false)
  const urlMfaLoadedRef = useRef(false)

  const providersQuery = useQuery(authProvidersQueryOptions)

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
    [returnTo],
  )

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
      const res = await api.POST('/api/v1/auth/mfa/challenge/info', {
        body: { mfa_challenge: urlChallenge },
      })
      if (res.error || !res.data) {
        setFormError(normalizeApiError(res.error, res.response.status))
        return
      }
      enterMfaStep(urlChallenge, res.data.mfa_methods, res.data.redirect_to ?? returnTo)
    })()
  }, [searchParams, enterMfaStep, returnTo])

  const hasTelegram = Boolean(
    config.telegram?.enabled &&
      ((config.telegram.widget_bot_username && !config.telegram.oidc_enabled) ||
        config.telegram.otp_enabled),
  )
  const passkeysConfigured = isPasskeysEnabled(config)
  const webAuthnAvailable = hasPublicKeyCredential() && isWebAuthnSupported()
  const hasPasskeys = passkeysConfigured && webAuthnAvailable
  const showUnavailablePasskey = passkeysConfigured && !webAuthnAvailable && inAppBrowser.isInApp
  const hasPassword = Boolean(config.password_enabled)
  const registrationEnabled = Boolean(config.password_registration_enabled)
  const antiAbuseProvider = config.anti_abuse?.provider ?? 'none'
  const antiAbuseSiteKey = config.anti_abuse?.site_key

  // Passive Passkey Conditional UI bound to the single Email input (`autocomplete="username webauthn"`).
  useEffect(() => {
    if (!hasPasskeys || view !== 'signin' || conditionalStartedRef.current) return
    let cancelled = false

    void (async () => {
      const available = await isConditionalMediationAvailable()
      if (!available || cancelled) return
      conditionalStartedRef.current = true
      try {
        const started = await startPasskeyLogin({ returnTo })
        if (cancelled) return
        const assertion = await performPasskeyAuthentication(started.options, true)
        if (cancelled) return
        const result = await finishPasskeyLogin({
          challenge_id: started.challenge_id,
          credential: assertion,
          return_to: returnTo,
        })
        if (cancelled) return
        setLastLoginMethod('passkey')
        if (result.mfa_required && result.mfa_challenge) {
          enterMfaStep(result.mfa_challenge, result.mfa_methods ?? [], result.redirect_to)
          return
        }
        if (result.user) {
          queryClient.setQueryData(PROFILE_QUERY_KEY, result.user)
        }
        void queryClient.invalidateQueries({ queryKey: ['profile-check'] })
        completeRedirect(result.redirect_to)
      } catch {
        // Conditional autofill cancellation or browser abort is silent.
      }
    })()

    return () => {
      cancelled = true
    }
  }, [hasPasskeys, view, returnTo, enterMfaStep, queryClient, completeRedirect])

  const resolveAntiAbusePayload = async () => {
    if (antiAbuseProvider === 'none') {
      return undefined
    }
    if (antiAbuseProvider === 'pow') {
      const challengeRes = await api.POST('/api/v1/auth/anti-abuse/pow/challenge')
      if (challengeRes.error || !challengeRes.data) {
        throw normalizeApiError(challengeRes.error, challengeRes.response.status)
      }
      const nonce = await solvePowChallenge(
        challengeRes.data.challenge,
        challengeRes.data.difficulty_bits,
      )
      return {
        pow_challenge: challengeRes.data.challenge,
        pow_nonce: nonce,
      }
    }
    return {
      token: captchaToken ?? undefined,
    }
  }

  const loginMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/auth/password/login', {
        body: {
          email: email.trim(),
          password,
          return_to: returnTo ?? undefined,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormError(null)
      setLastLoginMethod('password')
      if (data.mfa_required && data.mfa_challenge) {
        enterMfaStep(data.mfa_challenge, data.mfa_methods ?? [], data.redirect_to)
        return
      }
      if (data.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      }
      void queryClient.invalidateQueries({ queryKey: ['profile-check'] })
      completeRedirect(data.redirect_to)
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const passkeyMutation = useMutation({
    mutationFn: async () => {
      const started = await startPasskeyLogin({ returnTo })
      const assertion = await performPasskeyAuthentication(started.options)
      return finishPasskeyLogin({
        challenge_id: started.challenge_id,
        credential: assertion,
        return_to: returnTo,
      })
    },
    onSuccess: (result) => {
      setFormError(null)
      setLastLoginMethod('passkey')
      if (result.mfa_required && result.mfa_challenge) {
        enterMfaStep(result.mfa_challenge, result.mfa_methods ?? [], result.redirect_to)
        return
      }
      if (result.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, result.user)
      }
      void queryClient.invalidateQueries({ queryKey: ['profile-check'] })
      completeRedirect(result.redirect_to)
    },
    onError: (err) => {
      if (isWebAuthnCancellationError(err)) {
        return
      }
      setFormError(normalizeApiError(err))
    },
  })

  const registerMutation = useMutation({
    mutationFn: async () => {
      const antiAbuse = await resolveAntiAbusePayload()
      const res = await api.POST('/api/v1/auth/password/register', {
        body: {
          email: email.trim(),
          password,
          display_name: displayName.trim() || undefined,
          return_to: returnTo ?? undefined,
          locale: i18n.language,
          anti_abuse: antiAbuse,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormError(null)
      setLastLoginMethod('password')
      if (data.status === 'authenticated') {
        completeRedirect(data.redirect_to)
      } else {
        setVerificationSent(true)
      }
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const resetMutation = useMutation({
    mutationFn: async () => {
      const antiAbuse = await resolveAntiAbusePayload()
      const res = await api.POST('/api/v1/auth/password/reset/start', {
        body: {
          email: email.trim(),
          locale: i18n.language,
          return_to: returnTo ?? undefined,
          anti_abuse: antiAbuse,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormError(null)
      setResetSent(true)
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const queryError: NormalizedApiError | null = queryErrorCode
    ? {
        status: 400,
        code: queryErrorCode,
        title: t('login.errorTitle'),
        detail: queryErrorDesc ?? t(`errors.${queryErrorCode}`, { defaultValue: queryErrorCode }),
      }
    : null

  const oauthProviders = providersQuery.data ?? []
  const socialCount = oauthProviders.length + (hasTelegram ? 1 : 0)
  const showOrDivider = hasPassword && (hasPasskeys || showUnavailablePasskey || socialCount > 0)

  const handleSignInSubmit = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    loginMutation.mutate()
  }

  const handleRegisterSubmit = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    registerMutation.mutate()
  }

  const handleForgotSubmit = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    resetMutation.mutate()
  }

  const switchView = (next: LoginView) => {
    setView(next)
    setFormError(null)
    setVerificationSent(false)
    setResetSent(false)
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
            <div className="flex flex-col gap-4 min-w-0">
              <div className="flex flex-col items-center gap-1.5 text-center">
                <div className="mb-1 flex size-11 items-center justify-center rounded-xl border border-primary/20 bg-primary/10 text-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]">
                  <Lock className="size-5" aria-hidden="true" />
                </div>
                <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-balance">
                  {t('login.createAccount')}
                </h1>
                <p className="text-sm text-muted-foreground text-pretty">
                  {t('login.password.lengthHint')}
                </p>
              </div>

              <ProblemAlert error={formError} />

              {verificationSent ? (
                <div className="rounded-xl border bg-muted/30 p-4 flex flex-col gap-2">
                  <div className="flex items-center gap-2 text-success font-medium text-sm">
                    <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
                    <span>{t('login.password.verificationRequiredTitle')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('login.password.verificationRequiredDesc')}
                  </p>
                </div>
              ) : (
                <form onSubmit={handleRegisterSubmit} className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="register-email" className="text-xs font-medium">
                      {t('login.email.emailLabel')}
                    </Label>
                    <Input
                      id="register-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="name@example.com"
                      className="h-11 sm:h-10"
                      required
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="register-name" className="text-xs font-medium">
                      {t('login.password.displayNameLabel')}
                    </Label>
                    <Input
                      id="register-name"
                      type="text"
                      autoComplete="name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder={t('login.password.displayNamePlaceholder')}
                      className="h-11 sm:h-10"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="register-password" className="text-xs font-medium">
                      {t('login.password.passwordLabel')}
                    </Label>
                    <div className="relative">
                      <Input
                        id="register-password"
                        type={showPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className="h-11 sm:h-10 pr-11"
                        minLength={12}
                        maxLength={128}
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? t('login.hidePassword') : t('login.showPassword')}
                        className="absolute right-1.5 top-1/2 -translate-y-1/2 inline-flex size-9 items-center justify-center rounded-md text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                      >
                        {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                      </button>
                    </div>
                  </div>
                  <AntiAbuseWidget
                    provider={antiAbuseProvider}
                    siteKey={antiAbuseSiteKey}
                    onTokenChange={setCaptchaToken}
                  />
                  <Button
                    type="submit"
                    size="lg"
                    className="w-full h-11 sm:h-10 mt-1 font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.18)]"
                    disabled={registerMutation.isPending}
                  >
                    {registerMutation.isPending ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    ) : null}
                    {t('login.password.registerButton')}
                  </Button>
                </form>
              )}

              <button
                type="button"
                onClick={() => switchView('signin')}
                className="inline-flex items-center gap-1.5 self-start text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                {t('login.password.backToSignIn')}
              </button>
            </div>
          ) : view === 'forgot' ? (
            <div className="flex flex-col gap-4 min-w-0">
              <div className="flex flex-col items-center gap-1.5 text-center">
                <div className="mb-1 flex size-11 items-center justify-center rounded-xl border border-primary/20 bg-primary/10 text-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]">
                  <Lock className="size-5" aria-hidden="true" />
                </div>
                <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-balance">
                  {t('login.password.forgotPassword')}
                </h1>
                <p className="text-sm text-muted-foreground text-pretty">
                  {t('login.password.resetSentDesc')}
                </p>
              </div>

              <ProblemAlert error={formError} />

              {resetSent ? (
                <div className="rounded-xl border bg-muted/30 p-4 flex flex-col gap-2">
                  <div className="flex items-center gap-2 text-success font-medium text-sm">
                    <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
                    <span>{t('login.password.resetSentTitle')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('login.password.resetSentDesc')}
                  </p>
                </div>
              ) : (
                <form onSubmit={handleForgotSubmit} className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="forgot-email" className="text-xs font-medium">
                      {t('login.email.emailLabel')}
                    </Label>
                    <Input
                      id="forgot-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="name@example.com"
                      className="h-11 sm:h-10"
                      required
                    />
                  </div>
                  <AntiAbuseWidget
                    provider={antiAbuseProvider}
                    siteKey={antiAbuseSiteKey}
                    onTokenChange={setCaptchaToken}
                  />
                  <Button
                    type="submit"
                    size="lg"
                    className="w-full h-11 sm:h-10 mt-1 font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.18)]"
                    disabled={resetMutation.isPending}
                  >
                    {resetMutation.isPending ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    ) : null}
                    {t('login.password.sendResetButton')}
                  </Button>
                </form>
              )}

              <button
                type="button"
                onClick={() => switchView('signin')}
                className="inline-flex items-center gap-1.5 self-start text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                {t('login.password.backToSignIn')}
              </button>
            </div>
          ) : (
            /* Focused Zero-Scroll Primary Sign-In View */
            <>
              <div className="flex flex-col items-center gap-1.5 text-center min-w-0">
                <div className="mb-1 flex size-11 items-center justify-center rounded-xl border border-primary/20 bg-primary/10 text-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]">
                  <ShieldCheck className="size-5" aria-hidden="true" />
                </div>
                <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-balance">
                  {t('login.title', { brand: config.brand_name })}
                </h1>
                <p className="text-sm text-muted-foreground text-pretty">{t('login.subtitle')}</p>
              </div>

              <div className="flex flex-col gap-3.5 min-w-0">
                <ProblemAlert
                  error={
                    formError ??
                    queryError ??
                    (providersQuery.error ? normalizeApiError(providersQuery.error) : null)
                  }
                />

                {profileQuery.data ? (
                  <AlreadySignedInCard profile={profileQuery.data} returnTo={returnTo} />
                ) : null}

                {hasPassword ? (
                  <form onSubmit={handleSignInSubmit} className="flex flex-col gap-3">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="login-email" className="text-xs font-medium">
                        {t('login.email.emailLabel')}
                      </Label>
                      <Input
                        id="login-email"
                        type="email"
                        autoComplete="username webauthn"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="name@example.com"
                        className="h-11 sm:h-10"
                        required
                      />
                    </div>

                    <div className="flex flex-col gap-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <Label htmlFor="login-password" className="text-xs font-medium">
                          {t('login.password.passwordLabel')}
                        </Label>
                        <button
                          type="button"
                          onClick={() => switchView('forgot')}
                          className="text-xs text-muted-foreground hover:text-primary transition-colors cursor-pointer"
                        >
                          {t('login.password.forgotPassword')}
                        </button>
                      </div>
                      <div className="relative">
                        <Input
                          id="login-password"
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          className="h-11 sm:h-10 pr-11"
                          required
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={
                            showPassword ? t('login.hidePassword') : t('login.showPassword')
                          }
                          className="absolute right-1.5 top-1/2 -translate-y-1/2 inline-flex size-9 items-center justify-center rounded-md text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                        >
                          {showPassword ? (
                            <EyeOff className="size-4" />
                          ) : (
                            <Eye className="size-4" />
                          )}
                        </button>
                      </div>
                    </div>

                    <Button
                      type="submit"
                      size="lg"
                      className="relative w-full h-11 sm:h-10 mt-0.5 font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.18)]"
                      disabled={loginMutation.isPending}
                    >
                      {loginMutation.isPending ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                      ) : null}
                      <span>{t('login.signIn')}</span>
                      {lastMethod === 'password' ? (
                        <span className="ml-2 rounded-full bg-primary-foreground/15 px-2 py-0.5 text-[10px] font-medium">
                          {t('login.lastUsed')}
                        </span>
                      ) : null}
                    </Button>
                  </form>
                ) : null}

                {showOrDivider ? (
                  <div className="relative flex items-center py-0.5">
                    <Separator className="flex-1" />
                    <span className="px-3 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
                      {t('login.orDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}

                {hasPasskeys ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="lg"
                    className="relative w-full h-11 sm:h-10 border-border/90 bg-secondary/50 hover:bg-secondary hover:border-foreground/20 text-foreground font-medium active:scale-[0.99] transition-[background-color,border-color,transform] duration-150"
                    disabled={passkeyMutation.isPending}
                    onClick={() => {
                      setFormError(null)
                      passkeyMutation.mutate()
                    }}
                  >
                    {passkeyMutation.isPending ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <Fingerprint className="size-4 text-primary" aria-hidden="true" />
                    )}
                    <span>
                      {passkeyMutation.isPending
                        ? t('login.passkeyConfirmOnDevice')
                        : t('login.passkeySignIn')}
                    </span>
                    {lastMethod === 'passkey' ? (
                      <span className="ml-2 rounded-full border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
                        {t('login.lastUsed')}
                      </span>
                    ) : null}
                  </Button>
                ) : showUnavailablePasskey ? (
                  <div className="flex flex-col gap-1.5 min-w-0">
                    <Button
                      type="button"
                      variant="outline"
                      size="lg"
                      className="relative w-full h-11 sm:h-10 bg-muted/40 text-muted-foreground"
                      disabled
                      aria-describedby="passkey-webview-hint"
                    >
                      <Fingerprint className="size-4 shrink-0" aria-hidden="true" />
                      <span className="truncate">{t('login.passkeySignIn')}</span>
                    </Button>
                    <p
                      id="passkey-webview-hint"
                      className="text-center text-[11px] leading-snug text-muted-foreground text-pretty"
                    >
                      {t('login.inAppBrowser.passkeyUnavailable')}
                    </p>
                  </div>
                ) : null}

                {providersQuery.isLoading ? (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    <Skeleton className="h-11 sm:h-10 rounded-lg" />
                    <Skeleton className="h-11 sm:h-10 rounded-lg" />
                    <Skeleton className="h-11 sm:h-10 rounded-lg" />
                  </div>
                ) : socialCount > 0 ? (
                  <div
                    className={cn(
                      'grid gap-2',
                      socialCount === 1
                        ? 'grid-cols-1'
                        : socialCount === 2
                          ? 'grid-cols-2'
                          : socialCount === 3
                            ? 'grid-cols-2 sm:grid-cols-3'
                            : 'grid-cols-2 sm:grid-cols-4',
                    )}
                  >
                    {oauthProviders.map((provider) => {
                      const href = returnTo
                        ? `${provider.login_url}?return_to=${encodeURIComponent(returnTo)}`
                        : provider.login_url
                      const isLast = lastMethod === provider.id
                      return (
                        <a
                          key={provider.id}
                          href={href}
                          onClick={() => setLastLoginMethod(provider.id)}
                          className={cn(
                            'relative flex h-11 sm:h-10 items-center justify-center gap-2 rounded-lg border border-border/90 bg-secondary/35 px-2.5 text-xs font-medium text-foreground transition-[background-color,border-color,transform] duration-150 hover:bg-secondary hover:border-foreground/20 active:scale-[0.985]',
                            isLast && 'border-primary/45 ring-1 ring-primary/20',
                          )}
                        >
                          <ProviderIcon provider={provider.id} className="size-4 shrink-0" />
                          <span className="truncate">{provider.display_name}</span>
                          {isLast ? (
                            <span className="absolute -top-2 right-1.5 rounded-full border border-primary/35 bg-card px-1.5 py-px text-[9px] font-medium text-primary shadow-2xs">
                              {t('login.lastUsed')}
                            </span>
                          ) : null}
                        </a>
                      )
                    })}

                    {hasTelegram ? (
                      <button
                        type="button"
                        onClick={() => setTelegramModalOpen(true)}
                        className={cn(
                          'relative flex h-11 sm:h-10 items-center justify-center gap-2 rounded-lg border border-border/90 bg-secondary/35 px-2.5 text-xs font-medium text-foreground transition-[background-color,border-color,transform] duration-150 hover:bg-secondary hover:border-foreground/20 active:scale-[0.985] cursor-pointer',
                          lastMethod === 'telegram' && 'border-primary/45 ring-1 ring-primary/20',
                        )}
                      >
                        <ProviderIcon provider="telegram" className="size-4 shrink-0" />
                        <span className="truncate">Telegram</span>
                        {lastMethod === 'telegram' ? (
                          <span className="absolute -top-2 right-1.5 rounded-full border border-primary/35 bg-card px-1.5 py-px text-[9px] font-medium text-primary shadow-2xs">
                            {t('login.lastUsed')}
                          </span>
                        ) : null}
                      </button>
                    ) : null}
                  </div>
                ) : !hasPassword && !hasPasskeys && !showUnavailablePasskey ? (
                  <p className="rounded-lg border border-dashed bg-muted/20 px-4 py-6 text-center text-sm text-muted-foreground">
                    {t('login.noProviders')}
                  </p>
                ) : null}

                {hasPassword && registrationEnabled ? (
                  <p className="pt-1 text-center text-xs text-muted-foreground">
                    {t('login.noAccount')}{' '}
                    <button
                      type="button"
                      onClick={() => switchView('register')}
                      className="font-medium text-primary hover:underline cursor-pointer"
                    >
                      {t('login.createAccount')}
                    </button>
                  </p>
                ) : null}
              </div>
            </>
          )}
        </div>

        <p className="flex items-center justify-center gap-2 border-t border-border/60 pt-3.5 text-center text-xs text-muted-foreground min-w-0">
          <ShieldCheck className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
          <span className="text-pretty">{t('login.securityCaption')}</span>
        </p>
      </div>

      {/* Compact Telegram Modal Dialog */}
      {hasTelegram ? (
        <Dialog open={telegramModalOpen} onOpenChange={setTelegramModalOpen}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ProviderIcon provider="telegram" className="size-4 shrink-0" />
                {t('login.telegramModalTitle')}
              </DialogTitle>
            </DialogHeader>
            <TelegramAuthSection
              compact
              returnTo={returnTo}
              onAuthenticated={(target) => {
                setTelegramModalOpen(false)
                completeRedirect(target)
              }}
              onMfaRequired={enterMfaStep}
            />
          </DialogContent>
        </Dialog>
      ) : null}
    </AuthSplitShell>
  )
}
