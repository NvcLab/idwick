import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  Info,
  Loader2,
  ShieldCheck,
  Ticket,
  XCircle,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import { passwordLogin } from '@/api/generated'
import { finishPasskeyLogin, isPasskeysEnabled, startPasskeyLogin } from '@/api/passkeys'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { AlreadySignedInCard } from '@/features/auth/AlreadySignedInCard'
import type { InviteValidationState } from '@/features/auth/LoginPage'
import { clearSessionQueries, PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { authProvidersQueryOptions } from '@/lib/bootstrap-queries'
import { useBranding } from '@/lib/branding-context'
import { isWebAuthnSupported as hasPublicKeyCredential } from '@/lib/inAppBrowser'
import { getLastLoginMethod, setLastLoginMethod } from '@/lib/last-login'
import { cn } from '@/lib/utils'
import {
  cancelPendingWebAuthn,
  isConditionalMediationAvailable,
  isWebAuthnCancellationError,
  isWebAuthnSupported,
  performPasskeyAuthentication,
} from '@/lib/webauthn'

interface SignInViewProps {
  email: string
  onEmailChange: (value: string) => void
  inviteCode: string
  onInviteCodeChange: (value: string) => void
  inviteValidation: InviteValidationState
  returnTo: string | null
  hasTelegram: boolean
  isInAppBrowser: boolean
  activeProfile: ProfileResponse | null | undefined
  formError: NormalizedApiError | null
  queryError: NormalizedApiError | null
  onFormError: (err: NormalizedApiError | null) => void
  onAuthenticated: (redirectTo?: string | null) => void
  onMfaRequired: (challenge: string, methods: string[], redirectTo?: string | null) => void
  onOpenTelegram: () => void
  onOpenRegister: () => void
  onOpenForgot: () => void
}

export function SignInView({
  email,
  onEmailChange,
  inviteCode,
  onInviteCodeChange,
  inviteValidation,
  returnTo,
  hasTelegram,
  isInAppBrowser,
  activeProfile,
  formError,
  queryError,
  onFormError,
  onAuthenticated,
  onMfaRequired,
  onOpenTelegram,
  onOpenRegister,
  onOpenForgot,
}: SignInViewProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()

  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showOptionalInvite, setShowOptionalInvite] = useState(false)
  const [lastMethod] = useState<string | null>(() => getLastLoginMethod())
  const conditionalStartedRef = useRef(false)

  const providersQuery = useQuery(authProvidersQueryOptions)

  const passkeysConfigured = isPasskeysEnabled(config)
  const webAuthnAvailable = hasPublicKeyCredential() && isWebAuthnSupported()
  const hasPasskeys = passkeysConfigured && webAuthnAvailable
  const showUnavailablePasskey = passkeysConfigured && !webAuthnAvailable && isInAppBrowser
  const hasPassword = Boolean(config.password_enabled)
  const isRegistrationClosed = config.registration_mode === 'closed'
  const isInviteRequired = Boolean(config.invite_required)
  const registrationEnabled = Boolean(config.password_registration_enabled) && !isRegistrationClosed
  const showInviteField =
    !isRegistrationClosed && (isInviteRequired || inviteCode.trim().length > 0 || showOptionalInvite)

  // Passive Passkey Conditional UI bound to the Email input (`autocomplete="username webauthn"`).
  useEffect(() => {
    if (!hasPasskeys || conditionalStartedRef.current) return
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
          onMfaRequired(result.mfa_challenge, result.mfa_methods ?? [], result.redirect_to)
          return
        }
        clearSessionQueries(queryClient)
        if (result.user) {
          queryClient.setQueryData(PROFILE_QUERY_KEY, result.user)
        }
        onAuthenticated(result.redirect_to)
      } catch {
        // Conditional autofill cancellation or browser abort is silent.
      }
    })()

    return () => {
      cancelled = true
      conditionalStartedRef.current = false
      cancelPendingWebAuthn()
    }
  }, [hasPasskeys, returnTo, onMfaRequired, queryClient, onAuthenticated])

  const loginMutation = useMutation({
    mutationFn: async () => {
      const res = await passwordLogin({
        email: email.trim(),
        password,
        return_to: returnTo ?? undefined,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      onFormError(null)
      setLastLoginMethod('password')
      if (data.mfa_required && data.mfa_challenge) {
        onMfaRequired(data.mfa_challenge, data.mfa_methods ?? [], data.redirect_to)
        return
      }
      clearSessionQueries(queryClient)
      if (data.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      }
      onAuthenticated(data.redirect_to)
    },
    onError: (err) => onFormError(normalizeApiError(err)),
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
      onFormError(null)
      setLastLoginMethod('passkey')
      if (result.mfa_required && result.mfa_challenge) {
        onMfaRequired(result.mfa_challenge, result.mfa_methods ?? [], result.redirect_to)
        return
      }
      clearSessionQueries(queryClient)
      if (result.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, result.user)
      }
      onAuthenticated(result.redirect_to)
    },
    onError: (err) => {
      if (isWebAuthnCancellationError(err)) {
        return
      }
      onFormError(normalizeApiError(err))
    },
  })

  const externalProviders = providersQuery.data ?? []
  const socialCount = externalProviders.length + (hasTelegram ? 1 : 0)
  const showOrDivider = hasPassword && (hasPasskeys || showUnavailablePasskey || socialCount > 0)

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    onFormError(null)
    loginMutation.mutate()
  }

  return (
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

        {activeProfile ? <AlreadySignedInCard profile={activeProfile} returnTo={returnTo} /> : null}

        {isRegistrationClosed ? (
          <Alert className="border-border bg-muted/40">
            <Info className="size-4 text-muted-foreground" aria-hidden="true" />
            <AlertTitle>{t('login.registrationClosedTitle')}</AlertTitle>
            <AlertDescription>{t('login.registrationClosedDesc')}</AlertDescription>
          </Alert>
        ) : null}

        {!isRegistrationClosed && inviteValidation.status === 'valid' ? (
          <Alert className="border-emerald-500/40 bg-emerald-500/10 text-foreground">
            <CheckCircle2
              className="size-4 text-emerald-600 dark:text-emerald-400"
              aria-hidden="true"
            />
            <AlertTitle>{t('login.invite.validTitle')}</AlertTitle>
            <AlertDescription>
              {inviteValidation.emailBound
                ? t('login.invite.validEmailBoundDesc')
                : t('login.invite.validDesc')}
            </AlertDescription>
          </Alert>
        ) : !isRegistrationClosed && inviteValidation.status === 'invalid' ? (
          <Alert variant="destructive">
            <XCircle className="size-4" aria-hidden="true" />
            <AlertTitle>{t('login.invite.invalidTitle')}</AlertTitle>
            <AlertDescription>{t('login.invite.invalidDesc')}</AlertDescription>
          </Alert>
        ) : null}

        {hasPassword ? (
          <form onSubmit={handleSubmit} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="login-email" className="text-xs font-medium">
                {t('login.email.emailLabel')}
              </Label>
              <Input
                id="login-email"
                type="email"
                autoComplete="username webauthn"
                value={email}
                onChange={(e) => onEmailChange(e.target.value)}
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
                  onClick={onOpenForgot}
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
                  className="h-11 sm:h-10 pe-11"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? t('login.hidePassword') : t('login.showPassword')}
                  className="absolute end-1.5 top-1/2 -translate-y-1/2 inline-flex size-9 items-center justify-center rounded-md text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                >
                  {showPassword ? (
                    <EyeOff className="size-4" aria-hidden="true" />
                  ) : (
                    <Eye className="size-4" aria-hidden="true" />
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
                <span className="ms-2 rounded-full bg-primary-foreground/15 px-2 py-0.5 text-[10px] font-medium">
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
              onFormError(null)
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
              <span className="ms-2 rounded-full border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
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
            {externalProviders.map((provider) => {
              const params = new URLSearchParams()
              if (returnTo) params.set('return_to', returnTo)
              if (inviteCode.trim()) params.set('invite_code', inviteCode.trim())
              const qs = params.toString()
              const href = qs ? `${provider.login_url}?${qs}` : provider.login_url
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
                    <span className="absolute -top-2 end-1.5 rounded-full border border-primary/35 bg-card px-1.5 py-px text-[9px] font-medium text-primary shadow-2xs">
                      {t('login.lastUsed')}
                    </span>
                  ) : null}
                </a>
              )
            })}

            {hasTelegram ? (
              <button
                type="button"
                onClick={onOpenTelegram}
                className={cn(
                  'relative flex h-11 sm:h-10 items-center justify-center gap-2 rounded-lg border border-border/90 bg-secondary/35 px-2.5 text-xs font-medium text-foreground transition-[background-color,border-color,transform] duration-150 hover:bg-secondary hover:border-foreground/20 active:scale-[0.985] cursor-pointer',
                  lastMethod === 'telegram' && 'border-primary/45 ring-1 ring-primary/20',
                )}
              >
                <ProviderIcon provider="telegram" className="size-4 shrink-0" />
                <span className="truncate">Telegram</span>
                {lastMethod === 'telegram' ? (
                  <span className="absolute -top-2 end-1.5 rounded-full border border-primary/35 bg-card px-1.5 py-px text-[9px] font-medium text-primary shadow-2xs">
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

        {showInviteField ? (
          <div className="flex flex-col gap-1.5 rounded-lg border border-border/70 bg-muted/25 p-3">
            <Label htmlFor="signin-invite-code" className="text-xs font-medium flex items-center gap-1.5">
              <Ticket className="size-3.5 text-primary" aria-hidden="true" />
              {isInviteRequired ? t('login.invite.requiredLabel') : t('login.invite.optionalLabel')}
            </Label>
            <Input
              id="signin-invite-code"
              type="text"
              autoComplete="off"
              value={inviteCode}
              onChange={(e) => onInviteCodeChange(e.target.value)}
              placeholder={t('login.invite.placeholder')}
              dir="ltr"
              translate="no"
              className="h-9 font-mono text-xs"
            />
            <p className="text-[11px] text-muted-foreground">
              {isInviteRequired ? t('login.invite.requiredHint') : t('login.invite.optionalHint')}
            </p>
          </div>
        ) : !isRegistrationClosed && socialCount > 0 ? (
          <div className="text-center">
            <button
              type="button"
              onClick={() => setShowOptionalInvite(true)}
              className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary transition-colors cursor-pointer"
            >
              <Ticket className="size-3" aria-hidden="true" />
              {t('login.invite.haveInviteToggle')}
            </button>
          </div>
        ) : null}

        {hasPassword && registrationEnabled ? (
          <p className="pt-1 text-center text-xs text-muted-foreground">
            {t('login.noAccount')}{' '}
            <button
              type="button"
              onClick={onOpenRegister}
              className="font-medium text-primary hover:underline cursor-pointer"
            >
              {t('login.createAccount')}
            </button>
          </p>
        ) : null}
      </div>
    </>
  )
}
