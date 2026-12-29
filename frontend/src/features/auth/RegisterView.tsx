import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, CheckCircle2, Eye, EyeOff, Loader2, Lock, Ticket } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { passwordRegister } from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { AntiAbuseWidget } from '@/features/auth/AntiAbuseWidget'
import type { InviteValidationState } from '@/features/auth/LoginPage'
import { useAntiAbuseToken } from '@/features/auth/useAntiAbuseToken'
import { clearSessionQueries, PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'
import { setLastLoginMethod } from '@/lib/last-login'

interface RegisterViewProps {
  email: string
  onEmailChange: (value: string) => void
  inviteCode: string
  onInviteCodeChange: (value: string) => void
  inviteValidation: InviteValidationState
  returnTo: string | null
  onAuthenticated: (redirectTo?: string | null) => void
  onBack: () => void
}

export function RegisterView({
  email,
  onEmailChange,
  inviteCode,
  onInviteCodeChange,
  inviteValidation,
  returnTo,
  onAuthenticated,
  onBack,
}: RegisterViewProps) {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const antiAbuse = useAntiAbuseToken()

  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showOptionalInvite, setShowOptionalInvite] = useState(false)
  const [verificationSent, setVerificationSent] = useState(false)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)

  const inviteRequired = Boolean(config.invite_required)
  const showInviteInput = inviteRequired || inviteCode.trim().length > 0 || showOptionalInvite

  const registerMutation = useMutation({
    mutationFn: async () => {
      const antiAbusePayload = await antiAbuse.resolvePayload()
      const res = await passwordRegister({
        email: email.trim(),
        password,
        display_name: displayName.trim() || undefined,
        return_to: returnTo ?? undefined,
        locale: i18n.language,
        anti_abuse: antiAbusePayload,
        invite_code: inviteCode.trim() || undefined,
      })
      if (res.status !== 201 && res.status !== 202) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormError(null)
      setLastLoginMethod('password')
      if (data.status === 'authenticated') {
        clearSessionQueries(queryClient)
        if (data.user) {
          queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
        }
        onAuthenticated(data.redirect_to)
      } else {
        setVerificationSent(true)
      }
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    registerMutation.mutate()
  }

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <div className="flex flex-col items-center gap-1.5 text-center">
        <div className="mb-1 flex size-11 items-center justify-center rounded-xl border border-primary/20 bg-primary/10 text-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]">
          <Lock className="size-5" aria-hidden="true" />
        </div>
        <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-balance">
          {t('login.createAccount')}
        </h1>
        <p className="text-sm text-muted-foreground text-pretty">{t('login.password.lengthHint')}</p>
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
        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="register-email" className="text-xs font-medium">
              {t('login.email.emailLabel')}
            </Label>
            <Input
              id="register-email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => onEmailChange(e.target.value)}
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
                className="h-11 sm:h-10 pe-11"
                minLength={12}
                maxLength={128}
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
          {showInviteInput ? (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="register-invite-code" className="text-xs font-medium flex items-center gap-1.5">
                <Ticket className="size-3.5 text-primary" aria-hidden="true" />
                {inviteRequired ? t('login.invite.requiredLabel') : t('login.invite.optionalLabel')}
              </Label>
              <Input
                id="register-invite-code"
                type="text"
                autoComplete="off"
                value={inviteCode}
                onChange={(e) => onInviteCodeChange(e.target.value)}
                placeholder={t('login.invite.placeholder')}
                dir="ltr"
                translate="no"
                className="h-11 sm:h-10 font-mono text-xs"
                required={inviteRequired}
              />
              {inviteValidation.status === 'valid' ? (
                <p className="text-[11px] text-emerald-600 dark:text-emerald-400">
                  {inviteValidation.emailBound
                    ? t('login.invite.validEmailBoundDesc')
                    : t('login.invite.validDesc')}
                </p>
              ) : inviteValidation.status === 'invalid' ? (
                <p className="text-[11px] text-destructive">{t('login.invite.invalidDesc')}</p>
              ) : null}
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setShowOptionalInvite(true)}
              className="self-start inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary transition-colors cursor-pointer"
            >
              <Ticket className="size-3" aria-hidden="true" />
              {t('login.invite.haveInviteToggle')}
            </button>
          )}
          <AntiAbuseWidget
            provider={antiAbuse.provider}
            siteKey={antiAbuse.siteKey}
            onTokenChange={antiAbuse.setCaptchaToken}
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
        onClick={onBack}
        className="inline-flex items-center gap-1.5 self-start text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
      >
        <ArrowLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
        {t('login.password.backToSignIn')}
      </button>
    </div>
  )
}
