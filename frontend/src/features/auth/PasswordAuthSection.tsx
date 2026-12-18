import { useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, Loader2, Lock, Mail, UserPlus } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { AntiAbuseWidget } from '@/features/auth/AntiAbuseWidget'
import { solvePowChallenge } from '@/lib/pow'

interface PasswordAuthSectionProps {
  registrationEnabled: boolean
  antiAbuseProvider: string
  antiAbuseSiteKey?: string | null
  returnTo: string | null
  onAuthenticated: (redirectTo?: string | null) => void
}

type PasswordTab = 'login' | 'register' | 'reset'

export function PasswordAuthSection({
  registrationEnabled,
  antiAbuseProvider,
  antiAbuseSiteKey,
  returnTo,
  onAuthenticated,
}: PasswordAuthSectionProps) {
  const { t, i18n } = useTranslation()
  const [activeTab, setActiveTab] = useState<PasswordTab>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [captchaToken, setCaptchaToken] = useState<string | null>(null)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [verificationSent, setVerificationSent] = useState(false)
  const [resetSent, setResetSent] = useState(false)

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
      onAuthenticated(data.redirect_to)
    },
    onError: (err) => setFormError(normalizeApiError(err)),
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
      if (data.status === 'authenticated') {
        onAuthenticated(data.redirect_to)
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

  const handleLogin = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    loginMutation.mutate()
  }

  const handleRegister = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    registerMutation.mutate()
  }

  const handleReset = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    resetMutation.mutate()
  }

  return (
    <div className="flex flex-col gap-3 min-w-0">
      <ProblemAlert error={formError} />

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          setActiveTab(v as PasswordTab)
          setFormError(null)
          setVerificationSent(false)
          setResetSent(false)
        }}
      >
        <TabsList className="grid w-full grid-cols-2">
          <TabsTrigger value="login">{t('login.password.signInTab')}</TabsTrigger>
          {registrationEnabled ? (
            <TabsTrigger value="register">{t('login.password.registerTab')}</TabsTrigger>
          ) : (
            <TabsTrigger value="reset">{t('login.password.resetTab')}</TabsTrigger>
          )}
        </TabsList>

        <TabsContent value="login" className="mt-3">
          <form onSubmit={handleLogin} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pw-login-email">{t('login.email.emailLabel')}</Label>
              <Input
                id="pw-login-email"
                type="email"
                autoComplete="email"
                required
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="pw-login-password">{t('login.password.passwordLabel')}</Label>
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab('reset')
                    setFormError(null)
                  }}
                  className="text-xs text-primary hover:underline"
                >
                  {t('login.password.forgotPassword')}
                </button>
              </div>
              <Input
                id="pw-login-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <Button type="submit" disabled={loginMutation.isPending} className="w-full">
              {loginMutation.isPending ? (
                <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              ) : (
                <Lock className="size-4" aria-hidden="true" />
              )}
              {t('login.password.signInButton')}
            </Button>
          </form>
        </TabsContent>

        {registrationEnabled ? (
          <TabsContent value="register" className="mt-3">
            {verificationSent ? (
              <div className="rounded-xl border bg-muted/30 p-4 flex items-start gap-2.5">
                <CheckCircle2 className="size-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
                <div className="flex flex-col gap-1 text-sm">
                  <p className="font-medium">{t('login.password.verificationRequiredTitle')}</p>
                  <p className="text-xs text-muted-foreground">
                    {t('login.password.verificationRequiredDesc')}
                  </p>
                </div>
              </div>
            ) : (
              <form onSubmit={handleRegister} className="flex flex-col gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="pw-reg-name">{t('login.password.displayNameLabel')}</Label>
                  <Input
                    id="pw-reg-name"
                    type="text"
                    autoComplete="name"
                    placeholder={t('login.password.displayNamePlaceholder')}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="pw-reg-email">{t('login.email.emailLabel')}</Label>
                  <Input
                    id="pw-reg-email"
                    type="email"
                    autoComplete="email"
                    required
                    placeholder="you@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="pw-reg-password">{t('login.password.passwordLabel')}</Label>
                  <Input
                    id="pw-reg-password"
                    type="password"
                    autoComplete="new-password"
                    required
                    minLength={12}
                    maxLength={128}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">{t('login.password.lengthHint')}</p>
                </div>
                <AntiAbuseWidget
                  provider={antiAbuseProvider}
                  siteKey={antiAbuseSiteKey}
                  onTokenChange={setCaptchaToken}
                />
                <Button type="submit" disabled={registerMutation.isPending} className="w-full">
                  {registerMutation.isPending ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <UserPlus className="size-4" aria-hidden="true" />
                  )}
                  {t('login.password.registerButton')}
                </Button>
              </form>
            )}
          </TabsContent>
        ) : null}

        <TabsContent value="reset" className="mt-3">
          {resetSent ? (
            <div className="rounded-xl border bg-muted/30 p-4 flex flex-col gap-3">
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="size-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
                <div className="flex flex-col gap-1 text-sm">
                  <p className="font-medium">{t('login.password.resetSentTitle')}</p>
                  <p className="text-xs text-muted-foreground">
                    {t('login.password.resetSentDesc')}
                  </p>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="self-start"
                onClick={() => {
                  setResetSent(false)
                  setActiveTab('login')
                }}
              >
                {t('login.password.backToSignIn')}
              </Button>
            </div>
          ) : (
            <form onSubmit={handleReset} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="pw-reset-email">{t('login.email.emailLabel')}</Label>
                <Input
                  id="pw-reset-email"
                  type="email"
                  autoComplete="email"
                  required
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <AntiAbuseWidget
                provider={antiAbuseProvider}
                siteKey={antiAbuseSiteKey}
                onTokenChange={setCaptchaToken}
              />
              <Button type="submit" disabled={resetMutation.isPending} className="w-full">
                {resetMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Mail className="size-4" aria-hidden="true" />
                )}
                {t('login.password.sendResetButton')}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setActiveTab('login')}
              >
                <KeyRound className="size-3.5" aria-hidden="true" />
                {t('login.password.backToSignIn')}
              </Button>
            </form>
          )}
        </TabsContent>
      </Tabs>
    </div>
  )
}
