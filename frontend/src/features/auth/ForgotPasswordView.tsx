import { useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { ArrowLeft, CheckCircle2, Loader2, Lock } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { passwordResetStart } from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { AntiAbuseWidget } from '@/features/auth/AntiAbuseWidget'
import { useAntiAbuseToken } from '@/features/auth/useAntiAbuseToken'

interface ForgotPasswordViewProps {
  email: string
  onEmailChange: (value: string) => void
  returnTo: string | null
  onBack: () => void
}

export function ForgotPasswordView({
  email,
  onEmailChange,
  returnTo,
  onBack,
}: ForgotPasswordViewProps) {
  const { t, i18n } = useTranslation()
  const antiAbuse = useAntiAbuseToken()

  const [resetSent, setResetSent] = useState(false)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)

  const resetMutation = useMutation({
    mutationFn: async () => {
      const antiAbusePayload = await antiAbuse.resolvePayload()
      const res = await passwordResetStart({
        email: email.trim(),
        locale: i18n.language,
        return_to: returnTo ?? undefined,
        anti_abuse: antiAbusePayload,
      })
      if (res.status !== 202) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormError(null)
      setResetSent(true)
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    setFormError(null)
    resetMutation.mutate()
  }

  return (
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
          <p className="text-xs text-muted-foreground">{t('login.password.resetSentDesc')}</p>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="forgot-email" className="text-xs font-medium">
              {t('login.email.emailLabel')}
            </Label>
            <Input
              id="forgot-email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => onEmailChange(e.target.value)}
              placeholder="name@example.com"
              className="h-11 sm:h-10"
              required
            />
          </div>
          <AntiAbuseWidget
            provider={antiAbuse.provider}
            siteKey={antiAbuse.siteKey}
            onTokenChange={antiAbuse.setCaptchaToken}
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
        onClick={onBack}
        className="inline-flex items-center gap-1.5 self-start text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
      >
        <ArrowLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
        {t('login.password.backToSignIn')}
      </button>
    </div>
  )
}
