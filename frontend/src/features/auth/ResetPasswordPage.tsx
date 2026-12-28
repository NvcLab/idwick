import { useEffect, useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, Loader2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { passwordResetFinish } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

export function ResetPasswordPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const [hasUrlToken] = useState(() => Boolean(searchParams.get('token')?.trim()))
  const [token, setToken] = useState(() => searchParams.get('token')?.trim() ?? '')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [done, setDone] = useState(false)

  useEffect(() => {
    // Strip the single-use reset token from the browser URL bar/history immediately.
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, document.title, window.location.pathname)
    }
  }, [])

  const finishMutation = useMutation({
    mutationFn: async () => {
      const res = await passwordResetFinish({
        token: token.trim(),
        new_password: newPassword,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormError(null)
      setDone(true)
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!token.trim()) {
      setFormError({
        status: 400,
        code: 'invalid_reset_token',
        title: t('login.errorTitle'),
        detail: t('login.email.missingToken'),
      })
      return
    }
    if (newPassword !== confirmPassword) {
      setFormError({
        status: 400,
        code: 'validation_error',
        title: t('login.errorTitle'),
        detail: t('login.password.passwordsMismatch'),
      })
      return
    }
    setFormError(null)
    finishMutation.mutate()
  }

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-5 min-w-0">
        {done ? (
          <div className="flex flex-col gap-4 py-4">
            <div className="flex items-center gap-2.5 text-success">
              <CheckCircle2 className="size-6 shrink-0" aria-hidden="true" />
              <h1 className="text-xl font-semibold text-foreground">
                {t('login.password.resetSuccessTitle')}
              </h1>
            </div>
            <p className="text-sm text-muted-foreground">{t('login.password.resetSuccessDesc')}</p>
            <Button
              type="button"
              className="self-start"
              onClick={() => void navigate('/login', { replace: true })}
            >
              {t('login.password.backToSignIn')}
            </Button>
          </div>
        ) : (
          <>
            <div className="flex flex-col gap-1.5">
              <h1 className="text-2xl font-semibold tracking-tight">
                {t('login.password.resetPageTitle')}
              </h1>
              <p className="text-sm text-muted-foreground">
                {t('login.password.resetPageSubtitle')}
              </p>
            </div>

            <ProblemAlert error={formError} />

            <form onSubmit={handleSubmit} className="flex flex-col gap-3">
              {!hasUrlToken ? (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="reset-token-input">{t('login.password.resetTokenLabel')}</Label>
                  <Input
                    id="reset-token-input"
                    type="text"
                    required
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                  />
                </div>
              ) : null}

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="reset-new-password">{t('login.password.newPasswordLabel')}</Label>
                <Input
                  id="reset-new-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  maxLength={128}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t('login.password.lengthHint')}</p>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="reset-confirm-password">
                  {t('login.password.confirmPasswordLabel')}
                </Label>
                <Input
                  id="reset-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  maxLength={128}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </div>

              <Button type="submit" disabled={finishMutation.isPending} className="w-full">
                {finishMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <KeyRound className="size-4" aria-hidden="true" />
                )}
                {t('login.password.resetSubmitButton')}
              </Button>
            </form>
          </>
        )}
      </div>
    </AuthSplitShell>
  )
}
