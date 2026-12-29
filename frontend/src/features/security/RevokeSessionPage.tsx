import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2, Loader2, ShieldAlert, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { revokeSessionByToken } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'

export function RevokeSessionPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  // Capture token once into memory; never trigger revocation on GET / page load (prefetch-safe).
  const [token] = useState(() => searchParams.get('token')?.trim() ?? '')
  const [revokeAllOtherSessions, setRevokeAllOtherSessions] = useState(false)
  const [revokedCount, setRevokedCount] = useState<number | null>(null)
  const [error, setError] = useState<NormalizedApiError | null>(null)

  useEffect(() => {
    if (typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, document.title, window.location.pathname)
    }
  }, [])

  const revokeMutation = useMutation({
    mutationFn: async () => {
      const res = await revokeSessionByToken({
        token,
        revoke_all_other_sessions: revokeAllOtherSessions,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      setRevokedCount(data.revoked_sessions_count)
    },
    onError: (err) => {
      setError(normalizeApiError(err))
    },
  })

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-5 min-w-0">
        {!token ? (
          <div className="flex flex-col gap-4 py-4">
            <div className="flex items-center gap-2.5 text-destructive">
              <XCircle className="size-6 shrink-0" aria-hidden="true" />
              <h1 className="text-xl font-semibold text-foreground">
                {t('securityAlerts.revoke.invalidTitle')}
              </h1>
            </div>
            <p className="text-sm text-muted-foreground">
              {t('securityAlerts.revoke.missingTokenDesc')}
            </p>
            <Button type="button" className="self-start" onClick={() => void navigate('/login')}>
              {t('login.email.backToLogin')}
            </Button>
          </div>
        ) : revokedCount !== null ? (
          <div className="flex flex-col gap-4 py-4">
            <div className="flex items-center gap-2.5 text-success">
              <CheckCircle2 className="size-6 shrink-0" aria-hidden="true" />
              <h1 className="text-xl font-semibold text-foreground">
                {t('securityAlerts.revoke.successTitle')}
              </h1>
            </div>
            <p className="text-sm text-muted-foreground tabular-nums">
              {t('securityAlerts.revoke.successDesc', { count: revokedCount })}
            </p>
            <p className="text-xs text-muted-foreground">
              {t('securityAlerts.revoke.nextStepsHint')}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button type="button" onClick={() => void navigate('/profile/security')}>
                {t('securityAlerts.revoke.goToSecurity')}
              </Button>
              <Button type="button" variant="outline" onClick={() => void navigate('/login')}>
                {t('login.email.backToLogin')}
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-5 py-2">
            <div className="flex items-start gap-3">
              <ShieldAlert
                className="size-6 text-destructive shrink-0 mt-0.5"
                aria-hidden="true"
              />
              <div className="flex flex-col gap-1">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  {t('securityAlerts.revoke.title')}
                </h1>
                <p className="text-sm text-muted-foreground">
                  {t('securityAlerts.revoke.description')}
                </p>
              </div>
            </div>

            <ProblemAlert error={error} />

            <div className="flex items-start gap-3 rounded-lg border bg-muted/30 p-3.5">
              <Checkbox
                id="revoke-all-other-sessions"
                checked={revokeAllOtherSessions}
                onCheckedChange={(checked) => setRevokeAllOtherSessions(checked === true)}
                disabled={revokeMutation.isPending}
              />
              <div className="flex flex-col gap-0.5">
                <Label
                  htmlFor="revoke-all-other-sessions"
                  className="text-sm font-medium cursor-pointer"
                >
                  {t('securityAlerts.revoke.revokeAllLabel')}
                </Label>
                <p className="text-xs text-muted-foreground">
                  {t('securityAlerts.revoke.revokeAllHint')}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="destructive"
                disabled={revokeMutation.isPending}
                onClick={() => revokeMutation.mutate()}
              >
                {revokeMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                {t('securityAlerts.revoke.confirmButton')}
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={revokeMutation.isPending}
                onClick={() => void navigate('/login')}
              >
                {t('common.cancel')}
              </Button>
            </div>
          </div>
        )}
      </div>
    </AuthSplitShell>
  )
}
