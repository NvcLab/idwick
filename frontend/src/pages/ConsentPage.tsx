import { CheckCircle2, ExternalLink, ShieldAlert, XCircle } from 'lucide-react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { AuthCardShell } from '@/components/AuthCardShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { useBranding } from '@/lib/branding-context'
import { formatRedirectHost } from '@/lib/security'

export function ConsentPage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const [searchParams] = useSearchParams()
  const challenge = searchParams.get('challenge')?.trim() ?? ''

  const challengeQuery = useQuery({
    queryKey: ['oidc-consent', challenge],
    enabled: Boolean(challenge),
    retry: false,
    queryFn: async () => {
      const res = await api.GET('/api/v1/oidc/consent/{challenge}', {
        params: { path: { challenge } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const decisionMutation = useMutation({
    mutationFn: async (decision: 'approve' | 'deny') => {
      const res = await api.POST('/api/v1/oidc/consent/{challenge}', {
        params: { path: { challenge } },
        body: { decision },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      window.location.assign(data.redirect_to)
    },
  })

  const describeScope = (scope: string) => {
    const key = `consent.scopes.${scope}`
    return i18n.exists(key) ? t(key) : t('consent.unknownScope', { scope })
  }

  const activeError = decisionMutation.error
    ? normalizeApiError(decisionMutation.error)
    : challengeQuery.error
      ? normalizeApiError(challengeQuery.error)
      : null

  return (
    <AuthCardShell>
      <Card className="shadow-sm">
        <CardHeader className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="size-5 text-primary" aria-hidden="true" />
            <CardTitle className="text-xl text-balance">{t('consent.title')}</CardTitle>
          </div>
          {challengeQuery.data ? (
            <CardDescription>
              {t('consent.subtitle', {
                client: challengeQuery.data.client_name,
                brand: config.brand_name,
              })}
            </CardDescription>
          ) : null}
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {!challenge ? (
            <ProblemAlert
              error={{
                status: 400,
                code: 'consent_challenge_invalid',
                title: t('consent.title'),
                detail: t('consent.missingChallenge'),
              }}
            />
          ) : null}

          <ProblemAlert error={activeError} />

          {challengeQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-4 text-center">
              {t('common.loading')}
            </p>
          ) : challengeQuery.data ? (
            <>
              <div className="rounded-lg border bg-muted/40 p-3 flex flex-col gap-2 text-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('consent.signedInAs')}</span>
                  <span className="font-medium truncate min-w-0">
                    {challengeQuery.data.user_display_name ??
                      challengeQuery.data.user_email ??
                      'User'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground" translate="no">
                    Client ID
                  </span>
                  <Badge variant="secondary" className="font-mono text-xs" translate="no">
                    {challengeQuery.data.client_id}
                  </Badge>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('consent.redirectTarget')}</span>
                  <span
                    className="font-mono text-xs truncate max-w-[220px] flex items-center gap-1"
                    translate="no"
                  >
                    <ExternalLink className="size-3 shrink-0" aria-hidden="true" />
                    {formatRedirectHost(challengeQuery.data.redirect_uri)}
                  </span>
                </div>
              </div>

              <Separator />

              <div className="flex flex-col gap-2">
                <p className="text-sm font-medium">{t('consent.requestedScopes')}</p>
                <ul className="flex flex-col gap-2">
                  {challengeQuery.data.scopes.map((scope) => (
                    <li
                      key={scope}
                      className="flex items-start gap-2.5 rounded-md border p-2.5 text-sm"
                    >
                      <CheckCircle2
                        className="size-4 text-primary shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <span
                          className="font-mono text-xs font-semibold block"
                          translate="no"
                        >
                          {scope}
                        </span>
                        <span className="text-muted-foreground text-xs">
                          {describeScope(scope)}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            </>
          ) : null}
        </CardContent>

        {challengeQuery.data ? (
          <CardFooter className="flex items-center justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('deny')}
            >
              <XCircle data-icon="inline-start" aria-hidden="true" />
              {t('consent.deny')}
            </Button>
            <Button
              type="button"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('approve')}
            >
              <CheckCircle2 data-icon="inline-start" aria-hidden="true" />
              {t('consent.approve')}
            </Button>
          </CardFooter>
        ) : null}
      </Card>
    </AuthCardShell>
  )
}
