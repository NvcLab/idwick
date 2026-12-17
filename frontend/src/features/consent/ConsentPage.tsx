import { useMutation, useQuery } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, ShieldAlert, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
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
import { Skeleton } from '@/components/ui/skeleton'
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
    <AuthSplitShell
      showcaseTitle={t('consent.showcaseTitle')}
      showcaseSubtitle={t('consent.showcaseSubtitle', { brand: config.brand_name })}
    >
      <Card className="rounded-2xl border bg-card shadow-sm">
        <CardHeader className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2.5">
            <div className="flex size-8 items-center justify-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/20">
              <ShieldAlert className="size-4" aria-hidden="true" />
            </div>
            <CardTitle className="text-xl tracking-tight text-balance">
              {t('consent.title')}
            </CardTitle>
          </div>
          {challengeQuery.data ? (
            <CardDescription className="text-pretty">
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
            <div className="flex flex-col gap-3 py-2">
              <Skeleton className="h-24 w-full rounded-xl" />
              <Skeleton className="h-12 w-full rounded-lg" />
              <Skeleton className="h-12 w-full rounded-lg" />
            </div>
          ) : challengeQuery.data ? (
            <>
              <div className="rounded-xl border bg-muted/35 p-3.5 flex flex-col gap-2.5 text-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-muted-foreground">{t('consent.signedInAs')}</span>
                  <span className="font-medium truncate min-w-0">
                    {challengeQuery.data.user_display_name ??
                      challengeQuery.data.user_email ??
                      t('common.user')}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-muted-foreground" translate="no">
                    Client ID
                  </span>
                  <Badge variant="secondary" className="font-mono text-xs" translate="no">
                    {challengeQuery.data.client_id}
                  </Badge>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-muted-foreground">
                    {t('consent.redirectTarget')}
                  </span>
                  <span
                    className="font-mono text-xs truncate max-w-[220px] flex items-center gap-1 text-foreground"
                    translate="no"
                  >
                    <ExternalLink className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                    {formatRedirectHost(challengeQuery.data.redirect_uri)}
                  </span>
                </div>
              </div>

              <Separator />

              <div className="flex flex-col gap-2.5">
                <p className="text-xs font-medium text-muted-foreground">
                  {t('consent.requestedScopes')}
                </p>
                <StaggerGroup stagger={0.04} className="flex flex-col gap-2">
                  {challengeQuery.data.scopes.map((scope) => (
                    <StaggerItem key={scope}>
                      <div className="flex items-start gap-2.5 rounded-lg border bg-background/50 p-3 text-sm">
                        <CheckCircle2
                          className="size-4 text-primary shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <span
                            className="font-mono text-xs font-semibold block text-foreground"
                            translate="no"
                          >
                            {scope}
                          </span>
                          <span className="text-muted-foreground text-xs text-pretty">
                            {describeScope(scope)}
                          </span>
                        </div>
                      </div>
                    </StaggerItem>
                  ))}
                </StaggerGroup>
              </div>
            </>
          ) : null}
        </CardContent>

        {challengeQuery.data ? (
          <CardFooter className="flex items-center justify-end gap-2.5 pt-2">
            <Button
              type="button"
              variant="outline"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('deny')}
              className="active:scale-[0.98] transition-[transform,background-color] duration-150"
            >
              <XCircle className="size-4" aria-hidden="true" />
              {t('consent.deny')}
            </Button>
            <Button
              type="button"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('approve')}
              className="active:scale-[0.98] transition-[transform,background-color] duration-150"
            >
              <CheckCircle2 className="size-4" aria-hidden="true" />
              {t('consent.approve')}
            </Button>
          </CardFooter>
        ) : null}
      </Card>
    </AuthSplitShell>
  )
}
