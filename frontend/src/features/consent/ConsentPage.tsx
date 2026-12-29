import { useMutation, useQuery } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { normalizeApiError } from '@/api/client'
import { getConsent, submitConsent } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { MotionProvider } from '@/components/motion/MotionProvider'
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
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { useBranding } from '@/lib/branding-context'
import { formatRedirectHost, safeRedirectUrl } from '@/lib/security'

function ConsentContent() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const [searchParams] = useSearchParams()
  const challenge = searchParams.get('challenge')?.trim() ?? ''
  useSessionGuard(true)

  const challengeQuery = useQuery({
    queryKey: ['oidc-consent', challenge],
    enabled: Boolean(challenge),
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await getConsent(challenge, { signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const decisionMutation = useMutation({
    mutationFn: async (decision: 'approve' | 'deny') => {
      const res = await submitConsent(challenge, { decision })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      const safeUrl = safeRedirectUrl(data.redirect_to)
      if (safeUrl) {
        window.location.assign(safeUrl)
      }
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
      framed={false}
    >
      <Card className="rounded-xl border border-border/90 bg-card/95 backdrop-blur-sm shadow-sm dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05),0_24px_60px_-24px_rgba(0,0,0,0.85)]">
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
              <div className="rounded-xl border bg-muted/35 px-3.5 divide-y divide-border/50 text-sm">
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                  <span className="text-xs text-muted-foreground shrink-0">
                    {t('consent.signedInAs')}
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-medium min-w-0">
                    <span
                      aria-hidden="true"
                      className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/15 font-mono text-[10px] font-semibold text-primary"
                    >
                      {(
                        challengeQuery.data.user_display_name ??
                        challengeQuery.data.user_email ??
                        'U'
                      )
                        .slice(0, 2)
                        .toUpperCase()}
                    </span>
                    <span className="truncate min-w-0">
                      {challengeQuery.data.user_display_name ??
                        challengeQuery.data.user_email ??
                        t('common.user')}
                    </span>
                  </span>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                  <span className="text-xs text-muted-foreground shrink-0" translate="no">
                    Client ID
                  </span>
                  <Badge
                    variant="secondary"
                    className="font-mono text-xs max-w-full truncate w-fit"
                    translate="no"
                  >
                    {challengeQuery.data.client_id}
                  </Badge>
                </div>
                <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                  <span className="text-xs text-muted-foreground shrink-0">
                    {t('consent.redirectTarget')}
                  </span>
                  <span
                    className="font-mono text-xs min-w-0 flex items-center gap-1 text-foreground"
                    translate="no"
                  >
                    <ExternalLink className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <span className="truncate">
                      {formatRedirectHost(challengeQuery.data.redirect_uri)}
                    </span>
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
                            className="font-mono text-xs font-semibold block text-foreground break-all"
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
          <CardFooter className="flex flex-col-reverse sm:grid sm:grid-cols-2 gap-2.5 pt-2">
            <Button
              type="button"
              variant="outline"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('deny')}
              className="h-11 sm:h-9 w-full active:scale-[0.98] transition-[transform,background-color] duration-150"
            >
              <XCircle className="size-4" aria-hidden="true" />
              {t('consent.deny')}
            </Button>
            <Button
              type="button"
              disabled={decisionMutation.isPending}
              onClick={() => decisionMutation.mutate('approve')}
              className="h-11 sm:h-9 w-full active:scale-[0.98] transition-[transform,background-color] duration-150"
            >
              <CheckCircle2 className="size-4" aria-hidden="true" />
              {t('consent.approve')}
            </Button>
          </CardFooter>
        ) : null}
      </Card>

      <p className="mt-4 flex items-center justify-center sm:justify-start gap-1.5 text-xs text-muted-foreground/80">
        <ShieldCheck className="size-3.5 text-muted-foreground shrink-0" aria-hidden="true" />
        <span className="text-pretty">{t('login.securityCaption')}</span>
      </p>
    </AuthSplitShell>
  )
}

export function ConsentPage() {
  return (
    <MotionProvider>
      <ConsentContent />
    </MotionProvider>
  )
}
