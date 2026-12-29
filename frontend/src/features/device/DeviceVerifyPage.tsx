import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  ArrowLeft,
  CheckCircle2,
  MonitorSmartphone,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { getDeviceVerification, submitDeviceDecision } from '@/api/generated'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { MotionProvider } from '@/components/motion/MotionProvider'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { useBranding } from '@/lib/branding-context'
import { cn } from '@/lib/utils'

function DeviceVerifyContent({ profile }: { profile: ProfileResponse }) {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const [searchParams, setSearchParams] = useSearchParams()
  useSessionGuard(true)

  const initialCode = searchParams.get('user_code')?.trim() ?? ''
  const [codeInput, setCodeInput] = useState(initialCode)
  const [submittedCode, setSubmittedCode] = useState(initialCode)
  const [resolution, setResolution] = useState<'approved' | 'denied' | null>(null)

  const deviceQuery = useQuery({
    queryKey: ['oidc-device', submittedCode],
    enabled: Boolean(submittedCode) && resolution === null,
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await getDeviceVerification({ user_code: submittedCode }, { signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const decisionMutation = useMutation({
    mutationFn: async (decision: 'approve' | 'deny') => {
      const activeCode = deviceQuery.data?.user_code ?? submittedCode
      const res = await submitDeviceDecision({ user_code: activeCode, decision })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setResolution(data.status === 'approved' ? 'approved' : 'denied')
    },
  })

  const handleLookupSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const trimmed = codeInput.trim()
    if (!trimmed) return
    decisionMutation.reset()
    setResolution(null)
    if (trimmed === submittedCode) {
      void deviceQuery.refetch()
    } else {
      setSubmittedCode(trimmed)
    }
    const next = new URLSearchParams(searchParams)
    next.set('user_code', trimmed)
    setSearchParams(next, { replace: true })
  }

  const handleReset = () => {
    decisionMutation.reset()
    setResolution(null)
    setSubmittedCode('')
    setCodeInput('')
    if (searchParams.has('user_code')) {
      const next = new URLSearchParams(searchParams)
      next.delete('user_code')
      setSearchParams(next, { replace: true })
    }
  }

  const describeScope = (scope: string) => {
    const key = `consent.scopes.${scope}`
    return i18n.exists(key) ? t(key) : t('consent.unknownScope', { scope })
  }

  const activeError = decisionMutation.error
    ? normalizeApiError(decisionMutation.error)
    : deviceQuery.error
      ? normalizeApiError(deviceQuery.error)
      : null

  const signedInLabel =
    deviceQuery.data?.user_display_name ??
    deviceQuery.data?.user_email ??
    profile.display_name ??
    profile.email ??
    t('common.user')

  return (
    <AuthSplitShell
      showcaseTitle={t('device.showcaseTitle')}
      showcaseSubtitle={t('device.showcaseSubtitle', { brand: config.brand_name })}
      framed={false}
    >
      <Card className="rounded-xl border border-border bg-card shadow-xs">
        <CardHeader className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2.5">
            <div className="flex size-8 items-center justify-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/20">
              <MonitorSmartphone className="size-4" aria-hidden="true" />
            </div>
            <CardTitle className="text-xl tracking-tight text-balance">
              {resolution === 'approved'
                ? t('device.approvedTitle')
                : resolution === 'denied'
                  ? t('device.deniedTitle')
                  : t('device.title')}
            </CardTitle>
          </div>
          {resolution === null ? (
            <CardDescription className="text-pretty">
              {deviceQuery.data
                ? t('device.subtitle', {
                    client: deviceQuery.data.client_name,
                    brand: config.brand_name,
                  })
                : t('device.enterCodePrompt')}
            </CardDescription>
          ) : null}
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {resolution !== null ? (
            <div className="flex flex-col items-center gap-3 rounded-xl border bg-muted/30 px-4 py-6 text-center">
              <div
                className={cn(
                  'flex size-11 items-center justify-center rounded-full ring-1',
                  resolution === 'approved'
                    ? 'bg-primary/12 text-primary ring-primary/25'
                    : 'bg-destructive/10 text-destructive ring-destructive/25',
                )}
              >
                {resolution === 'approved' ? (
                  <CheckCircle2 className="size-6" aria-hidden="true" />
                ) : (
                  <XCircle className="size-6" aria-hidden="true" />
                )}
              </div>
              <p className="text-sm text-muted-foreground text-pretty max-w-sm">
                {resolution === 'approved' ? t('device.approvedDesc') : t('device.deniedDesc')}
              </p>
            </div>
          ) : (
            <>
              <ProblemAlert error={activeError} />

              {deviceQuery.isLoading ? (
                <div className="flex flex-col gap-3 py-2">
                  <Skeleton className="h-24 w-full rounded-xl" />
                  <Skeleton className="h-12 w-full rounded-lg" />
                  <Skeleton className="h-12 w-full rounded-lg" />
                </div>
              ) : deviceQuery.data ? (
                <>
                  <div className="rounded-xl border bg-muted/35 px-3.5 divide-y divide-border/50 text-sm">
                    <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                      <span className="text-xs text-muted-foreground shrink-0">
                        {t('device.signedInAs')}
                      </span>
                      <span className="inline-flex items-center gap-1.5 font-medium min-w-0">
                        <span
                          aria-hidden="true"
                          className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/15 font-mono text-[10px] font-semibold text-primary"
                        >
                          {signedInLabel.slice(0, 2).toUpperCase()}
                        </span>
                        <span className="truncate min-w-0">{signedInLabel}</span>
                      </span>
                    </div>

                    <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                      <span className="text-xs text-muted-foreground shrink-0">
                        {t('device.userCode')}
                      </span>
                      <Badge
                        variant="outline"
                        dir="ltr"
                        className="font-mono text-xs tracking-wider w-fit"
                        translate="no"
                      >
                        {deviceQuery.data.user_code}
                      </Badge>
                    </div>

                    <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                      <span className="text-xs text-muted-foreground shrink-0" translate="no">
                        Client ID
                      </span>
                      <Badge
                        variant="secondary"
                        dir="ltr"
                        className="font-mono text-xs max-w-full truncate w-fit"
                        translate="no"
                      >
                        {deviceQuery.data.client_id}
                      </Badge>
                    </div>
                  </div>

                  <Separator />

                  <div className="flex flex-col gap-2.5">
                    <p className="text-xs font-medium text-muted-foreground">
                      {t('device.requestedScopes')}
                    </p>
                    <StaggerGroup stagger={0.04} className="flex flex-col gap-2">
                      {deviceQuery.data.scopes.map((scope) => (
                        <StaggerItem key={scope}>
                          <div className="flex items-start gap-2.5 rounded-lg border bg-background/50 p-3 text-sm">
                            <CheckCircle2
                              className="size-4 text-primary shrink-0 mt-0.5"
                              aria-hidden="true"
                            />
                            <div className="min-w-0">
                              <span
                                dir="ltr"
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
              ) : (
                <form className="flex flex-col gap-4" onSubmit={handleLookupSubmit}>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="device_user_code">{t('device.codeLabel')}</Label>
                    <Input
                      id="device_user_code"
                      value={codeInput}
                      onChange={(e) => setCodeInput(e.target.value.toUpperCase())}
                      placeholder={t('device.codePlaceholder')}
                      autoComplete="off"
                      spellCheck={false}
                      dir="ltr"
                      translate="no"
                      className="h-11 font-mono text-center text-base tracking-[0.18em] uppercase"
                    />
                    <p className="text-xs text-muted-foreground">{t('device.codeHint')}</p>
                  </div>

                  <Button
                    type="submit"
                    disabled={!codeInput.trim() || deviceQuery.isFetching}
                    className="h-10 w-full"
                  >
                    {deviceQuery.isFetching ? t('device.verifying') : t('device.verifyCode')}
                  </Button>
                </form>
              )}
            </>
          )}
        </CardContent>

        {resolution !== null ? (
          <CardFooter className="flex flex-col-reverse sm:grid sm:grid-cols-2 gap-2.5 pt-2">
            <Button type="button" variant="outline" onClick={handleReset} className="w-full">
              {t('device.authorizeAnother')}
            </Button>
            <Link to="/profile" className={cn(buttonVariants(), 'w-full')}>
              {t('device.backToProfile')}
            </Link>
          </CardFooter>
        ) : deviceQuery.data ? (
          <CardFooter className="flex flex-col gap-2.5 pt-2">
            <div className="flex w-full flex-col-reverse sm:grid sm:grid-cols-2 gap-2.5">
              <Button
                type="button"
                variant="outline"
                disabled={decisionMutation.isPending}
                onClick={() => decisionMutation.mutate('deny')}
                className="h-11 sm:h-9 w-full active:scale-[0.98] transition-[transform,background-color] duration-150"
              >
                <XCircle className="size-4" aria-hidden="true" />
                {t('device.deny')}
              </Button>
              <Button
                type="button"
                disabled={decisionMutation.isPending}
                onClick={() => decisionMutation.mutate('approve')}
                className="h-11 sm:h-9 w-full active:scale-[0.98] transition-[transform,background-color] duration-150"
              >
                <CheckCircle2 className="size-4" aria-hidden="true" />
                {t('device.approve')}
              </Button>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={decisionMutation.isPending}
              onClick={handleReset}
              className="w-full text-xs text-muted-foreground"
            >
              <ArrowLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
              {t('device.useDifferentCode')}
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

export function DeviceVerifyPage() {
  return (
    <MotionProvider>
      <ProtectedRoute>{(profile) => <DeviceVerifyContent profile={profile} />}</ProtectedRoute>
    </MotionProvider>
  )
}
