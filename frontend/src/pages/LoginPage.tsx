import { ArrowRight, KeyRound, ShieldCheck } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { AuthCardShell } from '@/components/AuthCardShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useBranding } from '@/lib/branding-context'
import { safeReturnTo } from '@/lib/security'
import { cn } from '@/lib/utils'

export function LoginPage() {
  const { t } = useTranslation()
  const { config, logoSrc } = useBranding()
  const [searchParams] = useSearchParams()

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const queryErrorCode = searchParams.get('error')
  const queryErrorDesc = searchParams.get('error_description')

  const providersQuery = useQuery({
    queryKey: ['auth-providers'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/auth/providers')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.providers
    },
  })

  const profileQuery = useQuery({
    queryKey: ['profile-check'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) return null
      return res.data
    },
    retry: false,
  })

  const urlProblem: NormalizedApiError | null = queryErrorCode
    ? {
        status: 401,
        code: queryErrorCode,
        title: t('login.title', { brand: config.brand_name }),
        detail: queryErrorDesc ?? t('errors.unknown_error'),
      }
    : null

  const activeError =
    urlProblem ?? (providersQuery.error ? normalizeApiError(providersQuery.error) : null)

  const buildLoginHref = (baseLoginUrl: string) => {
    if (!returnTo) return baseLoginUrl
    const sep = baseLoginUrl.includes('?') ? '&' : '?'
    return `${baseLoginUrl}${sep}return_to=${encodeURIComponent(returnTo)}`
  }

  return (
    <AuthCardShell>
      <Card className="shadow-sm">
        <CardHeader className="flex flex-col items-center gap-2 text-center">
          <div className="flex size-12 items-center justify-center rounded-xl bg-muted">
            <img
              src={logoSrc}
              alt={config.brand_name}
              width={32}
              height={32}
              className="size-8 object-contain"
            />
          </div>
          <CardTitle className="text-xl text-balance">
            {t('login.title', { brand: config.brand_name })}
          </CardTitle>
          <CardDescription>{t('login.subtitle')}</CardDescription>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          <ProblemAlert error={activeError} />

          {returnTo ? (
            <Alert>
              <ShieldCheck aria-hidden="true" />
              <AlertDescription>{t('login.returningTo')}</AlertDescription>
            </Alert>
          ) : null}

          {profileQuery.data ? (
            <div className="rounded-lg border bg-muted/40 p-3 flex items-center justify-between gap-3">
              <span className="text-sm text-muted-foreground truncate min-w-0">
                {t('login.alreadySignedIn', {
                  user:
                    profileQuery.data.display_name ??
                    profileQuery.data.email ??
                    profileQuery.data.username ??
                    profileQuery.data.id,
                })}
              </span>
              {returnTo ? (
                <a
                  href={returnTo}
                  className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                >
                  {t('common.continue', { defaultValue: t('login.goToProfile') })}
                  <ArrowRight data-icon="inline-end" aria-hidden="true" />
                </a>
              ) : (
                <Link
                  to="/profile"
                  className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                >
                  {t('login.goToProfile')}
                  <ArrowRight data-icon="inline-end" aria-hidden="true" />
                </Link>
              )}
            </div>
          ) : null}

          {providersQuery.isLoading ? (
            <p className="text-center text-sm text-muted-foreground py-4">
              {t('common.loading')}
            </p>
          ) : providersQuery.data && providersQuery.data.length > 0 ? (
            <div className="flex flex-col gap-2.5">
              {providersQuery.data.map((provider) => (
                <a
                  key={provider.id}
                  href={buildLoginHref(provider.login_url)}
                  className={cn(buttonVariants({ size: 'lg' }), 'w-full justify-between')}
                >
                  <span className="flex items-center gap-2">
                    <KeyRound className="size-4" aria-hidden="true" />
                    {t('login.continueWith', { provider: provider.display_name })}
                  </span>
                  <ArrowRight className="size-4 opacity-70" aria-hidden="true" />
                </a>
              ))}
            </div>
          ) : (
            <p className="text-center text-sm text-muted-foreground py-4">
              {t('login.noProviders')}
            </p>
          )}
        </CardContent>
      </Card>
    </AuthCardShell>
  )
}
