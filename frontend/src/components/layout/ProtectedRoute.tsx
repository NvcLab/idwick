import type { ReactNode } from 'react'
import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, Navigate, useLocation } from 'react-router'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { AppShell } from '@/components/layout/AppShell'
import { Button, buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useProfile } from '@/hooks/useProfile'

interface ProtectedRouteProps {
  requireAdmin?: boolean
  children: (profile: ProfileResponse) => ReactNode
}

export function ProtectedRoute({ requireAdmin = false, children }: ProtectedRouteProps) {
  const { t } = useTranslation()
  const location = useLocation()
  const profileQuery = useProfile()

  const profileErr = profileQuery.error ? normalizeApiError(profileQuery.error) : null
  if (profileQuery.isLoading || (profileQuery.isFetching && profileErr?.status === 401)) {
    return <PageSkeleton />
  }

  if (profileErr?.status === 401) {
    return (
      <Navigate
        to={`/login?return_to=${encodeURIComponent(location.pathname + location.search)}`}
        replace
      />
    )
  }

  if (profileErr || !profileQuery.data) {
    return (
      <div className="min-h-[100dvh] flex flex-col items-center justify-center gap-4 px-4 bg-background">
        <div className="w-full max-w-md rounded-xl border bg-card p-6 text-center shadow-xs">
          <p className="text-sm font-medium text-destructive">
            {profileErr?.detail ?? t('errors.unknown_error')}
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="mt-4"
            onClick={() => void profileQuery.refetch()}
          >
            {t('common.retry')}
          </Button>
        </div>
      </div>
    )
  }

  const profile = profileQuery.data
  if (requireAdmin && profile.role !== 'admin') {
    return (
      <AppShell profile={profile}>
        <div className="mx-auto max-w-lg py-16">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-destructive">
                <ShieldAlert className="size-5" aria-hidden="true" />
                {t('admin.forbiddenTitle')}
              </CardTitle>
              <CardDescription>{t('admin.forbiddenDesc')}</CardDescription>
            </CardHeader>
            <CardContent>
              <Link to="/profile" className={buttonVariants()}>
                {t('admin.backToProfile')}
              </Link>
            </CardContent>
          </Card>
        </div>
      </AppShell>
    )
  }

  return <>{children(profile)}</>
}
