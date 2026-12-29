import { useQuery } from '@tanstack/react-query'
import {
  CheckCircle2,
  ChevronRight,
  KeyRound,
  Link2,
  MonitorSmartphone,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import {
  normalizeApiError,
  type ProfileResponse,
  type WorkspaceSummaryResponse,
} from '@/api/client'
import { getWorkspaceSummary } from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { buttonVariants } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { cn } from '@/lib/utils'

const RECOMMENDATION_ROUTE: Record<string, string> = {
  verify_email: '/profile/details',
  enable_mfa: '/profile/security',
  add_passkey: '/profile/security',
  add_backup_method: '/profile/connections',
  review_sessions: '/profile/sessions',
}

function getScoreBadge(score: number): {
  labelKey: string
  barClass: string
  badgeClass: string
} {
  if (score >= 85) {
    return {
      labelKey: 'workspace.overview.scoreStrong',
      barClass: 'bg-success',
      badgeClass: 'border-success/35 bg-success/10 text-success',
    }
  }
  if (score >= 60) {
    return {
      labelKey: 'workspace.overview.scoreGood',
      barClass: 'bg-warning',
      badgeClass: 'border-warning/35 bg-warning/10 text-warning',
    }
  }
  return {
    labelKey: 'workspace.overview.scoreNeedsAttention',
    barClass: 'bg-destructive',
    badgeClass: 'border-destructive/35 bg-destructive/10 text-destructive',
  }
}

export function AccountOverviewSection({ profile }: { profile: ProfileResponse }) {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage

  const summaryQuery = useQuery<WorkspaceSummaryResponse>({
    queryKey: ['account-workspace-summary', profile.id],
    queryFn: async ({ signal }) => {
      const res = await getWorkspaceSummary({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const account = summaryQuery.data?.account ?? null
  const scoreInfo = getScoreBadge(account?.security_score ?? 0)
  const summaryError = summaryQuery.error ? normalizeApiError(summaryQuery.error) : null

  return (
    <div className="flex flex-col gap-5 min-w-0">
      <ProblemAlert error={summaryError} />

      {/* Account Security Posture Summary */}
      <section className="rounded-xl border border-border bg-card p-5 flex flex-col gap-4 min-w-0">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-foreground">
              {t('workspace.overview.accountPostureTitle')}
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              {t('workspace.overview.accountPostureDesc')}
            </p>
          </div>
          {account ? (
            <Badge variant="outline" className={cn('text-xs tabular-nums', scoreInfo.badgeClass)}>
              {account.security_score}/100 · {t(scoreInfo.labelKey)}
            </Badge>
          ) : (
            <Skeleton className="h-6 w-24" />
          )}
        </div>

        <div
          role="progressbar"
          aria-label={t('workspace.overview.scoreLabel')}
          aria-valuenow={account?.security_score ?? 0}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-2 w-full rounded-full bg-muted overflow-hidden"
        >
          <div
            className={cn('h-full rounded-full transition-all duration-300', scoreInfo.barClass)}
            style={{ width: `${account?.security_score ?? 0}%` }}
          />
        </div>

        {summaryQuery.isLoading ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {Array.from({ length: 4 }).map((_, idx) => (
              <Skeleton key={idx} className="h-16 rounded-lg" />
            ))}
          </div>
        ) : account ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <Link
              to="/profile/security"
              className="rounded-lg border border-border bg-muted/30 p-3 hover:bg-muted/60 transition-colors"
            >
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <ShieldCheck className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">
                  {account.mfa_enabled
                    ? t('workspace.overview.mfaEnabled')
                    : t('workspace.overview.mfaDisabled')}
                </span>
              </div>
              <p className="mt-1.5 text-xs font-medium text-foreground">
                {account.email_verified
                  ? t('workspace.overview.emailVerified')
                  : t('workspace.overview.emailUnverified')}
              </p>
            </Link>

            <Link
              to="/profile/security"
              className="rounded-lg border border-border bg-muted/30 p-3 hover:bg-muted/60 transition-colors"
            >
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <KeyRound className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{t('workspace.overview.passkeysCount')}</span>
              </div>
              <p className="mt-1.5 text-lg font-semibold tabular-nums text-foreground">
                {account.passkeys_count}
              </p>
            </Link>

            <Link
              to="/profile/sessions"
              className="rounded-lg border border-border bg-muted/30 p-3 hover:bg-muted/60 transition-colors"
            >
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <MonitorSmartphone className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{t('workspace.overview.activeSessions')}</span>
              </div>
              <p className="mt-1.5 text-lg font-semibold tabular-nums text-foreground">
                {account.active_sessions_count}
              </p>
            </Link>

            <Link
              to="/profile/connections"
              className="rounded-lg border border-border bg-muted/30 p-3 hover:bg-muted/60 transition-colors"
            >
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Link2 className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{t('workspace.overview.connectedAccounts')}</span>
              </div>
              <p className="mt-1.5 text-lg font-semibold tabular-nums text-foreground">
                {account.connected_identities_count}
              </p>
            </Link>
          </div>
        ) : null}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 min-w-0">
        {/* Actionable Security Checklist */}
        <section className="lg:col-span-7 rounded-xl border border-border bg-card overflow-hidden min-w-0">
          <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
            <h2 className="text-sm font-semibold truncate">
              {t('workspace.overview.checklistTitle')}
            </h2>
          </div>

          {summaryQuery.isLoading ? (
            <div className="p-4 space-y-3">
              <Skeleton className="h-12 w-full rounded-lg" />
              <Skeleton className="h-12 w-full rounded-lg" />
            </div>
          ) : account && account.recommendations.length === 0 ? (
            <div className="flex items-center gap-3 p-5 text-sm text-foreground">
              <CheckCircle2 className="size-5 text-success shrink-0" aria-hidden="true" />
              <p>{t('workspace.overview.checklistAllGood')}</p>
            </div>
          ) : (
            <div className="divide-y divide-border/70">
              {(account?.recommendations ?? []).map((code) => {
                const target = RECOMMENDATION_ROUTE[code] ?? '/profile/security'
                return (
                  <div
                    key={code}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3.5"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <ShieldAlert
                        className="size-4 text-warning shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-foreground">
                          {t(`workspace.overview.recommendations.${code}.title`)}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t(`workspace.overview.recommendations.${code}.desc`)}
                        </p>
                      </div>
                    </div>
                    <Link
                      to={target}
                      className={cn(
                        buttonVariants({ size: 'xs', variant: 'outline' }),
                        'shrink-0 gap-1',
                      )}
                    >
                      <span>{t(`workspace.overview.recommendations.${code}.action`)}</span>
                      <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
                    </Link>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* Recent Account Activity */}
        <section className="lg:col-span-5 rounded-xl border border-border bg-card overflow-hidden min-w-0">
          <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
            <h2 className="text-sm font-semibold truncate">
              {t('workspace.overview.recentActivityTitle')}
            </h2>
            <Link
              to="/profile/activity"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline shrink-0"
            >
              <span>{t('workspace.overview.viewAllActivity')}</span>
              <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
            </Link>
          </div>
          {summaryQuery.isLoading ? (
            <div className="p-4 space-y-2.5">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : !account || account.recent_activity.length === 0 ? (
            <p className="px-4 py-6 text-xs text-muted-foreground text-center">
              {t('workspace.overview.recentActivityEmpty')}
            </p>
          ) : (
            <div className="divide-y divide-border/70">
              {account.recent_activity.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                >
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <AuditEventBadge eventType={item.event_type} />
                    <span className="text-muted-foreground truncate">
                      {[item.device_summary, item.location].filter(Boolean).join(' · ') || (
                        <span dir="ltr" translate="no" className="font-mono">
                          {item.ip_address ?? '—'}
                        </span>
                      )}
                    </span>
                  </div>
                  <span
                    className="text-muted-foreground tabular-nums shrink-0"
                    title={formatDateTime(item.occurred_at, locale)}
                  >
                    {formatRelativeTime(item.occurred_at, locale)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
