import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronRight,
  Eye,
  KeyRound,
  Link2,
  MonitorSmartphone,
  ShieldAlert,
  ShieldCheck,
  Ticket,
  Users,
  Webhook,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import {
  normalizeApiError,
  type AuditLogEntryDto,
  type ProfileResponse,
  type WorkspaceSummaryResponse,
} from '@/api/client'
import { getWorkspaceSummary } from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { UnifiedWorkspaceShell } from '@/components/layout/UnifiedWorkspaceShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { buttonVariants } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { parseUserAgent } from '@/lib/user-agent'
import { cn } from '@/lib/utils'

type EventFilter = 'all' | 'auth' | 'clients' | 'sessions'

function matchesEventFilter(eventType: string, filter: EventFilter): boolean {
  if (filter === 'all') return true
  const lower = eventType.toLowerCase()
  if (filter === 'auth') {
    return /(auth|login|logout|consent|token|oauth|telegram|oidc)/.test(lower)
  }
  if (filter === 'clients') {
    return /(client|bot)/.test(lower)
  }
  if (filter === 'sessions') {
    return /(session|user|role|profile|identity)/.test(lower)
  }
  return true
}

const RECOMMENDATION_ROUTE: Record<string, string> = {
  verify_email: '/profile',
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

export function WorkspaceOverviewContent({ profile }: { profile: ProfileResponse }) {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage
  const [filter, setFilter] = useState<EventFilter>('all')
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const summaryQuery = useQuery<WorkspaceSummaryResponse>({
    queryKey: ['workspace-summary', profile.id, profile.role],
    queryFn: async ({ signal }) => {
      const res = await getWorkspaceSummary({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const summary = summaryQuery.data
  const platform = summary?.platform ?? null
  const account = summary?.account ?? null
  const isAdmin = profile.role === 'admin' && !profile.impersonation
  const displayName = profile.display_name || profile.username || profile.email || t('common.user')

  const filteredAudit = useMemo(
    () => (platform?.recent_audit ?? []).filter((entry) => matchesEventFilter(entry.event_type, filter)),
    [platform?.recent_audit, filter],
  )

  const scoreInfo = getScoreBadge(account?.security_score ?? 0)

  const platformMetrics = platform
    ? [
        {
          id: 'users',
          label: t('admin.tabs.users'),
          value: platform.users_total,
          icon: Users,
          to: '/admin/users',
        },
        {
          id: 'clients',
          label: t('admin.tabs.clients'),
          value: platform.clients_total,
          icon: AppWindow,
          to: '/admin/clients',
        },
        {
          id: 'invites',
          label: t('workspace.overview.activeInvites'),
          value: platform.active_invites_total,
          icon: Ticket,
          to: '/admin/invites',
        },
        {
          id: 'audit',
          label: t('admin.tabs.audit'),
          value: platform.audit_events_total,
          icon: Activity,
          to: '/admin/audit',
        },
        {
          id: 'webhooks',
          label: t('admin.tabs.webhooks'),
          value: platform.webhooks_total,
          icon: Webhook,
          to: '/admin/webhooks',
        },
        {
          id: 'bots',
          label: t('admin.tabs.telegramBots'),
          value: platform.telegram_bots_total,
          icon: Bot,
          to: '/admin/telegram-bots',
        },
      ]
    : []

  const filterTabs: readonly { id: EventFilter; label: string }[] = [
    { id: 'all', label: t('admin.overview.filterAll') },
    { id: 'auth', label: t('admin.overview.filterAuth') },
    { id: 'clients', label: t('admin.overview.filterClients') },
    { id: 'sessions', label: t('admin.overview.filterSessions') },
  ]

  const summaryError = summaryQuery.error ? normalizeApiError(summaryQuery.error) : null

  return (
    <FadeIn className="flex flex-col gap-6 min-w-0">
      {/* Unified Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between min-w-0">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('workspace.overview.greeting', { name: displayName })}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {isAdmin
              ? t('workspace.overview.subtitleAdmin')
              : t('workspace.overview.subtitleUser')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {isAdmin ? (
            <>
              <Link to="/admin/clients" className={buttonVariants({ size: 'sm', variant: 'default' })}>
                <AppWindow className="size-3.5" aria-hidden="true" />
                {t('workspace.overview.manageClients')}
              </Link>
              <Link to="/admin/users" className={buttonVariants({ size: 'sm', variant: 'outline' })}>
                <Users className="size-3.5" aria-hidden="true" />
                {t('workspace.overview.manageUsers')}
              </Link>
            </>
          ) : (
            <>
              <Link to="/profile/security" className={buttonVariants({ size: 'sm', variant: 'default' })}>
                <ShieldCheck className="size-3.5" aria-hidden="true" />
                {t('workspace.overview.manageSecurity')}
              </Link>
              <Link to="/profile/sessions" className={buttonVariants({ size: 'sm', variant: 'outline' })}>
                <MonitorSmartphone className="size-3.5" aria-hidden="true" />
                {t('profile.sections.sessions')}
              </Link>
            </>
          )}
        </div>
      </div>

      <ProblemAlert error={summaryError} />

      {/* Admin Platform Operations Strip */}
      {isAdmin ? (
        <section aria-labelledby="platform-ops-heading" className="flex flex-col gap-3 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="platform-ops-heading" className="text-sm font-semibold text-foreground">
              {t('workspace.overview.platformSection')}
            </h2>
            {platform ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-0.5">
                  <span>{t('workspace.overview.registrationPolicy')}:</span>
                  <code dir="ltr" translate="no" className="font-mono text-foreground">
                    {platform.registration_mode}
                  </code>
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-0.5">
                  <span>{t('workspace.overview.stepUpPolicy')}:</span>
                  <span className={platform.step_up_enabled ? 'text-success font-medium' : 'text-muted-foreground'}>
                    {platform.step_up_enabled ? t('common.enabled') : t('common.disabled')}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-0.5">
                  <span>{t('workspace.overview.impersonationPolicy')}:</span>
                  <code dir="ltr" translate="no" className="font-mono text-foreground">
                    {platform.impersonation_mode}
                  </code>
                </span>
              </div>
            ) : null}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 min-w-0">
            {summaryQuery.isLoading
              ? Array.from({ length: 6 }).map((_, idx) => (
                  <div key={idx} className="rounded-xl border border-border bg-card p-4 space-y-2.5">
                    <Skeleton className="h-3.5 w-20" />
                    <Skeleton className="h-7 w-12" />
                  </div>
                ))
              : platformMetrics.map(({ id, label, value, icon: Icon, to }) => (
                  <Link
                    key={id}
                    to={to}
                    className="group flex flex-col justify-between rounded-xl border border-border bg-card p-4 min-w-0 transition-colors hover:border-foreground/25 hover:bg-muted/30"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground min-w-0">
                      <span className="flex items-center gap-1.5 min-w-0">
                        <Icon
                          className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary transition-colors"
                          aria-hidden="true"
                        />
                        <span className="truncate">{label}</span>
                      </span>
                      <ArrowRight
                        className="size-3 shrink-0 opacity-0 group-hover:opacity-100 rtl:rotate-180 transition-opacity text-foreground"
                        aria-hidden="true"
                      />
                    </div>
                    <p className="mt-3 text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                      {value}
                    </p>
                  </Link>
                ))}
          </div>
        </section>
      ) : null}

      {/* Main Unified Workspace Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 min-w-0">
        {/* Left Primary Column */}
        <div className="lg:col-span-7 flex flex-col gap-5 min-w-0">
          {isAdmin ? (
            /* Live Platform Audit Stream for Admins */
            <section className="rounded-xl border border-border bg-card overflow-hidden min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                <div className="flex items-center gap-2 min-w-0">
                  <Activity className="size-4 text-primary shrink-0" aria-hidden="true" />
                  <h2 className="text-sm font-semibold truncate">{t('admin.tabs.audit')}</h2>
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  {filterTabs.map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setFilter(tab.id)}
                      className={cn(
                        'rounded-md px-2 py-1 text-xs font-medium transition-colors cursor-pointer',
                        filter === tab.id
                          ? 'bg-secondary text-foreground border border-border'
                          : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
                      )}
                    >
                      {tab.label}
                    </button>
                  ))}
                  <Link
                    to="/admin/audit"
                    className="ms-1 inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                  >
                    <span>{t('admin.overview.viewAll')}</span>
                    <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
                  </Link>
                </div>
              </div>

              {summaryQuery.isLoading ? (
                <div className="divide-y divide-border/70">
                  {Array.from({ length: 5 }).map((_, idx) => (
                    <div key={idx} className="flex items-center justify-between gap-3 px-4 py-3">
                      <Skeleton className="h-5 w-44" />
                      <Skeleton className="h-4 w-20" />
                    </div>
                  ))}
                </div>
              ) : filteredAudit.length === 0 ? (
                <div className="p-4">
                  <EmptyState
                    icon={<Activity className="size-4" aria-hidden="true" />}
                    title={
                      (platform?.recent_audit.length ?? 0) === 0
                        ? t('admin.audit.empty')
                        : t('admin.overview.emptyFiltered')
                    }
                  />
                </div>
              ) : (
                <div className="divide-y divide-border/70">
                  {filteredAudit.map((entry) => {
                    const ua = entry.user_agent ? parseUserAgent(entry.user_agent) : null
                    return (
                      <button
                        key={entry.id}
                        type="button"
                        onClick={() => setSelectedEvent(entry)}
                        className="group flex w-full items-center justify-between gap-3 px-4 py-3 text-start transition-colors hover:bg-muted/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring cursor-pointer"
                      >
                        <div className="flex flex-col gap-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <AuditEventBadge eventType={entry.event_type} />
                            {entry.ip_address ? (
                              <span
                                dir="ltr"
                                translate="no"
                                className="font-mono text-[11px] text-muted-foreground"
                              >
                                {entry.ip_address}
                              </span>
                            ) : null}
                          </div>
                          {ua ? (
                            <p className="text-xs text-muted-foreground truncate">
                              {ua.browser} · {ua.os}
                            </p>
                          ) : null}
                        </div>
                        <div className="flex items-center gap-2 shrink-0 text-xs text-muted-foreground tabular-nums">
                          <span title={formatDateTime(entry.created_at, locale)}>
                            {formatRelativeTime(entry.created_at, locale)}
                          </span>
                          <Eye
                            className="size-3.5 opacity-0 group-hover:opacity-100 transition-opacity text-foreground"
                            aria-hidden="true"
                          />
                        </div>
                      </button>
                    )
                  })}
                </div>
              )}
            </section>
          ) : (
            /* Actionable Security Checklist for Regular Users */
            <section className="rounded-xl border border-border bg-card overflow-hidden min-w-0">
              <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldCheck className="size-4 text-primary shrink-0" aria-hidden="true" />
                  <h2 className="text-sm font-semibold truncate">
                    {t('workspace.overview.checklistTitle')}
                  </h2>
                </div>
                {account ? (
                  <Badge variant="outline" className={cn('text-xs tabular-nums', scoreInfo.badgeClass)}>
                    {account.security_score}/100 · {t(scoreInfo.labelKey)}
                  </Badge>
                ) : null}
              </div>

              {summaryQuery.isLoading ? (
                <div className="p-4 space-y-3">
                  <Skeleton className="h-14 w-full rounded-lg" />
                  <Skeleton className="h-14 w-full rounded-lg" />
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
                          className={cn(buttonVariants({ size: 'xs', variant: 'outline' }), 'shrink-0 gap-1')}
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
          )}
        </div>

        {/* Right Column: Account Security Posture & Recent Personal Activity */}
        <div className="lg:col-span-5 flex flex-col gap-5 min-w-0">
          {/* Account Security Posture Card */}
          <section className="rounded-xl border border-border bg-card p-4 sm:p-5 flex flex-col gap-4 min-w-0">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-foreground">
                  {t('workspace.overview.accountPostureTitle')}
                </h2>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {t('workspace.overview.accountPostureDesc')}
                </p>
              </div>
              {account ? (
                <span className="font-mono text-lg font-semibold tabular-nums text-foreground shrink-0">
                  {account.security_score}%
                </span>
              ) : (
                <Skeleton className="h-6 w-12" />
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
              <div className="grid grid-cols-2 gap-2.5">
                {Array.from({ length: 4 }).map((_, idx) => (
                  <Skeleton key={idx} className="h-14 rounded-lg" />
                ))}
              </div>
            ) : account ? (
              <div className="grid grid-cols-2 gap-2.5">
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
                  <p className="mt-1 text-xs font-medium text-foreground">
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
                  <p className="mt-1 text-base font-semibold tabular-nums text-foreground">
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
                  <p className="mt-1 text-base font-semibold tabular-nums text-foreground">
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
                  <p className="mt-1 text-base font-semibold tabular-nums text-foreground">
                    {account.connected_identities_count}
                  </p>
                </Link>
              </div>
            ) : null}

            {/* Compact recommendations for admins */}
            {isAdmin && account && account.recommendations.length > 0 ? (
              <div className="flex flex-wrap gap-1.5 pt-1 border-t border-border/70">
                {account.recommendations.slice(0, 3).map((code) => (
                  <Link
                    key={code}
                    to={RECOMMENDATION_ROUTE[code] ?? '/profile/security'}
                    className="inline-flex items-center gap-1 rounded-md border border-warning/35 bg-warning/10 px-2 py-1 text-[11px] font-medium text-foreground hover:bg-warning/20 transition-colors"
                  >
                    <ShieldAlert className="size-3 text-warning shrink-0" aria-hidden="true" />
                    <span>{t(`workspace.overview.recommendations.${code}.title`)}</span>
                  </Link>
                ))}
              </div>
            ) : null}
          </section>

          {/* Recent Personal Activity Card */}
          <section className="rounded-xl border border-border bg-card overflow-hidden min-w-0">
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

      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
      />
    </FadeIn>
  )
}

export function WorkspaceOverviewPage() {
  return (
    <ProtectedRoute>
      {(profile) => (
        <UnifiedWorkspaceShell profile={profile}>
          <WorkspaceOverviewContent profile={profile} />
        </UnifiedWorkspaceShell>
      )}
    </ProtectedRoute>
  )
}
