import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  AppWindow,
  BarChart3,
  Bot,
  CheckCircle2,
  ChevronRight,
  Eye,
  KeyRound,
  Settings,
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
  type WorkspaceSummaryResponse,
} from '@/api/client'
import {
  getAdminEmailSmtp,
  getAdminGovernanceSettings,
  getWorkspaceSummary,
} from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { MetricTile, PageHeader, SectionCard } from '@/components/layout/PagePrimitives'
import { CopyButton, FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { buttonVariants } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Skeleton } from '@/components/ui/skeleton'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
import { AdminAuditChart } from '@/features/admin/overview/AdminAuditChart'
import { evaluateProductionReadiness } from '@/features/admin/overview/readiness-utils'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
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

export function AdminOverviewPage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const clipboard = useClipboard()
  const locale = i18n.resolvedLanguage
  const [filter, setFilter] = useState<EventFilter>('all')
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const summaryQuery = useQuery<WorkspaceSummaryResponse>({
    queryKey: ['admin-workspace-summary', locale],
    queryFn: async ({ signal }) => {
      const res = await getWorkspaceSummary({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const smtpQuery = useQuery({
    queryKey: ['admin-email-smtp'],
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      const res = await getAdminEmailSmtp({ signal })
      if (res.status !== 200) return null
      return res.data
    },
  })

  const governanceQuery = useQuery({
    queryKey: ['admin-governance-settings'],
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      const res = await getAdminGovernanceSettings({ signal })
      if (res.status !== 200) return null
      return res.data
    },
  })

  const platform = summaryQuery.data?.platform ?? null
  const summaryError = summaryQuery.error ? normalizeApiError(summaryQuery.error) : null

  const readiness = useMemo(
    () =>
      evaluateProductionReadiness({
        issuer: config.issuer,
        smtpEnabled: smtpQuery.data?.enabled ?? null,
        passkeysEnabled: config.passkeys_enabled,
        stepUpEnabled: platform?.step_up_enabled ?? false,
        securityAlertsEnabled: governanceQuery.data?.security_alerts_enabled ?? null,
        antiAbuseProvider: config.anti_abuse?.provider ?? 'none',
        impersonationMode: platform?.impersonation_mode ?? config.impersonation_mode ?? 'disabled',
      }),
    [
      config.issuer,
      config.passkeys_enabled,
      config.anti_abuse?.provider,
      config.impersonation_mode,
      smtpQuery.data?.enabled,
      platform?.step_up_enabled,
      platform?.impersonation_mode,
      governanceQuery.data?.security_alerts_enabled,
    ],
  )

  const filteredEntries = useMemo(
    () =>
      (platform?.recent_audit ?? []).filter((entry) =>
        matchesEventFilter(entry.event_type, filter),
      ),
    [platform?.recent_audit, filter],
  )

  const issuerBase = config.issuer.replace(/\/$/, '')
  const endpoints = [
    { id: 'issuer', label: t('workspace.endpoints.issuer'), value: config.issuer },
    { id: 'discovery', label: t('workspace.endpoints.discovery'), value: config.oidc_discovery_url },
    { id: 'jwks', label: t('workspace.endpoints.jwks'), value: `${issuerBase}/.well-known/jwks.json` },
  ]

  const metrics = platform
    ? [
        { id: 'users', label: t('admin.tabs.users'), value: platform.users_total, icon: Users, to: '/admin/users' },
        { id: 'clients', label: t('admin.tabs.clients'), value: platform.clients_total, icon: AppWindow, to: '/admin/clients' },
        { id: 'invites', label: t('workspace.overview.activeInvites'), value: platform.active_invites_total, icon: Ticket, to: '/admin/invites' },
        { id: 'audit', label: t('admin.tabs.audit'), value: platform.audit_events_total, icon: Activity, to: '/admin/audit' },
        { id: 'webhooks', label: t('admin.tabs.webhooks'), value: platform.webhooks_total, icon: Webhook, to: '/admin/webhooks' },
        { id: 'bots', label: t('admin.tabs.telegramBots'), value: platform.telegram_bots_total, icon: Bot, to: '/admin/telegram-bots' },
      ]
    : []

  const filterTabs: readonly { id: EventFilter; label: string }[] = [
    { id: 'all', label: t('admin.overview.filterAll') },
    { id: 'auth', label: t('admin.overview.filterAuth') },
    { id: 'clients', label: t('admin.overview.filterClients') },
    { id: 'sessions', label: t('admin.overview.filterSessions') },
  ]

  return (
    <FadeIn className="flex flex-col gap-6 min-w-0">
      <PageHeader
        title={t('admin.title')}
        subtitle={t('admin.subtitle')}
        actions={
          <>
            <Link to="/admin/clients" className={buttonVariants({ size: 'sm', variant: 'default' })}>
              <AppWindow className="size-3.5" aria-hidden="true" />
              {t('workspace.overview.manageClients')}
            </Link>
            <Link to="/admin/users" className={buttonVariants({ size: 'sm', variant: 'outline' })}>
              <Users className="size-3.5" aria-hidden="true" />
              {t('workspace.overview.manageUsers')}
            </Link>
            <Link to="/admin/settings" className={buttonVariants({ size: 'sm', variant: 'outline' })}>
              <Settings className="size-3.5" aria-hidden="true" />
              {t('admin.tabs.settings')}
            </Link>
          </>
        }
      />

      <ProblemAlert error={summaryError} />

      {/* 6-Column Operational KPI Strip */}
      <section aria-label={t('workspace.overview.platformSection')} className="min-w-0">
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 min-w-0">
          {summaryQuery.isLoading
            ? Array.from({ length: 6 }).map((_, idx) => (
                <div key={idx} className="rounded-xl border border-border bg-card p-4 space-y-2.5">
                  <Skeleton className="h-3.5 w-20" />
                  <Skeleton className="h-7 w-12" />
                </div>
              ))
            : metrics.map((metric) => (
                <MetricTile
                  key={metric.id}
                  label={metric.label}
                  value={metric.value}
                  icon={metric.icon}
                  to={metric.to}
                />
              ))}
        </div>
      </section>

      {/* OIDC Developer Endpoints Quick-Copy Strip */}
      <SectionCard
        title={t('workspace.endpoints.title')}
        icon={KeyRound}
        headerActions={
          platform ? (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/45 px-2.5 py-1 leading-4 whitespace-nowrap">
                <span>{t('workspace.overview.registrationPolicy')}:</span>
                <span className="font-medium text-foreground">
                  {t(`workspace.overview.modes.registration.${platform.registration_mode}`, {
                    defaultValue: platform.registration_mode,
                  })}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/45 px-2.5 py-1 leading-4 whitespace-nowrap">
                <span>{t('workspace.overview.stepUpPolicy')}:</span>
                <span
                  className={
                    platform.step_up_enabled
                      ? 'text-success font-medium'
                      : 'text-muted-foreground font-medium'
                  }
                >
                  {platform.step_up_enabled ? t('common.enabled') : t('common.disabled')}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/45 px-2.5 py-1 leading-4 whitespace-nowrap">
                <span>{t('workspace.overview.impersonationPolicy')}:</span>
                <span className="font-medium text-foreground">
                  {t(`workspace.overview.modes.impersonation.${platform.impersonation_mode}`, {
                    defaultValue: platform.impersonation_mode,
                  })}
                </span>
              </span>
            </div>
          ) : null
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-border">
          {endpoints.map((ep) => (
            <div
              key={ep.id}
              className="flex items-center justify-between gap-2.5 px-4 py-3 min-w-0"
            >
              <div className="min-w-0 flex-1">
                <p className="text-[11px] font-medium text-muted-foreground">{ep.label}</p>
                <code
                  dir="ltr"
                  translate="no"
                  className="block truncate font-mono text-xs text-foreground mt-0.5"
                  title={ep.value}
                >
                  {ep.value}
                </code>
              </div>
              <CopyButton
                copied={clipboard.isCopied(ep.id)}
                onCopy={() => void clipboard.copy(ep.id, ep.value, t('common.copied'))}
                ariaLabel={`${t('common.copy')} ${ep.label}`}
                copiedLabel={t('common.copied')}
                size="icon-xs"
                variant="ghost"
                className="shrink-0"
              />
            </div>
          ))}
        </div>
      </SectionCard>

      {/* Production Readiness Checklist */}
      <SectionCard
        title={t('admin.overview.readiness.title')}
        description={t('admin.overview.readiness.subtitle')}
        icon={ShieldCheck}
        headerActions={
          <Badge
            variant={readiness.passedCount === readiness.totalCount ? 'default' : 'secondary'}
            className="font-mono text-xs tabular-nums"
          >
            {readiness.passedCount}/{readiness.totalCount}
          </Badge>
        }
      >
        <div className="divide-y divide-border/70">
          {readiness.checks.map((check) => {
            const passed = check.status === 'pass'
            return (
              <div
                key={check.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 min-w-0"
              >
                <div className="flex items-start gap-2.5 min-w-0 flex-1">
                  {passed ? (
                    <CheckCircle2
                      className="size-4 shrink-0 text-success mt-0.5"
                      aria-hidden="true"
                    />
                  ) : (
                    <AlertTriangle
                      className="size-4 shrink-0 text-amber-500 mt-0.5"
                      aria-hidden="true"
                    />
                  )}
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-xs font-medium text-foreground">
                        {t(check.titleKey)}
                      </span>
                      <FieldHelp
                        label={t(check.titleKey)}
                        content={t(check.helpKey)}
                      />
                    </div>
                    <p className="text-xs text-muted-foreground">{t(check.statusKey)}</p>
                  </div>
                </div>
                {!passed ? (
                  <Link
                    to={check.actionTo}
                    className={buttonVariants({ size: 'sm', variant: 'outline' })}
                  >
                    {t(check.actionLabelKey)}
                    <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
                  </Link>
                ) : (
                  <Badge variant="outline" className="text-[11px] text-success border-success/30">
                    {t('admin.overview.readiness.readyBadge')}
                  </Badge>
                )}
              </div>
            )
          })}
        </div>
      </SectionCard>

      {/* Main Split: Live Audit Stream + Recharts Event Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 min-w-0">
        <SectionCard
          className="lg:col-span-8"
          title={t('admin.tabs.audit')}
          icon={Activity}
          headerActions={
            <>
              {filterTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={cn(
                    'rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer',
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
            </>
          }
        >
          {summaryQuery.isLoading ? (
            <div className="divide-y divide-border/70">
              {Array.from({ length: 5 }).map((_, idx) => (
                <div key={idx} className="flex items-center justify-between gap-3 px-4 py-3">
                  <Skeleton className="h-5 w-44" />
                  <Skeleton className="h-4 w-20" />
                </div>
              ))}
            </div>
          ) : filteredEntries.length === 0 ? (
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
              {filteredEntries.map((entry) => {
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
        </SectionCard>

        <SectionCard
          className="lg:col-span-4"
          title={t('admin.overview.chartTitle')}
          description={t('admin.overview.chartSubtitle')}
          icon={BarChart3}
        >
          {summaryQuery.isLoading ? (
            <div className="p-4 space-y-3">
              <Skeleton className="h-[180px] w-full rounded-lg" />
              <div className="grid grid-cols-2 gap-2">
                <Skeleton className="h-8 rounded-md" />
                <Skeleton className="h-8 rounded-md" />
              </div>
            </div>
          ) : (
            <AdminAuditChart entries={platform?.recent_audit ?? []} />
          )}
        </SectionCard>
      </div>

      <AuditEventDialog event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </FadeIn>
  )
}
