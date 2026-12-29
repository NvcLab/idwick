import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  ArrowRight,
  Bot,
  ChevronRight,
  Eye,
  KeyRound,
  Settings,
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
import { getWorkspaceSummary } from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { CopyButton, FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { buttonVariants } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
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
    queryKey: ['admin-workspace-summary'],
    queryFn: async ({ signal }) => {
      const res = await getWorkspaceSummary({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const platform = summaryQuery.data?.platform ?? null
  const summaryError = summaryQuery.error ? normalizeApiError(summaryQuery.error) : null

  const filteredEntries = useMemo(
    () =>
      (platform?.recent_audit ?? []).filter((entry) =>
        matchesEventFilter(entry.event_type, filter),
      ),
    [platform?.recent_audit, filter],
  )

  const issuerBase = config.issuer.replace(/\/$/, '')
  const endpoints = [
    {
      id: 'issuer',
      label: t('workspace.endpoints.issuer'),
      value: config.issuer,
    },
    {
      id: 'discovery',
      label: t('workspace.endpoints.discovery'),
      value: config.oidc_discovery_url,
    },
    {
      id: 'jwks',
      label: t('workspace.endpoints.jwks'),
      value: `${issuerBase}/.well-known/jwks.json`,
    },
  ]

  const metrics = platform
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

  return (
    <FadeIn className="flex flex-col gap-6 min-w-0">
      {/* Admin Console Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between min-w-0">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-balance">{t('admin.title')}</h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">{t('admin.subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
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
        </div>
      </div>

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
            : metrics.map(({ id, label, value, icon: Icon, to }) => (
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

      {/* OIDC Developer Endpoints Quick-Copy Strip (Clerk / Auth0 style) */}
      <section className="rounded-xl border border-border bg-card overflow-hidden min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="size-4 text-primary shrink-0" aria-hidden="true" />
            <h2 className="text-sm font-semibold truncate">{t('workspace.endpoints.title')}</h2>
          </div>
          {platform ? (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2 py-0.5">
                <span>{t('workspace.overview.registrationPolicy')}:</span>
                <code dir="ltr" translate="no" className="font-mono text-foreground">
                  {platform.registration_mode}
                </code>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2 py-0.5">
                <span>{t('workspace.overview.stepUpPolicy')}:</span>
                <span
                  className={
                    platform.step_up_enabled
                      ? 'text-success font-medium'
                      : 'text-muted-foreground'
                  }
                >
                  {platform.step_up_enabled ? t('common.enabled') : t('common.disabled')}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2 py-0.5">
                <span>{t('workspace.overview.impersonationPolicy')}:</span>
                <code dir="ltr" translate="no" className="font-mono text-foreground">
                  {platform.impersonation_mode}
                </code>
              </span>
            </div>
          ) : null}
        </div>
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
      </section>

      {/* Live Platform Audit Stream */}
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
              className="ms-1.5 inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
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
      </section>

      <AuditEventDialog event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </FadeIn>
  )
}
