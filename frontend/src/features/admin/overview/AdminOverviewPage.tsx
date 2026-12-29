import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import * as m from 'motion/react-m'
import { Activity, AppWindow, ArrowRight, Bot, ChevronRight, Eye, Users } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate } from 'react-router'
import { normalizeApiError, type AuditLogEntryDto } from '@/api/client'
import { listAuditLogs, listClients, listTelegramBots, listUsers } from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn, StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { SPRING_SNAPPY } from '@/components/motion/motion-tokens'
import { buttonVariants } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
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

export function AdminOverviewPage() {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const locale = i18n.resolvedLanguage
  const [filter, setFilter] = useState<EventFilter>('all')
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async ({ signal }) => {
      const res = await listClients({ signal })
      if (res.status !== 200) throw normalizeApiError(res.data, res.status)
      return res.data.clients
    },
  })

  const usersQuery = useQuery({
    queryKey: ['admin-users-count'],
    queryFn: async ({ signal }) => {
      const res = await listUsers({ limit: 1, offset: 0 }, { signal })
      if (res.status !== 200) throw normalizeApiError(res.data, res.status)
      return res.data.total
    },
  })

  const botsQuery = useQuery({
    queryKey: ['admin-telegram-bots'],
    queryFn: async ({ signal }) => {
      const res = await listTelegramBots({ signal })
      if (res.status !== 200) throw normalizeApiError(res.data, res.status)
      return res.data.bots
    },
  })

  const recentAuditQuery = useQuery({
    queryKey: ['admin-audit-recent'],
    queryFn: async ({ signal }) => {
      const res = await listAuditLogs({ limit: 12, offset: 0 }, { signal })
      if (res.status !== 200) throw normalizeApiError(res.data, res.status)
      return res.data
    },
  })

  const metrics = [
    {
      id: 'clients',
      label: t('admin.tabs.clients'),
      value: clientsQuery.data?.length,
      loading: clientsQuery.isLoading,
      icon: AppWindow,
      to: '/admin/clients',
    },
    {
      id: 'users',
      label: t('admin.tabs.users'),
      value: usersQuery.data,
      loading: usersQuery.isLoading,
      icon: Users,
      to: '/admin/users',
    },
    {
      id: 'audit',
      label: t('admin.tabs.audit'),
      value: recentAuditQuery.data?.total,
      loading: recentAuditQuery.isLoading,
      icon: Activity,
      to: '/admin/audit',
    },
    {
      id: 'bots',
      label: t('admin.tabs.telegramBots'),
      value: botsQuery.data?.length,
      loading: botsQuery.isLoading,
      icon: Bot,
      to: '/admin/telegram-bots',
    },
  ]

  const filterTabs: readonly { id: EventFilter; label: string }[] = [
    { id: 'all', label: t('admin.overview.filterAll') },
    { id: 'auth', label: t('admin.overview.filterAuth') },
    { id: 'clients', label: t('admin.overview.filterClients') },
    { id: 'sessions', label: t('admin.overview.filterSessions') },
  ]

  const rawEntries = recentAuditQuery.data?.entries
  const totalRecentCount = rawEntries?.length ?? 0
  const filteredEntries = useMemo(
    () => (rawEntries ?? []).filter((entry) => matchesEventFilter(entry.event_type, filter)),
    [rawEntries, filter],
  )

  return (
    <FadeIn className="flex flex-col gap-5 sm:gap-6 min-w-0">
      {/* Clean Page Header */}
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight text-balance">{t('admin.title')}</h1>
        <p className="mt-1 text-sm text-muted-foreground text-pretty">{t('admin.subtitle')}</p>
      </div>

      {/* 4-Column Operational Metrics Strip */}
      <StaggerGroup
        stagger={0.04}
        className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4 min-w-0"
      >
        {metrics.map(({ id, label, value, loading, icon: Icon, to }) => (
          <StaggerItem key={id} className="min-w-0">
            <Link
              to={to}
              className="group flex h-full flex-col justify-between rounded-xl border bg-card p-4 sm:p-5 min-w-0 transition-[background-color,border-color,transform] duration-150 hover:border-foreground/20 hover:bg-muted/25 active:scale-[0.99]"
            >
              <div className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground min-w-0">
                <span className="flex items-center gap-1.5 sm:gap-2 min-w-0">
                  <Icon
                    className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary transition-colors"
                    aria-hidden="true"
                  />
                  <span className="truncate">{label}</span>
                </span>
                <ArrowRight
                  className="hidden sm:block size-3.5 shrink-0 opacity-0 -translate-x-1 rtl:translate-x-1 rtl:rotate-180 transition-[opacity,transform] duration-150 group-hover:opacity-100 group-hover:translate-x-0 text-foreground"
                  aria-hidden="true"
                />
              </div>
              <div className="mt-2.5 sm:mt-3">
                {loading ? (
                  <Skeleton className="h-7 sm:h-8 w-14" />
                ) : (
                  <span className="font-mono text-xl sm:text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                    {value ?? '—'}
                  </span>
                )}
              </div>
            </Link>
          </StaggerItem>
        ))}
      </StaggerGroup>

      {/* Full-Width Recent Security Events (zero horizontal scroll on desktop & mobile) */}
      <section className="min-w-0 rounded-xl border bg-card overflow-hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between px-4 sm:px-5 py-4 min-w-0">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold">{t('admin.overview.recentAuditTitle')}</h2>
            <p className="mt-0.5 text-xs text-muted-foreground text-pretty">
              {t('admin.overview.recentAuditDesc')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0">
            <div
              role="tablist"
              aria-label={t('admin.overview.recentAuditTitle')}
              className="inline-flex flex-wrap items-center gap-1 rounded-lg border bg-muted/35 p-1 max-w-full"
            >
              {filterTabs.map((tab) => {
                const active = filter === tab.id
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setFilter(tab.id)}
                    className={cn(
                      'relative rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer',
                      active
                        ? 'text-foreground'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    {active ? (
                      <m.span
                        layoutId="overview-audit-filter"
                        transition={SPRING_SNAPPY}
                        className="absolute inset-0 rounded-md bg-background border border-border/80 shadow-2xs"
                      />
                    ) : null}
                    <span className="relative z-10">{tab.label}</span>
                  </button>
                )
              })}
            </div>

            <Link
              to="/admin/audit"
              className={cn(buttonVariants({ variant: 'ghost', size: 'sm' }), 'shrink-0')}
            >
              <span>{t('admin.overview.viewAll')}</span>
              <ArrowRight className="size-3.5 shrink-0 rtl:rotate-180" aria-hidden="true" />
            </Link>
          </div>
        </div>

        <Separator />

        {recentAuditQuery.isLoading ? (
          <div className="p-4 sm:p-5 flex flex-col gap-2.5">
            <Skeleton className="h-10 w-full rounded-lg" />
            <Skeleton className="h-10 w-full rounded-lg" />
            <Skeleton className="h-10 w-full rounded-lg" />
            <Skeleton className="h-10 w-full rounded-lg" />
          </div>
        ) : filteredEntries.length === 0 ? (
          <div className="p-4 sm:p-5">
            <EmptyState
              icon={<Activity className="size-4" aria-hidden="true" />}
              title={
                totalRecentCount === 0
                  ? t('admin.audit.empty')
                  : t('admin.overview.emptyFiltered')
              }
            />
          </div>
        ) : (
          <>
            {/* Mobile Stacked Card List (< md) — Zero Horizontal Overflow */}
            <div className="md:hidden divide-y divide-border/70">
              {filteredEntries.map((event) => {
                const parsedUa = parseUserAgent(event.user_agent)
                return (
                  <button
                    key={event.id}
                    type="button"
                    onClick={() => setSelectedEvent(event)}
                    className="w-full text-start flex flex-col gap-1.5 px-4 py-3.5 text-xs transition-colors hover:bg-muted/30 active:bg-muted/45 min-w-0 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <AuditEventBadge eventType={event.event_type} />
                      <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                        {formatRelativeTime(event.created_at, locale)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground min-w-0">
                      <span className="truncate min-w-0">
                        {parsedUa.summary || event.user_id || '—'}
                      </span>
                      <span className="flex items-center gap-1.5 shrink-0 font-mono" translate="no">
                        <span dir="ltr">{event.ip_address || '—'}</span>
                        <ChevronRight className="size-3.5 text-muted-foreground/70 rtl:rotate-180" aria-hidden="true" />
                      </span>
                    </div>
                  </button>
                )
              })}
            </div>

            {/* Desktop Fixed-Layout Full-Width Table (>= md) — Fits 100% Without Horizontal Scroll */}
            <div className="hidden md:block w-full">
              <table className="w-full table-fixed border-collapse text-xs">
                <thead>
                  <tr className="border-b bg-muted/30 font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                    <th className="w-[28%] px-5 py-2.5 text-start font-medium">
                      {t('admin.audit.eventColumn')}
                    </th>
                    <th className="w-[21%] px-3 py-2.5 text-start font-medium">
                      {t('admin.audit.userColumn')}
                    </th>
                    <th className="w-[20%] px-3 py-2.5 text-start font-medium">
                      {t('admin.overview.contextColumn')}
                    </th>
                    <th className="w-[14%] px-3 py-2.5 text-start font-medium">
                      {t('admin.audit.ipColumn')}
                    </th>
                    <th className="w-[12%] px-3 py-2.5 text-end font-medium">
                      {t('admin.audit.timeColumn')}
                    </th>
                    <th className="w-[5%] pe-4 ps-2 py-2.5 text-end font-medium">
                      <span className="sr-only">{t('admin.overview.inspectEvent')}</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {filteredEntries.map((event) => {
                    const parsedUa = parseUserAgent(event.user_agent)
                    return (
                      <tr
                        key={event.id}
                        tabIndex={0}
                        onClick={() => setSelectedEvent(event)}
                        onKeyDown={(e) => {
                          if (e.target !== e.currentTarget) return
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            setSelectedEvent(event)
                          }
                        }}
                        className="group cursor-pointer transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:bg-accent/50"
                      >
                        <td className="px-5 py-3 min-w-0">
                          <div className="min-w-0 max-w-full">
                            <AuditEventBadge
                              eventType={event.event_type}
                              title={t('admin.audit.clickToFilterEvent')}
                              onClick={() =>
                                void navigate(
                                  `/admin/audit?event_type=${encodeURIComponent(event.event_type)}`,
                                )
                              }
                            />
                          </div>
                        </td>
                        <td className="px-3 py-3 min-w-0">
                          <span
                            title={event.user_id || undefined}
                            dir="ltr"
                            className="block font-mono text-muted-foreground truncate"
                            translate="no"
                          >
                            {event.user_id || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-3 min-w-0">
                          <span
                            title={event.user_agent || undefined}
                            className="block text-muted-foreground truncate"
                          >
                            {parsedUa.summary || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-3 min-w-0">
                          <span
                            title={event.ip_address || undefined}
                            dir="ltr"
                            className="block font-mono text-muted-foreground truncate"
                            translate="no"
                          >
                            {event.ip_address || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-3 text-end min-w-0">
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <span className="block font-mono text-muted-foreground tabular-nums truncate cursor-default">
                                  {formatRelativeTime(event.created_at, locale)}
                                </span>
                              }
                            />
                            <TooltipContent>
                              {formatDateTime(event.created_at, locale, true)}
                            </TooltipContent>
                          </Tooltip>
                        </td>
                        <td className="pe-4 ps-2 py-3 text-end">
                          <span
                            aria-label={t('admin.overview.inspectEvent')}
                            className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground transition-colors group-hover:bg-accent group-hover:text-foreground"
                          >
                            <Eye className="size-3.5" aria-hidden="true" />
                          </span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onFilterEventType={(eventType) =>
          void navigate(`/admin/audit?event_type=${encodeURIComponent(eventType)}`)
        }
        onFilterUserId={(userId) =>
          void navigate(`/admin/audit?user_id=${encodeURIComponent(userId)}`)
        }
      />
    </FadeIn>
  )
}
