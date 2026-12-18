import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  ArrowRight,
  Bot,
  ExternalLink,
  FlaskConical,
  KeyRound,
  Plus,
  Users,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { CopyButton, FadeIn } from '@/components/motion/MotionPrimitives'
import { buttonVariants } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { cn } from '@/lib/utils'

export function AdminOverviewPage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const clipboard = useClipboard()
  const navigate = useNavigate()
  const locale = i18n.resolvedLanguage

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/clients')
      if (res.error || !res.data) throw normalizeApiError(res.error, res.response.status)
      return res.data.clients
    },
  })

  const usersQuery = useQuery({
    queryKey: ['admin-users-count'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/users', {
        params: { query: { limit: 1, offset: 0 } },
      })
      if (res.error || !res.data) throw normalizeApiError(res.error, res.response.status)
      return res.data.total
    },
  })

  const botsQuery = useQuery({
    queryKey: ['admin-telegram-bots'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/telegram-bots')
      if (res.error || !res.data) throw normalizeApiError(res.error, res.response.status)
      return res.data.bots
    },
  })

  const recentAuditQuery = useQuery({
    queryKey: ['admin-audit-recent'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/audit-logs', {
        params: { query: { limit: 7, offset: 0 } },
      })
      if (res.error || !res.data) throw normalizeApiError(res.error, res.response.status)
      return res.data
    },
  })

  const issuerBase = config.issuer.replace(/\/$/, '')
  const endpoints = [
    { key: 'issuer', label: t('admin.overview.issuerUrl'), value: config.issuer },
    {
      key: 'discovery',
      label: t('admin.overview.discoveryUrl'),
      value: config.oidc_discovery_url,
    },
    {
      key: 'jwks',
      label: t('admin.overview.jwksUrl'),
      value: `${issuerBase}/.well-known/jwks.json`,
    },
    {
      key: 'docs',
      label: t('admin.overview.openApiUrl'),
      value: `${issuerBase}/docs`,
    },
  ]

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
      id: 'bots',
      label: t('admin.tabs.telegramBots'),
      value: botsQuery.data?.length,
      loading: botsQuery.isLoading,
      icon: Bot,
      to: '/admin/telegram-bots',
    },
    {
      id: 'audit',
      label: t('admin.tabs.audit'),
      value: recentAuditQuery.data?.total,
      loading: recentAuditQuery.isLoading,
      icon: Activity,
      to: '/admin/audit',
    },
  ]

  return (
    <FadeIn className="flex flex-col gap-5 sm:gap-6 min-w-0">
      {/* Header Row with Live Issuer Pill */}
      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-end justify-between gap-4 min-w-0">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5 sm:gap-3 min-w-0">
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {t('admin.title')}
            </h1>
            <div className="inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border bg-muted/35 pl-2.5 pr-1 py-0.5 text-xs text-muted-foreground">
              <span className="size-1.5 rounded-full bg-success shrink-0" aria-hidden="true" />
              <code
                className="font-mono text-[11px] truncate min-w-0 max-w-full sm:max-w-[240px]"
                translate="no"
              >
                {config.issuer}
              </code>
              <CopyButton
                copied={clipboard.isCopied('header-issuer')}
                onCopy={() => void clipboard.copy('header-issuer', config.issuer, t('common.copied'))}
                variant="ghost"
                size="icon-xs"
                ariaLabel={t('common.copy')}
                className="shrink-0"
              />
            </div>
          </div>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">{t('admin.subtitle')}</p>
        </div>

        <div className="grid grid-cols-2 gap-2 w-full sm:w-auto sm:flex sm:flex-wrap sm:items-center shrink-0">
          <Link
            to="/admin/tester"
            className={cn(
              buttonVariants({ variant: 'outline', size: 'sm' }),
              'h-10 sm:h-8 justify-center active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            <FlaskConical className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate">{t('admin.tabs.tester')}</span>
          </Link>
          <Link
            to="/admin/clients?new=1"
            className={cn(
              buttonVariants({ size: 'sm' }),
              'h-10 sm:h-8 justify-center active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            <Plus className="size-4 shrink-0" aria-hidden="true" />
            <span className="truncate">{t('admin.clients.create')}</span>
          </Link>
        </div>
      </div>

      {/* Hairline-Divided Operational Metrics Grid (2x2 mobile, 4-col desktop) */}
      <div className="rounded-xl border bg-border overflow-hidden">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-px">
          {metrics.map(({ id, label, value, loading, icon: Icon, to }) => (
            <Link
              key={id}
              to={to}
              className="group flex flex-col justify-between bg-card p-4 sm:p-5 min-w-0 transition-colors hover:bg-muted/30"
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
                  className="hidden sm:block size-3.5 shrink-0 opacity-0 -translate-x-1 transition-[opacity,transform] duration-150 group-hover:opacity-100 group-hover:translate-x-0 text-foreground"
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
          ))}
        </div>
      </div>

      {/* Asymmetric 2-Column Operational Workspace */}
      <div className="grid grid-cols-1 gap-5 sm:gap-6 lg:grid-cols-12 items-start">
        {/* Recent Security Activity */}
        <div className="lg:col-span-7 min-w-0 rounded-xl border bg-card overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-4 sm:px-5 py-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold">{t('admin.overview.recentAuditTitle')}</h2>
              <p className="mt-0.5 text-xs text-muted-foreground text-pretty">
                {t('admin.overview.recentAuditDesc')}
              </p>
            </div>
            <Link
              to="/admin/audit"
              className={cn(buttonVariants({ variant: 'ghost', size: 'sm' }), 'shrink-0')}
            >
              {t('admin.overview.viewAll')}
              <ArrowRight className="size-3.5" aria-hidden="true" />
            </Link>
          </div>

          <Separator />

          {recentAuditQuery.isLoading ? (
            <div className="p-4 sm:p-5 flex flex-col gap-2.5">
              <Skeleton className="h-10 w-full rounded-lg" />
              <Skeleton className="h-10 w-full rounded-lg" />
              <Skeleton className="h-10 w-full rounded-lg" />
            </div>
          ) : !recentAuditQuery.data?.entries.length ? (
            <div className="p-4 sm:p-5">
              <EmptyState
                icon={<Activity className="size-4" aria-hidden="true" />}
                title={t('admin.audit.empty')}
              />
            </div>
          ) : (
            <div>
              <div className="hidden sm:grid sm:grid-cols-[1fr_140px_110px] items-center gap-3 bg-muted/30 px-5 py-2 font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground border-b">
                <span>{t('admin.audit.eventColumn')}</span>
                <span>{t('admin.audit.ipColumn')}</span>
                <span className="text-right">{t('admin.audit.timeColumn')}</span>
              </div>
              <div className="divide-y">
                {recentAuditQuery.data.entries.map((event) => (
                  <div
                    key={event.id}
                    className="flex flex-col gap-1.5 sm:grid sm:grid-cols-[1fr_140px_110px] sm:items-center sm:gap-3 px-4 sm:px-5 py-3 text-xs transition-colors hover:bg-muted/25 min-w-0"
                  >
                    <div className="min-w-0 flex items-center justify-between gap-2 sm:block">
                      <AuditEventBadge
                        eventType={event.event_type}
                        title={t('admin.audit.clickToFilterEvent')}
                        onClick={() =>
                          void navigate(
                            `/admin/audit?event_type=${encodeURIComponent(event.event_type)}`,
                          )
                        }
                      />
                      <span className="sm:hidden font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                        {formatRelativeTime(event.created_at, locale)}
                      </span>
                    </div>
                    <span
                      className="font-mono text-muted-foreground truncate block"
                      translate="no"
                    >
                      {event.ip_address || '—'}
                    </span>
                    <div className="hidden sm:flex justify-end">
                      <Tooltip>
                        <TooltipTrigger
                          render={
                            <span className="font-mono text-muted-foreground tabular-nums shrink-0 cursor-default">
                              {formatRelativeTime(event.created_at, locale)}
                            </span>
                          }
                        />
                        <TooltipContent>
                          {formatDateTime(event.created_at, locale, true)}
                        </TooltipContent>
                      </Tooltip>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* OIDC Discovery & Endpoints */}
        <div className="lg:col-span-5 min-w-0 rounded-xl border bg-card overflow-hidden">
          <div className="px-4 sm:px-5 py-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <KeyRound className="size-4 text-primary shrink-0" aria-hidden="true" />
              {t('admin.overview.endpointsTitle')}
            </h2>
            <p className="mt-0.5 text-xs text-muted-foreground text-pretty">
              {t('admin.overview.endpointsDesc')}
            </p>
          </div>

          <Separator />

          <div className="p-4 sm:p-5 flex flex-col gap-3">
            {endpoints.map((ep) => (
              <div key={ep.key} className="flex flex-col gap-1 min-w-0">
                <p className="font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  {ep.label}
                </p>
                <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/35 px-3 py-2 min-w-0">
                  <code className="font-mono text-xs text-foreground truncate min-w-0" translate="no">
                    {ep.value}
                  </code>
                  <div className="flex items-center gap-1 shrink-0">
                    <CopyButton
                      copied={clipboard.isCopied(ep.key)}
                      onCopy={() => void clipboard.copy(ep.key, ep.value, t('common.copied'))}
                      variant="ghost"
                      size="icon-xs"
                      ariaLabel={t('common.copy')}
                    />
                    {ep.key === 'discovery' || ep.key === 'docs' ? (
                      <a
                        href={ep.value}
                        target="_blank"
                        rel="noreferrer"
                        aria-label={ep.label}
                        className={cn(buttonVariants({ variant: 'ghost', size: 'icon-xs' }))}
                      >
                        <ExternalLink className="size-3.5" aria-hidden="true" />
                      </a>
                    ) : null}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </FadeIn>
  )
}
