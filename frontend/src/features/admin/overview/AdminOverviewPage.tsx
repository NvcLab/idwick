import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  ArrowRight,
  Bot,
  ExternalLink,
  FlaskConical,
  KeyRound,
  Users,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import {
  CopyButton,
  FadeIn,
  StaggerGroup,
  StaggerItem,
} from '@/components/motion/MotionPrimitives'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'
import { cn } from '@/lib/utils'

export function AdminOverviewPage() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const clipboard = useClipboard()
  const navigate = useNavigate()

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
      const res = await api.GET('/api/v1/admin/users', { params: { query: { limit: 1, offset: 0 } } })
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
        params: { query: { limit: 6, offset: 0 } },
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

  const kpis = [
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
    <FadeIn className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">{t('admin.title')}</h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">{t('admin.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            to="/admin/tester"
            className={cn(
              buttonVariants({ variant: 'outline', size: 'sm' }),
              'active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            <FlaskConical className="size-3.5" aria-hidden="true" />
            {t('admin.tabs.tester')}
          </Link>
          <Link
            to="/admin/clients"
            className={cn(
              buttonVariants({ size: 'sm' }),
              'active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            <AppWindow className="size-3.5" aria-hidden="true" />
            {t('admin.overview.manageClients')}
          </Link>
        </div>
      </div>

      {/* Live KPI Cards */}
      <StaggerGroup className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map(({ id, label, value, loading, icon: Icon, to }) => (
          <StaggerItem key={id}>
            <Link
              to={to}
              className="group block rounded-xl border bg-card p-5 transition-[border-color,background-color,transform] duration-150 hover:border-foreground/20 hover:bg-card/80 active:scale-[0.99]"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted-foreground">{label}</span>
                <div className="flex size-8 items-center justify-center rounded-lg border bg-muted/50 text-muted-foreground group-hover:text-primary group-hover:border-primary/30 transition-colors">
                  <Icon className="size-4" aria-hidden="true" />
                </div>
              </div>
              <div className="mt-3 flex items-baseline justify-between gap-2">
                {loading ? (
                  <Skeleton className="h-8 w-14" />
                ) : (
                  <span className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                    {value ?? '—'}
                  </span>
                )}
                <ArrowRight
                  className="size-4 text-muted-foreground/60 transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-foreground"
                  aria-hidden="true"
                />
              </div>
            </Link>
          </StaggerItem>
        ))}
      </StaggerGroup>

      {/* Asymmetric 2-Column Operational Workspace */}
      <div className="grid gap-6 lg:grid-cols-12 items-start">
        {/* Recent Audit Activity */}
        <Card className="lg:col-span-7 rounded-xl">
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">{t('admin.overview.recentAuditTitle')}</CardTitle>
              <CardDescription>{t('admin.overview.recentAuditDesc')}</CardDescription>
            </div>
            <Link
              to="/admin/audit"
              className={cn(buttonVariants({ variant: 'ghost', size: 'sm' }), 'shrink-0')}
            >
              {t('admin.overview.viewAll')}
              <ArrowRight className="size-3.5" aria-hidden="true" />
            </Link>
          </CardHeader>
          <CardContent>
            {recentAuditQuery.isLoading ? (
              <div className="flex flex-col gap-2.5">
                <Skeleton className="h-12 w-full rounded-lg" />
                <Skeleton className="h-12 w-full rounded-lg" />
                <Skeleton className="h-12 w-full rounded-lg" />
              </div>
            ) : !recentAuditQuery.data?.entries.length ? (
              <EmptyState
                icon={<Activity className="size-4" aria-hidden="true" />}
                title={t('admin.audit.empty')}
              />
            ) : (
              <div className="divide-y rounded-lg border bg-background/40">
                {recentAuditQuery.data.entries.map((event) => (
                  <div
                    key={event.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <AuditEventBadge
                        eventType={event.event_type}
                        title={t('admin.audit.clickToFilterEvent')}
                        onClick={() =>
                          void navigate(
                            `/admin/audit?event_type=${encodeURIComponent(event.event_type)}`,
                          )
                        }
                      />
                      <span
                        className="font-mono text-muted-foreground truncate max-w-[140px]"
                        translate="no"
                      >
                        {event.ip_address || '—'}
                      </span>
                    </div>
                    <span className="font-mono text-muted-foreground tabular-nums shrink-0">
                      {formatDateTime(event.created_at)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* OIDC Discovery & Endpoints */}
        <Card className="lg:col-span-5 rounded-xl">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              {t('admin.overview.endpointsTitle')}
            </CardTitle>
            <CardDescription>{t('admin.overview.endpointsDesc')}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {endpoints.map((ep) => (
              <div
                key={ep.key}
                className="flex items-center justify-between gap-2 rounded-lg border bg-muted/35 px-3 py-2"
              >
                <div className="min-w-0 flex-1">
                  <p className="text-[11px] font-medium text-muted-foreground">{ep.label}</p>
                  <p className="font-mono text-xs text-foreground truncate mt-0.5" translate="no">
                    {ep.value}
                  </p>
                </div>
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
            ))}
          </CardContent>
        </Card>
      </div>
    </FadeIn>
  )
}
