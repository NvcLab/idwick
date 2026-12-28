import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import * as m from 'motion/react-m'
import { Activity, Ban, Clock, Eye, RefreshCw, Search, ShieldCheck, Users, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { normalizeApiError, type AdminUserSummaryDto } from '@/api/client'
import { listUsers } from '@/api/generated'
import { DataTable, type DataTableColumnDef } from '@/components/data-table/DataTable'
import { DataTablePagination } from '@/components/data-table/DataTablePagination'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { UserInspectorDialog } from '@/features/admin/users/UserInspectorDialog'
import { useDebounce } from '@/hooks/useDebounce'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { safeHttpsUrl } from '@/lib/security'
import { cn } from '@/lib/utils'

const PAGE_LIMIT = 20

const ROLE_TABS: readonly { id: 'all' | 'admin' | 'user'; labelKey: string }[] = [
  { id: 'all', labelKey: 'admin.users.allRoles' },
  { id: 'admin', labelKey: 'admin.users.role.admin' },
  { id: 'user', labelKey: 'admin.users.role.user' },
]

const STATUS_TABS: readonly {
  id: 'all' | 'active' | 'suspended' | 'banned' | 'pending_deletion'
  labelKey: string
}[] = [
  { id: 'all', labelKey: 'admin.users.allStatuses' },
  { id: 'active', labelKey: 'admin.users.status.active' },
  { id: 'suspended', labelKey: 'admin.users.status.suspended' },
  { id: 'banned', labelKey: 'admin.users.status.banned' },
  { id: 'pending_deletion', labelKey: 'admin.users.status.pending_deletion' },
]

function AccountStatusBadge({
  status,
  suspendedUntil,
  scheduledDeletionAt,
  locale,
}: {
  status: string
  suspendedUntil?: string | null
  scheduledDeletionAt?: string | null
  locale?: string
}) {
  const { t } = useTranslation()

  if (status === 'pending_deletion') {
    const badge = (
      <Badge
        variant="outline"
        className="text-[11px] shrink-0 gap-1 border-destructive/40 bg-destructive/10 text-destructive"
      >
        <Clock className="size-3" aria-hidden="true" />
        {t('admin.users.status.pending_deletion')}
      </Badge>
    )
    if (scheduledDeletionAt) {
      return (
        <Tooltip>
          <TooltipTrigger render={badge} />
          <TooltipContent>{formatDateTime(scheduledDeletionAt, locale, true)}</TooltipContent>
        </Tooltip>
      )
    }
    return badge
  }

  if (status === 'banned') {
    return (
      <Badge variant="destructive" className="text-[11px] shrink-0 gap-1">
        <Ban className="size-3" aria-hidden="true" />
        {t('admin.users.status.banned')}
      </Badge>
    )
  }

  if (status === 'suspended') {
    const badge = (
      <Badge
        variant="outline"
        className="text-[11px] shrink-0 gap-1 border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300"
      >
        <Clock className="size-3" aria-hidden="true" />
        {t('admin.users.status.suspended')}
      </Badge>
    )
    if (suspendedUntil) {
      return (
        <Tooltip>
          <TooltipTrigger render={badge} />
          <TooltipContent>{formatDateTime(suspendedUntil, locale, true)}</TooltipContent>
        </Tooltip>
      )
    }
    return badge
  }

  return (
    <Badge
      variant="outline"
      className="text-[11px] shrink-0 border-success/30 bg-success/10 text-success"
    >
      {t('admin.users.status.active')}
    </Badge>
  )
}

export function UsersPage() {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebounce(search.trim(), 300)
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'user'>('all')
  const [statusFilter, setStatusFilter] = useState<
    'all' | 'active' | 'suspended' | 'banned' | 'pending_deletion'
  >('all')
  const [offset, setOffset] = useState(0)
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null)

  const usersQuery = useQuery({
    queryKey: ['admin-users', debouncedSearch, roleFilter, statusFilter, offset],
    queryFn: async ({ signal }) => {
      const res = await listUsers(
        {
          q: debouncedSearch || undefined,
          role: roleFilter === 'all' ? undefined : roleFilter,
          status: statusFilter === 'all' ? undefined : statusFilter,
          limit: PAGE_LIMIT,
          offset,
        },
        { signal },
      )
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const columns = useMemo<DataTableColumnDef<AdminUserSummaryDto>[]>(
    () => [
      {
        id: 'user',
        header: () => t('admin.users.userColumn'),
        cell: ({ row }) => {
          const user = row.original
          const name = user.display_name || user.username || user.email || t('common.user')
          const avatarSrc = safeHttpsUrl(user.avatar_url)
          return (
            <div className="flex items-center gap-3 min-w-0">
              <Avatar className="size-8 shrink-0 ring-1 ring-border">
                {avatarSrc ? <AvatarImage src={avatarSrc} alt={name} /> : null}
                <AvatarFallback className="text-[11px] font-medium">
                  {name.slice(0, 2).toUpperCase()}
                </AvatarFallback>
              </Avatar>
              <div className="min-w-0">
                <p className="font-medium truncate text-sm text-foreground">{name}</p>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  {user.email ? <span className="truncate">{user.email}</span> : null}
                  {user.username ? (
                    <code className="font-mono text-[11px] opacity-80" translate="no">
                      @{user.username}
                    </code>
                  ) : null}
                </div>
              </div>
            </div>
          )
        },
      },
      {
        accessorKey: 'role',
        header: () => t('admin.users.roleColumn'),
        cell: ({ row }) => (
          <Badge
            variant={row.original.role === 'admin' ? 'default' : 'secondary'}
            className={cn(
              'text-[11px]',
              row.original.role === 'admin' &&
                'bg-primary/15 text-primary border border-primary/25 hover:bg-primary/15',
            )}
          >
            {row.original.role === 'admin' ? (
              <ShieldCheck className="size-3" aria-hidden="true" />
            ) : null}
            {t(`admin.users.role.${row.original.role}`, { defaultValue: row.original.role })}
          </Badge>
        ),
      },
      {
        accessorKey: 'status',
        header: () => t('admin.users.statusColumn'),
        cell: ({ row }) => (
          <AccountStatusBadge
            status={row.original.status}
            suspendedUntil={row.original.suspended_until}
            scheduledDeletionAt={row.original.scheduled_deletion_at}
            locale={locale}
          />
        ),
      },
      {
        accessorKey: 'created_at',
        header: () => t('admin.users.createdColumn'),
        cell: ({ row }) => (
          <Tooltip>
            <TooltipTrigger
              render={
                <span className="font-mono text-xs text-muted-foreground tabular-nums whitespace-nowrap cursor-default">
                  {formatRelativeTime(row.original.created_at, locale)}
                </span>
              }
            />
            <TooltipContent>
              {formatDateTime(row.original.created_at, locale, true)}
            </TooltipContent>
          </Tooltip>
        ),
      },
      {
        id: 'actions',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1">
            <Tooltip>
              <TooltipTrigger
                render={
                  <Link
                    to={`/admin/audit?user_id=${encodeURIComponent(row.original.id)}`}
                    onClick={(event) => event.stopPropagation()}
                    aria-label={t('admin.users.viewAudit')}
                    className={cn(
                      buttonVariants({ variant: 'ghost', size: 'icon-sm' }),
                      'text-muted-foreground hover:text-primary',
                    )}
                  />
                }
              >
                <Activity className="size-3.5" aria-hidden="true" />
              </TooltipTrigger>
              <TooltipContent>{t('admin.users.viewAudit')}</TooltipContent>
            </Tooltip>

            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="hover:bg-primary/10 hover:text-primary transition-colors"
              onClick={(event) => {
                event.stopPropagation()
                setSelectedUserId(row.original.id)
              }}
            >
              <Eye className="size-3.5" aria-hidden="true" />
              {t('admin.users.inspect')}
            </Button>
          </div>
        ),
      },
    ],
    [t, locale],
  )

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {t('admin.users.title')}
            </h1>
            {typeof usersQuery.data?.total === 'number' ? (
              <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                {usersQuery.data.total}
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {t('admin.users.subtitle')}
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void usersQuery.refetch()}
          disabled={usersQuery.isFetching}
        >
          <RefreshCw
            className={`size-3.5 ${usersQuery.isFetching ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          {t('common.refresh')}
        </Button>
      </div>

      <ProblemAlert error={usersQuery.error ? normalizeApiError(usersQuery.error) : null} />

      {/* Polished Toolbar: Debounced Search + Animated Segmented Role Switcher */}
      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-3">
        <div className="relative w-full sm:flex-1 sm:min-w-[220px] sm:max-w-sm">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 size-4 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
              setOffset(0)
            }}
            placeholder={t('admin.users.searchPlaceholder')}
            className="pl-9 pr-8 h-10 sm:h-9"
          />
          {search ? (
            <button
              type="button"
              onClick={() => {
                setSearch('')
                setOffset(0)
              }}
              aria-label={t('common.clear')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground transition-colors"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="tablist"
            aria-label={t('admin.users.statusColumn')}
            className="inline-flex w-full sm:w-auto max-w-full overflow-x-auto no-scrollbar items-center rounded-lg border bg-muted/40 p-1"
          >
            {STATUS_TABS.map((tab) => {
              const active = statusFilter === tab.id
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    setStatusFilter(tab.id)
                    setOffset(0)
                  }}
                  className={cn(
                    'relative flex-1 sm:flex-initial whitespace-nowrap rounded-md px-2.5 sm:px-3 py-1.5 sm:py-1 text-xs font-medium transition-colors duration-150',
                    active ? 'text-foreground' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {active ? (
                    <m.span
                      layoutId="users-status-filter"
                      transition={{ type: 'spring', stiffness: 440, damping: 34 }}
                      className="absolute inset-0 rounded-md bg-card shadow-2xs ring-1 ring-border/80"
                    />
                  ) : null}
                  <span className="relative z-10">{t(tab.labelKey)}</span>
                </button>
              )
            })}
          </div>

          <div
            role="tablist"
            aria-label={t('admin.users.roleColumn')}
            className="inline-flex w-full sm:w-auto max-w-full overflow-x-auto no-scrollbar items-center rounded-lg border bg-muted/40 p-1"
          >
            {ROLE_TABS.map((tab) => {
              const active = roleFilter === tab.id
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    setRoleFilter(tab.id)
                    setOffset(0)
                  }}
                  className={cn(
                    'relative flex-1 sm:flex-initial whitespace-nowrap rounded-md px-2.5 sm:px-3 py-1.5 sm:py-1 text-xs font-medium transition-colors duration-150',
                    active ? 'text-foreground' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {active ? (
                    <m.span
                      layoutId="users-role-filter"
                      transition={{ type: 'spring', stiffness: 440, damping: 34 }}
                      className="absolute inset-0 rounded-md bg-card shadow-2xs ring-1 ring-border/80"
                    />
                  ) : null}
                  <span className="relative z-10">{t(tab.labelKey)}</span>
                </button>
              )
            })}
          </div>
        </div>
      </div>

      <DataTable
        columns={columns}
        data={usersQuery.data?.users ?? []}
        isLoading={usersQuery.isLoading}
        getRowId={(row) => row.id}
        selectedRowId={selectedUserId}
        onRowClick={(row) => setSelectedUserId(row.id)}
        renderMobileCard={(user) => {
          const name = user.display_name || user.username || user.email || t('common.user')
          const avatarSrc = safeHttpsUrl(user.avatar_url)
          return (
            <div className="flex flex-col gap-3 min-w-0">
              <div className="flex items-start justify-between gap-2.5 min-w-0">
                <div className="flex items-center gap-2.5 min-w-0 flex-1">
                  <Avatar className="size-9 shrink-0 ring-1 ring-border">
                    {avatarSrc ? <AvatarImage src={avatarSrc} alt={name} /> : null}
                    <AvatarFallback className="text-[11px] font-medium">
                      {name.slice(0, 2).toUpperCase()}
                    </AvatarFallback>
                  </Avatar>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium truncate text-sm text-foreground">{name}</p>
                    {user.email ? (
                      <p className="text-xs text-muted-foreground truncate">{user.email}</p>
                    ) : null}
                    {user.username ? (
                      <code
                        className="block font-mono text-[11px] text-muted-foreground/85 truncate"
                        translate="no"
                      >
                        @{user.username}
                      </code>
                    ) : null}
                  </div>
                </div>
                <div className="flex flex-col items-end gap-1 shrink-0">
                  <Badge
                    variant={user.role === 'admin' ? 'default' : 'secondary'}
                    className={cn(
                      'text-[11px] shrink-0',
                      user.role === 'admin' &&
                        'bg-primary/15 text-primary border border-primary/25 hover:bg-primary/15',
                    )}
                  >
                    {user.role === 'admin' ? (
                      <ShieldCheck className="size-3" aria-hidden="true" />
                    ) : null}
                    {t(`admin.users.role.${user.role}`, { defaultValue: user.role })}
                  </Badge>
                  {user.status !== 'active' ? (
                    <AccountStatusBadge
                      status={user.status}
                      suspendedUntil={user.suspended_until}
                      locale={locale}
                    />
                  ) : null}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 pt-2 border-t border-border/60">
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {formatRelativeTime(user.created_at, locale)}
                </span>
                <div className="flex items-center gap-1">
                  <Link
                    to={`/admin/audit?user_id=${encodeURIComponent(user.id)}`}
                    onClick={(event) => event.stopPropagation()}
                    aria-label={t('admin.users.viewAudit')}
                    className={cn(
                      buttonVariants({ variant: 'ghost', size: 'icon-sm' }),
                      'text-muted-foreground hover:text-primary',
                    )}
                  >
                    <Activity className="size-3.5" aria-hidden="true" />
                  </Link>
                  <Button
                    type="button"
                    variant="secondary"
                    size="xs"
                    onClick={(event) => {
                      event.stopPropagation()
                      setSelectedUserId(user.id)
                    }}
                  >
                    <Eye className="size-3" aria-hidden="true" />
                    {t('admin.users.inspect')}
                  </Button>
                </div>
              </div>
            </div>
          )
        }}
        footer={
          usersQuery.data && usersQuery.data.total > 0 ? (
            <DataTablePagination
              embedded
              offset={offset}
              limit={PAGE_LIMIT}
              total={usersQuery.data.total}
              onOffsetChange={setOffset}
              isFetching={usersQuery.isFetching}
            />
          ) : undefined
        }
        emptyState={
          <EmptyState
            icon={<Users className="size-5" aria-hidden="true" />}
            title={t('admin.users.empty')}
            description={t('admin.users.emptyDesc')}
            action={
              search || roleFilter !== 'all' || statusFilter !== 'all' ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setSearch('')
                    setRoleFilter('all')
                    setStatusFilter('all')
                    setOffset(0)
                  }}
                >
                  {t('common.clear')}
                </Button>
              ) : undefined
            }
          />
        }
      />

      <UserInspectorDialog userId={selectedUserId} onClose={() => setSelectedUserId(null)} />
    </FadeIn>
  )
}
