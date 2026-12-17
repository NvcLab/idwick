import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Eye, RefreshCw, Search, ShieldCheck, Users } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, type AdminUserSummaryDto } from '@/api/client'
import { DataTable } from '@/components/data-table/DataTable'
import { DataTablePagination } from '@/components/data-table/DataTablePagination'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { UserInspectorDialog } from '@/features/admin/users/UserInspectorDialog'
import { useDebounce } from '@/hooks/useDebounce'
import { formatDateTime } from '@/lib/format'
import { safeHttpsUrl } from '@/lib/security'

const PAGE_LIMIT = 20

export function UsersPage() {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebounce(search.trim(), 300)
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'user'>('all')
  const [offset, setOffset] = useState(0)
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null)

  const usersQuery = useQuery({
    queryKey: ['admin-users', debouncedSearch, roleFilter, offset],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/users', {
        params: {
          query: {
            search: debouncedSearch || undefined,
            role: roleFilter === 'all' ? undefined : roleFilter,
            limit: PAGE_LIMIT,
            offset,
          },
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const columns = useMemo<ColumnDef<AdminUserSummaryDto>[]>(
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
                <p className="font-medium truncate text-sm">{name}</p>
                {user.email ? (
                  <p className="text-xs text-muted-foreground truncate">{user.email}</p>
                ) : null}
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
            className="text-[11px]"
          >
            {row.original.role === 'admin' ? (
              <ShieldCheck className="size-3" aria-hidden="true" />
            ) : null}
            {t(`admin.users.role.${row.original.role}`, { defaultValue: row.original.role })}
          </Badge>
        ),
      },
      {
        accessorKey: 'created_at',
        header: () => t('admin.users.createdColumn'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {formatDateTime(row.original.created_at)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <Button
              type="button"
              variant="ghost"
              size="sm"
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
    [t],
  )

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('admin.users.title')}
          </h1>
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

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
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
            className="pl-9"
          />
        </div>

        <Select
          value={roleFilter}
          onValueChange={(value) => {
            if (value === 'all' || value === 'admin' || value === 'user') {
              setRoleFilter(value)
              setOffset(0)
            }
          }}
        >
          <SelectTrigger className="w-[160px]" aria-label={t('admin.users.roleColumn')}>
            <SelectValue>
              {roleFilter === 'all'
                ? t('admin.users.allRoles')
                : t(`admin.users.role.${roleFilter}`)}
            </SelectValue>
          </SelectTrigger>
          <SelectContent align="start" alignItemWithTrigger={false}>
            <SelectGroup>
              <SelectItem value="all">{t('admin.users.allRoles')}</SelectItem>
              <SelectItem value="admin">{t('admin.users.role.admin')}</SelectItem>
              <SelectItem value="user">{t('admin.users.role.user')}</SelectItem>
            </SelectGroup>
          </SelectContent>
        </Select>
      </div>

      <DataTable
        columns={columns}
        data={usersQuery.data?.users ?? []}
        isLoading={usersQuery.isLoading}
        getRowId={(row) => row.id}
        onRowClick={(row) => setSelectedUserId(row.id)}
        emptyState={
          <EmptyState
            icon={<Users className="size-5" aria-hidden="true" />}
            title={t('admin.users.empty')}
            description={t('admin.users.emptyDesc')}
            action={
              search || roleFilter !== 'all' ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setSearch('')
                    setRoleFilter('all')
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

      {usersQuery.data && usersQuery.data.total > 0 ? (
        <DataTablePagination
          offset={offset}
          limit={PAGE_LIMIT}
          total={usersQuery.data.total}
          onOffsetChange={setOffset}
          isFetching={usersQuery.isFetching}
        />
      ) : null}

      <UserInspectorDialog
        userId={selectedUserId}
        onClose={() => setSelectedUserId(null)}
      />
    </FadeIn>
  )
}
