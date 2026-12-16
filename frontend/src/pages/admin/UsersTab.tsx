import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from '@tanstack/react-table'
import { ChevronLeft, ChevronRight, Eye, Search, Shield, ShieldOff, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import {
  api,
  normalizeApiError,
  type AdminUserSummaryDto,
  type NormalizedApiError,
} from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { formatDateTime } from '@/lib/format'

const PAGE_SIZE = 20
const columnHelper = createColumnHelper<AdminUserSummaryDto>()

export function UsersTab() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()

  const [search, setSearch] = useState('')
  const [roleFilter, setRoleFilter] = useState<string>('all')
  const [offset, setOffset] = useState(0)
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null)
  const [confirmRevokeUserId, setConfirmRevokeUserId] = useState<string | null>(null)
  const [error, setError] = useState<NormalizedApiError | null>(null)

  const usersQuery = useQuery({
    queryKey: ['admin-users', search, roleFilter, offset],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/users', {
        params: {
          query: {
            q: search.trim() || undefined,
            role: roleFilter === 'all' ? undefined : roleFilter,
            limit: PAGE_SIZE,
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

  const detailQuery = useQuery({
    queryKey: ['admin-user-detail', selectedUserId],
    enabled: Boolean(selectedUserId),
    queryFn: async () => {
      if (!selectedUserId) throw new Error('missing id')
      const res = await api.GET('/api/v1/admin/users/{id}', {
        params: { path: { id: selectedUserId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const updateRoleMutation = useMutation({
    mutationFn: async ({ id, role }: { id: string; role: 'admin' | 'user' }) => {
      const res = await api.PATCH('/api/v1/admin/users/{id}/role', {
        params: { path: { id } },
        body: { role },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', selectedUserId] })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const revokeSessionsMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await api.POST('/api/v1/admin/users/{id}/revoke-sessions', {
        params: { path: { id } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setConfirmRevokeUserId(null)
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', selectedUserId] })
    },
    onError: (err) => {
      setConfirmRevokeUserId(null)
      setError(normalizeApiError(err))
    },
  })

  const locale = i18n.resolvedLanguage

  const columns = useMemo(
    () => [
      columnHelper.accessor('email', {
        header: 'User',
        cell: (info) => {
          const u = info.row.original
          return (
            <div className="min-w-0">
              <p className="font-medium text-sm truncate">
                {u.display_name ?? u.username ?? u.email ?? u.id}
              </p>
              <p className="text-xs text-muted-foreground font-mono truncate" translate="no">
                {u.email ?? u.id}
              </p>
            </div>
          )
        },
      }),
      columnHelper.accessor('role', {
        header: t('profile.role'),
        cell: (info) => (
          <Badge variant={info.getValue() === 'admin' ? 'default' : 'secondary'}>
            {info.getValue()}
          </Badge>
        ),
      }),
      columnHelper.accessor('created_at', {
        header: t('profile.createdAt'),
        cell: (info) => (
          <span className="text-xs text-muted-foreground tabular-nums">
            {formatDateTime(info.getValue(), locale)}
          </span>
        ),
      }),
      columnHelper.display({
        id: 'actions',
        header: () => <span className="sr-only">Actions</span>,
        cell: (info) => (
          <div className="text-right">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setSelectedUserId(info.row.original.id)}
            >
              <Eye data-icon="inline-start" aria-hidden="true" />
              {t('admin.users.inspect')}
            </Button>
          </div>
        ),
      }),
    ],
    [t, locale],
  )

  const table = useReactTable({
    data: usersQuery.data?.users ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  const total = usersQuery.data?.total ?? 0
  const hasPrev = offset > 0
  const hasNext = offset + PAGE_SIZE < total

  return (
    <div className="flex flex-col gap-4">
      <ProblemAlert
        error={error ?? (usersQuery.error ? normalizeApiError(usersQuery.error) : null)}
      />

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex items-center gap-2">
            {t('admin.users.title')}
            <Badge variant="outline" className="tabular-nums">
              {t('admin.users.total', { count: total })}
            </Badge>
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                aria-label={t('admin.users.searchPlaceholder')}
                className="pl-8 w-64"
                placeholder={t('admin.users.searchPlaceholder')}
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value)
                  setOffset(0)
                }}
              />
            </div>
            <Select
              value={roleFilter}
              onValueChange={(val) => {
                if (!val) return
                setRoleFilter(val)
                setOffset(0)
              }}
            >
              <SelectTrigger className="w-36" aria-label={t('profile.role')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{t('admin.users.allRoles')}</SelectItem>
                  <SelectItem value="admin">admin</SelectItem>
                  <SelectItem value="user">user</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {usersQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('common.loading')}
            </p>
          ) : (
            <Table>
              <TableHeader>
                {table.getHeaderGroups().map((hg) => (
                  <TableRow key={hg.id}>
                    {hg.headers.map((header) => (
                      <TableHead key={header.id}>
                        {flexRender(header.column.columnDef.header, header.getContext())}
                      </TableHead>
                    ))}
                  </TableRow>
                ))}
              </TableHeader>
              <TableBody>
                {table.getRowModel().rows.map((row) => (
                  <TableRow key={row.id}>
                    {row.getVisibleCells().map((cell) => (
                      <TableCell key={cell.id}>
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              size="icon"
              aria-label={t('common.prevPage')}
              disabled={!hasPrev}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
            >
              <ChevronLeft aria-hidden="true" />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon"
              aria-label={t('common.nextPage')}
              disabled={!hasNext}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
            >
              <ChevronRight aria-hidden="true" />
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* User Detail & Sessions Dialog */}
      <Dialog
        open={Boolean(selectedUserId)}
        onOpenChange={(open) => {
          if (!open) setSelectedUserId(null)
        }}
      >
        <DialogContent className="sm:max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="truncate">
              {detailQuery.data?.user.display_name ??
                detailQuery.data?.user.email ??
                selectedUserId}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs break-all" translate="no">
              {detailQuery.data?.user.id}
            </DialogDescription>
          </DialogHeader>

          {detailQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-4">{t('common.loading')}</p>
          ) : detailQuery.data ? (
            <div className="flex flex-col gap-4 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Badge
                    variant={
                      detailQuery.data.user.role === 'admin' ? 'default' : 'secondary'
                    }
                  >
                    {detailQuery.data.user.role}
                  </Badge>
                  {detailQuery.data.user.email ? (
                    <span className="text-sm break-all">{detailQuery.data.user.email}</span>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {detailQuery.data.user.role === 'admin' ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={updateRoleMutation.isPending}
                      onClick={() =>
                        updateRoleMutation.mutate({
                          id: detailQuery.data.user.id,
                          role: 'user',
                        })
                      }
                    >
                      <ShieldOff data-icon="inline-start" aria-hidden="true" />
                      {t('admin.users.demote')}
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={updateRoleMutation.isPending}
                      onClick={() =>
                        updateRoleMutation.mutate({
                          id: detailQuery.data.user.id,
                          role: 'admin',
                        })
                      }
                    >
                      <Shield data-icon="inline-start" aria-hidden="true" />
                      {t('admin.users.promote')}
                    </Button>
                  )}
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    disabled={revokeSessionsMutation.isPending}
                    onClick={() => setConfirmRevokeUserId(detailQuery.data.user.id)}
                  >
                    <Trash2 data-icon="inline-start" aria-hidden="true" />
                    {t('admin.users.revokeAllSessions')}
                  </Button>
                </div>
              </div>

              <Separator />

              <div className="flex flex-col gap-2">
                <p className="text-sm font-medium tabular-nums">
                  {t('admin.users.sessionsCount')} ({detailQuery.data.sessions.length})
                </p>
                {detailQuery.data.sessions.map((s) => (
                  <div
                    key={s.id}
                    className="rounded-md border p-2.5 text-xs flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="font-medium truncate">{s.user_agent ?? 'Unknown'}</p>
                      <p className="text-muted-foreground tabular-nums">
                        {s.ip_address ?? '—'} · {formatDateTime(s.created_at, locale)}
                      </p>
                    </div>
                    <Badge variant={s.revoked_at ? 'outline' : 'secondary'}>
                      {s.revoked_at ? t('admin.users.revoked') : t('admin.users.active')}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      {/* Confirm Revoke All Sessions Dialog */}
      <Dialog
        open={Boolean(confirmRevokeUserId)}
        onOpenChange={(open) => {
          if (!open) setConfirmRevokeUserId(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('admin.users.revokeAllSessions')}</DialogTitle>
            <DialogDescription>{t('common.confirmRevokeSessions')}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setConfirmRevokeUserId(null)}
            >
              {t('common.cancel')}
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={revokeSessionsMutation.isPending}
              onClick={() => {
                if (confirmRevokeUserId) {
                  revokeSessionsMutation.mutate(confirmRevokeUserId)
                }
              }}
            >
              {t('common.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
