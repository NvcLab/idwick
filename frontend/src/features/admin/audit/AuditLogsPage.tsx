import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Activity, Filter, RefreshCw, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, type AuditLogEntryDto } from '@/api/client'
import { DataTable } from '@/components/data-table/DataTable'
import { DataTablePagination } from '@/components/data-table/DataTablePagination'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
import { formatDateTime } from '@/lib/format'

const PAGE_LIMIT = 25

export function AuditLogsPage() {
  const { t } = useTranslation()
  const [eventTypeInput, setEventTypeInput] = useState('')
  const [userIdInput, setUserIdInput] = useState('')
  const [appliedFilters, setAppliedFilters] = useState({ eventType: '', userId: '' })
  const [offset, setOffset] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const auditQuery = useQuery({
    queryKey: ['admin-audit-logs', appliedFilters.eventType, appliedFilters.userId, offset],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/audit-logs', {
        params: {
          query: {
            event_type: appliedFilters.eventType || undefined,
            user_id: appliedFilters.userId || undefined,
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

  const columns = useMemo<ColumnDef<AuditLogEntryDto>[]>(
    () => [
      {
        accessorKey: 'created_at',
        header: () => t('admin.audit.timeColumn'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground tabular-nums whitespace-nowrap">
            {formatDateTime(row.original.created_at)}
          </span>
        ),
      },
      {
        accessorKey: 'event_type',
        header: () => t('admin.audit.eventColumn'),
        cell: ({ row }) => (
          <Badge variant="outline" className="font-mono text-[11px]" translate="no">
            {row.original.event_type}
          </Badge>
        ),
      },
      {
        accessorKey: 'user_id',
        header: () => t('admin.audit.userColumn'),
        cell: ({ row }) => (
          <code className="font-mono text-xs text-muted-foreground" translate="no">
            {row.original.user_id || '—'}
          </code>
        ),
      },
      {
        accessorKey: 'ip_address',
        header: () => t('admin.audit.ipColumn'),
        cell: ({ row }) => (
          <code className="font-mono text-xs text-muted-foreground" translate="no">
            {row.original.ip_address || '—'}
          </code>
        ),
      },
    ],
    [t],
  )

  const hasFilters = Boolean(appliedFilters.eventType || appliedFilters.userId)

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('admin.audit.title')}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {t('admin.audit.subtitle')}
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void auditQuery.refetch()}
          disabled={auditQuery.isFetching}
        >
          <RefreshCw
            className={`size-3.5 ${auditQuery.isFetching ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          {t('common.refresh')}
        </Button>
      </div>

      <ProblemAlert error={auditQuery.error ? normalizeApiError(auditQuery.error) : null} />

      <form
        className="flex flex-wrap items-center gap-2.5"
        onSubmit={(event) => {
          event.preventDefault()
          setAppliedFilters({
            eventType: eventTypeInput.trim(),
            userId: userIdInput.trim(),
          })
          setOffset(0)
        }}
      >
        <Input
          value={eventTypeInput}
          onChange={(e) => setEventTypeInput(e.target.value)}
          placeholder={t('admin.audit.eventFilterPlaceholder')}
          className="w-full sm:w-56 font-mono text-xs"
        />
        <Input
          value={userIdInput}
          onChange={(e) => setUserIdInput(e.target.value)}
          placeholder={t('admin.audit.userFilterPlaceholder')}
          className="w-full sm:w-64 font-mono text-xs"
        />
        <Button type="submit" size="sm" variant="secondary">
          <Filter className="size-3.5" aria-hidden="true" />
          {t('common.filter')}
        </Button>
        {hasFilters ? (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={() => {
              setEventTypeInput('')
              setUserIdInput('')
              setAppliedFilters({ eventType: '', userId: '' })
              setOffset(0)
            }}
          >
            <X className="size-3.5" aria-hidden="true" />
            {t('common.clear')}
          </Button>
        ) : null}
      </form>

      <DataTable
        columns={columns}
        data={auditQuery.data?.entries ?? []}
        isLoading={auditQuery.isLoading}
        getRowId={(row) => row.id}
        onRowClick={(row) => setSelectedEvent(row)}
        emptyState={
          <EmptyState
            icon={<Activity className="size-5" aria-hidden="true" />}
            title={t('admin.audit.empty')}
          />
        }
      />

      {auditQuery.data && auditQuery.data.total > 0 ? (
        <DataTablePagination
          offset={offset}
          limit={PAGE_LIMIT}
          total={auditQuery.data.total}
          onOffsetChange={setOffset}
          isFetching={auditQuery.isFetching}
        />
      ) : null}

      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
      />
    </FadeIn>
  )
}
