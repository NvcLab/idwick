import { useCallback, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { Activity, ChevronRight, Filter, RefreshCw, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { api, normalizeApiError, type AuditLogEntryDto } from '@/api/client'
import { DataTable } from '@/components/data-table/DataTable'
import { DataTablePagination } from '@/components/data-table/DataTablePagination'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
import { formatDateTime, formatRelativeTime } from '@/lib/format'

const PAGE_LIMIT = 25

export function AuditLogsPage() {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage
  const [searchParams, setSearchParams] = useSearchParams()

  const urlEventType = searchParams.get('event_type')?.trim() ?? ''
  const urlUserId = searchParams.get('user_id')?.trim() ?? ''

  // Track user draft edits separately from URL params to avoid sync-in-effect cascades
  const [draftEventType, setDraftEventType] = useState<string | null>(null)
  const [draftUserId, setDraftUserId] = useState<string | null>(null)
  const [offset, setOffset] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const eventTypeInput = draftEventType ?? urlEventType
  const userIdInput = draftUserId ?? urlUserId

  const applyFilters = useCallback(
    (nextEventType: string, nextUserId: string) => {
      const next = new URLSearchParams()
      if (nextEventType.trim()) next.set('event_type', nextEventType.trim())
      if (nextUserId.trim()) next.set('user_id', nextUserId.trim())
      setDraftEventType(null)
      setDraftUserId(null)
      setOffset(0)
      setSearchParams(next, { replace: true })
    },
    [setSearchParams],
  )

  const handleQuickEventFilter = useCallback(
    (eventType: string) => {
      applyFilters(eventType, urlUserId)
    },
    [applyFilters, urlUserId],
  )

  const handleQuickUserFilter = useCallback(
    (userId: string) => {
      applyFilters(urlEventType, userId)
    },
    [applyFilters, urlEventType],
  )

  const auditQuery = useQuery({
    queryKey: ['admin-audit-logs', urlEventType, urlUserId, offset],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/audit-logs', {
        params: {
          query: {
            event_type: urlEventType || undefined,
            user_id: urlUserId || undefined,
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
        accessorKey: 'event_type',
        header: () => t('admin.audit.eventColumn'),
        cell: ({ row }) => (
          <AuditEventBadge
            eventType={row.original.event_type}
            active={urlEventType === row.original.event_type}
            title={t('admin.audit.clickToFilterEvent')}
            onClick={() => handleQuickEventFilter(row.original.event_type)}
          />
        ),
      },
      {
        accessorKey: 'user_id',
        header: () => t('admin.audit.userColumn'),
        cell: ({ row }) => {
          const uid = row.original.user_id
          if (!uid) return <span className="font-mono text-xs text-muted-foreground">—</span>
          const active = urlUserId === uid
          return (
            <button
              type="button"
              title={t('admin.audit.clickToFilterUser')}
              onClick={(event) => {
                event.stopPropagation()
                handleQuickUserFilter(uid)
              }}
              className={`group/uid inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 font-mono text-xs transition-colors duration-150 cursor-pointer ${
                active
                  ? 'bg-primary/15 text-primary ring-1 ring-primary/30'
                  : 'text-muted-foreground hover:bg-accent hover:text-foreground'
              }`}
              translate="no"
            >
              <span className="truncate max-w-[150px]">{uid}</span>
              <Filter
                className="size-3 shrink-0 opacity-0 transition-opacity duration-150 group-hover/uid:opacity-75"
                aria-hidden="true"
              />
            </button>
          )
        },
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
      {
        id: 'inspect',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: () => (
          <div className="flex justify-end">
            <ChevronRight className="size-4 text-muted-foreground/60" aria-hidden="true" />
          </div>
        ),
      },
    ],
    [t, locale, urlEventType, urlUserId, handleQuickEventFilter, handleQuickUserFilter],
  )

  const hasFilters = Boolean(urlEventType || urlUserId)

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {t('admin.audit.title')}
            </h1>
            {typeof auditQuery.data?.total === 'number' ? (
              <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                {auditQuery.data.total}
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {t('admin.audit.subtitleInteractive')}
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

      {/* Interactive Filter Card */}
      <div className="rounded-xl border bg-card p-3.5 flex flex-col gap-3">
        <form
          className="flex flex-wrap items-center gap-2.5"
          onSubmit={(event) => {
            event.preventDefault()
            applyFilters(eventTypeInput, userIdInput)
          }}
        >
          <div className="relative w-full sm:w-60">
            <Filter
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 size-3.5 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              value={eventTypeInput}
              onChange={(e) => setDraftEventType(e.target.value)}
              placeholder={t('admin.audit.eventFilterPlaceholder')}
              className="pl-8 pr-7 font-mono text-xs"
            />
            {eventTypeInput ? (
              <button
                type="button"
                aria-label={t('common.clear')}
                onClick={() => applyFilters('', urlUserId)}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <div className="relative w-full sm:w-72">
            <Input
              value={userIdInput}
              onChange={(e) => setDraftUserId(e.target.value)}
              placeholder={t('admin.audit.userFilterPlaceholder')}
              className="pr-7 font-mono text-xs"
            />
            {userIdInput ? (
              <button
                type="button"
                aria-label={t('common.clear')}
                onClick={() => applyFilters(urlEventType, '')}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <Button type="submit" size="sm" variant="secondary">
            <Filter className="size-3.5" aria-hidden="true" />
            {t('common.filter')}
          </Button>

          {hasFilters ? (
            <Button type="button" size="sm" variant="ghost" onClick={() => applyFilters('', '')}>
              <X className="size-3.5" aria-hidden="true" />
              {t('common.clear')}
            </Button>
          ) : null}
        </form>

        {/* Active Filter Chips */}
        <AnimatePresence>
          {hasFilters ? (
            <m.div
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.16 }}
              className="flex flex-wrap items-center gap-2 pt-2 border-t border-border/60 text-xs"
            >
              <span className="text-muted-foreground">{t('admin.audit.activeFilters')}:</span>
              {urlEventType ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 font-mono text-[11px] text-primary">
                  <span translate="no">{urlEventType}</span>
                  <button
                    type="button"
                    aria-label={t('common.clear')}
                    onClick={() => applyFilters('', urlUserId)}
                    className="rounded-full hover:bg-primary/20 p-0.5 transition-colors"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </span>
              ) : null}
              {urlUserId ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 font-mono text-[11px] text-primary">
                  <span translate="no">{urlUserId}</span>
                  <button
                    type="button"
                    aria-label={t('common.clear')}
                    onClick={() => applyFilters(urlEventType, '')}
                    className="rounded-full hover:bg-primary/20 p-0.5 transition-colors"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </span>
              ) : null}
            </m.div>
          ) : null}
        </AnimatePresence>
      </div>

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
            action={
              hasFilters ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => applyFilters('', '')}
                >
                  {t('common.clear')}
                </Button>
              ) : undefined
            }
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
        onFilterEventType={handleQuickEventFilter}
        onFilterUserId={handleQuickUserFilter}
      />
    </FadeIn>
  )
}
