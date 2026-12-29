import { useCallback, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { Activity, ChevronRight, Filter, RefreshCw, UserSearch, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { normalizeApiError, type AuditLogEntryDto } from '@/api/client'
import { listAuditLogs } from '@/api/generated'
import { DataTable, type DataTableColumnDef } from '@/components/data-table/DataTable'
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
    queryFn: async ({ signal }) => {
      const res = await listAuditLogs(
        {
          event_type: urlEventType || undefined,
          user_id: urlUserId || undefined,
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

  const columns = useMemo<DataTableColumnDef<AuditLogEntryDto>[]>(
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
              className={`group/uid inline-flex max-w-full items-center gap-1 rounded border px-2 py-0.5 font-mono text-xs transition-colors duration-150 cursor-pointer ${
                active
                  ? 'border-primary/35 bg-primary/15 text-primary'
                  : 'border-border/80 bg-muted/40 text-muted-foreground hover:border-primary/50 hover:text-primary'
              }`}
              translate="no"
            >
              <span className="truncate max-w-[150px]">{uid}</span>
              <Filter
                className="size-3 shrink-0 opacity-0 transition-opacity duration-150 group-hover/uid:opacity-80"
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
          <code dir="ltr" className="font-mono text-xs text-muted-foreground" translate="no">
            {row.original.ip_address || '—'}
          </code>
        ),
      },
      {
        id: 'inspect',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: () => (
          <div className="flex items-center justify-end gap-1 text-xs text-muted-foreground">
            <span className="hidden lg:inline">{t('admin.users.inspect')}</span>
            <ChevronRight className="size-4 text-muted-foreground/60 rtl:rotate-180" aria-hidden="true" />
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
      <div className="rounded-xl border bg-card p-3.5 flex flex-col gap-3 min-w-0">
        <form
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-2.5 items-center"
          onSubmit={(event) => {
            event.preventDefault()
            applyFilters(eventTypeInput, userIdInput)
          }}
        >
          <div className="relative lg:col-span-5 min-w-0">
            <Filter
              className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 size-3.5 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              value={eventTypeInput}
              onChange={(e) => setDraftEventType(e.target.value)}
              placeholder={t('admin.audit.eventFilterPlaceholder')}
              className="ps-8 pe-7 h-10 sm:h-9 font-mono text-xs"
            />
            {eventTypeInput ? (
              <button
                type="button"
                aria-label={t('common.clear')}
                onClick={() => applyFilters('', urlUserId)}
                className="absolute end-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <div className="relative lg:col-span-4 min-w-0">
            <UserSearch
              className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 size-3.5 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              value={userIdInput}
              onChange={(e) => setDraftUserId(e.target.value)}
              placeholder={t('admin.audit.userFilterPlaceholder')}
              className="ps-8 pe-7 h-10 sm:h-9 font-mono text-xs"
            />
            {userIdInput ? (
              <button
                type="button"
                aria-label={t('common.clear')}
                onClick={() => applyFilters(urlEventType, '')}
                className="absolute end-2 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <div className="flex items-center gap-2 sm:col-span-2 lg:col-span-3 lg:justify-end">
            <Button type="submit" size="sm" variant="secondary" className="h-9 flex-1 sm:flex-initial">
              <Filter className="size-3.5" aria-hidden="true" />
              {t('common.filter')}
            </Button>

            {hasFilters ? (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="h-9"
                onClick={() => applyFilters('', '')}
              >
                <X className="size-3.5" aria-hidden="true" />
                {t('common.clear')}
              </Button>
            ) : null}
          </div>
        </form>

        {/* Active Filter Chips */}
        <AnimatePresence>
          {hasFilters ? (
            <m.div
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.16 }}
              className="flex flex-wrap items-center gap-2 pt-2 border-t border-border/60 text-xs min-w-0"
            >
              <span className="text-muted-foreground shrink-0">{t('admin.audit.activeFilters')}:</span>
              {urlEventType ? (
                <span className="inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 font-mono text-[11px] text-primary">
                  <span className="truncate" translate="no">
                    {urlEventType}
                  </span>
                  <button
                    type="button"
                    aria-label={t('common.clear')}
                    onClick={() => applyFilters('', urlUserId)}
                    className="shrink-0 rounded-full hover:bg-primary/20 p-0.5 transition-colors"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </span>
              ) : null}
              {urlUserId ? (
                <span className="inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 font-mono text-[11px] text-primary">
                  <span className="truncate" translate="no">
                    {urlUserId}
                  </span>
                  <button
                    type="button"
                    aria-label={t('common.clear')}
                    onClick={() => applyFilters(urlEventType, '')}
                    className="shrink-0 rounded-full hover:bg-primary/20 p-0.5 transition-colors"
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
        selectedRowId={selectedEvent?.id ?? null}
        onRowClick={(row) => setSelectedEvent(row)}
        renderMobileCard={(entry) => (
          <div className="flex flex-col gap-2.5 min-w-0">
            <div className="flex items-start justify-between gap-2 min-w-0">
              <div className="min-w-0 flex-1">
                <AuditEventBadge
                  eventType={entry.event_type}
                  active={urlEventType === entry.event_type}
                  title={t('admin.audit.clickToFilterEvent')}
                  onClick={() => handleQuickEventFilter(entry.event_type)}
                />
              </div>
              <div className="flex items-center gap-1 shrink-0 text-muted-foreground">
                <span className="font-mono text-[11px] tabular-nums whitespace-nowrap">
                  {formatRelativeTime(entry.created_at, locale)}
                </span>
                <ChevronRight className="size-3.5 text-muted-foreground/60 rtl:rotate-180" aria-hidden="true" />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border/60 text-xs min-w-0">
              {entry.user_id ? (
                <button
                  type="button"
                  title={t('admin.audit.clickToFilterUser')}
                  onClick={(event) => {
                    event.stopPropagation()
                    if (entry.user_id) handleQuickUserFilter(entry.user_id)
                  }}
                  className={`inline-flex max-w-full min-w-0 items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] transition-colors cursor-pointer ${
                    urlUserId === entry.user_id
                      ? 'border-primary/35 bg-primary/15 text-primary'
                      : 'border-border/80 bg-muted/40 text-muted-foreground hover:border-primary/50 hover:text-primary'
                  }`}
                  translate="no"
                >
                  <span className="truncate max-w-[170px]">{entry.user_id}</span>
                  <Filter className="size-2.5 shrink-0 opacity-70" aria-hidden="true" />
                </button>
              ) : (
                <span className="font-mono text-[11px] text-muted-foreground">—</span>
              )}
              <code className="font-mono text-[11px] text-muted-foreground break-all" translate="no">
                {entry.ip_address || '—'}
              </code>
            </div>
          </div>
        )}
        footer={
          auditQuery.data && auditQuery.data.total > 0 ? (
            <DataTablePagination
              embedded
              offset={offset}
              limit={PAGE_LIMIT}
              total={auditQuery.data.total}
              onOffsetChange={setOffset}
              isFetching={auditQuery.isFetching}
            />
          ) : undefined
        }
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

      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onFilterEventType={handleQuickEventFilter}
        onFilterUserId={handleQuickUserFilter}
      />
    </FadeIn>
  )
}
