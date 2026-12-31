import { useCallback, useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { Activity, ChevronRight, Filter, RefreshCw, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { normalizeApiError, type AuditLogEntryDto } from '@/api/client'
import { listAuditLogs, listUsers } from '@/api/generated'
import { DataTable, type DataTableColumnDef } from '@/components/data-table/DataTable'
import { DataTablePagination } from '@/components/data-table/DataTablePagination'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { PageHeader } from '@/components/layout/PagePrimitives'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxGroup,
  ComboboxInput,
  ComboboxItem,
  ComboboxLabel,
  ComboboxList,
  ComboboxSeparator,
} from '@/components/ui/combobox'
import { FieldHelp } from '@/components/ui/field-help'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { AuditEventDialog } from '@/features/admin/audit/AuditEventDialog'
import {
  filterAuditEventCategories,
  formatUserOptionLabel,
  isKnownAuditEvent,
  isUuidLike,
} from '@/features/admin/audit/audit-filter-utils'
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
  const [userComboboxOpen, setUserComboboxOpen] = useState(false)
  const [offset, setOffset] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntryDto | null>(null)

  const eventTypeInput = draftEventType ?? urlEventType
  const userIdInput = draftUserId ?? urlUserId

  const userSearchQuery = userIdInput.trim()
  const usersQuery = useQuery({
    queryKey: ['admin-audit-user-search', userSearchQuery],
    enabled: userComboboxOpen || Boolean(userSearchQuery && !isUuidLike(userSearchQuery)),
    placeholderData: keepPreviousData,
    staleTime: 30_000,
    queryFn: async ({ signal }) => {
      const res = await listUsers(
        {
          q: userSearchQuery && !isUuidLike(userSearchQuery) ? userSearchQuery : undefined,
          limit: 10,
          offset: 0,
        },
        { signal },
      )
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.users
    },
  })

  const filteredEventGroups = useMemo(
    () => filterAuditEventCategories(eventTypeInput, t),
    [eventTypeInput, t],
  )
  const showCustomEventOption =
    Boolean(eventTypeInput.trim()) && !isKnownAuditEvent(eventTypeInput)
  const matchedUsers = usersQuery.data ?? []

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
    <FadeIn className="flex flex-col gap-5 min-w-0">
      <PageHeader
        title={t('admin.audit.title')}
        subtitle={t('admin.audit.subtitleInteractive')}
        badge={
          typeof auditQuery.data?.total === 'number' ? (
            <Badge variant="secondary" className="font-mono text-xs tabular-nums">
              {auditQuery.data.total}
            </Badge>
          ) : null
        }
        actions={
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
        }
      />

      <ProblemAlert error={auditQuery.error ? normalizeApiError(auditQuery.error) : null} />

      {/* Interactive Filter Card */}
      <div className="rounded-xl border bg-card p-3.5 flex flex-col gap-3 min-w-0">
        <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
          <span>{t('admin.audit.filtersTitle')}</span>
          <FieldHelp
            label={t('admin.audit.eventFilterHelpLabel')}
            content={t('admin.audit.eventFilterHelp')}
          />
        </div>
        <form
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-2.5 items-stretch sm:items-center"
          onSubmit={(event) => {
            event.preventDefault()
            applyFilters(eventTypeInput, userIdInput)
          }}
        >
          <div className="lg:col-span-5 min-w-0">
            <Combobox
              value={eventTypeInput || null}
              inputValue={eventTypeInput}
              filter={null}
              onInputValueChange={(next) => setDraftEventType(next)}
              onValueChange={(next) => {
                if (typeof next === 'string') {
                  applyFilters(next, userIdInput)
                } else if (next === null) {
                  applyFilters('', urlUserId)
                }
              }}
            >
              <ComboboxInput
                placeholder={t('admin.audit.eventFilterPlaceholder')}
                showClear={Boolean(eventTypeInput)}
                className="w-full h-10 sm:h-9 font-mono text-xs"
              />
              <ComboboxContent>
                <ComboboxList>
                  {filteredEventGroups.map((group, idx) => (
                    <div key={group.id}>
                      {idx > 0 ? <ComboboxSeparator /> : null}
                      <ComboboxGroup>
                        <ComboboxLabel>{t(group.labelKey)}</ComboboxLabel>
                        {group.events.map((ev) => (
                          <ComboboxItem key={ev.value} value={ev.value}>
                            <div className="flex flex-col min-w-0">
                              <span className="text-xs font-medium truncate">
                                {t(ev.labelKey)}
                              </span>
                              <span
                                dir="ltr"
                                translate="no"
                                className="font-mono text-[11px] text-muted-foreground truncate"
                              >
                                {ev.value}
                              </span>
                            </div>
                          </ComboboxItem>
                        ))}
                      </ComboboxGroup>
                    </div>
                  ))}
                  {showCustomEventOption ? (
                    <>
                      {filteredEventGroups.length > 0 ? <ComboboxSeparator /> : null}
                      <ComboboxGroup>
                        <ComboboxLabel>{t('admin.audit.customEventGroup')}</ComboboxLabel>
                        <ComboboxItem value={eventTypeInput.trim()}>
                          <span className="text-xs">
                            {t('admin.audit.useCustomEvent', { value: eventTypeInput.trim() })}
                          </span>
                        </ComboboxItem>
                      </ComboboxGroup>
                    </>
                  ) : null}
                  {filteredEventGroups.length === 0 && !showCustomEventOption ? (
                    <ComboboxEmpty>{t('admin.audit.noMatchingEvents')}</ComboboxEmpty>
                  ) : null}
                </ComboboxList>
              </ComboboxContent>
            </Combobox>
          </div>

          <div className="lg:col-span-4 min-w-0">
            <Combobox
              value={userIdInput || null}
              inputValue={userIdInput}
              filter={null}
              onOpenChange={setUserComboboxOpen}
              onInputValueChange={(next) => setDraftUserId(next)}
              onValueChange={(next) => {
                if (typeof next === 'string') {
                  applyFilters(eventTypeInput, next)
                } else if (next === null) {
                  applyFilters(urlEventType, '')
                }
              }}
            >
              <ComboboxInput
                placeholder={t('admin.audit.userFilterPlaceholder')}
                showClear={Boolean(userIdInput)}
                className="w-full h-10 sm:h-9 font-mono text-xs"
              />
              <ComboboxContent>
                <ComboboxList>
                  {matchedUsers.length > 0 ? (
                    <ComboboxGroup>
                      <ComboboxLabel>{t('admin.audit.matchingUsers')}</ComboboxLabel>
                      {matchedUsers.map((user) => {
                        const formatted = formatUserOptionLabel(user)
                        return (
                          <ComboboxItem key={user.id} value={user.id}>
                            <div className="flex flex-col min-w-0">
                              <span className="text-xs font-medium truncate">
                                {formatted.primary}
                              </span>
                              <span
                                dir="ltr"
                                translate="no"
                                className="font-mono text-[11px] text-muted-foreground truncate"
                              >
                                {formatted.secondary}
                              </span>
                            </div>
                          </ComboboxItem>
                        )
                      })}
                    </ComboboxGroup>
                  ) : null}
                  {userSearchQuery && isUuidLike(userSearchQuery) ? (
                    <>
                      {matchedUsers.length > 0 ? <ComboboxSeparator /> : null}
                      <ComboboxGroup>
                        <ComboboxLabel>{t('admin.audit.directUuidGroup')}</ComboboxLabel>
                        <ComboboxItem value={userSearchQuery}>
                          <span className="font-mono text-xs truncate" dir="ltr" translate="no">
                            {userSearchQuery}
                          </span>
                        </ComboboxItem>
                      </ComboboxGroup>
                    </>
                  ) : null}
                  {matchedUsers.length === 0 && !isUuidLike(userSearchQuery) ? (
                    <ComboboxEmpty>
                      {usersQuery.isFetching
                        ? t('common.loading')
                        : t('admin.audit.noMatchingUsers')}
                    </ComboboxEmpty>
                  ) : null}
                </ComboboxList>
              </ComboboxContent>
            </Combobox>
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
