import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from '@tanstack/react-table'
import { Check, ChevronLeft, ChevronRight, Copy, RefreshCw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import {
  api,
  normalizeApiError,
  type AuditLogEntryDto,
} from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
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

const PAGE_SIZE = 25
const columnHelper = createColumnHelper<AuditLogEntryDto>()

export function AuditLogsTab() {
  const { t, i18n } = useTranslation()

  const [eventTypeInput, setEventTypeInput] = useState('')
  const [userIdInput, setUserIdInput] = useState('')
  const [appliedEventType, setAppliedEventType] = useState('')
  const [appliedUserId, setAppliedUserId] = useState('')
  const [offset, setOffset] = useState(0)
  const [selectedEntry, setSelectedEntry] = useState<AuditLogEntryDto | null>(null)
  const [copiedMeta, setCopiedMeta] = useState(false)

  const auditQuery = useQuery({
    queryKey: ['admin-audit-logs', appliedEventType, appliedUserId, offset],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/audit-logs', {
        params: {
          query: {
            event_type: appliedEventType || undefined,
            user_id: appliedUserId || undefined,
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

  const locale = i18n.resolvedLanguage

  const columns = useMemo(
    () => [
      columnHelper.accessor('created_at', {
        header: t('admin.audit.timestamp'),
        cell: (info) => (
          <span className="font-mono text-xs whitespace-nowrap tabular-nums">
            {formatDateTime(info.getValue(), locale, true)}
          </span>
        ),
      }),
      columnHelper.accessor('event_type', {
        header: t('admin.audit.eventType'),
        cell: (info) => (
          <Badge variant="outline" className="font-mono text-xs" translate="no">
            {info.getValue()}
          </Badge>
        ),
      }),
      columnHelper.accessor('user_id', {
        header: t('admin.audit.userId'),
        cell: (info) => (
          <span className="font-mono text-xs text-muted-foreground" translate="no">
            {info.getValue() ?? '—'}
          </span>
        ),
      }),
      columnHelper.accessor('ip_address', {
        header: 'IP',
        cell: (info) => (
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {info.getValue() ?? '—'}
          </span>
        ),
      }),
      columnHelper.accessor('metadata', {
        header: t('admin.audit.metadata'),
        cell: (info) => (
          <pre
            className="max-w-xs truncate font-mono text-[11px] text-muted-foreground"
            translate="no"
          >
            {JSON.stringify(info.getValue())}
          </pre>
        ),
      }),
    ],
    [t, locale],
  )

  const table = useReactTable({
    data: auditQuery.data?.entries ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  const total = auditQuery.data?.total ?? 0
  const hasPrev = offset > 0
  const hasNext = offset + PAGE_SIZE < total

  const openEntry = (entry: AuditLogEntryDto) => {
    setCopiedMeta(false)
    setSelectedEntry(entry)
  }

  const copyTimerRef = useRef<number | null>(null)
  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
    }
  }, [])

  const copyMetadata = async (entry: AuditLogEntryDto) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(entry.metadata, null, 2))
      setCopiedMeta(true)
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedMeta(false), 1800)
    } catch {
      // Ignore clipboard failures
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <ProblemAlert error={auditQuery.error ? normalizeApiError(auditQuery.error) : null} />

      <Card>
        <CardHeader className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2">
              {t('admin.audit.title')}
              <Badge variant="outline" className="tabular-nums">
                {total}
              </Badge>
            </CardTitle>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void auditQuery.refetch()}
            >
              <RefreshCw data-icon="inline-start" aria-hidden="true" />
              {t('common.refresh')}
            </Button>
          </div>
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              setAppliedEventType(eventTypeInput.trim())
              setAppliedUserId(userIdInput.trim())
              setOffset(0)
            }}
          >
            <Input
              aria-label={t('admin.audit.eventType')}
              autoComplete="off"
              spellCheck={false}
              className="w-56"
              placeholder={t('admin.audit.eventType')}
              value={eventTypeInput}
              onChange={(e) => setEventTypeInput(e.target.value)}
            />
            <Input
              aria-label={t('admin.audit.userId')}
              autoComplete="off"
              spellCheck={false}
              className="w-64 font-mono text-xs"
              placeholder={t('admin.audit.userId')}
              value={userIdInput}
              onChange={(e) => setUserIdInput(e.target.value)}
            />
            <Button type="submit" size="sm">
              {t('admin.audit.filter')}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setEventTypeInput('')
                setUserIdInput('')
                setAppliedEventType('')
                setAppliedUserId('')
                setOffset(0)
              }}
            >
              {t('admin.audit.clear')}
            </Button>
          </form>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {auditQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('common.loading')}
            </p>
          ) : (auditQuery.data?.entries ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('admin.audit.empty')}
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
                  <TableRow
                    key={row.id}
                    tabIndex={0}
                    role="button"
                    className="cursor-pointer hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    onClick={() => openEntry(row.original)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        openEntry(row.original)
                      }
                    }}
                  >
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

      {/* Audit Log Entry Detail Dialog */}
      <Dialog
        open={Boolean(selectedEntry)}
        onOpenChange={(open) => {
          if (!open) setSelectedEntry(null)
        }}
      >
        <DialogContent className="w-[calc(100vw-2rem)] sm:max-w-xl max-h-[85vh] overflow-y-auto">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="flex items-center gap-2 flex-wrap">
              <span>{t('admin.audit.detailTitle')}</span>
              {selectedEntry ? (
                <Badge variant="outline" className="font-mono text-xs" translate="no">
                  {selectedEntry.event_type}
                </Badge>
              ) : null}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs break-all" translate="no">
              {selectedEntry?.id}
            </DialogDescription>
          </DialogHeader>

          {selectedEntry ? (
            <div className="flex flex-col gap-4 min-w-0 text-sm">
              <div className="grid gap-2.5 rounded-lg border bg-muted/40 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('admin.audit.timestamp')}</span>
                  <span className="font-mono tabular-nums">
                    {formatDateTime(selectedEntry.created_at, locale, true)} (
                    {selectedEntry.created_at})
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('admin.audit.userId')}</span>
                  <span className="font-mono break-all" translate="no">
                    {selectedEntry.user_id ?? '—'}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('profile.ipAddress')}</span>
                  <span className="font-mono tabular-nums">
                    {selectedEntry.ip_address ?? '—'}
                  </span>
                </div>
                <div className="flex flex-col gap-1">
                  <span className="text-muted-foreground">{t('profile.userAgent')}</span>
                  <span className="font-mono break-all text-foreground">
                    {selectedEntry.user_agent ?? '—'}
                  </span>
                </div>
              </div>

              <Separator />

              <div className="flex flex-col gap-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <Label>{t('admin.audit.metadata')}</Label>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => void copyMetadata(selectedEntry)}
                  >
                    {copiedMeta ? (
                      <Check data-icon="inline-start" aria-hidden="true" />
                    ) : (
                      <Copy data-icon="inline-start" aria-hidden="true" />
                    )}
                    {copiedMeta ? t('common.copied') : t('common.copy')}
                  </Button>
                </div>
                <pre
                  className="w-full max-w-full rounded-md border bg-muted p-3 text-xs font-mono whitespace-pre-wrap break-words overflow-x-auto max-h-72"
                  translate="no"
                >
                  {JSON.stringify(selectedEntry.metadata, null, 2)}
                </pre>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  )
}
