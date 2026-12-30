import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Clock,
  Globe,
  Laptop,
  MapPin,
  RefreshCw,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError } from '@/api/client'
import { getProfileActivity, type ProfileActivityEntryDto } from '@/api/generated'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { EmptyState } from '@/components/feedback/EmptyState'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { normalizeLocationLabel } from '@/lib/location'

type ActivityCategory = 'all' | 'auth' | 'security' | 'sessions' | 'account'

const CATEGORIES: readonly ActivityCategory[] = ['all', 'auth', 'security', 'sessions', 'account']
const PAGE_SIZE = 20

function formatEventLabel(
  t: ReturnType<typeof useTranslation>['t'],
  eventType: string,
): string {
  const key = eventType.replaceAll('.', '_')
  return t(`profile.activity.events.${key}`, {
    defaultValue: eventType.replaceAll('.', ' · '),
  })
}

function ActivityRow({
  entry,
  locale,
}: {
  entry: ProfileActivityEntryDto
  locale: string
}) {
  const { t } = useTranslation()

  return (
    <div className="flex flex-col gap-2 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between min-w-0">
      <div className="flex flex-col gap-1.5 min-w-0">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="text-sm font-medium text-foreground break-words">
            {formatEventLabel(t, entry.event_type)}
          </span>
          <AuditEventBadge eventType={entry.event_type} />
          <Badge variant="outline" className="text-[11px] font-normal">
            {t(`profile.activity.categories.${entry.category}`, {
              defaultValue: entry.category,
            })}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {entry.device_summary ? (
            <span className="inline-flex items-center gap-1">
              <Laptop className="size-3.5 shrink-0" aria-hidden="true" />
              <span>{entry.device_summary}</span>
            </span>
          ) : null}
          {entry.ip_address ? (
            <span dir="ltr" translate="no" className="inline-flex items-center gap-1 font-mono">
              <Globe className="size-3.5 shrink-0" aria-hidden="true" />
              <span>{entry.ip_address}</span>
            </span>
          ) : null}
          {normalizeLocationLabel(entry.location) ? (
            <span
              className="inline-flex items-center gap-1"
              title={t('profile.sessions.locationTooltip')}
            >
              <MapPin className="size-3.5 shrink-0" aria-hidden="true" />
              <span>{normalizeLocationLabel(entry.location)}</span>
            </span>
          ) : null}
          {entry.provider ? (
            <Badge variant="secondary" className="text-[10px] font-mono px-1.5 py-0">
              {entry.provider}
            </Badge>
          ) : null}
          {entry.method ? (
            <Badge variant="secondary" className="text-[10px] font-mono px-1.5 py-0">
              {entry.method}
            </Badge>
          ) : null}
        </div>
      </div>

      <Tooltip>
        <TooltipTrigger
          render={
            <span className="inline-flex items-center gap-1 text-xs text-muted-foreground shrink-0 cursor-default tabular-nums">
              <Clock className="size-3.5 shrink-0" aria-hidden="true" />
              <time dateTime={entry.occurred_at}>
                {formatRelativeTime(entry.occurred_at, locale)}
              </time>
            </span>
          }
        />
        <TooltipContent>{formatDateTime(entry.occurred_at, locale)}</TooltipContent>
      </Tooltip>
    </div>
  )
}

export function SecurityActivitySection() {
  const { t, i18n } = useTranslation()
  const [category, setCategory] = useState<ActivityCategory>('all')
  const [page, setPage] = useState(0)

  const offset = page * PAGE_SIZE

  const activityQuery = useQuery({
    queryKey: ['profile', 'activity', category, page],
    queryFn: async ({ signal }) => {
      const res = await getProfileActivity(
        {
          limit: PAGE_SIZE,
          offset,
          category: category === 'all' ? undefined : category,
        },
        { signal },
      )
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const handleCategoryChange = (next: ActivityCategory) => {
    setCategory(next)
    setPage(0)
  }

  const data = activityQuery.data
  const items = data?.items ?? []
  const total = data?.total ?? 0
  const hasPrev = page > 0
  const hasNext = offset + items.length < total
  const rangeStart = total === 0 ? 0 : offset + 1
  const rangeEnd = offset + items.length

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-w-0">
        <div
          className="flex flex-wrap items-center gap-1.5 min-w-0"
          role="group"
          aria-label={t('profile.activity.filterLabel')}
        >
          {CATEGORIES.map((cat) => (
            <Button
              key={cat}
              type="button"
              size="sm"
              variant={category === cat ? 'default' : 'outline'}
              onClick={() => handleCategoryChange(cat)}
            >
              {t(`profile.activity.categories.${cat}`)}
            </Button>
          ))}
        </div>

        <Button
          type="button"
          size="sm"
          variant="outline"
          className="w-full sm:w-auto shrink-0"
          onClick={() => void activityQuery.refetch()}
          disabled={activityQuery.isFetching}
        >
          <RefreshCw
            className={`size-3.5 ${activityQuery.isFetching ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          {t('common.refresh')}
        </Button>
      </div>

      <ProblemAlert
        error={activityQuery.error ? normalizeApiError(activityQuery.error) : null}
      />

      <div className="rounded-xl border bg-card overflow-hidden min-w-0">
        {activityQuery.isLoading ? (
          <div className="divide-y">
            {Array.from({ length: 5 }).map((_, idx) => (
              <div key={idx} className="p-4 flex items-center justify-between gap-4">
                <div className="flex flex-col gap-2 flex-1">
                  <Skeleton className="h-4 w-48" />
                  <Skeleton className="h-3 w-64" />
                </div>
                <Skeleton className="h-3 w-20" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Activity className="size-5" aria-hidden="true" />}
              title={t('profile.activity.emptyTitle')}
              description={t('profile.activity.emptyDesc')}
            />
          </div>
        ) : (
          <div className="divide-y">
            {items.map((entry) => (
              <ActivityRow key={entry.id} entry={entry} locale={i18n.language} />
            ))}
          </div>
        )}
      </div>

      {total > 0 ? (
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs text-muted-foreground min-w-0">
          <span className="tabular-nums">
            {t('profile.activity.showingRange', {
              start: rangeStart,
              end: rangeEnd,
              total,
            })}
          </span>
          <div className="flex items-center gap-2 w-full sm:w-auto">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="flex-1 sm:flex-none"
              disabled={!hasPrev || activityQuery.isFetching}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              <ChevronLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
              {t('common.previousPage')}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="flex-1 sm:flex-none"
              disabled={!hasNext || activityQuery.isFetching}
              onClick={() => setPage((p) => p + 1)}
            >
              {t('common.nextPage')}
              <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  )
}
