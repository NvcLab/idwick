import { ChevronLeft, ChevronRight } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'

interface DataTablePaginationProps {
  offset: number
  limit: number
  total: number
  onOffsetChange: (nextOffset: number) => void
  isFetching?: boolean
}

export function DataTablePagination({
  offset,
  limit,
  total,
  onOffsetChange,
  isFetching = false,
}: DataTablePaginationProps) {
  const { t } = useTranslation()

  const totalPages = Math.max(1, Math.ceil(total / limit))
  const currentPage = Math.min(totalPages, Math.floor(offset / limit) + 1)
  const rangeStart = total === 0 ? 0 : offset + 1
  const rangeEnd = Math.min(total, offset + limit)

  const canPrev = offset > 0
  const canNext = offset + limit < total

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 pt-2 text-xs text-muted-foreground">
      <div className="tabular-nums">
        {t('common.paginationRange', {
          from: rangeStart,
          to: rangeEnd,
          total,
        })}
      </div>
      <div className="flex items-center gap-2">
        <span className="font-mono tabular-nums text-muted-foreground">
          {t('common.paginationPage', { page: currentPage, pages: totalPages })}
        </span>
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={!canPrev || isFetching}
            onClick={() => onOffsetChange(Math.max(0, offset - limit))}
            aria-label={t('common.previousPage')}
          >
            <ChevronLeft className="size-4" aria-hidden="true" />
          </Button>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={!canNext || isFetching}
            onClick={() => onOffsetChange(offset + limit)}
            aria-label={t('common.nextPage')}
          >
            <ChevronRight className="size-4" aria-hidden="true" />
          </Button>
        </div>
      </div>
    </div>
  )
}
