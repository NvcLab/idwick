import type { ReactNode } from 'react'
import {
  flexRender,
  tableFeatures,
  useTable,
  type ColumnDef,
  type RowData,
} from '@tanstack/react-table'
import { useTranslation } from 'react-i18next'
import { TableRowsSkeleton } from '@/components/feedback/PageSkeleton'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { cn } from '@/lib/utils'

const dataTableFeatures = tableFeatures({})

export type DataTableFeatures = typeof dataTableFeatures

export type DataTableColumnDef<
  TData extends RowData,
  TValue = unknown,
> = ColumnDef<DataTableFeatures, TData, TValue>

interface DataTableProps<TData extends RowData> {
  columns: DataTableColumnDef<TData>[]
  data: TData[]
  isLoading?: boolean
  skeletonRows?: number
  emptyState: ReactNode
  onRowClick?: (row: TData) => void
  getRowId?: (row: TData) => string
  selectedRowId?: string | null
  renderMobileCard?: (row: TData, isSelected: boolean) => ReactNode
  footer?: ReactNode
  className?: string
}

const INTERACTIVE_TARGET_SELECTOR = 'a,button,input,select,textarea,summary,[role="button"],[role="link"]'

function isInteractiveTarget(target: EventTarget | null): boolean {
  return target instanceof Element && target.closest(INTERACTIVE_TARGET_SELECTOR) !== null
}

export function DataTable<TData extends RowData>({
  columns,
  data,
  isLoading = false,
  skeletonRows = 5,
  emptyState,
  onRowClick,
  getRowId,
  selectedRowId,
  renderMobileCard,
  footer,
  className,
}: DataTableProps<TData>) {
  const { t } = useTranslation()
  const table = useTable<DataTableFeatures, TData>({
    features: dataTableFeatures,
    data,
    columns,
    getRowId,
  })

  if (!isLoading && data.length === 0) {
    return <>{emptyState}</>
  }

  return (
    <div className={cn('rounded-xl border bg-card min-w-0 w-full overflow-hidden', className)}>
      {renderMobileCard ? (
        <div className="md:hidden divide-y divide-border/70">
          {isLoading ? (
            <div className="p-4 space-y-3">
              {Array.from({ length: skeletonRows }).map((_, idx) => (
                <div key={idx} className="space-y-2 rounded-lg border p-3.5">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-3 w-56" />
                </div>
              ))}
            </div>
          ) : (
            table.getRowModel().rows.map((row) => {
              const isSelected = Boolean(selectedRowId && row.id === selectedRowId)
              if (!onRowClick) {
                return (
                  <div
                    key={row.id}
                    className={cn(
                      'p-4 transition-colors duration-150 min-w-0',
                      isSelected && 'bg-primary/[0.06] border-l-2 border-l-primary',
                    )}
                  >
                    {renderMobileCard(row.original, isSelected)}
                  </div>
                )
              }
              return (
                <div
                  key={row.id}
                  className={cn(
                    'relative p-4 transition-colors duration-150 min-w-0 hover:bg-muted/35 active:bg-muted/50 focus-within:bg-accent/40',
                    isSelected && 'bg-primary/[0.06] border-l-2 border-l-primary',
                  )}
                >
                  <button
                    type="button"
                    aria-label={t('common.viewDetails')}
                    onClick={() => onRowClick(row.original)}
                    className="absolute inset-0 z-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  />
                  <div className="relative z-10 pointer-events-none [&_a]:pointer-events-auto [&_button]:pointer-events-auto [&_input]:pointer-events-auto [&_select]:pointer-events-auto [&_textarea]:pointer-events-auto">
                    {renderMobileCard(row.original, isSelected)}
                  </div>
                </div>
              )
            })
          )}
        </div>
      ) : null}

      <div className={cn('overflow-x-auto', renderMobileCard && 'hidden md:block')}>
        <Table>
          <TableHeader>
            {table.getHeaderGroups().map((headerGroup) => (
              <TableRow key={headerGroup.id} className="bg-muted/35 hover:bg-muted/35">
                {headerGroup.headers.map((header) => (
                  <TableHead
                    key={header.id}
                    className="font-mono text-[11px] font-medium uppercase tracking-wider text-muted-foreground whitespace-nowrap"
                  >
                    {header.isPlaceholder
                      ? null
                      : flexRender(header.column.columnDef.header, header.getContext())}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {isLoading ? (
              <TableRowsSkeleton columns={columns.length} rows={skeletonRows} />
            ) : (
              table.getRowModel().rows.map((row) => {
                const clickable = Boolean(onRowClick)
                const isSelected = Boolean(selectedRowId && row.id === selectedRowId)
                return (
                  <TableRow
                    key={row.id}
                    onClick={
                      clickable
                        ? (event) => {
                            if (isInteractiveTarget(event.target)) return
                            onRowClick?.(row.original)
                          }
                        : undefined
                    }
                    className={cn(
                      'transition-colors duration-150',
                      clickable && 'cursor-pointer',
                      isSelected && 'bg-primary/[0.07] hover:bg-primary/[0.09] border-l-2 border-l-primary',
                    )}
                  >
                    {row.getAllCells().map((cell) => (
                      <TableCell key={cell.id}>
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </TableCell>
                    ))}
                  </TableRow>
                )
              })
            )}
          </TableBody>
        </Table>
      </div>

      {footer ? (
        <div className="border-t bg-muted/20 px-4 py-3">{footer}</div>
      ) : null}
    </div>
  )
}
