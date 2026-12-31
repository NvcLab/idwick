import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  classifyRedirectUri,
  stringToUriList,
  uriListToString,
  type RedirectUriKind,
} from '@/features/admin/clients/client-form-utils'
import { cn } from '@/lib/utils'

interface UriListInputProps {
  id: string
  value: string | undefined
  onChange: (next: string) => void
  placeholder?: string
  addLabel: string
  invalid?: boolean
  /** Ensures at least one empty row is visible initially (e.g. for required Redirect URIs). */
  minRows?: number
}

function getBadgeStyle(kind: RedirectUriKind): string {
  switch (kind) {
    case 'https':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
    case 'localhost':
      return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400'
    case 'native':
      return 'border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-400'
    case 'http':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
    case 'invalid':
      return 'border-destructive/40 bg-destructive/10 text-destructive'
    default:
      return ''
  }
}

export function UriListInput({
  id,
  value,
  onChange,
  placeholder,
  addLabel,
  invalid = false,
  minRows = 0,
}: UriListInputProps) {
  const { t } = useTranslation()
  const [rows, setRows] = useState<string[]>(() => {
    const parsed = stringToUriList(value)
    return parsed.length > 0 ? parsed : minRows > 0 ? [''] : []
  })
  const lastEmittedRef = useRef<string>(uriListToString(stringToUriList(value)))

  // Sync external resets (e.g. switching edited client, applying a preset or guided card).
  useEffect(() => {
    const incoming = uriListToString(stringToUriList(value))
    if (incoming !== lastEmittedRef.current) {
      lastEmittedRef.current = incoming
      const parsed = stringToUriList(value)
      setRows(parsed.length > 0 ? parsed : minRows > 0 ? [''] : [])
    }
  }, [value, minRows])

  const emit = (nextRows: string[]) => {
    setRows(nextRows)
    const serialized = uriListToString(nextRows)
    lastEmittedRef.current = serialized
    onChange(serialized)
  }

  const handleRowChange = (index: number, nextValue: string) => {
    const nextRows = rows.map((row, idx) => (idx === index ? nextValue : row))
    emit(nextRows)
  }

  const handleAddRow = () => {
    setRows((prev) => [...prev, ''])
  }

  const handleRemoveRow = (index: number) => {
    const nextRows = rows.filter((_, idx) => idx !== index)
    if (nextRows.length === 0 && minRows > 0) {
      emit([''])
    } else {
      emit(nextRows)
    }
  }

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>, index: number) => {
    if (event.key === 'Enter') {
      event.preventDefault()
      if (rows[index]?.trim()) {
        handleAddRow()
      }
    }
  }

  return (
    <div className="flex flex-col gap-2">
      {rows.map((row, index) => {
        const kind = classifyRedirectUri(row)
        const showBadge = kind !== 'empty'
        return (
          <div key={`${id}-row-${index}`} className="flex items-center gap-1.5 min-w-0">
            <div className="relative flex-1 min-w-0">
              <Input
                id={index === 0 ? id : `${id}-${index}`}
                value={row}
                onChange={(event) => handleRowChange(index, event.target.value)}
                onKeyDown={(event) => handleKeyDown(event, index)}
                placeholder={placeholder}
                dir="ltr"
                className={cn(
                  'font-mono text-xs',
                  showBadge && 'pe-20',
                  (kind === 'invalid' || (invalid && index === 0)) && 'border-destructive',
                )}
                aria-invalid={kind === 'invalid' || (invalid && index === 0)}
              />
              {showBadge ? (
                <Badge
                  variant="outline"
                  className={cn(
                    'pointer-events-none absolute end-2 top-1/2 -translate-y-1/2 px-1.5 py-0 text-[10px] font-medium',
                    getBadgeStyle(kind),
                  )}
                >
                  {t(`admin.clients.uriBadges.${kind}`)}
                </Badge>
              ) : null}
            </div>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="shrink-0 text-muted-foreground hover:text-destructive"
              onClick={() => handleRemoveRow(index)}
              aria-label={t('admin.clients.removeUri')}
            >
              <Trash2 className="size-3.5" aria-hidden="true" />
            </Button>
          </div>
        )
      })}

      <div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-8 gap-1.5 text-xs"
          onClick={handleAddRow}
        >
          <Plus className="size-3.5" aria-hidden="true" />
          {addLabel}
        </Button>
      </div>
    </div>
  )
}
