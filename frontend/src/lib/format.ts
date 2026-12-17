import { formatDistanceToNow } from 'date-fns'
import { enUS, ru } from 'date-fns/locale'

export function formatDateTime(
  value: string | Date,
  locale?: string,
  withSeconds = false,
): string {
  const date = typeof value === 'string' ? new Date(value) : value
  if (Number.isNaN(date.getTime())) return '—'
  return new Intl.DateTimeFormat(locale || undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
  }).format(date)
}

/**
 * Formats a past or future timestamp as a human-friendly relative string
 * (e.g. "2 minutes ago", "in 29 days") localized to en / ru via date-fns.
 */
export function formatRelativeTime(value: string | Date, locale?: string): string {
  const date = typeof value === 'string' ? new Date(value) : value
  if (Number.isNaN(date.getTime())) return '—'
  const normalized = (locale ?? '').toLowerCase()
  const dateFnsLocale = normalized.startsWith('ru') ? ru : enUS
  return formatDistanceToNow(date, { addSuffix: true, locale: dateFnsLocale })
}
