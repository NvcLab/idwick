import { Filter } from 'lucide-react'
import { cn } from '@/lib/utils'

type EventTone = 'success' | 'danger' | 'warning' | 'neutral'

function classifyEventTone(eventType: string): EventTone {
  const lower = eventType.toLowerCase()
  if (
    lower === 'passkey.deleted' ||
    lower === 'passkey.login_failed' ||
    lower === 'mfa.totp.disabled' ||
    lower === 'mfa.verify.failed' ||
    lower === 'mfa.challenge.locked'
  ) {
    return 'danger'
  }
  if (
    lower === 'passkey.renamed' ||
    lower === 'mfa.backup_codes.regenerated' ||
    lower === 'mfa.preferences.updated' ||
    lower === 'mfa.challenge.issued'
  ) {
    return 'warning'
  }
  if (
    lower === 'passkey.registered' ||
    lower === 'passkey.login_succeeded' ||
    lower === 'mfa.totp.enabled' ||
    lower === 'mfa.verify.succeeded'
  ) {
    return 'success'
  }
  if (
    /(fail|denied|error|reject|revoke|delete|remove|invalid|blocked|reuse|expired)/.test(lower)
  ) {
    return 'danger'
  }
  if (/(rotate|rename|update|change|promote|demote|link|unlink|config|consent)/.test(lower)) {
    return 'warning'
  }
  if (/(success|succeeded|login|created|issued|register|verified|approved|start)/.test(lower)) {
    return 'success'
  }
  return 'neutral'
}

const TONE_CLASSES: Record<EventTone, string> = {
  success:
    'border-success/30 bg-success/10 text-success hover:bg-success/18 hover:border-success/50',
  danger:
    'border-destructive/30 bg-destructive/10 text-destructive hover:bg-destructive/18 hover:border-destructive/50',
  warning:
    'border-warning/35 bg-warning/10 text-warning hover:bg-warning/18 hover:border-warning/50',
  neutral:
    'border-border bg-muted/50 text-foreground hover:bg-accent hover:border-foreground/25',
}

const DOT_CLASSES: Record<EventTone, string> = {
  success: 'bg-success',
  danger: 'bg-destructive',
  warning: 'bg-warning',
  neutral: 'bg-muted-foreground',
}

interface AuditEventBadgeProps {
  eventType: string
  onClick?: () => void
  title?: string
  active?: boolean
  className?: string
}

export function AuditEventBadge({
  eventType,
  onClick,
  title,
  active = false,
  className,
}: AuditEventBadgeProps) {
  const tone = classifyEventTone(eventType)
  const interactive = Boolean(onClick)

  const content = (
    <>
      <span className={cn('size-1.5 rounded-full shrink-0', DOT_CLASSES[tone])} aria-hidden="true" />
      <span className="truncate" dir="ltr" translate="no">
        {eventType}
      </span>
      {interactive ? (
        <Filter
          className="size-3 shrink-0 opacity-0 -ms-0.5 transition-opacity duration-150 group-hover/evt:opacity-80"
          aria-hidden="true"
        />
      ) : null}
    </>
  )

  const sharedClasses = cn(
    'group/evt inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium transition-[background-color,border-color,transform,box-shadow] duration-150',
    TONE_CLASSES[tone],
    active && 'ring-2 ring-primary/40 ring-offset-1 ring-offset-background',
    className,
  )

  if (interactive) {
    return (
      <button
        type="button"
        title={title}
        onClick={(event) => {
          event.stopPropagation()
          onClick?.()
        }}
        className={cn(sharedClasses, 'cursor-pointer active:scale-[0.97]')}
      >
        {content}
      </button>
    )
  }

  return (
    <span title={title} className={sharedClasses}>
      {content}
    </span>
  )
}
