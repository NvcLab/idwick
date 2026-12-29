import type { ReactNode } from 'react'
import { ArrowRight, type LucideIcon } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '@/lib/utils'

interface PageHeaderProps {
  title: string
  subtitle?: string
  badge?: ReactNode
  actions?: ReactNode
  className?: string
}

export function PageHeader({ title, subtitle, badge, actions, className }: PageHeaderProps) {
  return (
    <div
      className={cn(
        'flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between min-w-0',
        className,
      )}
    >
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground text-balance">
            {title}
          </h1>
          {badge}
        </div>
        {subtitle ? (
          <p className="text-sm text-muted-foreground text-pretty max-w-2xl">{subtitle}</p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      ) : null}
    </div>
  )
}

interface MetricTileProps {
  label: string
  value: string | number
  icon: LucideIcon
  to?: string
  hint?: string
  className?: string
}

export function MetricTile({ label, value, icon: Icon, to, hint, className }: MetricTileProps) {
  const inner = (
    <>
      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground min-w-0">
        <span className="flex items-center gap-1.5 min-w-0">
          <Icon
            className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary transition-colors"
            aria-hidden="true"
          />
          <span className="truncate font-medium">{label}</span>
        </span>
        {to ? (
          <ArrowRight
            className="size-3 shrink-0 opacity-0 group-hover:opacity-100 rtl:rotate-180 transition-opacity text-foreground"
            aria-hidden="true"
          />
        ) : null}
      </div>
      <div className="mt-3 flex items-baseline justify-between gap-2 min-w-0">
        <p className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
          {value}
        </p>
        {hint ? (
          <span className="text-[11px] text-muted-foreground truncate tabular-nums">{hint}</span>
        ) : null}
      </div>
    </>
  )

  const baseClass = cn(
    'group flex flex-col justify-between rounded-xl border border-border bg-card p-4 min-w-0 shadow-[0_1px_2px_rgba(12,15,22,0.03)] dark:shadow-none',
    to && 'transition-colors hover:border-foreground/25 hover:bg-muted/25',
    className,
  )

  if (to) {
    return (
      <Link to={to} className={baseClass}>
        {inner}
      </Link>
    )
  }
  return <div className={baseClass}>{inner}</div>
}

interface SectionCardProps {
  title: string
  description?: string
  icon?: LucideIcon
  headerActions?: ReactNode
  children: ReactNode
  contentClassName?: string
  className?: string
}

export function SectionCard({
  title,
  description,
  icon: Icon,
  headerActions,
  children,
  contentClassName,
  className,
}: SectionCardProps) {
  return (
    <section
      className={cn(
        'rounded-xl border border-border bg-card overflow-hidden min-w-0 shadow-[0_1px_2px_rgba(12,15,22,0.03)] dark:shadow-none',
        className,
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex items-start gap-2 min-w-0">
          {Icon ? (
            <Icon className="size-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
          ) : null}
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-foreground truncate">{title}</h2>
            {description ? (
              <p className="text-xs text-muted-foreground mt-0.5">{description}</p>
            ) : null}
          </div>
        </div>
        {headerActions ? (
          <div className="flex flex-wrap items-center gap-1.5 shrink-0">{headerActions}</div>
        ) : null}
      </div>
      <div className={cn('min-w-0', contentClassName)}>{children}</div>
    </section>
  )
}

interface DangerZoneCardProps {
  title: string
  description: string
  children: ReactNode
  className?: string
}

export function DangerZoneCard({
  title,
  description,
  children,
  className,
}: DangerZoneCardProps) {
  return (
    <section
      className={cn(
        'rounded-xl border border-destructive/35 bg-card overflow-hidden min-w-0',
        className,
      )}
    >
      <div className="border-b border-destructive/25 bg-destructive/6 px-4 py-3">
        <h2 className="text-sm font-semibold text-destructive">{title}</h2>
        <p className="text-xs text-muted-foreground mt-0.5">{description}</p>
      </div>
      <div className="p-4">{children}</div>
    </section>
  )
}
