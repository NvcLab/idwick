import { useBranding } from '@/lib/branding-context'
import { cn } from '@/lib/utils'

interface BrandMarkProps {
  size?: 'sm' | 'md' | 'lg'
  showName?: boolean
  badge?: string
  className?: string
}

const SIZE_MAP = {
  sm: { img: 'size-6', px: 24, text: 'text-sm' },
  md: { img: 'size-7', px: 28, text: 'text-base' },
  lg: { img: 'size-9', px: 36, text: 'text-lg' },
} as const

export function BrandMark({
  size = 'md',
  showName = true,
  badge,
  className,
}: BrandMarkProps) {
  const { config, logoSrc } = useBranding()
  const spec = SIZE_MAP[size]

  return (
    <div className={cn('inline-flex items-center gap-2.5 min-w-0', className)}>
      <div className="relative flex shrink-0 items-center justify-center rounded-lg bg-card p-1 ring-1 ring-border shadow-xs">
        <img
          src={logoSrc}
          alt={config.brand_name}
          width={spec.px}
          height={spec.px}
          className={cn(spec.img, 'object-contain')}
        />
      </div>
      {showName ? (
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={cn('font-semibold tracking-tight truncate text-foreground', spec.text)}
            translate="no"
          >
            {config.brand_name}
          </span>
          {badge ? (
            <span className="rounded-md bg-primary/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary ring-1 ring-primary/20">
              {badge}
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
