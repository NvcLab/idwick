import { useState, type ReactNode } from 'react'
import { HelpCircle } from 'lucide-react'
import { buildFieldHelpAriaProps, toggleFieldHelpOpen } from '@/components/ui/field-help-utils'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

export interface FieldHelpProps {
  /** Help text or rich content displayed inside the tooltip/popover. */
  content: ReactNode
  /** Accessible label for the help trigger button. */
  label: string
  /** Optional tooltip placement side. Defaults to "top". */
  side?: 'top' | 'bottom' | 'left' | 'right'
  /** Optional extra classes on the trigger button. */
  className?: string
  /** Optional extra classes on the tooltip content popup. */
  contentClassName?: string
}

/**
 * Reusable contextual help icon (`?`) that opens on desktop hover/focus
 * and toggles cleanly on mobile tap.
 */
export function FieldHelp({
  content,
  label,
  side = 'top',
  className,
  contentClassName,
}: FieldHelpProps) {
  const [open, setOpen] = useState(false)
  const ariaProps = buildFieldHelpAriaProps(label, open)

  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger
        render={
          <button
            type="button"
            {...ariaProps}
            onClick={(event) => {
              event.preventDefault()
              event.stopPropagation()
              setOpen(toggleFieldHelpOpen)
            }}
            className={cn(
              'inline-flex size-4 shrink-0 items-center justify-center rounded-full text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 cursor-pointer',
              className,
            )}
          >
            <HelpCircle className="size-3.5" aria-hidden="true" />
          </button>
        }
      />
      <TooltipContent
        side={side}
        className={cn('max-w-xs text-start leading-relaxed', contentClassName)}
      >
        {content}
      </TooltipContent>
    </Tooltip>
  )
}
