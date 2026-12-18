import type { ReactNode } from 'react'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { EASE_PRECISION } from '@/components/motion/motion-tokens'
import { cn } from '@/lib/utils'

interface FadeInProps {
  children: ReactNode
  className?: string
  delay?: number
  y?: number
}

export function FadeIn({ children, className, delay = 0, y = 8 }: FadeInProps) {
  return (
    <m.div
      initial={{ opacity: 0, y }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.22, delay, ease: EASE_PRECISION }}
      className={className}
    >
      {children}
    </m.div>
  )
}

interface StaggerGroupProps {
  children: ReactNode
  className?: string
  stagger?: number
}

export function StaggerGroup({ children, className, stagger = 0.04 }: StaggerGroupProps) {
  return (
    <m.div
      initial="hidden"
      animate="visible"
      variants={{
        hidden: {},
        visible: {
          transition: {
            staggerChildren: stagger,
          },
        },
      }}
      className={className}
    >
      {children}
    </m.div>
  )
}

export function StaggerItem({
  children,
  className,
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <m.div
      variants={{
        hidden: { opacity: 0, y: 8 },
        visible: {
          opacity: 1,
          y: 0,
          transition: { duration: 0.24, ease: [0.22, 1, 0.36, 1] },
        },
      }}
      className={className}
    >
      {children}
    </m.div>
  )
}

interface CopyButtonProps {
  copied: boolean
  onCopy: () => void
  label?: string
  copiedLabel?: string
  ariaLabel?: string
  size?: 'xs' | 'sm' | 'icon' | 'icon-sm' | 'icon-xs'
  variant?: 'ghost' | 'outline' | 'secondary'
  className?: string
}

export function CopyButton({
  copied,
  onCopy,
  label,
  copiedLabel,
  ariaLabel,
  size = 'sm',
  variant = 'outline',
  className,
}: CopyButtonProps) {
  return (
    <Button
      type="button"
      variant={variant}
      size={size}
      onClick={onCopy}
      aria-label={ariaLabel ?? label ?? 'Copy'}
      className={cn(
        'active:scale-[0.97] transition-[transform,background-color,border-color,color] duration-150',
        copied && 'border-success/40 text-success',
        className,
      )}
    >
      <AnimatePresence mode="wait" initial={false}>
        {copied ? (
          <m.span
            key="check"
            initial={{ opacity: 0, scale: 0.7 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.7 }}
            transition={{ duration: 0.14 }}
            className="inline-flex items-center gap-1.5"
          >
            <Check className="size-3.5 shrink-0" aria-hidden="true" />
            {copiedLabel ? <span>{copiedLabel}</span> : null}
          </m.span>
        ) : (
          <m.span
            key="copy"
            initial={{ opacity: 0, scale: 0.7 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.7 }}
            transition={{ duration: 0.14 }}
            className="inline-flex items-center gap-1.5"
          >
            <Copy className="size-3.5 shrink-0" aria-hidden="true" />
            {label ? <span>{label}</span> : null}
          </m.span>
        )}
      </AnimatePresence>
    </Button>
  )
}

interface PulseDotProps {
  color?: 'success' | 'primary' | 'warning'
  className?: string
}

const PULSE_COLOR_MAP = {
  success: { ping: 'bg-success/60', dot: 'bg-success' },
  primary: { ping: 'bg-primary/60', dot: 'bg-primary' },
  warning: { ping: 'bg-warning/60', dot: 'bg-warning' },
} as const

export function PulseDot({ color = 'success', className }: PulseDotProps) {
  const palette = PULSE_COLOR_MAP[color]
  return (
    <span className={cn('relative inline-flex size-2 shrink-0', className)} aria-hidden="true">
      <span
        className={cn(
          'absolute inline-flex h-full w-full rounded-full opacity-75 animate-ping motion-reduce:animate-none',
          palette.ping,
        )}
      />
      <span className={cn('relative inline-flex size-2 rounded-full', palette.dot)} />
    </span>
  )
}
