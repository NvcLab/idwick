import { useRef, type PointerEvent, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface BackgroundDotsProps {
  children?: ReactNode
  className?: string
  interactive?: boolean
  dotSize?: number
  gap?: number
}

/**
 * Architectural dot-matrix background inspired by MIT Kokonut UI Background Dots.
 * Combines a crisp radial-masked dot field, a slow ambient primary glow, and a
 * subtle pointer-reactive spotlight on desktop while respecting `prefers-reduced-motion`.
 */
export function BackgroundDots({
  children,
  className,
  interactive = true,
  dotSize = 1.25,
  gap = 22,
}: BackgroundDotsProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    if (!interactive || !containerRef.current) return
    const rect = containerRef.current.getBoundingClientRect()
    const x = event.clientX - rect.left
    const y = event.clientY - rect.top
    containerRef.current.style.setProperty('--dot-x', `${x}px`)
    containerRef.current.style.setProperty('--dot-y', `${y}px`)
    containerRef.current.style.setProperty('--dot-spotlight-opacity', '1')
  }

  const handlePointerLeave = () => {
    if (!interactive || !containerRef.current) return
    containerRef.current.style.setProperty('--dot-spotlight-opacity', '0')
  }

  return (
    <div
      ref={containerRef}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      className={cn('relative overflow-hidden', className)}
      style={
        {
          '--dot-x': '50%',
          '--dot-y': '42%',
          '--dot-spotlight-opacity': '0',
        } as React.CSSProperties
      }
    >
      {/* Base dot-matrix grid with elliptical radial fade */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 animate-idwick-dots opacity-70 dark:opacity-55"
        style={{
          backgroundImage: `radial-gradient(circle, color-mix(in oklab, var(--foreground) 22%, transparent) ${dotSize}px, transparent ${dotSize}px)`,
          backgroundSize: `${gap}px ${gap}px`,
          maskImage: 'radial-gradient(ellipse 78% 72% at 50% 45%, black 35%, transparent 100%)',
          WebkitMaskImage:
            'radial-gradient(ellipse 78% 72% at 50% 45%, black 35%, transparent 100%)',
        }}
      />

      {/* Pointer-reactive ember-tinted dot highlight */}
      {interactive ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 transition-opacity duration-300"
          style={{
            opacity: 'var(--dot-spotlight-opacity)',
            backgroundImage: `radial-gradient(circle, color-mix(in oklab, var(--primary) 75%, transparent) ${dotSize + 0.35}px, transparent ${dotSize + 0.35}px)`,
            backgroundSize: `${gap}px ${gap}px`,
            maskImage:
              'radial-gradient(240px circle at var(--dot-x) var(--dot-y), black 0%, transparent 100%)',
            WebkitMaskImage:
              'radial-gradient(240px circle at var(--dot-x) var(--dot-y), black 0%, transparent 100%)',
          }}
        />
      ) : null}

      {/* Ambient primary radial glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-24 -left-24 size-[420px] rounded-full blur-3xl animate-idwick-ambient"
        style={{
          background:
            'radial-gradient(circle, color-mix(in oklab, var(--primary) 28%, transparent) 0%, transparent 70%)',
        }}
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -right-24 -bottom-24 size-[340px] rounded-full blur-3xl opacity-35"
        style={{
          background:
            'radial-gradient(circle, color-mix(in oklab, var(--warning) 22%, transparent) 0%, transparent 72%)',
        }}
      />

      {/* Content */}
      <div className="relative z-10 h-full">{children}</div>
    </div>
  )
}
