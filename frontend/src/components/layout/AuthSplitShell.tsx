import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { BrandMark } from '@/components/branding/BrandMark'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { useBranding } from '@/lib/branding-context'

interface AuthSplitShellProps {
  children: ReactNode
  showcaseTitle?: string
  showcaseSubtitle?: string
  framed?: boolean
}

export function AuthSplitShell({
  children,
  framed = true,
}: AuthSplitShellProps) {
  const { t } = useTranslation()
  const { config } = useBranding()

  return (
    <div className="relative flex min-h-[100dvh] min-w-0 flex-col bg-background overflow-x-clip">
      {/* Subtle radial-masked 28px dot-grid texture */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-55 dark:opacity-40"
        style={{
          backgroundImage:
            'radial-gradient(circle, color-mix(in oklab, var(--foreground) 16%, transparent) 1px, transparent 1px)',
          backgroundSize: '28px 28px',
          maskImage: 'radial-gradient(ellipse 72% 68% at 50% 42%, black 22%, transparent 100%)',
          WebkitMaskImage:
            'radial-gradient(ellipse 72% 68% at 50% 42%, black 22%, transparent 100%)',
        }}
      />

      {/* Warm top-center radial ambient glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute left-1/2 -top-28 -translate-x-1/2 h-[380px] w-[min(680px,96vw)] rounded-full bg-primary/[0.08] dark:bg-primary/[0.09] blur-3xl"
      />

      {/* Soft warm secondary halo gently illuminating the centerpiece card */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 h-[420px] w-[min(560px,90vw)] rounded-full blur-3xl opacity-55 dark:opacity-70"
        style={{
          background:
            'radial-gradient(ellipse at center, color-mix(in oklab, var(--primary) 9%, transparent) 0%, color-mix(in oklab, var(--primary) 3%, transparent) 45%, transparent 74%)',
        }}
      />

      {/* Minimal Top Utility Bar */}
      <header className="relative z-10 flex items-center justify-between gap-2 px-4 py-3.5 sm:px-8 sm:py-4">
        <div className="min-w-0">
          <BrandMark size="sm" />
        </div>
        <ThemeLangMenu />
      </header>

      {/* Focused Centered Precision Card */}
      <main
        id="main-content"
        className="relative z-10 flex flex-1 flex-col items-center justify-center px-4 py-4 sm:px-6 sm:py-6"
      >
        <FadeIn className="w-full max-w-[432px] min-w-0" y={8}>
          {framed ? (
            <div className="relative overflow-hidden rounded-2xl border border-border/90 bg-card/95 backdrop-blur-md p-5 sm:p-8 shadow-[0_14px_42px_-18px_rgba(15,23,42,0.14),0_1px_3px_rgba(15,23,42,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_28px_72px_-24px_rgba(0,0,0,0.88)]">
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-foreground/15 dark:via-white/15 to-transparent"
              />
              {children}
            </div>
          ) : (
            children
          )}
        </FadeIn>
      </main>

      {/* Minimal Protocol Status Footer */}
      <footer className="relative z-10 px-4 pb-5 pt-2 text-center">
        <p className="font-mono text-[11px] text-muted-foreground/75 break-all">
          <span>{t('authShell.protocolMeta')}</span>
          <span className="mx-1.5" aria-hidden="true">
            •
          </span>
          <span translate="no">{config.issuer}</span>
        </p>
      </footer>
    </div>
  )
}
