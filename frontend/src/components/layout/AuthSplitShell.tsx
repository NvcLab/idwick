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
      {/* Subtle 32px dot-grid texture */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-60 dark:opacity-45"
        style={{
          backgroundImage:
            'radial-gradient(circle, color-mix(in oklab, var(--foreground) 18%, transparent) 1px, transparent 1px)',
          backgroundSize: '32px 32px',
          maskImage: 'radial-gradient(ellipse 75% 70% at 50% 45%, black 25%, transparent 100%)',
          WebkitMaskImage:
            'radial-gradient(ellipse 75% 70% at 50% 45%, black 25%, transparent 100%)',
        }}
      />

      {/* Soft centered ambient ember glow behind card */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 h-[420px] w-[min(640px,92vw)] rounded-full blur-3xl opacity-45 dark:opacity-65"
        style={{
          background:
            'radial-gradient(ellipse at center, color-mix(in oklab, var(--primary) 10%, transparent) 0%, transparent 70%)',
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
        <FadeIn className="w-full max-w-[420px] min-w-0" y={8}>
          {framed ? (
            <div className="rounded-xl border border-border/90 bg-card/95 backdrop-blur-sm p-5 sm:p-7 shadow-sm dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05),0_24px_60px_-24px_rgba(0,0,0,0.85)]">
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
