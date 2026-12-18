import type { ReactNode } from 'react'
import { Lock, ShieldCheck, Sparkles } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { BackgroundDots } from '@/components/branding/BackgroundDots'
import { BrandMark } from '@/components/branding/BrandMark'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { FadeIn, StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { useBranding } from '@/lib/branding-context'

interface AuthSplitShellProps {
  children: ReactNode
  showcaseTitle?: string
  showcaseSubtitle?: string
}

export function AuthSplitShell({
  children,
  showcaseTitle,
  showcaseSubtitle,
}: AuthSplitShellProps) {
  const { t } = useTranslation()
  const { config } = useBranding()

  const headline = showcaseTitle ?? t('authShell.headline')
  const subtitle = showcaseSubtitle ?? t('authShell.subtitle', { brand: config.brand_name })

  const posturePills = [
    { icon: ShieldCheck, label: t('authShell.pillOidc') },
    { icon: Lock, label: t('authShell.pillCrypto') },
    { icon: Sparkles, label: t('authShell.pillPrivacy') },
  ]

  return (
    <div className="min-h-[100dvh] grid grid-cols-1 lg:grid-cols-[1.08fr_1fr] bg-background">
      {/* Left Architectural Showcase with Interactive Background Dots (Desktop) */}
      <BackgroundDots className="hidden lg:block border-r bg-muted/25 dark:bg-card/40">
        <div className="flex h-full flex-col justify-between p-10 xl:p-14">
          <FadeIn y={-6}>
            <BrandMark size="md" badge="OIDC" />
          </FadeIn>

          <div className="max-w-lg py-12">
            <FadeIn delay={0.05} y={12}>
              <h2 className="text-3xl xl:text-4xl font-semibold tracking-tight text-foreground text-balance leading-[1.15]">
                {headline}
              </h2>
            </FadeIn>
            <FadeIn delay={0.12} y={12}>
              <p className="mt-4 text-sm xl:text-base text-muted-foreground text-pretty leading-relaxed max-w-[50ch]">
                {subtitle}
              </p>
            </FadeIn>

            <StaggerGroup
              stagger={0.06}
              className="mt-8 flex flex-wrap items-center gap-2.5"
            >
              {posturePills.map(({ icon: Icon, label }) => (
                <StaggerItem key={label}>
                  <div className="inline-flex items-center gap-2 rounded-lg border bg-card/80 px-3 py-1.5 text-xs font-mono text-muted-foreground backdrop-blur-sm shadow-2xs">
                    <Icon className="size-3.5 text-primary shrink-0" aria-hidden="true" />
                    <span>{label}</span>
                  </div>
                </StaggerItem>
              ))}
            </StaggerGroup>
          </div>

          <FadeIn delay={0.18} y={6}>
            <div className="flex items-center justify-between gap-4 border-t border-border/60 pt-5 text-xs text-muted-foreground">
              <span className="font-mono truncate" translate="no">
                {config.issuer}
              </span>
              <span className="shrink-0 text-muted-foreground/80">
                {t('authShell.footerNote')}
              </span>
            </div>
          </FadeIn>
        </div>
      </BackgroundDots>

      {/* Right Focused Action Column (with subtle Background Dots on mobile header) */}
      <div className="relative flex min-h-[100dvh] min-w-0 flex-col bg-background overflow-x-clip">
        {/* Subtle mobile dot backdrop behind top area */}
        <BackgroundDots
          interactive={false}
          className="pointer-events-none absolute inset-x-0 top-0 h-56 lg:hidden opacity-75"
        />

        <header className="relative z-10 flex items-center justify-between gap-2 px-4 py-3.5 sm:px-8 sm:py-4">
          <div className="lg:hidden min-w-0">
            <BrandMark size="sm" />
          </div>
          <div className="hidden lg:block" />
          <ThemeLangMenu />
        </header>

        <main
          id="main-content"
          className="relative z-10 flex flex-1 flex-col items-center justify-center px-4 pb-8 pt-2 sm:px-8 sm:pb-10"
        >
          <FadeIn className="w-full max-w-[420px] min-w-0" y={10}>
            {children}
          </FadeIn>
        </main>

        <footer className="relative z-10 px-4 pb-5 text-center text-xs text-muted-foreground/80 lg:hidden">
          <span className="block font-mono break-all" translate="no">
            {config.issuer}
          </span>
        </footer>
      </div>
    </div>
  )
}
