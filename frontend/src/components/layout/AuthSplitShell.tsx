import type { ReactNode } from 'react'
import { KeyRound, Lock, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { BrandMark } from '@/components/branding/BrandMark'
import { EnvironmentBadge } from '@/components/layout/EnvironmentBadge'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { useBranding } from '@/lib/branding-context'

interface AuthSplitShellProps {
  children: ReactNode
  showcaseTitle?: string
  showcaseSubtitle?: string
  framed?: boolean
}

export function AuthSplitShell({
  children,
  showcaseTitle,
  showcaseSubtitle,
  framed = true,
}: AuthSplitShellProps) {
  const { t } = useTranslation()
  const { config } = useBranding()

  const headline = showcaseTitle || t('authShell.headline')
  const subtitle = showcaseSubtitle || t('authShell.subtitle')

  return (
    <div className="min-h-[100dvh] min-w-0 bg-background lg:grid lg:grid-cols-12 overflow-x-clip">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:start-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
      >
        {t('common.skipToContent')}
      </a>

      {/* Left Utilitarian Context Panel (Desktop) */}
      <aside className="hidden lg:flex lg:col-span-5 flex-col justify-between border-e border-border bg-sidebar p-8 xl:p-10 min-w-0">
        <div className="flex items-center justify-between gap-3">
          <BrandMark size="sm" />
          <EnvironmentBadge hideInProduction />
        </div>

        <div className="max-w-md space-y-6">
          <div className="space-y-2.5">
            <h1 className="text-2xl xl:text-3xl font-semibold tracking-tight text-foreground text-balance">
              {headline}
            </h1>
            <p className="text-sm text-muted-foreground leading-relaxed text-pretty">
              {subtitle}
            </p>
          </div>

          <ul className="space-y-2.5 border-t border-border pt-5 text-xs text-muted-foreground">
            <li className="flex items-center gap-2.5">
              <ShieldCheck className="size-4 text-primary shrink-0" aria-hidden="true" />
              <span>{t('authShell.pillOidc')}</span>
            </li>
            <li className="flex items-center gap-2.5">
              <KeyRound className="size-4 text-primary shrink-0" aria-hidden="true" />
              <span>{t('authShell.pillCrypto')}</span>
            </li>
            <li className="flex items-center gap-2.5">
              <Lock className="size-4 text-primary shrink-0" aria-hidden="true" />
              <span>{t('authShell.pillPrivacy')}</span>
            </li>
          </ul>
        </div>

        <div className="border-t border-border pt-4 font-mono text-[11px] text-muted-foreground space-y-1">
          <p>{t('authShell.protocolMeta')}</p>
          <p dir="ltr" translate="no" className="truncate text-foreground/80">
            {config.issuer}
          </p>
        </div>
      </aside>

      {/* Right Focused Auth Surface */}
      <div className="flex min-h-[100dvh] lg:min-h-0 lg:col-span-7 flex-col min-w-0">
        <header className="flex h-14 items-center justify-between gap-2 border-b border-border lg:border-b-0 bg-card lg:bg-transparent px-4 sm:px-6 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0 lg:hidden">
            <BrandMark size="sm" />
            <EnvironmentBadge hideInProduction className="hidden xs:inline-flex sm:inline-flex" />
          </div>
          <div className="hidden lg:block" />
          <ThemeLangMenu />
        </header>

        <main
          id="main-content"
          className="flex flex-1 flex-col items-center justify-center px-4 py-6 sm:px-6 sm:py-10"
        >
          <div className="animate-idwick-fade-in-up w-full max-w-[432px] min-w-0">
            {framed ? (
              <div className="rounded-xl border border-border bg-card p-5 sm:p-7 shadow-xs">
                {children}
              </div>
            ) : (
              children
            )}
          </div>
        </main>

        <footer className="lg:hidden border-t border-border/70 bg-card/60 px-4 py-3 text-center">
          <div className="mx-auto flex max-w-xl flex-wrap items-center justify-center gap-x-2 gap-y-1 font-mono text-[11px] text-muted-foreground">
            <span>{t('authShell.protocolMeta')}</span>
            <span aria-hidden="true">•</span>
            <span dir="ltr" translate="no" className="break-all">
              {config.issuer}
            </span>
          </div>
        </footer>
      </div>
    </div>
  )
}
