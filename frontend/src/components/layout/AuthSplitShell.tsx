import type { ReactNode } from 'react'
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
  framed = true,
}: AuthSplitShellProps) {
  const { t } = useTranslation()
  const { config } = useBranding()

  return (
    <div className="flex min-h-[100dvh] min-w-0 flex-col bg-background overflow-x-clip">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:start-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
      >
        {t('common.skipToContent')}
      </a>

      {/* Strict Utilitarian Header Bar */}
      <header className="flex h-14 items-center justify-between gap-2 border-b border-border bg-card px-4 sm:px-6 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <BrandMark size="sm" />
          <EnvironmentBadge className="hidden xs:inline-flex sm:inline-flex" />
        </div>
        <ThemeLangMenu />
      </header>

      {/* Focused Centered Card */}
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

      {/* Protocol & Issuer Status Footer */}
      <footer className="border-t border-border/70 bg-card/60 px-4 py-3 text-center">
        <div className="mx-auto flex max-w-xl flex-wrap items-center justify-center gap-x-2 gap-y-1 font-mono text-[11px] text-muted-foreground">
          <span>{t('authShell.protocolMeta')}</span>
          <span aria-hidden="true">•</span>
          <span dir="ltr" translate="no" className="break-all">
            {config.issuer}
          </span>
        </div>
      </footer>
    </div>
  )
}
