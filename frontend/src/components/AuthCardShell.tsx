import type { ReactNode } from 'react'
import { Globe, Monitor, Moon, Sun } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { useBranding, type ThemeMode } from '@/lib/branding-context'

const THEME_ORDER: ThemeMode[] = ['system', 'light', 'dark']

export function ThemeAndLangControls() {
  const { i18n, t } = useTranslation()
  const { theme, setTheme } = useBranding()

  const nextTheme = () => {
    const idx = THEME_ORDER.indexOf(theme)
    const next = THEME_ORDER[(idx + 1) % THEME_ORDER.length] ?? 'system'
    setTheme(next)
  }

  const toggleLanguage = () => {
    const current = i18n.resolvedLanguage === 'ru' ? 'ru' : 'en'
    void i18n.changeLanguage(current === 'en' ? 'ru' : 'en')
  }

  const themeLabel = t(`common.theme.${theme}`)

  return (
    <div className="flex items-center gap-1.5">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={toggleLanguage}
        aria-label={t('common.language')}
        title={t('common.language')}
        className="h-8 px-2 text-xs font-medium"
      >
        <Globe data-icon="inline-start" aria-hidden="true" />
        {(i18n.resolvedLanguage ?? 'en').toUpperCase()}
      </Button>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        onClick={nextTheme}
        aria-label={themeLabel}
        title={themeLabel}
        className="size-8"
      >
        {theme === 'light' ? (
          <Sun aria-hidden="true" />
        ) : theme === 'dark' ? (
          <Moon aria-hidden="true" />
        ) : (
          <Monitor aria-hidden="true" />
        )}
      </Button>
    </div>
  )
}

export function AuthCardShell({ children }: { children: ReactNode }) {
  const { config, logoSrc } = useBranding()

  return (
    <div className="min-h-screen bg-muted/30 flex flex-col">
      <header className="flex items-center justify-between px-6 py-4">
        <div className="flex items-center gap-2.5">
          <img
            src={logoSrc}
            alt={config.brand_name}
            width={28}
            height={28}
            className="size-7 rounded-md object-contain"
          />
          <span className="text-sm font-semibold tracking-tight" translate="no">
            {config.brand_name}
          </span>
        </div>
        <ThemeAndLangControls />
      </header>
      <main id="main-content" className="flex-1 flex items-center justify-center p-4">
        <div className="w-full max-w-md">{children}</div>
      </main>
    </div>
  )
}
