import type { ReactNode } from 'react'
import { Globe, Monitor, Moon, Sun } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { DEFAULT_UI_CONFIG, useBranding, type ThemeMode } from '@/lib/branding-context'

const THEME_ORDER: ThemeMode[] = ['system', 'light', 'dark']

function resolveSelectedLanguageCode(
  currentLang: string | undefined,
  availableCodes: readonly string[],
): string {
  const normalized = (currentLang ?? 'en').trim().toLowerCase()
  const exact = availableCodes.find((code) => code.toLowerCase() === normalized)
  if (exact) return exact
  const base = normalized.split(/[-_]/)[0] ?? ''
  const byBase = availableCodes.find((code) => code.toLowerCase().split(/[-_]/)[0] === base)
  if (byBase) return byBase
  return availableCodes[0] ?? 'en'
}

export function ThemeAndLangControls() {
  const { i18n, t } = useTranslation()
  const { config, theme, setTheme } = useBranding()

  const languages =
    config.languages && config.languages.length > 0
      ? config.languages
      : DEFAULT_UI_CONFIG.languages
  const selectedCode = resolveSelectedLanguageCode(
    i18n.resolvedLanguage ?? i18n.language,
    languages.map((lang) => lang.code),
  )
  const selectedLang = languages.find((lang) => lang.code === selectedCode) ?? languages[0]

  const nextTheme = () => {
    const idx = THEME_ORDER.indexOf(theme)
    const next = THEME_ORDER[(idx + 1) % THEME_ORDER.length] ?? 'system'
    setTheme(next)
  }

  const themeLabel = t(`common.theme.${theme}`)

  return (
    <div className="flex items-center gap-1.5">
      <Select
        value={selectedCode}
        onValueChange={(value) => {
          if (value) {
            void i18n.changeLanguage(value)
          }
        }}
      >
        <SelectTrigger
          size="sm"
          aria-label={t('common.language')}
          title={t('common.language')}
          className="h-8 gap-1.5 border-transparent bg-transparent px-2 text-xs font-medium shadow-none hover:bg-accent hover:text-accent-foreground"
        >
          <Globe className="size-3.5 text-muted-foreground" aria-hidden="true" />
          <SelectValue>{selectedLang?.label ?? selectedCode.toUpperCase()}</SelectValue>
        </SelectTrigger>
        <SelectContent align="end" alignItemWithTrigger={false}>
          <SelectGroup>
            {languages.map((lang) => (
              <SelectItem key={lang.code} value={lang.code}>
                {lang.label}
              </SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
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
