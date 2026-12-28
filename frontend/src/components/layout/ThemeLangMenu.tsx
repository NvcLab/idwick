import { ChevronDown, Globe, Monitor, Moon, Sun } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { DEFAULT_UI_CONFIG, useBranding, type ThemeMode } from '@/lib/branding-context'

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

const THEME_CYCLE: readonly ThemeMode[] = ['system', 'light', 'dark']

export function ThemeLangMenu() {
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

  const CurrentThemeIcon =
    theme === 'light' ? Sun : theme === 'dark' ? Moon : Monitor

  const handleCycleTheme = () => {
    const idx = THEME_CYCLE.indexOf(theme)
    const nextTheme = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length] ?? 'system'
    setTheme(nextTheme)
  }

  return (
    <div className="flex items-center gap-1 sm:gap-1.5 shrink-0">
      <div className="relative inline-flex h-9 sm:h-8 items-center rounded-md px-1.5 sm:px-2 text-xs font-medium text-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-within:ring-2 focus-within:ring-ring/50">
        <Globe className="size-3.5 text-muted-foreground shrink-0 pointer-events-none" aria-hidden="true" />
        <span className="ml-1 sm:ml-1.5 pointer-events-none select-none">
          <span className="sm:hidden uppercase font-mono text-[11px]">{selectedCode}</span>
          <span className="hidden sm:inline">
            {selectedLang?.label ?? selectedCode.toUpperCase()}
          </span>
        </span>
        <ChevronDown
          className="ml-0.5 sm:ml-1 size-3 text-muted-foreground shrink-0 pointer-events-none"
          aria-hidden="true"
        />
        <select
          aria-label={t('common.language')}
          title={t('common.language')}
          value={selectedCode}
          onChange={(event) => {
            const value = event.target.value
            if (value) {
              void i18n.changeLanguage(value)
            }
          }}
          className="absolute inset-0 size-full cursor-pointer opacity-0"
        >
          {languages.map((lang) => (
            <option key={lang.code} value={lang.code} className="bg-popover text-popover-foreground">
              {lang.label}
            </option>
          ))}
        </select>
      </div>

      <button
        type="button"
        onClick={handleCycleTheme}
        aria-label={t(`common.theme.${theme}`)}
        title={t(`common.theme.${theme}`)}
        className="inline-flex size-9 sm:size-8 items-center justify-center rounded-md text-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 cursor-pointer"
      >
        <CurrentThemeIcon className="size-4" aria-hidden="true" />
      </button>
    </div>
  )
}
