import { Check, Globe, Monitor, Moon, Sun } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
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

const THEME_OPTIONS: readonly { mode: ThemeMode; icon: typeof Monitor }[] = [
  { mode: 'system', icon: Monitor },
  { mode: 'light', icon: Sun },
  { mode: 'dark', icon: Moon },
]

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

  return (
    <div className="flex items-center gap-1 sm:gap-1.5 shrink-0">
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
          className="h-9 sm:h-8 gap-1 sm:gap-1.5 border-transparent bg-transparent px-1.5 sm:px-2 text-xs font-medium shadow-none hover:bg-accent hover:text-accent-foreground"
        >
          <Globe className="size-3.5 text-muted-foreground shrink-0" aria-hidden="true" />
          <SelectValue>
            <span className="sm:hidden uppercase font-mono text-[11px]">{selectedCode}</span>
            <span className="hidden sm:inline">
              {selectedLang?.label ?? selectedCode.toUpperCase()}
            </span>
          </SelectValue>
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

      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label={t(`common.theme.${theme}`)}
              title={t(`common.theme.${theme}`)}
              className="size-9 sm:size-8"
            />
          }
        >
          <CurrentThemeIcon className="size-4" aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-[144px]">
          {THEME_OPTIONS.map(({ mode, icon: Icon }) => {
            const active = theme === mode
            return (
              <DropdownMenuItem
                key={mode}
                onClick={() => setTheme(mode)}
                className="flex items-center justify-between gap-2"
              >
                <span className="flex items-center gap-2">
                  <Icon className="size-3.5 text-muted-foreground" aria-hidden="true" />
                  {t(`common.theme.${mode}`)}
                </span>
                {active ? <Check className="size-3.5 text-primary" aria-hidden="true" /> : null}
              </DropdownMenuItem>
            )
          })}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}
