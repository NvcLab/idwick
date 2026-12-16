import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api, setCsrfCookieName } from '@/api/client'
import {
  BrandingContext,
  DEFAULT_UI_CONFIG,
  type ThemeMode,
} from '@/lib/branding-context'
import { safeHttpsUrl } from '@/lib/security'

const THEME_STORAGE_KEY = 'idwick_ui_theme'

function readStoredTheme(): ThemeMode | null {
  try {
    const val = window.localStorage.getItem(THEME_STORAGE_KEY)
    if (val === 'light' || val === 'dark' || val === 'system') return val
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  return null
}

function applyThemeClass(mode: ThemeMode): void {
  const root = document.documentElement
  const prefersDark =
    typeof window !== 'undefined' &&
    window.matchMedia('(prefers-color-scheme: dark)').matches
  const useDark = mode === 'dark' || (mode === 'system' && prefersDark)
  root.classList.toggle('dark', useDark)
  root.style.colorScheme = useDark ? 'dark' : 'light'
}

function contrastingForeground(hex: string): string {
  const r = Number.parseInt(hex.slice(1, 3), 16) / 255
  const g = Number.parseInt(hex.slice(3, 5), 16) / 255
  const b = Number.parseInt(hex.slice(5, 7), 16) / 255
  const toLinear = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
  const luminance = 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b)
  return luminance > 0.36 ? '#0a0a0a' : '#ffffff'
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation()
  const { data, isLoading } = useQuery({
    queryKey: ['ui-config'],
    queryFn: async ({ signal }) => {
      const res = await api.GET('/api/v1/ui/config', { signal })
      if (res.error || !res.data) return DEFAULT_UI_CONFIG
      setCsrfCookieName(res.data.csrf_cookie_name)
      return res.data
    },
    staleTime: 5 * 60 * 1000,
    retry: false,
  })

  const config = data ?? DEFAULT_UI_CONFIG
  const [userTheme, setUserTheme] = useState<ThemeMode | null>(() => readStoredTheme())

  const theme: ThemeMode = useMemo(() => {
    if (userTheme) return userTheme
    if (config.default_theme === 'light' || config.default_theme === 'dark') {
      return config.default_theme
    }
    return 'system'
  }, [userTheme, config.default_theme])

  const setTheme = (next: ThemeMode) => {
    setUserTheme(next)
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next)
    } catch {
      // Ignore storage errors
    }
  }

  useEffect(() => {
    setCsrfCookieName(config.csrf_cookie_name)
    document.title = config.brand_name
    if (/^#[0-9a-fA-F]{6}$/.test(config.primary_color)) {
      document.documentElement.style.setProperty('--primary', config.primary_color)
      document.documentElement.style.setProperty('--ring', config.primary_color)
      document.documentElement.style.setProperty(
        '--primary-foreground',
        contrastingForeground(config.primary_color),
      )
    }
  }, [config])

  useEffect(() => {
    document.documentElement.lang = i18n.resolvedLanguage ?? 'en'
  }, [i18n.resolvedLanguage])

  useEffect(() => {
    applyThemeClass(theme)
    if (theme !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = () => applyThemeClass('system')
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [theme])

  const logoSrc = safeHttpsUrl(config.logo_url) ?? '/logo.svg'

  return (
    <BrandingContext value={{ config, logoSrc, theme, setTheme, isLoading }}>
      {children}
    </BrandingContext>
  )
}
