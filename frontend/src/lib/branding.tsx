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

export function BrandingProvider({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation()
  const { data, isLoading } = useQuery({
    queryKey: ['ui-config'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/ui/config')
      if (res.error || !res.data) return DEFAULT_UI_CONFIG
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
      document.documentElement.style.setProperty('--primary-foreground', '#ffffff')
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
