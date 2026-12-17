import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, setCsrfCookieName } from '@/api/client'
import {
  BrandingContext,
  DEFAULT_UI_CONFIG,
  type ResolvedTheme,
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

function getSystemTheme(): ResolvedTheme {
  if (typeof window === 'undefined') return 'dark'
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

function applyThemeClass(resolved: ResolvedTheme): void {
  const root = document.documentElement
  root.classList.toggle('dark', resolved === 'dark')
  root.style.colorScheme = resolved
}

function parseHexRgb(hex: string): [number, number, number] {
  const r = Number.parseInt(hex.slice(1, 3), 16)
  const g = Number.parseInt(hex.slice(3, 5), 16)
  const b = Number.parseInt(hex.slice(5, 7), 16)
  return [r, g, b]
}

function rgbToHex(r: number, g: number, b: number): string {
  const clamp = (n: number) => Math.max(0, Math.min(255, Math.round(n)))
  return `#${[clamp(r), clamp(g), clamp(b)].map((c) => c.toString(16).padStart(2, '0')).join('')}`
}

function relativeLuminance(r: number, g: number, b: number): number {
  const toLinear = (c: number) => {
    const s = c / 255
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b)
}

/**
 * Gently lifts very dark custom primary colors in dark mode so buttons and
 * focus rings retain crisp readability against dark carbon surfaces.
 */
function calibratePrimaryColor(hex: string, resolved: ResolvedTheme): string {
  const [r, g, b] = parseHexRgb(hex)
  const lum = relativeLuminance(r, g, b)
  if (resolved === 'dark' && lum < 0.16) {
    const factor = 0.24
    return rgbToHex(r + (255 - r) * factor, g + (255 - g) * factor, b + (255 - b) * factor)
  }
  return hex
}

function contrastingForeground(hex: string): string {
  const [r, g, b] = parseHexRgb(hex)
  return relativeLuminance(r, g, b) > 0.42 ? '#09090b' : '#ffffff'
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation()
  const { data, isLoading } = useQuery({
    queryKey: ['ui-config'],
    queryFn: async ({ signal }) => {
      const res = await api.GET('/api/v1/ui/config', { signal })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      setCsrfCookieName(res.data.csrf_cookie_name)
      return res.data
    },
    staleTime: 5 * 60 * 1000,
    retry: 1,
  })

  const config = data ?? DEFAULT_UI_CONFIG
  const [userTheme, setUserTheme] = useState<ThemeMode | null>(() => readStoredTheme())
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(() => getSystemTheme())

  const theme: ThemeMode = useMemo(() => {
    if (userTheme) return userTheme
    if (config.default_theme === 'light' || config.default_theme === 'dark') {
      return config.default_theme
    }
    return 'system'
  }, [userTheme, config.default_theme])

  const resolvedTheme: ResolvedTheme = theme === 'system' ? systemTheme : theme

  const setTheme = (next: ThemeMode) => {
    setUserTheme(next)
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next)
    } catch {
      // Ignore storage errors
    }
  }

  useEffect(() => {
    if (typeof window === 'undefined') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = (event: MediaQueryListEvent) => {
      setSystemTheme(event.matches ? 'dark' : 'light')
    }
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [])

  useEffect(() => {
    applyThemeClass(resolvedTheme)
  }, [resolvedTheme])

  useEffect(() => {
    setCsrfCookieName(config.csrf_cookie_name)
    document.title = config.brand_name
    const rawPrimary = config.primary_color?.trim()
    const isDefaultBlueFallback = rawPrimary?.toLowerCase() === '#2563eb'
    const effectiveHex =
      rawPrimary && /^#[0-9a-fA-F]{6}$/.test(rawPrimary) && !isDefaultBlueFallback
        ? rawPrimary
        : null

    const root = document.documentElement.style
    if (effectiveHex) {
      const calibrated = calibratePrimaryColor(effectiveHex, resolvedTheme)
      const fg = contrastingForeground(calibrated)
      root.setProperty('--primary', calibrated)
      root.setProperty('--ring', calibrated)
      root.setProperty('--sidebar-primary', calibrated)
      root.setProperty('--sidebar-ring', calibrated)
      root.setProperty('--primary-foreground', fg)
      root.setProperty('--sidebar-primary-foreground', fg)
    } else {
      root.removeProperty('--primary')
      root.removeProperty('--ring')
      root.removeProperty('--sidebar-primary')
      root.removeProperty('--sidebar-ring')
      root.removeProperty('--primary-foreground')
      root.removeProperty('--sidebar-primary-foreground')
    }
  }, [config, resolvedTheme])

  useEffect(() => {
    document.documentElement.lang = i18n.resolvedLanguage ?? 'en'
  }, [i18n.resolvedLanguage])

  const logoSrc = safeHttpsUrl(config.logo_url) ?? '/logo.svg'

  return (
    <BrandingContext value={{ config, logoSrc, theme, resolvedTheme, setTheme, isLoading }}>
      {children}
    </BrandingContext>
  )
}
