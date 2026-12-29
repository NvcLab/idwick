export type TextDirection = 'ltr' | 'rtl'

export interface LocaleDefinition {
  code: string
  label: string
  dir: TextDirection
  loader: () => Promise<{ default: Record<string, unknown> }>
}

/**
 * ISO 639-1 / BCP-47 base language codes that render right-to-left.
 * Adding a new RTL locale (e.g. `ar`, `he`, `fa`) to `LOCALE_REGISTRY`
 * automatically activates `dir="rtl"` on `<html>`.
 */
export const RTL_LANGUAGE_CODES: ReadonlySet<string> = new Set([
  'ar',
  'ckb',
  'dv',
  'fa',
  'he',
  'iw',
  'ps',
  'sd',
  'ug',
  'ur',
  'yi',
])

/**
 * Single source of truth for bundled UI locales.
 * To add a new language in the future:
 * 1. Add `src/i18n/locales/<code>.json`
 * 2. Append one entry below.
 */
export const LOCALE_REGISTRY: readonly LocaleDefinition[] = [
  {
    code: 'en',
    label: 'English',
    dir: 'ltr',
    loader: () => import('./locales/en.json'),
  },
  {
    code: 'ru',
    label: 'Русский',
    dir: 'ltr',
    loader: () => import('./locales/ru.json'),
  },
] as const

export const DEFAULT_LOCALE_CODE = 'en'

export const SUPPORTED_LOCALE_CODES: readonly string[] = LOCALE_REGISTRY.map((l) => l.code)

const LOCALE_BY_CODE = new Map<string, LocaleDefinition>(
  LOCALE_REGISTRY.map((entry) => [entry.code.toLowerCase(), entry]),
)

export function getBaseLanguageCode(raw: string | null | undefined): string {
  return (raw ?? DEFAULT_LOCALE_CODE).trim().toLowerCase().split(/[-_]/)[0] || DEFAULT_LOCALE_CODE
}

export function resolveLocaleCode(
  raw: string | null | undefined,
  supportedCodes: readonly string[] = SUPPORTED_LOCALE_CODES,
): string {
  const normalized = (raw ?? DEFAULT_LOCALE_CODE).trim().toLowerCase()
  const exact = supportedCodes.find((code) => code.toLowerCase() === normalized)
  if (exact) return exact
  const base = getBaseLanguageCode(normalized)
  const byBase = supportedCodes.find((code) => getBaseLanguageCode(code) === base)
  if (byBase) return byBase
  return supportedCodes[0] ?? DEFAULT_LOCALE_CODE
}

export function getLocaleDefinition(code: string | null | undefined): LocaleDefinition {
  const resolved = resolveLocaleCode(code)
  return LOCALE_BY_CODE.get(resolved.toLowerCase()) ?? LOCALE_REGISTRY[0]!
}

export function getLanguageDirection(lang: string | null | undefined): TextDirection {
  const normalized = (lang ?? DEFAULT_LOCALE_CODE).trim().toLowerCase()
  const exact = LOCALE_BY_CODE.get(normalized)
  if (exact) return exact.dir
  const base = getBaseLanguageCode(normalized)
  const byBase = LOCALE_BY_CODE.get(base)
  if (byBase) return byBase.dir
  return RTL_LANGUAGE_CODES.has(base) ? 'rtl' : 'ltr'
}

export function syncDocumentDirection(lang: string | null | undefined): TextDirection {
  const dir = getLanguageDirection(lang)
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dir = dir
    document.documentElement.lang = resolveLocaleCode(lang)
  }
  return dir
}
