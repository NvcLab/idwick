import i18n from 'i18next'
import LanguageDetector from 'i18next-browser-languagedetector'
import { initReactI18next } from 'react-i18next'

const SUPPORTED_LANGUAGES = ['en', 'ru'] as const
type SupportedLanguage = (typeof SUPPORTED_LANGUAGES)[number]

const STORAGE_KEY = 'idwick_ui_lang'

const localeLoaders: Record<SupportedLanguage, () => Promise<{ default: Record<string, unknown> }>> =
  {
    en: () => import('./locales/en.json'),
    ru: () => import('./locales/ru.json'),
  }

function normalizeLanguage(raw: string | null | undefined): SupportedLanguage {
  const base = (raw ?? 'en').trim().toLowerCase().split(/[-_]/)[0]
  return base === 'ru' ? 'ru' : 'en'
}

function detectInitialLanguage(): SupportedLanguage {
  try {
    const stored = typeof window !== 'undefined' ? window.localStorage.getItem(STORAGE_KEY) : null
    if (stored) {
      return normalizeLanguage(stored)
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  if (typeof navigator !== 'undefined') {
    const candidate = navigator.languages?.[0] ?? navigator.language
    if (candidate) {
      return normalizeLanguage(candidate)
    }
  }
  return 'en'
}

async function loadLocale(lang: SupportedLanguage): Promise<Record<string, unknown>> {
  const mod = await localeLoaders[lang]()
  return mod.default
}

let changeLanguageSeq = 0
const originalChangeLanguage = i18n.changeLanguage.bind(i18n)
i18n.changeLanguage = async (lng, callback) => {
  const seq = ++changeLanguageSeq
  if (lng) {
    const target = normalizeLanguage(lng)
    if (!i18n.hasResourceBundle(target, 'translation')) {
      const bundle = await loadLocale(target)
      i18n.addResourceBundle(target, 'translation', bundle, true, true)
    }
  }
  if (seq !== changeLanguageSeq) {
    return i18n.t
  }
  return originalChangeLanguage(lng, callback)
}

let initPromise: Promise<typeof i18n> | null = null

export function initI18n(): Promise<typeof i18n> {
  if (initPromise) return initPromise
  initPromise = (async () => {
    const initialLang = detectInitialLanguage()
    const initialBundle = await loadLocale(initialLang)

    await i18n
      .use(LanguageDetector)
      .use(initReactI18next)
      .init({
        lng: initialLang,
        resources: {
          [initialLang]: { translation: initialBundle },
        },
        fallbackLng: 'en',
        supportedLngs: [...SUPPORTED_LANGUAGES],
        nonExplicitSupportedLngs: true,
        interpolation: {
          escapeValue: false,
        },
        detection: {
          order: ['localStorage', 'navigator'],
          lookupLocalStorage: STORAGE_KEY,
          caches: ['localStorage'],
        },
      })

    return i18n
  })().catch((err: unknown) => {
    initPromise = null
    throw err
  })
  return initPromise
}

export default i18n
