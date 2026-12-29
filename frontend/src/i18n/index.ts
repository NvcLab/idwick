import i18n from 'i18next'
import LanguageDetector from 'i18next-browser-languagedetector'
import { initReactI18next } from 'react-i18next'
import {
  DEFAULT_LOCALE_CODE,
  getLocaleDefinition,
  resolveLocaleCode,
  SUPPORTED_LOCALE_CODES,
  syncDocumentDirection,
} from './registry'

const STORAGE_KEY = 'idwick_ui_lang'

function detectInitialLanguage(): string {
  try {
    const stored = typeof window !== 'undefined' ? window.localStorage.getItem(STORAGE_KEY) : null
    if (stored) {
      return resolveLocaleCode(stored)
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  if (typeof navigator !== 'undefined') {
    const candidate = navigator.languages?.[0] ?? navigator.language
    if (candidate) {
      return resolveLocaleCode(candidate)
    }
  }
  return DEFAULT_LOCALE_CODE
}

async function loadLocale(lang: string): Promise<Record<string, unknown>> {
  const def = getLocaleDefinition(lang)
  const mod = await def.loader()
  return mod.default
}

let changeLanguageSeq = 0
const originalChangeLanguage = i18n.changeLanguage.bind(i18n)
i18n.changeLanguage = async (lng, callback) => {
  const seq = ++changeLanguageSeq
  const target = lng ? resolveLocaleCode(lng) : DEFAULT_LOCALE_CODE
  if (!i18n.hasResourceBundle(target, 'translation')) {
    const bundle = await loadLocale(target)
    i18n.addResourceBundle(target, 'translation', bundle, true, true)
  }
  if (seq !== changeLanguageSeq) {
    return i18n.t
  }
  const result = await originalChangeLanguage(target, callback)
  syncDocumentDirection(target)
  return result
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
        fallbackLng: DEFAULT_LOCALE_CODE,
        supportedLngs: [...SUPPORTED_LOCALE_CODES],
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

    syncDocumentDirection(i18n.resolvedLanguage ?? initialLang)
    i18n.on('languageChanged', (nextLang) => {
      syncDocumentDirection(nextLang)
    })

    return i18n
  })().catch((err: unknown) => {
    initPromise = null
    throw err
  })
  return initPromise
}

export { getLanguageDirection, LOCALE_REGISTRY, resolveLocaleCode, syncDocumentDirection } from './registry'
export default i18n
