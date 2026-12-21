export type InAppBrowserId =
  | 'telegram'
  | 'instagram'
  | 'facebook'
  | 'line'
  | 'tiktok'
  | 'android-webview'
  | 'ios-webview'

export interface InAppBrowserDetection {
  isInApp: boolean
  app: InAppBrowserId | null
  label: string | null
}

const NOT_IN_APP: InAppBrowserDetection = {
  isInApp: false,
  app: null,
  label: null,
}

const IOS_STANDARD_BROWSER_RE = /\b(?:Safari\/|CriOS\/|FxiOS\/|EdgiOS\/|OPiOS\/)/i

/**
 * Pure, deterministic detector for embedded in-app browsers / WebViews.
 *
 * Identifies common social/messenger WebViews (Telegram, Instagram, Facebook,
 * Line, TikTok) as well as generic Android WebView (`; wv)` / `Version/x.y Chrome/`)
 * and iOS WKWebView (AppleWebKit Mobile without a Safari/CriOS/FxiOS/EdgiOS token).
 *
 * Designed for zero false positives on standard Chrome, Safari, Firefox, and Edge
 * desktop and mobile User-Agents.
 */
export function detectInAppBrowser(userAgent: string): InAppBrowserDetection {
  const ua = userAgent.trim()
  if (!ua) {
    return NOT_IN_APP
  }

  // Telegram mobile in-app browser (exclude TelegramBot crawlers and TDesktop)
  if (
    !/\b(?:TelegramBot|TDesktop)\b/i.test(ua) &&
    /\bTelegram(?:WebView|iOS|-Android)?\b/i.test(ua)
  ) {
    return { isInApp: true, app: 'telegram', label: 'Telegram' }
  }

  // Instagram in-app browser
  if (/\bInstagram\b/i.test(ua)) {
    return { isInApp: true, app: 'instagram', label: 'Instagram' }
  }

  // Facebook / Messenger in-app browser
  if (/\b(?:FBAN|FBAV|FB_IAB|FBIOS|FB4A)\b/i.test(ua)) {
    return { isInApp: true, app: 'facebook', label: 'Facebook' }
  }

  // Line in-app browser
  if (/\bLine\//i.test(ua)) {
    return { isInApp: true, app: 'line', label: 'LINE' }
  }

  // TikTok / ByteDance in-app browser
  if (/\b(?:BytedanceWebview|Musical_ly|TikTok|TTWebView)/i.test(ua)) {
    return { isInApp: true, app: 'tiktok', label: 'TikTok' }
  }

  // Generic Android WebView (`; wv)` or `Version/x.y Chrome/z ... Mobile`)
  if (
    /\bAndroid\b/i.test(ua) &&
    (/;\s*wv\)/i.test(ua) || /\bVersion\/\d+\.\d+\s+Chrome\/\d+.*\bMobile\b/i.test(ua))
  ) {
    return { isInApp: true, app: 'android-webview', label: null }
  }

  // Generic iOS WKWebView (AppleWebKit Mobile without Safari/CriOS/FxiOS/EdgiOS/OPiOS)
  if (
    /\b(?:iPhone|iPad|iPod)\b/i.test(ua) &&
    /\bAppleWebKit\//i.test(ua) &&
    /\bMobile\//i.test(ua) &&
    !IOS_STANDARD_BROWSER_RE.test(ua)
  ) {
    return { isInApp: true, app: 'ios-webview', label: null }
  }

  return NOT_IN_APP
}

const TELEGRAM_WEBVIEW_RESULT: InAppBrowserDetection = {
  isInApp: true,
  app: 'telegram',
  label: 'Telegram',
}

/**
 * Checks for native JS bridge globals injected exclusively by Telegram's
 * embedded WebView on Android and iOS (even when the User-Agent mimics
 * standard Chrome or Safari).
 */
export function hasTelegramWebViewBridge(
  runtimeWindow: Record<string, unknown> | null | undefined,
): boolean {
  if (!runtimeWindow) {
    return false
  }
  return (
    typeof runtimeWindow.TelegramWebviewProxy !== 'undefined' ||
    typeof runtimeWindow.TelegramWebview !== 'undefined' ||
    typeof runtimeWindow.TelegramWebviewProxyProto !== 'undefined'
  )
}

/**
 * Convenience wrapper reading Telegram's WebView JS bridge and
 * `navigator.userAgent` safely in browser runtimes.
 */
export function getCurrentInAppBrowser(): InAppBrowserDetection {
  if (
    typeof window !== 'undefined' &&
    hasTelegramWebViewBridge(window as unknown as Record<string, unknown>)
  ) {
    return TELEGRAM_WEBVIEW_RESULT
  }
  if (typeof navigator === 'undefined') {
    return NOT_IN_APP
  }
  return detectInAppBrowser(navigator.userAgent)
}

/**
 * Runtime feature check for WebAuthn / Passkey API availability.
 */
export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined'
}
