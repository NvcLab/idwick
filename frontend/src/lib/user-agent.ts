export interface ParsedUserAgent {
  browser: string | null
  os: string | null
  device: 'desktop' | 'mobile' | 'tablet'
  summary: string | null
}

/**
 * Lightweight, deterministic User-Agent parser for displaying human-readable
 * browser & OS labels in session lists and audit event inspectors.
 */
export function parseUserAgent(raw: string | null | undefined): ParsedUserAgent {
  if (!raw || !raw.trim()) {
    return { browser: null, os: null, device: 'desktop', summary: null }
  }
  const ua = raw.trim()
  const lower = ua.toLowerCase()

  let device: ParsedUserAgent['device'] = 'desktop'
  if (/ipad|tablet|playbook|silk/.test(lower)) {
    device = 'tablet'
  } else if (/mobile|iphone|ipod|android.*mobile|windows phone/.test(lower)) {
    device = 'mobile'
  }

  let browser: string | null = null
  if (/edg\//i.test(ua)) browser = 'Edge'
  else if (/opr\/|opera/i.test(ua)) browser = 'Opera'
  else if (/vivaldi/i.test(ua)) browser = 'Vivaldi'
  else if (/brave/i.test(ua)) browser = 'Brave'
  else if (/firefox\/|fxios/i.test(ua)) browser = 'Firefox'
  else if (/chrome\/|crios/i.test(ua) && !/chromium/i.test(ua)) browser = 'Chrome'
  else if (/chromium/i.test(ua)) browser = 'Chromium'
  else if (/safari\//i.test(ua) && !/chrome|crios|android/i.test(lower)) browser = 'Safari'
  else if (/curl\//i.test(ua)) browser = 'curl'
  else if (/postmanruntime/i.test(ua)) browser = 'Postman'

  let os: string | null = null
  if (/iphone|ipod/i.test(ua)) os = 'iOS'
  else if (/ipad/i.test(ua)) os = 'iPadOS'
  else if (/android/i.test(ua)) os = 'Android'
  else if (/mac os x|macintosh/i.test(ua)) os = 'macOS'
  else if (/windows nt/i.test(ua)) os = 'Windows'
  else if (/cros/i.test(ua)) os = 'ChromeOS'
  else if (/linux|x11/i.test(ua)) os = 'Linux'

  const summary =
    browser && os ? `${browser} · ${os}` : browser || os || null

  return { browser, os, device, summary }
}
