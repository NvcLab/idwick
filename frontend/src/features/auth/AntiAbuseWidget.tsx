import { useEffect, useRef } from 'react'
import { ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string
          callback: (token: string) => void
          'expired-callback'?: () => void
          'error-callback'?: () => void
        },
      ) => string
      remove?: (widgetId: string) => void
    }
    hcaptcha?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string
          callback: (token: string) => void
          'expired-callback'?: () => void
          'error-callback'?: () => void
        },
      ) => string
      remove?: (widgetId: string) => void
    }
  }
}

interface AntiAbuseWidgetProps {
  provider: string
  siteKey?: string | null
  onTokenChange: (token: string | null) => void
}

function loadExternalScript(src: string, id: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const existing = document.getElementById(id) as HTMLScriptElement | null
    if (existing) {
      if (existing.dataset.loaded === 'true') {
        resolve()
        return
      }
      existing.addEventListener('load', () => resolve(), { once: true })
      existing.addEventListener('error', () => reject(new Error(`Failed to load ${src}`)), {
        once: true,
      })
      return
    }
    const script = document.createElement('script')
    script.id = id
    script.src = src
    script.async = true
    script.defer = true
    script.addEventListener(
      'load',
      () => {
        script.dataset.loaded = 'true'
        resolve()
      },
      { once: true },
    )
    script.addEventListener('error', () => reject(new Error(`Failed to load ${src}`)), {
      once: true,
    })
    document.head.appendChild(script)
  })
}

export function AntiAbuseWidget({ provider, siteKey, onTokenChange }: AntiAbuseWidgetProps) {
  const { t } = useTranslation()
  const containerRef = useRef<HTMLDivElement | null>(null)
  const onTokenChangeRef = useRef(onTokenChange)
  useEffect(() => {
    onTokenChangeRef.current = onTokenChange
  }, [onTokenChange])

  useEffect(() => {
    if ((provider !== 'turnstile' && provider !== 'hcaptcha') || !siteKey) {
      return
    }

    let cancelled = false
    let widgetId: string | null = null

    const src =
      provider === 'turnstile'
        ? 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
        : 'https://js.hcaptcha.com/1/api.js?render=explicit'
    const scriptId = `idwick-anti-abuse-${provider}`

    void loadExternalScript(src, scriptId)
      .then(() => {
        if (cancelled || !containerRef.current) return
        containerRef.current.innerHTML = ''
        if (provider === 'turnstile' && window.turnstile) {
          widgetId = window.turnstile.render(containerRef.current, {
            sitekey: siteKey,
            callback: (token) => onTokenChangeRef.current(token),
            'expired-callback': () => onTokenChangeRef.current(null),
            'error-callback': () => onTokenChangeRef.current(null),
          })
        } else if (provider === 'hcaptcha' && window.hcaptcha) {
          widgetId = window.hcaptcha.render(containerRef.current, {
            sitekey: siteKey,
            callback: (token) => onTokenChangeRef.current(token),
            'expired-callback': () => onTokenChangeRef.current(null),
            'error-callback': () => onTokenChangeRef.current(null),
          })
        }
      })
      .catch(() => {
        onTokenChangeRef.current(null)
      })

    return () => {
      cancelled = true
      if (widgetId) {
        if (provider === 'turnstile') {
          window.turnstile?.remove?.(widgetId)
        } else if (provider === 'hcaptcha') {
          window.hcaptcha?.remove?.(widgetId)
        }
      }
    }
  }, [provider, siteKey])

  if (provider === 'none') {
    return null
  }

  if (provider === 'pow') {
    return (
      <div className="flex items-center gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
        <ShieldCheck className="size-3.5 text-primary shrink-0" aria-hidden="true" />
        <span>{t('login.password.powNotice')}</span>
      </div>
    )
  }

  return <div ref={containerRef} className="min-h-[65px] flex items-center" />
}
