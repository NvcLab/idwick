import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, Check, Copy, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import type { InAppBrowserDetection } from '@/lib/inAppBrowser'

interface InAppBrowserBannerProps {
  detection: InAppBrowserDetection
  onDismiss: () => void
}

async function copyUrlToClipboard(url: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(url)
      return true
    } catch {
      // Fall through to legacy textarea copy fallback for restricted WebViews.
    }
  }

  if (typeof document === 'undefined') {
    return false
  }

  try {
    const textarea = document.createElement('textarea')
    textarea.value = url
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.top = '-9999px'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.focus()
    textarea.select()
    const copied = document.execCommand('copy')
    document.body.removeChild(textarea)
    return copied
  } catch {
    return false
  }
}

export function InAppBrowserBanner({ detection, onDismiss }: InAppBrowserBannerProps) {
  const { t } = useTranslation()
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const resetTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (resetTimerRef.current !== null) {
        window.clearTimeout(resetTimerRef.current)
      }
    }
  }, [])

  const handleCopyLink = async () => {
    if (typeof window === 'undefined') return
    const ok = await copyUrlToClipboard(window.location.href)
    setCopyState(ok ? 'copied' : 'failed')
    if (resetTimerRef.current !== null) {
      window.clearTimeout(resetTimerRef.current)
    }
    resetTimerRef.current = window.setTimeout(() => {
      setCopyState('idle')
    }, 2500)
  }

  const title = detection.label
    ? t('login.inAppBrowser.titleWithApp', { app: detection.label })
    : t('login.inAppBrowser.title')

  return (
    <Alert className="min-w-0 border-amber-500/40 bg-amber-500/10 pr-9 text-foreground dark:border-amber-400/35 dark:bg-amber-500/10">
      <AlertTriangle
        className="size-4 shrink-0 text-amber-600 dark:text-amber-400"
        aria-hidden="true"
      />
      <AlertTitle className="text-xs font-semibold leading-snug text-foreground">
        {title}
      </AlertTitle>
      <AlertDescription className="mt-1 flex min-w-0 flex-col gap-2 text-xs leading-relaxed text-muted-foreground">
        <p className="m-0 text-pretty">
          {t('login.inAppBrowser.description')} {t('login.inAppBrowser.instructions')}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              void handleCopyLink()
            }}
            className="h-7 gap-1.5 bg-background/80 px-2.5 text-xs"
          >
            {copyState === 'copied' ? (
              <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <Copy className="size-3.5" aria-hidden="true" />
            )}
            <span>
              {copyState === 'copied'
                ? t('login.inAppBrowser.copied')
                : t('login.inAppBrowser.copyLink')}
            </span>
          </Button>
          {copyState === 'failed' ? (
            <span className="text-[11px] text-amber-700 dark:text-amber-300">
              {t('login.inAppBrowser.copyFailed')}
            </span>
          ) : null}
        </div>
      </AlertDescription>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        onClick={onDismiss}
        aria-label={t('login.inAppBrowser.dismiss')}
        className="absolute top-1.5 right-1.5 text-muted-foreground hover:text-foreground"
      >
        <X className="size-3.5" aria-hidden="true" />
      </Button>
    </Alert>
  )
}
