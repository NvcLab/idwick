import { useState } from 'react'
import { Check, Copy, Eye, EyeOff } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { useClipboard } from '@/hooks/useClipboard'
import { cn } from '@/lib/utils'

interface SecretRevealFieldProps {
  value: string
  copyKey?: string
  label?: string
  defaultRevealed?: boolean
  className?: string
}

function buildMaskedPreview(value: string): string {
  if (!value) return '••••••••••••'
  if (value.length <= 8) return '••••••••••••••••'
  return `••••••••••••••••••••${value.slice(-4)}`
}

export function SecretRevealField({
  value,
  copyKey = 'secret',
  label,
  defaultRevealed = false,
  className,
}: SecretRevealFieldProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()
  const [revealed, setRevealed] = useState(defaultRevealed)
  const [liveMessage, setLiveMessage] = useState('')

  const copied = clipboard.isCopied(copyKey)

  const handleCopy = async () => {
    const ok = await clipboard.copy(copyKey, value, t('common.copied'))
    setLiveMessage(ok ? t('common.secret.copiedAnnouncement') : t('common.copyFailed'))
  }

  const handleToggleReveal = () => {
    setRevealed((prev) => {
      const next = !prev
      setLiveMessage(next ? t('common.secret.revealedAnnouncement') : t('common.secret.hiddenAnnouncement'))
      return next
    })
  }

  return (
    <div className={cn('flex flex-col gap-1.5 min-w-0', className)}>
      {label ? (
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
      ) : null}
      <div className="flex flex-col sm:flex-row sm:items-center gap-2 rounded-lg border border-border bg-muted/50 px-3 py-2.5 min-w-0">
        <code
          dir="ltr"
          translate="no"
          className={cn(
            'flex-1 font-mono text-xs break-all min-w-0 text-start',
            revealed ? 'text-foreground select-all' : 'text-muted-foreground select-none tracking-wider',
          )}
        >
          {revealed ? value : buildMaskedPreview(value)}
        </code>

        <div className="flex items-center gap-1.5 shrink-0">
          <Button
            type="button"
            variant="outline"
            size="xs"
            aria-pressed={revealed}
            aria-label={revealed ? t('common.secret.hide') : t('common.secret.reveal')}
            onClick={handleToggleReveal}
            className="gap-1.5"
          >
            {revealed ? (
              <>
                <EyeOff className="size-3.5 shrink-0" aria-hidden="true" />
                <span>{t('common.secret.hide')}</span>
              </>
            ) : (
              <>
                <Eye className="size-3.5 shrink-0" aria-hidden="true" />
                <span>{t('common.secret.reveal')}</span>
              </>
            )}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => void handleCopy()}
            aria-label={copied ? t('common.copied') : t('common.copy')}
            className={cn('gap-1.5', copied && 'border-success/50 text-success')}
          >
            {copied ? (
              <>
                <Check className="size-3.5 shrink-0" aria-hidden="true" />
                <span>{t('common.copied')}</span>
              </>
            ) : (
              <>
                <Copy className="size-3.5 shrink-0" aria-hidden="true" />
                <span>{t('common.copy')}</span>
              </>
            )}
          </Button>
        </div>
      </div>
      <output className="sr-only" aria-live="polite" aria-atomic="true">
        {liveMessage}
      </output>
    </div>
  )
}
