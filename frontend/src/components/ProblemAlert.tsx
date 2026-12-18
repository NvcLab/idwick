import { AlertCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { NormalizedApiError } from '@/api/client'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'

interface ProblemAlertProps {
  error: NormalizedApiError | null
  className?: string
}

export function ProblemAlert({ error, className }: ProblemAlertProps) {
  const { t, i18n } = useTranslation()
  if (!error) return null

  const localizedKey = `errors.${error.code}`
  const description = i18n.exists(localizedKey) ? t(localizedKey) : error.detail

  return (
    <Alert variant="destructive" role="alert" aria-live="polite" className={className}>
      <AlertCircle aria-hidden="true" />
      <AlertTitle>{error.title}</AlertTitle>
      <AlertDescription className="flex flex-col gap-1 min-w-0">
        <p className="break-words">{description}</p>
        {error.code && error.code !== 'unknown_error' ? (
          <p className="font-mono text-xs opacity-75 break-all" translate="no">
            {error.code}
          </p>
        ) : null}
      </AlertDescription>
    </Alert>
  )
}
