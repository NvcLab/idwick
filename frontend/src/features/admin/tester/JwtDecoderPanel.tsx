import { useMemo } from 'react'
import { KeyRound } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useClipboard } from '@/hooks/useClipboard'
import { formatDateTime } from '@/lib/format'
import { decodeJwt } from '@/lib/jwt'

interface JwtDecoderPanelProps {
  value: string
  onChange: (next: string) => void
}

export function JwtDecoderPanel({ value, onChange }: JwtDecoderPanelProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()

  const decoded = useMemo(() => {
    const trimmed = value.trim()
    if (!trimmed) return null
    const result = decodeJwt(trimmed)
    return 'error' in result ? null : result
  }, [value])

  const headerJson = decoded ? JSON.stringify(decoded.header, null, 2) : ''
  const payloadJson = decoded ? JSON.stringify(decoded.payload, null, 2) : ''

  return (
    <Card className="rounded-xl min-w-0">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="size-4 text-primary shrink-0" aria-hidden="true" />
          {t('admin.tester.jwtDecoderTitle')}
        </CardTitle>
        <CardDescription>{t('admin.tester.jwtDecoderDesc')}</CardDescription>
      </CardHeader>

      <CardContent className="flex flex-col gap-4 min-w-0">
        <div className="flex flex-col gap-1.5 min-w-0">
          <Label htmlFor="jwt-input">{t('admin.tester.jwtInput')}</Label>
          <Textarea
            id="jwt-input"
            dir="ltr"
            translate="no"
            rows={4}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            placeholder="eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9..."
            className="font-mono text-xs break-all min-w-0"
          />
        </div>

        {value.trim() && !decoded ? (
          <p className="text-xs text-destructive">{t('admin.tester.jwtInvalid')}</p>
        ) : null}

        {decoded ? (
          <div className="flex flex-col gap-4 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge
                variant={decoded.isExpired ? 'destructive' : 'secondary'}
                className={
                  decoded.isExpired
                    ? ''
                    : 'bg-success/15 text-success border-success/25'
                }
              >
                {decoded.isExpired ? t('admin.tester.jwtExpired') : t('admin.tester.jwtValid')}
              </Badge>
              {decoded.issuedAt ? (
                <span className="font-mono text-muted-foreground tabular-nums">
                  iat: {formatDateTime(decoded.issuedAt)}
                </span>
              ) : null}
              {decoded.expiresAt ? (
                <span className="font-mono text-muted-foreground tabular-nums">
                  exp: {formatDateTime(decoded.expiresAt)}
                </span>
              ) : null}
            </div>

            <div className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.tester.jwtHeader')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('jwt-header')}
                  onCopy={() => void clipboard.copy('jwt-header', headerJson, t('common.copied'))}
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                dir="ltr"
                className="w-full max-w-full min-w-0 rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto"
                translate="no"
              >
                {headerJson}
              </pre>
            </div>

            <div className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.tester.jwtPayload')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('jwt-payload')}
                  onCopy={() => void clipboard.copy('jwt-payload', payloadJson, t('common.copied'))}
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                dir="ltr"
                className="w-full max-w-full min-w-0 rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto max-h-72"
                translate="no"
              >
                {payloadJson}
              </pre>
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  )
}
