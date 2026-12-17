import { useTranslation } from 'react-i18next'
import type { AuditLogEntryDto } from '@/api/client'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useClipboard } from '@/hooks/useClipboard'
import { formatDateTime } from '@/lib/format'

interface AuditEventDialogProps {
  event: AuditLogEntryDto | null
  onClose: () => void
}

export function AuditEventDialog({ event, onClose }: AuditEventDialogProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()

  const metadataJson = event ? JSON.stringify(event.metadata ?? {}, null, 2) : ''

  return (
    <Dialog open={Boolean(event)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-xl max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <span>{t('admin.audit.detailTitle')}</span>
            {event ? (
              <Badge variant="outline" className="font-mono text-xs" translate="no">
                {event.event_type}
              </Badge>
            ) : null}
          </DialogTitle>
          <DialogDescription className="font-mono text-xs tabular-nums">
            {event ? formatDateTime(event.created_at) : ''}
          </DialogDescription>
        </DialogHeader>

        {event ? (
          <div className="flex flex-col gap-4">
            <div className="grid gap-2.5 rounded-xl border bg-muted/30 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{t('admin.audit.userColumn')}</span>
                <code className="font-mono truncate max-w-[300px]" translate="no">
                  {event.user_id || '—'}
                </code>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{t('admin.audit.ipColumn')}</span>
                <code className="font-mono" translate="no">
                  {event.ip_address || '—'}
                </code>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-muted-foreground">{t('admin.audit.userAgent')}</span>
                <span className="font-mono text-[11px] break-all text-foreground">
                  {event.user_agent || '—'}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.audit.metadata')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('meta')}
                  onCopy={() => void clipboard.copy('meta', metadataJson, t('common.copied'))}
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                className="rounded-xl border bg-muted/40 p-3.5 font-mono text-xs overflow-x-auto max-h-72"
                translate="no"
              >
                {metadataJson}
              </pre>
            </div>
          </div>
        ) : null}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
