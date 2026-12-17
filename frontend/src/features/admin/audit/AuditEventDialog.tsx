import { Filter, Laptop, Smartphone, Tablet, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { AuditLogEntryDto } from '@/api/client'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { CopyButton } from '@/components/motion/MotionPrimitives'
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
import { parseUserAgent } from '@/lib/user-agent'

interface AuditEventDialogProps {
  event: AuditLogEntryDto | null
  onClose: () => void
  onFilterEventType?: (eventType: string) => void
  onFilterUserId?: (userId: string) => void
}

function DeviceIcon({ device }: { device: 'desktop' | 'mobile' | 'tablet' }) {
  if (device === 'mobile') return <Smartphone className="size-3.5" aria-hidden="true" />
  if (device === 'tablet') return <Tablet className="size-3.5" aria-hidden="true" />
  return <Laptop className="size-3.5" aria-hidden="true" />
}

export function AuditEventDialog({
  event,
  onClose,
  onFilterEventType,
  onFilterUserId,
}: AuditEventDialogProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()

  const metadataJson = event ? JSON.stringify(event.metadata ?? {}, null, 2) : ''
  const parsedUa = parseUserAgent(event?.user_agent)

  return (
    <Dialog open={Boolean(event)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-xl max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            <span>{t('admin.audit.detailTitle')}</span>
            {event ? <AuditEventBadge eventType={event.event_type} /> : null}
          </DialogTitle>
          <DialogDescription className="font-mono text-xs tabular-nums">
            {event ? formatDateTime(event.created_at, undefined, true) : ''}
          </DialogDescription>
        </DialogHeader>

        {event ? (
          <div className="flex flex-col gap-4">
            {/* Quick Cross-Filter Actions */}
            <div className="flex flex-wrap items-center gap-2">
              {onFilterEventType ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    onFilterEventType(event.event_type)
                    onClose()
                  }}
                >
                  <Filter className="size-3 text-primary" aria-hidden="true" />
                  {t('admin.audit.filterByEvent')}
                </Button>
              ) : null}
              {event.user_id && onFilterUserId ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    if (event.user_id) {
                      onFilterUserId(event.user_id)
                      onClose()
                    }
                  }}
                >
                  <UserIcon className="size-3 text-primary" aria-hidden="true" />
                  {t('admin.audit.filterByUser')}
                </Button>
              ) : null}
            </div>

            <div className="grid gap-2.5 rounded-xl border bg-muted/30 p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{t('admin.audit.userColumn')}</span>
                <div className="flex items-center gap-1 min-w-0">
                  <code className="font-mono truncate max-w-[260px]" translate="no">
                    {event.user_id || '—'}
                  </code>
                  {event.user_id ? (
                    <CopyButton
                      copied={clipboard.isCopied('actor')}
                      onCopy={() =>
                        void clipboard.copy('actor', event.user_id ?? '', t('common.copied'))
                      }
                      variant="ghost"
                      size="icon-xs"
                      ariaLabel={t('common.copy')}
                    />
                  ) : null}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{t('admin.audit.ipColumn')}</span>
                <code className="font-mono" translate="no">
                  {event.ip_address || '—'}
                </code>
              </div>
              <div className="flex flex-col gap-1 pt-1 border-t border-border/50">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('admin.audit.userAgent')}</span>
                  {parsedUa.summary ? (
                    <span className="inline-flex items-center gap-1 font-medium text-foreground">
                      <DeviceIcon device={parsedUa.device} />
                      {parsedUa.summary}
                    </span>
                  ) : null}
                </div>
                <span className="font-mono text-[11px] break-all text-muted-foreground">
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
