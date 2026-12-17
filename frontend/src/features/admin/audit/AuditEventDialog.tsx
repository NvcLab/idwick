import { Filter, Laptop, Smartphone, Tablet, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { AuditLogEntryDto } from '@/api/client'
import { AuditEventBadge } from '@/components/feedback/AuditEventBadge'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { useClipboard } from '@/hooks/useClipboard'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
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
  const { t, i18n } = useTranslation()
  const clipboard = useClipboard()
  const locale = i18n.resolvedLanguage

  const metadataJson = event ? JSON.stringify(event.metadata ?? {}, null, 2) : ''
  const parsedUa = parseUserAgent(event?.user_agent)

  return (
    <Sheet open={Boolean(event)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" className="w-full sm:max-w-lg p-0 flex flex-col">
        <SheetHeader className="p-6 pb-4 border-b">
          <SheetTitle className="flex flex-wrap items-center gap-2 pr-6">
            <span>{t('admin.audit.detailTitle')}</span>
            {event ? <AuditEventBadge eventType={event.event_type} /> : null}
          </SheetTitle>
          <SheetDescription className="font-mono text-xs tabular-nums">
            {event
              ? `${formatRelativeTime(event.created_at, locale)} · ${formatDateTime(event.created_at, locale, true)}`
              : ''}
          </SheetDescription>
        </SheetHeader>

        {event ? (
          <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-5">
            {/* Quick Cross-Filter Actions */}
            <div className="flex flex-wrap items-center gap-2">
              {onFilterEventType ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    onFilterEventType(event.event_type)
                    onClose()
                  }}
                >
                  <Filter className="size-3.5 text-primary" aria-hidden="true" />
                  {t('admin.audit.filterByEvent')}
                </Button>
              ) : null}
              {event.user_id && onFilterUserId ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    if (event.user_id) {
                      onFilterUserId(event.user_id)
                      onClose()
                    }
                  }}
                >
                  <UserIcon className="size-3.5 text-primary" aria-hidden="true" />
                  {t('admin.audit.filterByUser')}
                </Button>
              ) : null}
            </div>

            <div className="divide-y rounded-xl border bg-muted/25 text-xs overflow-hidden">
              <div className="flex items-center justify-between gap-2 px-4 py-3">
                <span className="text-muted-foreground">{t('admin.audit.userColumn')}</span>
                <div className="flex items-center gap-1 min-w-0">
                  <code className="font-mono truncate max-w-[240px]" translate="no">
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
              <div className="flex items-center justify-between gap-2 px-4 py-3">
                <span className="text-muted-foreground">{t('admin.audit.ipColumn')}</span>
                <code className="font-mono" translate="no">
                  {event.ip_address || '—'}
                </code>
              </div>
              <div className="flex flex-col gap-1.5 px-4 py-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('admin.audit.userAgent')}</span>
                  {parsedUa.summary ? (
                    <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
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

            <Separator />

            <div className="flex flex-col gap-2">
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
                className="rounded-xl border bg-muted/40 p-4 font-mono text-xs leading-relaxed overflow-x-auto"
                translate="no"
              >
                {metadataJson}
              </pre>
            </div>
          </div>
        ) : null}
      </SheetContent>
    </Sheet>
  )
}
