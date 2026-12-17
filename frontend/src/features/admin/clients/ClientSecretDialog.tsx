import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Alert, AlertDescription } from '@/components/ui/alert'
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

interface ClientSecretDialogProps {
  secret: { clientId: string; value: string } | null
  onClose: () => void
}

export function ClientSecretDialog({ secret, onClose }: ClientSecretDialogProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()

  return (
    <Dialog open={Boolean(secret)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t('admin.clients.secretTitle')}</DialogTitle>
          <DialogDescription>
            <code className="font-mono" translate="no">
              {secret?.clientId}
            </code>
          </DialogDescription>
        </DialogHeader>

        <Alert className="border-warning/40 bg-warning/10">
          <ShieldAlert className="size-4 text-warning" aria-hidden="true" />
          <AlertDescription className="text-xs text-foreground">
            {t('admin.clients.secretWarning')}
          </AlertDescription>
        </Alert>

        <div className="flex items-center gap-2 rounded-xl border bg-muted/40 p-3">
          <code className="flex-1 break-all font-mono text-xs select-all" translate="no">
            {secret?.value}
          </code>
          {secret ? (
            <CopyButton
              copied={clipboard.isCopied('secret')}
              onCopy={() => void clipboard.copy('secret', secret.value, t('common.copied'))}
              label={t('common.copy')}
              copiedLabel={t('common.copied')}
            />
          ) : null}
        </div>

        <DialogFooter>
          <Button type="button" onClick={onClose}>
            {t('common.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
