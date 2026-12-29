import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { SecretRevealField } from '@/components/security/SecretRevealField'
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

interface ClientSecretDialogProps {
  secret: { clientId: string; value: string } | null
  onClose: () => void
}

export function ClientSecretDialog({ secret, onClose }: ClientSecretDialogProps) {
  const { t } = useTranslation()

  return (
    <Dialog open={Boolean(secret)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t('admin.clients.secretTitle')}</DialogTitle>
          <DialogDescription className="break-all">
            <code dir="ltr" className="font-mono" translate="no">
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

        {secret ? (
          <SecretRevealField
            value={secret.value}
            copyKey={`client-secret-${secret.clientId}`}
            label={t('admin.clients.secretTitle')}
          />
        ) : null}

        <DialogFooter>
          <Button type="button" onClick={onClose}>
            {t('common.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
