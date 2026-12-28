import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { StepUpFlow } from '@/components/security/StepUpFlow'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'

interface StepUpDialogProps {
  open: boolean
  requiredAcr?: string | null
  maxAgeSecs?: number | null
  returnTo?: string | null
  onOpenChange: (open: boolean) => void
  onSuccess: () => void
}

export function StepUpDialog({
  open,
  requiredAcr,
  maxAgeSecs,
  returnTo,
  onOpenChange,
  onSuccess,
}: StepUpDialogProps) {
  const { t } = useTranslation()

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
            {t('stepUp.dialogTitle')}
          </DialogTitle>
          <DialogDescription>{t('stepUp.dialogSubtitle')}</DialogDescription>
        </DialogHeader>

        {open ? (
          <StepUpFlow
            requiredAcr={requiredAcr}
            maxAgeSecs={maxAgeSecs}
            returnTo={returnTo}
            onSuccess={() => {
              onOpenChange(false)
              onSuccess()
            }}
            onCancel={() => onOpenChange(false)}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}
