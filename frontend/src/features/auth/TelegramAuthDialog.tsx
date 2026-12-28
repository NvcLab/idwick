import { useTranslation } from 'react-i18next'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { MotionProvider } from '@/components/motion/MotionProvider'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { TelegramAuthSection } from '@/features/auth/TelegramAuthSection'

interface TelegramAuthDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  returnTo: string | null
  inviteCode?: string
  onAuthenticated: (target?: string | null) => void
  onMfaRequired: (challenge: string, methods: string[], redirectTo?: string | null) => void
}

export function TelegramAuthDialog({
  open,
  onOpenChange,
  returnTo,
  inviteCode,
  onAuthenticated,
  onMfaRequired,
}: TelegramAuthDialogProps) {
  const { t } = useTranslation()

  return (
    <MotionProvider>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ProviderIcon provider="telegram" className="size-4 shrink-0" />
              {t('login.telegramModalTitle')}
            </DialogTitle>
          </DialogHeader>
          <TelegramAuthSection
            compact
            returnTo={returnTo}
            inviteCode={inviteCode}
            onAuthenticated={onAuthenticated}
            onMfaRequired={onMfaRequired}
          />
        </DialogContent>
      </Dialog>
    </MotionProvider>
  )
}
