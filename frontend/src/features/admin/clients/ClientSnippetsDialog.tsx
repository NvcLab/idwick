import { useTranslation } from 'react-i18next'
import type { AdminClientDto } from '@/api/client'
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
import { useBranding } from '@/lib/branding-context'

interface ClientSnippetsDialogProps {
  client: AdminClientDto | null
  onClose: () => void
}

function buildEnvSnippet(client: AdminClientDto, issuer: string): string {
  const lines = [
    `OIDC_ISSUER=${issuer}`,
    `OIDC_CLIENT_ID=${client.client_id}`,
  ]
  if (!client.is_public) {
    lines.push('OIDC_CLIENT_SECRET=<paste-secret-here>')
  }
  lines.push(`OIDC_REDIRECT_URI=${client.redirect_uris[0] ?? 'https://app.example.com/callback'}`)
  lines.push(`OIDC_SCOPES="${client.allowed_scopes.join(' ')}"`)
  return lines.join('\n')
}

function buildJsonSnippet(client: AdminClientDto, issuer: string, discoveryUrl: string): string {
  return JSON.stringify(
    {
      issuer,
      discovery_url: discoveryUrl,
      client_id: client.client_id,
      is_public: client.is_public,
      redirect_uris: client.redirect_uris,
      allowed_scopes: client.allowed_scopes,
    },
    null,
    2,
  )
}

export function ClientSnippetsDialog({ client, onClose }: ClientSnippetsDialogProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const clipboard = useClipboard()

  const envSnippet = client ? buildEnvSnippet(client, config.issuer) : ''
  const jsonSnippet = client
    ? buildJsonSnippet(client, config.issuer, config.oidc_discovery_url)
    : ''

  return (
    <Dialog open={Boolean(client)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-xl max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t('admin.clients.snippetsTitle')}</DialogTitle>
          <DialogDescription>
            {client?.name} (
            <code className="font-mono" translate="no">
              {client?.client_id}
            </code>
            )
          </DialogDescription>
        </DialogHeader>

        {client ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.clients.discoveryUrl')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('discovery')}
                  onCopy={() =>
                    void clipboard.copy('discovery', config.oidc_discovery_url, t('common.copied'))
                  }
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                className="rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto"
                translate="no"
              >
                {config.oidc_discovery_url}
              </pre>
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.clients.envSnippet')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('env')}
                  onCopy={() => void clipboard.copy('env', envSnippet, t('common.copied'))}
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                className="rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto"
                translate="no"
              >
                {envSnippet}
              </pre>
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">
                  {t('admin.clients.jsonSnippet')}
                </span>
                <CopyButton
                  copied={clipboard.isCopied('json')}
                  onCopy={() => void clipboard.copy('json', jsonSnippet, t('common.copied'))}
                  label={t('common.copy')}
                  copiedLabel={t('common.copied')}
                  size="xs"
                />
              </div>
              <pre
                className="rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto"
                translate="no"
              >
                {jsonSnippet}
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
