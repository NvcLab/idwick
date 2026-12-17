import { useState } from 'react'
import { KeyRound, Pencil, Terminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { AdminClientDto } from '@/api/client'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import {
  buildQuickstartSnippet,
  type QuickstartFramework,
} from '@/features/admin/clients/client-utils'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
import { cn } from '@/lib/utils'

interface ClientQuickstartSheetProps {
  client: AdminClientDto | null
  onClose: () => void
  onEdit: (client: AdminClientDto) => void
  onRotateSecret: (client: AdminClientDto) => void
}

const FRAMEWORKS: readonly { id: QuickstartFramework; label: string }[] = [
  { id: 'spa', label: 'React / SPA' },
  { id: 'fastapi', label: 'FastAPI' },
  { id: 'caddy', label: 'Caddy' },
  { id: 'env', label: '.env' },
  { id: 'json', label: 'JSON' },
]

export function ClientQuickstartSheet({
  client,
  onClose,
  onEdit,
  onRotateSecret,
}: ClientQuickstartSheetProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const clipboard = useClipboard()
  const [framework, setFramework] = useState<QuickstartFramework>('spa')

  const code = client
    ? buildQuickstartSnippet(framework, client, config.issuer, config.oidc_discovery_url)
    : ''

  return (
    <Sheet open={Boolean(client)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" className="w-full sm:max-w-xl p-0 flex flex-col">
        {client ? (
          <>
            <SheetHeader className="p-6 pb-4 border-b">
              <div className="flex items-start justify-between gap-3 pr-6">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SheetTitle className="text-lg truncate">{client.name}</SheetTitle>
                    <Badge
                      variant={client.is_public ? 'secondary' : 'outline'}
                      className="text-[11px]"
                    >
                      {client.is_public
                        ? t('admin.clients.public')
                        : t('admin.clients.confidential')}
                    </Badge>
                  </div>
                  <SheetDescription className="mt-1 flex items-center gap-1.5">
                    <code className="font-mono text-xs text-foreground" translate="no">
                      {client.client_id}
                    </code>
                    <CopyButton
                      copied={clipboard.isCopied('sheet-cid')}
                      onCopy={() =>
                        void clipboard.copy('sheet-cid', client.client_id, t('common.copied'))
                      }
                      variant="ghost"
                      size="icon-xs"
                      ariaLabel={t('common.copy')}
                    />
                  </SheetDescription>
                </div>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    onClose()
                    onEdit(client)
                  }}
                >
                  <Pencil className="size-3.5" aria-hidden="true" />
                  {t('common.edit')}
                </Button>
                {!client.is_public ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      onClose()
                      onRotateSecret(client)
                    }}
                  >
                    <KeyRound className="size-3.5" aria-hidden="true" />
                    {t('admin.clients.rotateSecret')}
                  </Button>
                ) : null}
              </div>
            </SheetHeader>

            <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-6">
              {/* Personalized Quickstart Section (Auth0-inspired DX) */}
              <div className="flex flex-col gap-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Terminal className="size-4 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold">{t('admin.clients.quickstartTitle')}</h3>
                  </div>
                  <CopyButton
                    copied={clipboard.isCopied(`qs-${framework}`)}
                    onCopy={() => void clipboard.copy(`qs-${framework}`, code, t('common.copied'))}
                    label={t('common.copy')}
                    copiedLabel={t('common.copied')}
                    size="xs"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {FRAMEWORKS.map((fw) => {
                    const active = framework === fw.id
                    return (
                      <button
                        key={fw.id}
                        type="button"
                        onClick={() => setFramework(fw.id)}
                        className={cn(
                          'rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer',
                          active
                            ? 'border-primary/40 bg-primary/10 text-primary'
                            : 'border-border bg-muted/30 text-muted-foreground hover:text-foreground hover:bg-muted/60',
                        )}
                      >
                        {fw.label}
                      </button>
                    )
                  })}
                </div>

                <pre
                  className="rounded-xl border bg-muted/40 p-4 font-mono text-xs leading-relaxed overflow-x-auto"
                  translate="no"
                >
                  {code}
                </pre>
              </div>

              <Separator />

              {/* Configuration Summary */}
              <div className="flex flex-col gap-4">
                <div className="flex flex-col gap-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t('admin.clients.discoveryUrl')}
                  </p>
                  <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2">
                    <code className="font-mono text-xs truncate" translate="no">
                      {config.oidc_discovery_url}
                    </code>
                    <CopyButton
                      copied={clipboard.isCopied('sheet-disc')}
                      onCopy={() =>
                        void clipboard.copy(
                          'sheet-disc',
                          config.oidc_discovery_url,
                          t('common.copied'),
                        )
                      }
                      variant="ghost"
                      size="icon-xs"
                      ariaLabel={t('common.copy')}
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t('admin.clients.redirectUris')}
                  </p>
                  <div className="flex flex-col gap-1.5">
                    {client.redirect_uris.map((uri) => (
                      <div
                        key={uri}
                        className="rounded-lg border bg-background px-3 py-1.5 font-mono text-xs break-all"
                        translate="no"
                      >
                        {uri}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t('admin.clients.scopesColumn')}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {client.allowed_scopes.map((scope) => (
                      <Badge
                        key={scope}
                        variant="outline"
                        className="font-mono text-[11px]"
                        translate="no"
                      >
                        {scope}
                      </Badge>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  )
}
