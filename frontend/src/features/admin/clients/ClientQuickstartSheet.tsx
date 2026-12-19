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
  formatGrantBadgeLabel,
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

const FRAMEWORKS: readonly { id: QuickstartFramework; label: string; filename: string }[] = [
  { id: 'spa', label: 'React / SPA', filename: 'src/auth/oidcConfig.ts' },
  { id: 'fastapi', label: 'FastAPI', filename: 'app/auth.py' },
  { id: 'caddy', label: 'Caddy', filename: 'Caddyfile' },
  { id: 'env', label: '.env', filename: '.env.production' },
  { id: 'json', label: 'JSON', filename: 'client-config.json' },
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

  const activeFramework = FRAMEWORKS.find((f) => f.id === framework) ?? FRAMEWORKS[0]
  const code = client
    ? buildQuickstartSnippet(framework, client, config.issuer, config.oidc_discovery_url)
    : ''

  return (
    <Sheet open={Boolean(client)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" className="w-full sm:max-w-xl p-0 flex flex-col">
        {client ? (
          <>
            <SheetHeader className="p-4 sm:p-6 pb-4 border-b min-w-0">
              <div className="flex items-start justify-between gap-3 pr-8 min-w-0">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SheetTitle className="text-lg truncate max-w-full">{client.name}</SheetTitle>
                    <Badge
                      variant={client.is_public ? 'default' : 'outline'}
                      className={cn(
                        'text-[11px] shrink-0',
                        client.is_public &&
                          'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14',
                      )}
                    >
                      {client.is_public
                        ? t('admin.clients.public')
                        : t('admin.clients.confidential')}
                    </Badge>
                    <Badge variant="secondary" className="font-mono text-[11px] shrink-0" translate="no">
                      {client.signing_algorithm}
                    </Badge>
                  </div>
                  <SheetDescription className="mt-1 flex items-center gap-1.5 min-w-0">
                    <code className="font-mono text-xs text-foreground truncate min-w-0" translate="no">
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
                      className="shrink-0"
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

            <div className="flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 flex flex-col gap-6 min-w-0">
              {/* Personalized Quickstart Section */}
              <div className="flex flex-col gap-3 min-w-0">
                <div className="flex items-center gap-2">
                  <Terminal className="size-4 text-primary shrink-0" aria-hidden="true" />
                  <h3 className="text-sm font-semibold">{t('admin.clients.quickstartTitle')}</h3>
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

                <div className="rounded-xl border bg-muted/30 overflow-hidden min-w-0 max-w-full">
                  <div className="flex items-center justify-between gap-2 border-b bg-muted/50 px-3.5 py-2">
                    <span className="font-mono text-[11px] text-muted-foreground truncate" translate="no">
                      {activeFramework?.filename ?? '.env'}
                    </span>
                    <CopyButton
                      copied={clipboard.isCopied(`qs-${framework}`)}
                      onCopy={() => void clipboard.copy(`qs-${framework}`, code, t('common.copied'))}
                      label={t('common.copy')}
                      copiedLabel={t('common.copied')}
                      size="xs"
                      className="shrink-0"
                    />
                  </div>
                  <pre
                    className="max-w-full min-w-0 p-3.5 sm:p-4 font-mono text-xs leading-relaxed overflow-x-auto"
                    translate="no"
                  >
                    {code}
                  </pre>
                </div>
              </div>

              <Separator />

              {/* Configuration Summary */}
              <div className="flex flex-col gap-4 min-w-0">
                <div className="flex flex-col gap-1.5 min-w-0">
                  <p className="font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                    {t('admin.clients.discoveryUrl')}
                  </p>
                  <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2 min-w-0">
                    <code className="font-mono text-xs truncate min-w-0" translate="no">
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
                      className="shrink-0"
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-1.5 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                      {t('admin.clients.redirectUris')}
                    </p>
                    <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                      {client.redirect_uris.length}
                    </span>
                  </div>
                  <div className="rounded-lg border divide-y bg-background overflow-hidden min-w-0">
                    {client.redirect_uris.map((uri, idx) => (
                      <div
                        key={uri}
                        className="flex items-center justify-between gap-2 px-3 py-2 min-w-0"
                      >
                        <code className="font-mono text-xs break-all min-w-0" translate="no">
                          {uri}
                        </code>
                        <CopyButton
                          copied={clipboard.isCopied(`uri-${idx}`)}
                          onCopy={() => void clipboard.copy(`uri-${idx}`, uri, t('common.copied'))}
                          variant="ghost"
                          size="icon-xs"
                          ariaLabel={t('common.copy')}
                          className="shrink-0"
                        />
                      </div>
                    ))}
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t('admin.clients.grantsColumn')}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {client.allowed_grants.map((grant) => (
                      <Badge
                        key={grant}
                        variant="secondary"
                        className="font-mono text-[11px]"
                        translate="no"
                      >
                        {formatGrantBadgeLabel(grant)}
                      </Badge>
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
