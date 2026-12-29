import { useState } from 'react'
import { ExternalLink, Info, ShieldAlert, Terminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type {
  AdminClientPresetDto,
  RenderAdminClientPresetResponse,
} from '@/api/client'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { cn } from '@/lib/utils'

export interface PresetGuideState {
  preset: AdminClientPresetDto
  rendered: RenderAdminClientPresetResponse
  clientSecret?: string | null
}

interface PresetGuideDialogProps {
  guide: PresetGuideState | null
  onClose: () => void
}

export function PresetGuideDialog({ guide, onClose }: PresetGuideDialogProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()
  const [selectedSnippetId, setSelectedSnippetId] = useState<string | null>(null)

  const snippets = guide?.rendered.snippets ?? []
  const activeSnippet =
    snippets.find((s) => s.id === selectedSnippetId) ?? snippets[0] ?? null
  const isForwardAuth = guide?.rendered.kind === 'forward_auth'

  return (
    <Dialog
      open={Boolean(guide)}
      onOpenChange={(open) => {
        if (!open) {
          setSelectedSnippetId(null)
          onClose()
        }
      }}
    >
      <DialogContent className="sm:max-w-2xl max-h-[90dvh] overflow-y-auto">
        {guide ? (
          <>
            <DialogHeader>
              <div className="flex flex-wrap items-center justify-between gap-2 pe-6">
                <DialogTitle className="flex items-center gap-2">
                  <Terminal className="size-4 text-primary" aria-hidden="true" />
                  <span>
                    {isForwardAuth
                      ? t('admin.clients.presets.forwardAuthGuideTitle')
                      : t('admin.clients.presets.setupGuideTitle', { name: guide.preset.name })}
                  </span>
                </DialogTitle>
                <a
                  href={guide.preset.docs_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground hover:text-primary transition-colors"
                >
                  <span>{t('admin.clients.presets.upstreamDocs')}</span>
                  <ExternalLink className="size-3" aria-hidden="true" />
                </a>
              </div>
              <DialogDescription className="flex flex-wrap items-center gap-2 break-all">
                <span>
                  {isForwardAuth
                    ? t('admin.clients.presets.forwardAuthGuideSubtitle', {
                        origin: guide.rendered.app_origin,
                      })
                    : t('admin.clients.presets.setupGuideSubtitle', {
                        appUrl: guide.rendered.app_url,
                      })}
                </span>
                {!isForwardAuth && guide.rendered.client_id ? (
                  <Badge variant="secondary" className="font-mono text-[11px]" translate="no">
                    {guide.rendered.client_id}
                  </Badge>
                ) : null}
              </DialogDescription>
            </DialogHeader>

            {guide.clientSecret ? (
              <div className="flex flex-col gap-2">
                <Alert className="border-warning/40 bg-warning/10">
                  <ShieldAlert className="size-4 text-warning" aria-hidden="true" />
                  <AlertDescription className="text-xs text-foreground">
                    {t('admin.clients.secretWarning')}
                  </AlertDescription>
                </Alert>
                <div className="flex flex-col sm:flex-row sm:items-center gap-2 rounded-xl border bg-muted/40 p-3 min-w-0">
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                      {t('admin.clients.presets.clientSecretLabel')}
                    </p>
                    <code
                      className="block break-all font-mono text-xs select-all"
                      translate="no"
                    >
                      {guide.clientSecret}
                    </code>
                  </div>
                  <CopyButton
                    copied={clipboard.isCopied('preset-guide-secret')}
                    onCopy={() =>
                      void clipboard.copy(
                        'preset-guide-secret',
                        guide.clientSecret ?? '',
                        t('common.copied'),
                      )
                    }
                    label={t('common.copy')}
                    copiedLabel={t('common.copied')}
                    className="w-full sm:w-auto shrink-0"
                  />
                </div>
              </div>
            ) : null}

            {snippets.length > 0 ? (
              <div className="flex flex-col gap-3 min-w-0">
                {snippets.length > 1 ? (
                  <div className="flex flex-wrap items-center gap-1.5" role="tablist">
                    {snippets.map((snippet) => {
                      const active = activeSnippet?.id === snippet.id
                      return (
                        <button
                          key={snippet.id}
                          type="button"
                          role="tab"
                          aria-selected={active}
                          onClick={() => setSelectedSnippetId(snippet.id)}
                          className={cn(
                            'rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer',
                            active
                              ? 'border-primary/40 bg-primary/10 text-primary'
                              : 'border-border bg-muted/30 text-muted-foreground hover:text-foreground hover:bg-muted/60',
                          )}
                        >
                          {snippet.label}
                        </button>
                      )
                    })}
                  </div>
                ) : null}

                {activeSnippet ? (
                  <div className="rounded-xl border bg-muted/30 overflow-hidden min-w-0 max-w-full">
                    <div className="flex items-center justify-between gap-2 border-b bg-muted/50 px-3.5 py-2">
                      <span
                        className="font-mono text-[11px] text-muted-foreground truncate"
                        translate="no"
                      >
                        {activeSnippet.filename ?? activeSnippet.label}
                      </span>
                      <CopyButton
                        copied={clipboard.isCopied(`preset-snippet-${activeSnippet.id}`)}
                        onCopy={() =>
                          void clipboard.copy(
                            `preset-snippet-${activeSnippet.id}`,
                            activeSnippet.content,
                            t('common.copied'),
                          )
                        }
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
                      {activeSnippet.content}
                    </pre>
                  </div>
                ) : null}
              </div>
            ) : null}

            {guide.rendered.notes.length > 0 ? (
              <div className="rounded-xl border border-primary/20 bg-primary/[0.04] p-3.5 flex flex-col gap-2 min-w-0">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                  <Info className="size-3.5 text-primary shrink-0" aria-hidden="true" />
                  <span>{t('admin.clients.presets.notesTitle')}</span>
                </div>
                <ul className="space-y-1.5 text-xs text-muted-foreground leading-relaxed list-disc ps-4">
                  {guide.rendered.notes.map((note, idx) => (
                    <li key={idx}>{note}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <DialogFooter>
              <Button
                type="button"
                onClick={() => {
                  setSelectedSnippetId(null)
                  onClose()
                }}
              >
                {t('common.close')}
              </Button>
            </DialogFooter>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  )
}
