import { useMemo } from 'react'
import { AlertTriangle, Check, CheckCircle2, Copy, Terminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { FieldHelp } from '@/components/ui/field-help'
import {
  buildMcpClientSnippets,
  buildMcpEndpointUrl,
  type McpClientSnippet,
} from '@/features/admin/mcp/mcp-presets'
import { useClipboard } from '@/hooks/useClipboard'

interface McpClientSnippetsTabProps {
  issuer: string
  gatewayEnabled: boolean | undefined
}

const SNIPPET_ORDER: readonly McpClientSnippet['id'][] = [
  'claudeDesktop',
  'cursor',
  'windsurf',
  'generic',
]

export function McpClientSnippetsTab({ issuer, gatewayEnabled }: McpClientSnippetsTabProps) {
  const { t } = useTranslation()
  const clipboard = useClipboard()

  const endpointUrl = useMemo(() => buildMcpEndpointUrl(issuer), [issuer])
  const snippets = useMemo(() => buildMcpClientSnippets(issuer), [issuer])

  return (
    <div className="flex flex-col gap-5">
      {/* Gateway Capability Status Banner */}
      {gatewayEnabled === false ? (
        <Alert variant="destructive" className="border-amber-500/40 bg-amber-500/10 text-foreground">
          <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          <AlertTitle>{t('admin.mcp.snippets.disabledBannerTitle')}</AlertTitle>
          <AlertDescription className="flex flex-col gap-2 text-xs text-muted-foreground">
            <p>{t('admin.mcp.snippets.disabledBannerDesc')}</p>
            <div className="flex flex-wrap gap-2">
              <code
                dir="ltr"
                className="rounded bg-background/80 px-2 py-0.5 font-mono text-[11px] text-foreground border"
                translate="no"
              >
                mcp.gateway.enabled: true
              </code>
              <code
                dir="ltr"
                className="rounded bg-background/80 px-2 py-0.5 font-mono text-[11px] text-foreground border"
                translate="no"
              >
                IDWICK_MCP_GATEWAY_ENABLED=true
              </code>
            </div>
          </AlertDescription>
        </Alert>
      ) : (
        <Alert className="border-emerald-500/30 bg-emerald-500/8">
          <CheckCircle2 className="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          <AlertTitle>{t('admin.mcp.snippets.enabledBannerTitle')}</AlertTitle>
          <AlertDescription className="flex flex-col gap-2 text-xs">
            <span>{t('admin.mcp.snippets.enabledBannerDesc')}</span>
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              <code
                dir="ltr"
                className="rounded-md border bg-background px-2.5 py-1 font-mono text-xs text-foreground"
                translate="no"
              >
                {endpointUrl}
              </code>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1.5 text-xs"
                onClick={() => void clipboard.copy('mcp-endpoint', endpointUrl, t('common.copied'))}
              >
                {clipboard.isCopied('mcp-endpoint') ? (
                  <Check className="size-3.5 text-emerald-600" aria-hidden="true" />
                ) : (
                  <Copy className="size-3.5" aria-hidden="true" />
                )}
                <span>{t('common.copy')}</span>
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}

      {/* Client Snippet Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {SNIPPET_ORDER.map((id) => {
          const snippet = snippets[id]
          const copyKey = `snippet-${id}`
          const copied = clipboard.isCopied(copyKey)
          return (
            <Card key={id} className="flex flex-col min-w-0">
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex flex-col gap-1 min-w-0">
                    <div className="flex items-center gap-1.5">
                      <Terminal className="size-4 text-primary shrink-0" aria-hidden="true" />
                      <CardTitle className="text-sm">
                        {t(`admin.mcp.snippets.clients.${id}.title`)}
                      </CardTitle>
                      {id === 'generic' ? (
                        <FieldHelp
                          label={t('admin.mcp.help.streamableHttpLabel')}
                          content={t('admin.mcp.help.streamableHttp')}
                        />
                      ) : null}
                    </div>
                    <CardDescription className="text-xs">
                      {t(`admin.mcp.snippets.clients.${id}.description`)}
                    </CardDescription>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 shrink-0 gap-1.5 text-xs"
                    onClick={() => void clipboard.copy(copyKey, snippet.code, t('common.copied'))}
                  >
                    {copied ? (
                      <Check className="size-3.5 text-emerald-600" aria-hidden="true" />
                    ) : (
                      <Copy className="size-3.5" aria-hidden="true" />
                    )}
                    <span>{copied ? t('common.copied') : t('common.copy')}</span>
                  </Button>
                </div>
                <div className="pt-1">
                  <Badge variant="outline" className="font-mono text-[10px]" translate="no">
                    {snippet.filePathHint}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="pt-0 flex-1">
                <pre
                  dir="ltr"
                  className="overflow-x-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs leading-relaxed text-foreground"
                  translate="no"
                >
                  <code>{snippet.code}</code>
                </pre>
              </CardContent>
            </Card>
          )
        })}
      </div>
    </div>
  )
}
