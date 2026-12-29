import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { FlaskConical, Play, RotateCcw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { listClients } from '@/api/generated'
import { CopyButton, FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { JwtDecoderPanel } from '@/features/admin/tester/JwtDecoderPanel'
import { useClipboard } from '@/hooks/useClipboard'
import { computeS256Challenge, generateRandomToken } from '@/lib/pkce'

const STORAGE_KEY = 'idwick_oidc_tester_flow'

interface StoredFlow {
  clientId: string
  isPublic: boolean
  codeVerifier: string
  state: string
  redirectUri: string
}

interface TokenResponse {
  access_token?: string
  id_token?: string
  refresh_token?: string
  token_type?: string
  expires_in?: number
  scope?: string
  [key: string]: unknown
}

interface InitialCallbackState {
  hasCallbackParams: boolean
  error: NormalizedApiError | null
  confidentialCurl: string | null
  pendingExchange: { code: string; flow: StoredFlow } | null
}

function readInitialCallbackState(
  searchParams: URLSearchParams,
  oidcErrorTitle: string,
  stateMismatchDetail: string,
): InitialCallbackState {
  const code = searchParams.get('code')
  const state = searchParams.get('state')
  const error = searchParams.get('error')
  const errorDesc = searchParams.get('error_description')

  if (!code && !error) {
    return {
      hasCallbackParams: false,
      error: null,
      confidentialCurl: null,
      pendingExchange: null,
    }
  }

  if (error) {
    return {
      hasCallbackParams: true,
      error: {
        status: 400,
        code: error,
        title: oidcErrorTitle,
        detail: errorDesc ?? error,
      },
      confidentialCurl: null,
      pendingExchange: null,
    }
  }

  const rawFlow = window.sessionStorage.getItem(STORAGE_KEY)
  window.sessionStorage.removeItem(STORAGE_KEY)
  if (!rawFlow || !code) {
    return {
      hasCallbackParams: true,
      error: null,
      confidentialCurl: null,
      pendingExchange: null,
    }
  }

  try {
    const flow = JSON.parse(rawFlow) as StoredFlow
    if (flow.state !== state) {
      return {
        hasCallbackParams: true,
        error: {
          status: 400,
          code: 'state_mismatch',
          title: oidcErrorTitle,
          detail: stateMismatchDetail,
        },
        confidentialCurl: null,
        pendingExchange: null,
      }
    }
    if (flow.isPublic) {
      return {
        hasCallbackParams: true,
        error: null,
        confidentialCurl: null,
        pendingExchange: { code, flow },
      }
    }
    const curl = [
      `curl -X POST "${window.location.origin}/oauth/token" \\`,
      `  -H "Content-Type: application/x-www-form-urlencoded" \\`,
      `  -d "grant_type=authorization_code" \\`,
      `  -d "client_id=${flow.clientId}" \\`,
      `  -d "client_secret=<YOUR_CLIENT_SECRET>" \\`,
      `  -d "code=${code}" \\`,
      `  -d "redirect_uri=${encodeURIComponent(flow.redirectUri)}" \\`,
      `  -d "code_verifier=${flow.codeVerifier}"`,
    ].join('\n')
    return {
      hasCallbackParams: true,
      error: null,
      confidentialCurl: curl,
      pendingExchange: null,
    }
  } catch {
    return {
      hasCallbackParams: true,
      error: null,
      confidentialCurl: null,
      pendingExchange: null,
    }
  }
}

export function OidcTesterPage() {
  const { t } = useTranslation()
  const clipboard = useClipboard()
  const [searchParams, setSearchParams] = useSearchParams()

  const callbackUrl = `${window.location.origin}/admin/tester`

  const [initialCallback] = useState<InitialCallbackState>(() =>
    readInitialCallbackState(
      searchParams,
      t('admin.tester.oidcErrorTitle'),
      t('admin.tester.stateMismatch'),
    ),
  )

  const [selectedClientId, setSelectedClientId] = useState('')
  const [scopes, setScopes] = useState('openid profile email')
  const [jwtInput, setJwtInput] = useState('')
  const [flowError, setFlowError] = useState<NormalizedApiError | null>(initialCallback.error)
  const [tokenResult, setTokenResult] = useState<TokenResponse | null>(null)
  const [confidentialCurl, setConfidentialCurl] = useState<string | null>(
    initialCallback.confidentialCurl,
  )
  const callbackHandledRef = useRef(false)

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async ({ signal }) => {
      const res = await listClients({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.clients
    },
  })

  const clients = useMemo(() => clientsQuery.data ?? [], [clientsQuery.data])
  const effectiveClientId = selectedClientId || clients[0]?.client_id || ''
  const selectedClient = clients.find((c) => c.client_id === effectiveClientId) ?? null

  const exchangeMutation = useMutation({
    mutationFn: async ({ code, flow }: { code: string; flow: StoredFlow }) => {
      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: flow.redirectUri,
        client_id: flow.clientId,
        code_verifier: flow.codeVerifier,
      })
      const response = await fetch('/oauth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        credentials: 'same-origin',
      })
      const rawText = await response.text()
      let parsed: Record<string, unknown> | null = null
      if (rawText) {
        try {
          const json: unknown = JSON.parse(rawText)
          if (json && typeof json === 'object' && !Array.isArray(json)) {
            parsed = json as Record<string, unknown>
          }
        } catch {
          parsed = null
        }
      }
      if (!response.ok) {
        throw {
          status: response.status,
          code:
            parsed && typeof parsed.error === 'string'
              ? parsed.error
              : 'token_exchange_failed',
          title: t('admin.tester.oidcErrorTitle'),
          detail:
            parsed && typeof parsed.error_description === 'string'
              ? parsed.error_description
              : parsed
                ? JSON.stringify(parsed)
                : rawText.trim().slice(0, 200) || `HTTP ${response.status}`,
        } satisfies NormalizedApiError
      }
      if (!parsed) {
        throw {
          status: response.status,
          code: 'invalid_token_response',
          title: t('admin.tester.oidcErrorTitle'),
          detail: rawText.trim().slice(0, 200) || `HTTP ${response.status}`,
        } satisfies NormalizedApiError
      }
      return parsed as TokenResponse
    },
    onSuccess: (data) => {
      setFlowError(null)
      setTokenResult(data)
      if (data.id_token) {
        setJwtInput(data.id_token)
      } else if (data.access_token) {
        setJwtInput(data.access_token)
      }
    },
    onError: (err) => setFlowError(normalizeApiError(err)),
  })

  const exchangeRef = useRef(exchangeMutation.mutate)
  useEffect(() => {
    exchangeRef.current = exchangeMutation.mutate
  }, [exchangeMutation.mutate])

  useEffect(() => {
    if (callbackHandledRef.current || !initialCallback.hasCallbackParams) return
    callbackHandledRef.current = true

    const next = new URLSearchParams(searchParams)
    next.delete('code')
    next.delete('state')
    next.delete('error')
    next.delete('error_description')
    setSearchParams(next, { replace: true })

    if (initialCallback.pendingExchange) {
      exchangeRef.current(initialCallback.pendingExchange)
    }
  }, [initialCallback, searchParams, setSearchParams])

  const startFlow = async () => {
    if (!selectedClient) return
    setFlowError(null)
    setTokenResult(null)
    setConfidentialCurl(null)

    const codeVerifier = generateRandomToken(32)
    const codeChallenge = await computeS256Challenge(codeVerifier)
    const state = generateRandomToken(24)
    const nonce = generateRandomToken(24)

    const flow: StoredFlow = {
      clientId: selectedClient.client_id,
      isPublic: selectedClient.is_public,
      codeVerifier,
      state,
      redirectUri: callbackUrl,
    }
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(flow))

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: selectedClient.client_id,
      redirect_uri: callbackUrl,
      scope: scopes.trim() || 'openid',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    })

    window.location.assign(`/oauth/authorize?${params.toString()}`)
  }

  return (
    <FadeIn className="flex flex-col gap-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-balance">
          {t('admin.tester.title')}
        </h1>
        <p className="mt-1 text-sm text-muted-foreground text-pretty">
          {t('admin.tester.subtitle')}
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2 items-start">
        {/* Left: Interactive PKCE S256 Tester */}
        <Card className="rounded-xl min-w-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConical className="size-4 text-primary shrink-0" aria-hidden="true" />
              {t('admin.tester.flowTitle')}
            </CardTitle>
            <CardDescription>{t('admin.tester.flowDesc')}</CardDescription>
          </CardHeader>

          <CardContent className="flex flex-col gap-4 min-w-0">
            <ProblemAlert
              error={
                flowError ?? (clientsQuery.error ? normalizeApiError(clientsQuery.error) : null)
              }
            />

            <div className="flex flex-col gap-1.5 min-w-0">
              <Label>{t('admin.tester.callbackUrl')}</Label>
              <div className="flex items-center gap-2 rounded-lg border bg-muted/35 px-3 py-2 min-w-0">
                <code className="flex-1 min-w-0 truncate font-mono text-xs" translate="no">
                  {callbackUrl}
                </code>
                <CopyButton
                  copied={clipboard.isCopied('callback')}
                  onCopy={() => void clipboard.copy('callback', callbackUrl, t('common.copied'))}
                  variant="ghost"
                  size="icon-xs"
                  ariaLabel={t('common.copy')}
                />
              </div>
              <p className="text-xs text-muted-foreground">{t('admin.tester.callbackHint')}</p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tester-client">{t('admin.tester.selectClient')}</Label>
              <Select
                value={effectiveClientId}
                onValueChange={(val) => {
                  if (val) setSelectedClientId(val)
                }}
                disabled={clients.length === 0}
              >
                <SelectTrigger id="tester-client" className="w-full">
                  <SelectValue>
                    {selectedClient
                      ? `${selectedClient.name} (${selectedClient.client_id})`
                      : t('admin.tester.selectClientPlaceholder')}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent align="start" alignItemWithTrigger={false}>
                  <SelectGroup>
                    {clients.map((client) => (
                      <SelectItem key={client.client_id} value={client.client_id}>
                        {client.name} ({client.client_id})
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tester-scopes">{t('admin.tester.scopes')}</Label>
              <Input
                id="tester-scopes"
                dir="ltr"
                translate="no"
                value={scopes}
                onChange={(e) => setScopes(e.target.value)}
                className="font-mono text-xs"
                placeholder="openid profile email"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                disabled={!selectedClient || exchangeMutation.isPending}
                onClick={() => void startFlow()}
                className="active:scale-[0.98] transition-[transform,background-color] duration-150"
              >
                <Play className="size-3.5" aria-hidden="true" />
                {t('admin.tester.startFlow')}
              </Button>
              {tokenResult || confidentialCurl ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setTokenResult(null)
                    setConfidentialCurl(null)
                    setFlowError(null)
                  }}
                >
                  <RotateCcw className="size-3.5" aria-hidden="true" />
                  {t('common.clear')}
                </Button>
              ) : null}
            </div>

            {confidentialCurl ? (
              <>
                <Separator />
                <div className="flex flex-col gap-2 min-w-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-muted-foreground">
                      {t('admin.tester.confidentialCurlTitle')}
                    </span>
                    <CopyButton
                      copied={clipboard.isCopied('curl')}
                      onCopy={() =>
                        void clipboard.copy('curl', confidentialCurl, t('common.copied'))
                      }
                      label={t('common.copy')}
                      copiedLabel={t('common.copied')}
                      size="xs"
                    />
                  </div>
                  <pre
                    dir="ltr"
                    className="w-full max-w-full min-w-0 rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto"
                    translate="no"
                  >
                    {confidentialCurl}
                  </pre>
                </div>
              </>
            ) : null}

            {tokenResult ? (
              <>
                <Separator />
                <div className="flex flex-col gap-2.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {tokenResult.id_token ? (
                      <Button
                        type="button"
                        variant="secondary"
                        size="xs"
                        onClick={() => setJwtInput(tokenResult.id_token ?? '')}
                      >
                        {t('admin.tester.inspectIdToken')}
                      </Button>
                    ) : null}
                    {tokenResult.access_token ? (
                      <Button
                        type="button"
                        variant="secondary"
                        size="xs"
                        onClick={() => setJwtInput(tokenResult.access_token ?? '')}
                      >
                        {t('admin.tester.inspectAccessToken')}
                      </Button>
                    ) : null}
                  </div>
                  <pre
                    dir="ltr"
                    className="w-full max-w-full min-w-0 rounded-xl border bg-muted/40 p-3 font-mono text-xs overflow-x-auto max-h-64"
                    translate="no"
                  >
                    {JSON.stringify(tokenResult, null, 2)}
                  </pre>
                </div>
              </>
            ) : null}
          </CardContent>
        </Card>

        {/* Right: Live JWT Decoder */}
        <JwtDecoderPanel value={jwtInput} onChange={setJwtInput} />
      </div>
    </FadeIn>
  )
}
