import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Check, Copy, Play, ShieldCheck, Terminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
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
import { Textarea } from '@/components/ui/textarea'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'
import { decodeJwt } from '@/lib/jwt'
import { computeS256Challenge, generateRandomToken } from '@/lib/pkce'

const TESTER_TX_KEY = 'idwick_oidc_tester_tx'

interface TesterTx {
  clientId: string
  isPublic: boolean
  codeVerifier: string
  state: string
  redirectUri: string
}

interface TokenExchangeResult {
  access_token?: string
  id_token?: string
  token_type?: string
  expires_in?: number
  scope?: string
  error?: string
  error_description?: string
}

interface CallbackState {
  code: string | null
  error: string | null
  tx: TesterTx | null
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`
}

function parseInitialCallback(searchParams: URLSearchParams): CallbackState {
  const code = searchParams.get('code')
  const state = searchParams.get('state')
  const err = searchParams.get('error')
  const errDesc = searchParams.get('error_description')

  if (!code && !err) {
    return { code: null, error: null, tx: null }
  }

  let storedTx: TesterTx | null = null
  try {
    const raw = window.sessionStorage.getItem(TESTER_TX_KEY)
    if (raw) {
      const parsed: unknown = JSON.parse(raw)
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        typeof (parsed as TesterTx).clientId === 'string' &&
        typeof (parsed as TesterTx).isPublic === 'boolean' &&
        typeof (parsed as TesterTx).codeVerifier === 'string' &&
        typeof (parsed as TesterTx).state === 'string' &&
        typeof (parsed as TesterTx).redirectUri === 'string'
      ) {
        storedTx = parsed as TesterTx
      }
    }
  } catch {
    storedTx = null
  }

  // Always clear stored PKCE transaction once consumed or errored so verifier/state do not linger.
  try {
    window.sessionStorage.removeItem(TESTER_TX_KEY)
  } catch {
    // Ignore storage errors
  }

  if (err) {
    return { code: null, error: `${err}${errDesc ? `: ${errDesc}` : ''}`, tx: null }
  }
  if (!storedTx || !state || storedTx.state !== state) {
    return { code: null, error: 'State parameter missing or mismatch — possible CSRF.', tx: null }
  }
  return { code, error: null, tx: storedTx }
}

export function OidcTesterTab() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const [searchParams, setSearchParams] = useSearchParams()

  const callbackUrl = `${window.location.origin}/admin/tester`

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/clients')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.clients
    },
  })

  const [selectedClientId, setSelectedClientId] = useState('')
  const [scopes, setScopes] = useState('openid profile email')
  const [copiedCb, setCopiedCb] = useState(false)
  const copyTimerRef = useRef<number | null>(null)
  const [callbackState] = useState<CallbackState>(() => parseInitialCallback(searchParams))
  const [exchangeResult, setExchangeResult] = useState<TokenExchangeResult | null>(null)
  const [exchanging, setExchanging] = useState(false)
  const [jwtInput, setJwtInput] = useState('')

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
    }
  }, [])

  const effectiveClientId =
    selectedClientId || clientsQuery.data?.[0]?.client_id || ''

  const hasCallbackParams =
    searchParams.has('code') || searchParams.has('error')

  useEffect(() => {
    if (!hasCallbackParams) return
    const next = new URLSearchParams(searchParams)
    next.delete('code')
    next.delete('state')
    next.delete('error')
    next.delete('error_description')
    setSearchParams(next, { replace: true })
  }, [hasCallbackParams, searchParams, setSearchParams])

  const startFlow = async () => {
    const client = clientsQuery.data?.find((c) => c.client_id === effectiveClientId)
    if (!client) return

    const codeVerifier = generateRandomToken(32)
    const codeChallenge = await computeS256Challenge(codeVerifier)
    const state = generateRandomToken(16)
    const nonce = generateRandomToken(16)

    const tx: TesterTx = {
      clientId: client.client_id,
      isPublic: client.is_public,
      codeVerifier,
      state,
      redirectUri: callbackUrl,
    }
    window.sessionStorage.setItem(TESTER_TX_KEY, JSON.stringify(tx))

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: callbackUrl,
      scope: scopes.trim() || 'openid',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    })
    window.location.assign(`/oauth/authorize?${params.toString()}`)
  }

  const { code: receivedCode, error: receivedError, tx: pendingTx } = callbackState

  const exchangePublicCode = async () => {
    if (!receivedCode || !pendingTx || !pendingTx.isPublic) return
    setExchanging(true)
    setExchangeResult(null)
    try {
      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        code: receivedCode,
        redirect_uri: pendingTx.redirectUri,
        client_id: pendingTx.clientId,
        code_verifier: pendingTx.codeVerifier,
      })
      const resp = await fetch('/oauth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      })
      let data: TokenExchangeResult
      try {
        data = (await resp.json()) as TokenExchangeResult
      } catch {
        data = {
          error: resp.ok ? 'invalid_response' : `http_${resp.status}`,
          error_description: resp.statusText || 'Unexpected non-JSON token response',
        }
      }
      setExchangeResult(data)
      if (data.id_token) {
        setJwtInput(data.id_token)
      } else if (data.access_token) {
        setJwtInput(data.access_token)
      }
    } catch (e) {
      setExchangeResult({
        error: 'network_error',
        error_description: e instanceof Error ? e.message : 'Request failed',
      })
    } finally {
      setExchanging(false)
    }
  }

  const decoded = useMemo(() => decodeJwt(jwtInput), [jwtInput])

  const confidentialCurl =
    receivedCode && pendingTx && !pendingTx.isPublic
      ? [
          `curl -X POST ${shellSingleQuote(`${config.issuer}/oauth/token`)} \\`,
          `  -d 'grant_type=authorization_code' \\`,
          `  -d ${shellSingleQuote(`client_id=${pendingTx.clientId}`)} \\`,
          `  -d 'client_secret=YOUR_CLIENT_SECRET' \\`,
          `  -d ${shellSingleQuote(`code=${receivedCode}`)} \\`,
          `  -d ${shellSingleQuote(`redirect_uri=${pendingTx.redirectUri}`)} \\`,
          `  -d ${shellSingleQuote(`code_verifier=${pendingTx.codeVerifier}`)}`,
        ].join('\n')
      : null

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      {/* OIDC PKCE Flow Tester */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <Terminal className="size-4" aria-hidden="true" />
            {t('admin.tester.title')}
          </CardTitle>
          <CardDescription>{t('admin.tester.subtitle')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="tester_callback_url">{t('admin.tester.callbackUrl')}</Label>
            <div className="flex items-center gap-2">
              <Input
                id="tester_callback_url"
                readOnly
                value={callbackUrl}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="outline"
                size="icon"
                aria-label={t('common.copy')}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(callbackUrl)
                    setCopiedCb(true)
                    if (copyTimerRef.current !== null) {
                      window.clearTimeout(copyTimerRef.current)
                    }
                    copyTimerRef.current = window.setTimeout(() => setCopiedCb(false), 1800)
                  } catch {
                    // Clipboard permission denied or unavailable
                  }
                }}
              >
                {copiedCb ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
              </Button>
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label>{t('admin.tester.selectClient')}</Label>
            <Select
              value={effectiveClientId}
              onValueChange={(val) => {
                if (val) setSelectedClientId(val)
              }}
            >
              <SelectTrigger aria-label={t('admin.tester.selectClient')}>
                <SelectValue placeholder="Select client…" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {(clientsQuery.data ?? []).map((c) => (
                    <SelectItem key={c.client_id} value={c.client_id}>
                      {c.client_id} ({c.is_public ? 'public' : 'confidential'})
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="tester_scopes">{t('admin.tester.scopes')}</Label>
            <Input
              id="tester_scopes"
              autoComplete="off"
              spellCheck={false}
              value={scopes}
              onChange={(e) => setScopes(e.target.value)}
            />
          </div>

          <Button
            type="button"
            className="w-full"
            disabled={!effectiveClientId}
            onClick={() => void startFlow()}
          >
            <Play data-icon="inline-start" aria-hidden="true" />
            {t('admin.tester.startFlow')}
          </Button>

          {receivedError ? (
            <Alert variant="destructive" role="alert">
              <AlertTitle>OIDC Error</AlertTitle>
              <AlertDescription className="font-mono text-xs">
                {receivedError}
              </AlertDescription>
            </Alert>
          ) : null}

          {receivedCode ? (
            <div className="rounded-lg border bg-muted/40 p-3 flex flex-col gap-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{t('admin.tester.codeReceived')}</span>
                <Badge variant="secondary" className="font-mono text-xs" translate="no">
                  {pendingTx?.clientId ?? 'client'}
                </Badge>
              </div>
              {pendingTx?.isPublic ? (
                <Button
                  type="button"
                  size="sm"
                  disabled={exchanging}
                  onClick={() => void exchangePublicCode()}
                >
                  {t('admin.tester.exchangeToken')}
                </Button>
              ) : confidentialCurl ? (
                <div className="flex flex-col gap-1.5">
                  <p className="text-xs text-muted-foreground">
                    {t('admin.tester.confidentialNote')}
                  </p>
                  <pre
                    className="rounded bg-background p-2 text-[11px] font-mono whitespace-pre-wrap break-all overflow-x-auto border"
                    translate="no"
                  >
                    {confidentialCurl}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}

          {exchangeResult ? (
            <div className="flex flex-col gap-2">
              {exchangeResult.error ? (
                <Alert variant="destructive" role="alert">
                  <AlertTitle>{exchangeResult.error}</AlertTitle>
                  <AlertDescription>{exchangeResult.error_description}</AlertDescription>
                </Alert>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {exchangeResult.id_token ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => setJwtInput(exchangeResult.id_token ?? '')}
                    >
                      Inspect id_token
                    </Button>
                  ) : null}
                  {exchangeResult.access_token ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setJwtInput(exchangeResult.access_token ?? '')}
                    >
                      Inspect access_token
                    </Button>
                  ) : null}
                </div>
              )}
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Client-Side JWT Decoder */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <ShieldCheck className="size-4" aria-hidden="true" />
            {t('admin.tester.jwtTitle')}
          </CardTitle>
          <CardDescription>{t('admin.tester.jwtSubtitle')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <Textarea
            rows={4}
            aria-label={t('admin.tester.jwtTitle')}
            spellCheck={false}
            className="font-mono text-xs"
            placeholder={t('admin.tester.jwtPlaceholder')}
            value={jwtInput}
            onChange={(e) => setJwtInput(e.target.value)}
          />

          {'error' in decoded ? (
            decoded.error !== 'empty' ? (
              <p className="text-xs text-destructive" role="alert">
                {t('admin.tester.invalidJwt')}
              </p>
            ) : null
          ) : (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
                {decoded.isExpired !== null ? (
                  <Badge variant={decoded.isExpired ? 'destructive' : 'secondary'}>
                    {decoded.isExpired
                      ? t('admin.tester.expired')
                      : t('admin.tester.validTime')}
                  </Badge>
                ) : null}
                {decoded.issuedAt ? (
                  <span className="text-muted-foreground">
                    iat: {formatDateTime(decoded.issuedAt, i18n.resolvedLanguage, true)}
                  </span>
                ) : null}
                {decoded.expiresAt ? (
                  <span className="text-muted-foreground">
                    exp: {formatDateTime(decoded.expiresAt, i18n.resolvedLanguage, true)}
                  </span>
                ) : null}
              </div>

              <div className="flex flex-col gap-1">
                <Label className="text-xs">{t('admin.tester.header')}</Label>
                <pre
                  className="rounded-md bg-muted p-2.5 text-xs font-mono whitespace-pre-wrap break-words overflow-x-auto"
                  translate="no"
                >
                  {JSON.stringify(decoded.header, null, 2)}
                </pre>
              </div>
              <div className="flex flex-col gap-1">
                <Label className="text-xs">{t('admin.tester.payload')}</Label>
                <pre
                  className="rounded-md bg-muted p-2.5 text-xs font-mono whitespace-pre-wrap break-words overflow-x-auto max-h-64"
                  translate="no"
                >
                  {JSON.stringify(decoded.payload, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
