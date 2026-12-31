import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Mail, RotateCcw, Save, Send } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  deleteAdminEmailSmtp,
  getAdminEmailSmtp,
  testAdminEmailSmtp,
  upsertAdminEmailSmtp,
} from '@/api/generated'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { PageHeader } from '@/components/layout/PagePrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { Switch } from '@/components/ui/switch'
import {
  SMTP_PROVIDER_PRESETS,
  detectSmtpPresetId,
  getSmtpPreset,
  type SmtpPresetId,
} from '@/features/admin/email/smtp-presets'

const ADMIN_EMAIL_SMTP_QUERY_KEY = ['admin-email-smtp'] as const

type SmtpConfigData = Extract<Awaited<ReturnType<typeof getAdminEmailSmtp>>, { status: 200 }>['data']

function EmailSmtpForm({
  current,
  onError,
}: {
  current: SmtpConfigData | undefined
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [enabled, setEnabled] = useState(current?.enabled ?? false)
  const [host, setHost] = useState(current?.host ?? '')
  const [port, setPort] = useState(String(current?.port ?? 587))
  const [tlsMode, setTlsMode] = useState(current?.tls_mode ?? 'starttls')
  const [username, setUsername] = useState(current?.username ?? '')
  const [password, setPassword] = useState('')
  const [clearPassword, setClearPassword] = useState(false)
  const [fromAddress, setFromAddress] = useState(current?.from_address ?? '')
  const [fromName, setFromName] = useState(current?.from_name ?? '')
  const [timeoutSecs, setTimeoutSecs] = useState(String(current?.timeout_secs ?? 10))
  const [magicLinkEnabled, setMagicLinkEnabled] = useState(current?.magic_link_enabled ?? true)
  const [otpEnabled, setOtpEnabled] = useState(current?.otp_enabled ?? true)

  const saveMutation = useMutation({
    mutationFn: async () => {
      const res = await upsertAdminEmailSmtp({
        enabled,
        host: host.trim(),
        port: Number(port) || 587,
        username: username.trim() || null,
        password: password ? password : null,
        clear_password: clearPassword,
        tls_mode: tlsMode,
        from_address: fromAddress.trim(),
        from_name: fromName.trim() || null,
        timeout_secs: Number(timeoutSecs) || 10,
        magic_link_enabled: magicLinkEnabled,
        otp_enabled: otpEnabled,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (saved) => {
      onError(null)
      setPassword('')
      setClearPassword(false)
      queryClient.setQueryData(ADMIN_EMAIL_SMTP_QUERY_KEY, saved)
      toast.success(t('admin.email.saved'))
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const deleteMutation = useMutation({
    mutationFn: async () => {
      const res = await deleteAdminEmailSmtp()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      void queryClient.invalidateQueries({ queryKey: ADMIN_EMAIL_SMTP_QUERY_KEY })
      toast.success(t('admin.email.resetSuccess'))
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const handleSave = (e: FormEvent) => {
    e.preventDefault()
    saveMutation.mutate()
  }

  const activePresetId = detectSmtpPresetId(host, port, tlsMode)

  const handleSelectPreset = (presetId: SmtpPresetId) => {
    const preset = getSmtpPreset(presetId)
    if (presetId === 'custom') {
      if (activePresetId !== 'custom') {
        setHost('')
      }
      setPort(String(preset.port))
      setTlsMode(preset.tlsMode)
      return
    }
    setHost(preset.host)
    setPort(String(preset.port))
    setTlsMode(preset.tlsMode)
    if (preset.defaultUsername && !username.trim()) {
      setUsername(preset.defaultUsername)
    }
  }

  return (
    <form onSubmit={handleSave} className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5">
        <div className="flex items-center justify-between gap-4">
          <div className="flex flex-col gap-0.5">
            <Label htmlFor="smtp-enabled" className="text-sm font-medium">
              {t('admin.email.enableSmtp')}
            </Label>
            <p className="text-xs text-muted-foreground">{t('admin.email.enableSmtpHint')}</p>
          </div>
          <Switch id="smtp-enabled" checked={enabled} onCheckedChange={setEnabled} />
        </div>

        <Separator />

        <div className="flex flex-col gap-2">
          <Label className="text-xs text-muted-foreground">{t('admin.email.presetsLabel')}</Label>
          <div className="flex flex-wrap gap-1.5">
            {SMTP_PROVIDER_PRESETS.map((preset) => {
              const isSelected = activePresetId === preset.id
              return (
                <Button
                  key={preset.id}
                  type="button"
                  size="sm"
                  variant={isSelected ? 'default' : 'outline'}
                  className="h-7 px-2.5 text-xs"
                  onClick={() => handleSelectPreset(preset.id)}
                >
                  {t(preset.labelKey)}
                </Button>
              )
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="sm:col-span-2 flex flex-col gap-1.5">
            <Label htmlFor="smtp-host">{t('admin.email.host')}</Label>
            <Input
              id="smtp-host"
              required
              placeholder="smtp.example.com"
              value={host}
              onChange={(e) => setHost(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="smtp-port">{t('admin.email.port')}</Label>
            <Input
              id="smtp-port"
              type="number"
              min={1}
              max={65535}
              required
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="smtp-tls">{t('admin.email.tlsMode')}</Label>
              <FieldHelp
                label={t('admin.email.tlsHelpLabel')}
                content={t('admin.email.tlsHelp')}
              />
            </div>
            <Select
              value={tlsMode}
              onValueChange={(v) => {
                if (v) setTlsMode(v)
              }}
            >
              <SelectTrigger id="smtp-tls">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="starttls">STARTTLS (587)</SelectItem>
                <SelectItem value="smtps">SMTPS / TLS (465)</SelectItem>
                <SelectItem value="none">{t('admin.email.tlsNone')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="smtp-timeout">{t('admin.email.timeoutSecs')}</Label>
            <Input
              id="smtp-timeout"
              type="number"
              min={1}
              max={120}
              value={timeoutSecs}
              onChange={(e) => setTimeoutSecs(e.target.value)}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="smtp-username">{t('admin.email.username')}</Label>
            <Input
              id="smtp-username"
              autoComplete="off"
              placeholder="resend"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <Label htmlFor="smtp-password">{t('admin.email.password')}</Label>
              {current?.has_password ? (
                <span className="text-[11px] text-muted-foreground">
                  {t('admin.email.passwordStored')}
                </span>
              ) : null}
            </div>
            <Input
              id="smtp-password"
              type="password"
              autoComplete="new-password"
              placeholder={current?.has_password ? '••••••••••••' : ''}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value)
                if (e.target.value) setClearPassword(false)
              }}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="smtp-from-address">{t('admin.email.fromAddress')}</Label>
            <Input
              id="smtp-from-address"
              type="email"
              required
              placeholder="noreply@example.com"
              value={fromAddress}
              onChange={(e) => setFromAddress(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="smtp-from-name">{t('admin.email.fromName')}</Label>
            <Input
              id="smtp-from-name"
              placeholder="idwick"
              value={fromName}
              onChange={(e) => setFromName(e.target.value)}
            />
          </div>
        </div>

        <Separator />

        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-4">
            <Label htmlFor="smtp-magic-link">{t('admin.email.magicLinkEnabled')}</Label>
            <Switch
              id="smtp-magic-link"
              checked={magicLinkEnabled}
              onCheckedChange={setMagicLinkEnabled}
            />
          </div>
          <div className="flex items-center justify-between gap-4">
            <Label htmlFor="smtp-otp">{t('admin.email.otpEnabled')}</Label>
            <Switch id="smtp-otp" checked={otpEnabled} onCheckedChange={setOtpEnabled} />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
          <Button type="submit" disabled={saveMutation.isPending}>
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
          {current?.source === 'database' ? (
            <Button
              type="button"
              variant="outline"
              disabled={deleteMutation.isPending}
              onClick={() => deleteMutation.mutate()}
            >
              <RotateCcw className="size-4" aria-hidden="true" />
              {t('admin.email.resetToEnv')}
            </Button>
          ) : null}
        </div>
      </form>
  )
}

export function EmailSmtpPage() {
  const { t, i18n } = useTranslation()
  const [testRecipient, setTestRecipient] = useState('')
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)

  const smtpQuery = useQuery({
    queryKey: ADMIN_EMAIL_SMTP_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await getAdminEmailSmtp({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const testMutation = useMutation({
    mutationFn: async (to: string) => {
      const res = await testAdminEmailSmtp({ to: to.trim(), locale: i18n.language })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (res) => {
      setActionError(null)
      toast.success(t('admin.email.testSent', { email: res.to }))
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  if (smtpQuery.isLoading) {
    return <PageSkeleton />
  }

  const current = smtpQuery.data

  const handleTest = (e: FormEvent) => {
    e.preventDefault()
    if (!testRecipient.trim()) return
    testMutation.mutate(testRecipient)
  }

  return (
    <div className="flex flex-col gap-6 max-w-3xl min-w-0">
      <PageHeader
        title={t('admin.email.title')}
        subtitle={t('admin.email.subtitle')}
        badge={
          current ? (
            <Badge variant="secondary" className="font-mono text-xs">
              {t('admin.email.sourceLabel')}: {current.source}
            </Badge>
          ) : null
        }
      />

      <ProblemAlert
        error={actionError ?? (smtpQuery.error ? normalizeApiError(smtpQuery.error) : null)}
      />

      <EmailSmtpForm key={smtpQuery.dataUpdatedAt} current={current} onError={setActionError} />

      <form
        onSubmit={handleTest}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-3"
      >
        <div className="flex items-center gap-2">
          <Mail className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-base font-semibold">{t('admin.email.testTitle')}</h2>
        </div>
        <p className="text-xs text-muted-foreground">{t('admin.email.testHint')}</p>
        <div className="flex flex-col sm:flex-row gap-2">
          <Input
            type="email"
            required
            placeholder="admin@example.com"
            value={testRecipient}
            onChange={(e) => setTestRecipient(e.target.value)}
            className="flex-1"
          />
          <Button type="submit" variant="secondary" disabled={testMutation.isPending}>
            {testMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Send className="size-4" aria-hidden="true" />
            )}
            {t('admin.email.sendTest')}
          </Button>
        </div>
      </form>
    </div>
  )
}
