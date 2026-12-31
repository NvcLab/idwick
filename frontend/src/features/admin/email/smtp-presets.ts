export type SmtpPresetId =
  | 'resend'
  | 'postmark'
  | 'aws_ses'
  | 'mailgun'
  | 'google_workspace'
  | 'custom'

export type SmtpTlsMode = 'starttls' | 'smtps' | 'none'

export interface SmtpProviderPreset {
  id: SmtpPresetId
  labelKey: string
  host: string
  port: number
  tlsMode: SmtpTlsMode
  defaultUsername?: string
}

const CUSTOM_SMTP_PRESET: SmtpProviderPreset = {
  id: 'custom',
  labelKey: 'admin.email.presets.custom',
  host: '',
  port: 587,
  tlsMode: 'starttls',
}

export const SMTP_PROVIDER_PRESETS: readonly SmtpProviderPreset[] = [
  {
    id: 'resend',
    labelKey: 'admin.email.presets.resend',
    host: 'smtp.resend.com',
    port: 587,
    tlsMode: 'starttls',
    defaultUsername: 'resend',
  },
  {
    id: 'postmark',
    labelKey: 'admin.email.presets.postmark',
    host: 'smtp.postmarkapp.com',
    port: 587,
    tlsMode: 'starttls',
  },
  {
    id: 'aws_ses',
    labelKey: 'admin.email.presets.awsSes',
    host: 'email-smtp.us-east-1.amazonaws.com',
    port: 587,
    tlsMode: 'starttls',
  },
  {
    id: 'mailgun',
    labelKey: 'admin.email.presets.mailgun',
    host: 'smtp.mailgun.org',
    port: 587,
    tlsMode: 'starttls',
  },
  {
    id: 'google_workspace',
    labelKey: 'admin.email.presets.googleWorkspace',
    host: 'smtp.gmail.com',
    port: 465,
    tlsMode: 'smtps',
  },
  CUSTOM_SMTP_PRESET,
] as const

export function getSmtpPreset(id: SmtpPresetId): SmtpProviderPreset {
  return SMTP_PROVIDER_PRESETS.find((preset) => preset.id === id) ?? CUSTOM_SMTP_PRESET
}

export function detectSmtpPresetId(
  host: string,
  port: number | string,
  tlsMode: string,
): SmtpPresetId {
  const normalizedHost = host.trim().toLowerCase()
  const numericPort = Number(port)
  const normalizedTls = tlsMode.trim().toLowerCase()

  for (const preset of SMTP_PROVIDER_PRESETS) {
    if (preset.id === 'custom') continue
    if (
      normalizedHost === preset.host &&
      numericPort === preset.port &&
      normalizedTls === preset.tlsMode
    ) {
      return preset.id
    }
  }
  return 'custom'
}
