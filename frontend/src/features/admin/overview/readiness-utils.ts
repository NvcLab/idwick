export type ReadinessStatus = 'pass' | 'warn'

export type ReadinessCheckId =
  | 'https_issuer'
  | 'smtp_configured'
  | 'mfa_passkeys'
  | 'geoip_alerts'
  | 'admin_posture'

export interface ReadinessCheckItem {
  id: ReadinessCheckId
  status: ReadinessStatus
  titleKey: string
  statusKey: string
  helpKey: string
  actionTo: string
  actionLabelKey: string
}

export interface ReadinessEvaluationInput {
  issuer: string
  smtpEnabled: boolean | null
  passkeysEnabled: boolean
  stepUpEnabled: boolean
  securityAlertsEnabled: boolean | null
  antiAbuseProvider: string
  impersonationMode: string
}

export interface ReadinessEvaluationResult {
  checks: readonly ReadinessCheckItem[]
  passedCount: number
  totalCount: number
}

export function isHttpsIssuer(issuer: string): boolean {
  try {
    const parsed = new URL(issuer)
    return parsed.protocol === 'https:'
  } catch {
    return false
  }
}

export function evaluateProductionReadiness(
  input: ReadinessEvaluationInput,
): ReadinessEvaluationResult {
  const httpsOk = isHttpsIssuer(input.issuer)
  const smtpOk = input.smtpEnabled === true
  const mfaOk = input.passkeysEnabled || input.stepUpEnabled
  const alertsOk = input.securityAlertsEnabled === true
  const postureOk =
    input.stepUpEnabled &&
    input.impersonationMode !== 'direct' &&
    input.antiAbuseProvider !== 'none'

  const checks: ReadinessCheckItem[] = [
    {
      id: 'https_issuer',
      status: httpsOk ? 'pass' : 'warn',
      titleKey: 'admin.overview.readiness.checks.httpsIssuer.title',
      statusKey: httpsOk
        ? 'admin.overview.readiness.checks.httpsIssuer.pass'
        : 'admin.overview.readiness.checks.httpsIssuer.warn',
      helpKey: 'admin.overview.readiness.checks.httpsIssuer.help',
      actionTo: '/admin/settings',
      actionLabelKey: 'admin.overview.readiness.configure',
    },
    {
      id: 'smtp_configured',
      status: smtpOk ? 'pass' : 'warn',
      titleKey: 'admin.overview.readiness.checks.smtp.title',
      statusKey: smtpOk
        ? 'admin.overview.readiness.checks.smtp.pass'
        : 'admin.overview.readiness.checks.smtp.warn',
      helpKey: 'admin.overview.readiness.checks.smtp.help',
      actionTo: '/admin/email',
      actionLabelKey: 'admin.overview.readiness.configure',
    },
    {
      id: 'mfa_passkeys',
      status: mfaOk ? 'pass' : 'warn',
      titleKey: 'admin.overview.readiness.checks.mfaPasskeys.title',
      statusKey: mfaOk
        ? 'admin.overview.readiness.checks.mfaPasskeys.pass'
        : 'admin.overview.readiness.checks.mfaPasskeys.warn',
      helpKey: 'admin.overview.readiness.checks.mfaPasskeys.help',
      actionTo: '/admin/settings',
      actionLabelKey: 'admin.overview.readiness.configure',
    },
    {
      id: 'geoip_alerts',
      status: alertsOk ? 'pass' : 'warn',
      titleKey: 'admin.overview.readiness.checks.geoipAlerts.title',
      statusKey: alertsOk
        ? 'admin.overview.readiness.checks.geoipAlerts.pass'
        : 'admin.overview.readiness.checks.geoipAlerts.warn',
      helpKey: 'admin.overview.readiness.checks.geoipAlerts.help',
      actionTo: '/admin/settings',
      actionLabelKey: 'admin.overview.readiness.configure',
    },
    {
      id: 'admin_posture',
      status: postureOk ? 'pass' : 'warn',
      titleKey: 'admin.overview.readiness.checks.adminPosture.title',
      statusKey: postureOk
        ? 'admin.overview.readiness.checks.adminPosture.pass'
        : 'admin.overview.readiness.checks.adminPosture.warn',
      helpKey: 'admin.overview.readiness.checks.adminPosture.help',
      actionTo: '/admin/settings',
      actionLabelKey: 'admin.overview.readiness.configure',
    },
  ]

  const passedCount = checks.filter((c) => c.status === 'pass').length
  return {
    checks,
    passedCount,
    totalCount: checks.length,
  }
}
