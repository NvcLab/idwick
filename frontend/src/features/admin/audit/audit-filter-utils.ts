export type AuditEventCategoryId =
  | 'auth_sessions'
  | 'tokens_oidc'
  | 'admin_actions'
  | 'security'

export interface AuditEventOption {
  value: string
  category: AuditEventCategoryId
  labelKey: string
}

export interface AuditEventCategoryGroup {
  id: AuditEventCategoryId
  labelKey: string
  events: readonly AuditEventOption[]
}

export const AUDIT_EVENT_CATEGORIES: readonly AuditEventCategoryGroup[] = [
  {
    id: 'auth_sessions',
    labelKey: 'admin.audit.categories.authSessions',
    events: [
      { value: 'auth.login.succeeded', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.authLoginSucceeded' },
      { value: 'user.created', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.userCreated' },
      { value: 'user.email_verified', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.userEmailVerified' },
      { value: 'identity.linked', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.identityLinked' },
      { value: 'session.revoked', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.sessionRevoked' },
      { value: 'session.revoked_by_alert', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.sessionRevokedByAlert' },
      { value: 'oidc.logout', category: 'auth_sessions', labelKey: 'admin.audit.eventCatalog.oidcLogout' },
    ],
  },
  {
    id: 'tokens_oidc',
    labelKey: 'admin.audit.categories.tokensOidc',
    events: [
      { value: 'oidc.token_issued', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcTokenIssued' },
      { value: 'oidc.token_refreshed', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcTokenRefreshed' },
      { value: 'oidc.token_revoked', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcTokenRevoked' },
      { value: 'oidc.client_credentials_issued', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcClientCredentialsIssued' },
      { value: 'oidc.device_code_requested', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcDeviceCodeRequested' },
      { value: 'oidc.refresh_token_reused', category: 'tokens_oidc', labelKey: 'admin.audit.eventCatalog.oidcRefreshTokenReused' },
    ],
  },
  {
    id: 'admin_actions',
    labelKey: 'admin.audit.categories.adminActions',
    events: [
      { value: 'admin.client_created', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminClientCreated' },
      { value: 'admin.client_updated', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminClientUpdated' },
      { value: 'admin.client_secret_rotated', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminClientSecretRotated' },
      { value: 'admin.client_deleted', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminClientDeleted' },
      { value: 'admin.user_role_updated', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminUserRoleUpdated' },
      { value: 'admin.user_client_role_granted', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminUserClientRoleGranted' },
      { value: 'admin.user_client_role_revoked', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminUserClientRoleRevoked' },
      { value: 'admin.user_sessions_revoked', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminUserSessionsRevoked' },
      { value: 'admin.email_smtp.updated', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminEmailSmtpUpdated' },
      { value: 'admin.webhook_created', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.adminWebhookCreated' },
      { value: 'governance.settings_updated', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.governanceSettingsUpdated' },
      { value: 'invite.created', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.inviteCreated' },
      { value: 'impersonation.started', category: 'admin_actions', labelKey: 'admin.audit.eventCatalog.impersonationStarted' },
    ],
  },
  {
    id: 'security',
    labelKey: 'admin.audit.categories.security',
    events: [
      { value: 'auth.step_up_succeeded', category: 'security', labelKey: 'admin.audit.eventCatalog.authStepUpSucceeded' },
      { value: 'auth.step_up_failed', category: 'security', labelKey: 'admin.audit.eventCatalog.authStepUpFailed' },
      { value: 'passkey.registered', category: 'security', labelKey: 'admin.audit.eventCatalog.passkeyRegistered' },
      { value: 'passkey.deleted', category: 'security', labelKey: 'admin.audit.eventCatalog.passkeyDeleted' },
      { value: 'mfa.totp.enabled', category: 'security', labelKey: 'admin.audit.eventCatalog.mfaTotpEnabled' },
      { value: 'mfa.totp.disabled', category: 'security', labelKey: 'admin.audit.eventCatalog.mfaTotpDisabled' },
      { value: 'mfa.verify.failed', category: 'security', labelKey: 'admin.audit.eventCatalog.mfaVerifyFailed' },
      { value: 'mfa.challenge.locked', category: 'security', labelKey: 'admin.audit.eventCatalog.mfaChallengeLocked' },
      { value: 'keys.signing_key_rotated', category: 'security', labelKey: 'admin.audit.eventCatalog.keysSigningKeyRotated' },
      { value: 'keys.kek_rotated', category: 'security', labelKey: 'admin.audit.eventCatalog.keysKekRotated' },
    ],
  },
] as const

export const ALL_AUDIT_EVENT_VALUES: readonly string[] = AUDIT_EVENT_CATEGORIES.flatMap((group) =>
  group.events.map((event) => event.value),
)

export function filterAuditEventCategories(
  query: string,
  translate: (key: string) => string,
): AuditEventCategoryGroup[] {
  const needle = query.trim().toLowerCase()
  if (!needle) {
    return AUDIT_EVENT_CATEGORIES.map((group) => ({
      ...group,
      events: [...group.events],
    }))
  }

  return AUDIT_EVENT_CATEGORIES.map((group) => {
    const groupLabel = translate(group.labelKey).toLowerCase()
    const groupMatches = groupLabel.includes(needle)
    const events = group.events.filter((event) => {
      if (groupMatches) return true
      const label = translate(event.labelKey).toLowerCase()
      return event.value.toLowerCase().includes(needle) || label.includes(needle)
    })
    return { ...group, events }
  }).filter((group) => group.events.length > 0)
}

export function isKnownAuditEvent(value: string): boolean {
  const trimmed = value.trim()
  return ALL_AUDIT_EVENT_VALUES.includes(trimmed)
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isUuidLike(value: string): boolean {
  return UUID_REGEX.test(value.trim())
}

export interface AuditUserOptionInput {
  id: string
  display_name?: string | null
  email?: string | null
  username?: string | null
}

export function formatUserOptionLabel(user: AuditUserOptionInput): {
  primary: string
  secondary: string
} {
  const primary =
    user.display_name?.trim() ||
    user.username?.trim() ||
    user.email?.trim() ||
    user.id
  const secondaryParts = [
    user.email && user.email !== primary ? user.email : null,
    user.username && user.username !== primary ? `@${user.username}` : null,
  ].filter(Boolean)

  return {
    primary,
    secondary: secondaryParts.length > 0 ? secondaryParts.join(' · ') : user.id,
  }
}
