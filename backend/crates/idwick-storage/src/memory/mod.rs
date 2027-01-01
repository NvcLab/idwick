use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::domain::{
    AuditLogEntry, AuthAssuranceLevel, ClientRoleAssignment, DcrInitialAccessToken,
    MAX_INVITE_NOTE_LEN, MAX_INVITE_PREFIX_LEN, MAX_OUTBOX_ERROR_LEN, MIN_INVITE_PREFIX_LEN,
    McpAccessBundle, McpServer, OAuthClient, OidcClientSession, OutboxEvent, OutboxStatus,
    OutboxStatusCounts, PersonalAccessToken, RefreshToken, RegistrationInvite,
    RegistrationInviteRedemption, RetentionCleanupReport, Session, SigningKey, SigningKeyStatus,
    StoredEmailSmtpConfig, StoredGovernanceSettings, TelegramBot, User, UserAccountStatus,
    UserAlertPreferences, UserCredential, UserIdentity, UserKnownDevice, UserMcpConnection,
    UserMfaBackupCode, UserMfaSettings, UserRole, WebhookEndpoint,
    normalize_and_validate_pat_custom_scopes, validate_client_role, validate_custom_claims_config,
    validate_dcr_idle_ttl_days, validate_dcr_max_active_clients, validate_dcr_rate_limit_per_hour,
    validate_dcr_token_name, validate_default_acr_values, validate_default_max_age_secs,
    validate_known_device_fields, validate_mcp_bundle_description,
    validate_mcp_external_account_label, validate_mcp_server_name, validate_mcp_server_slug,
    validate_mcp_server_timeout_secs, validate_pat_max_active_per_user, validate_pat_max_ttl_days,
    validate_pat_name, validate_privacy_deletion_grace_period_days,
    validate_security_alerts_cooldown_secs, validate_security_alerts_revoke_link_ttl_secs,
    validate_sensitive_action_max_age_secs, validate_suspended_reason, validate_user_preferences,
};
use idwick_core::ids::{
    AuditLogId, ClientId, ClientSessionId, CredentialId, DcrInitialAccessTokenId, IdentityId,
    InviteId, InviteRedemptionId, KeyId, KnownDeviceId, McpAccessBundleId, McpServerId,
    MfaBackupCodeId, OutboxEventId, PersonalAccessTokenId, RefreshTokenId, SessionId,
    TelegramBotId, TokenFamilyId, UserId, WebhookEndpointId,
};
use idwick_core::ports::{
    AlertPreferencesRepo, AuditLogFilter, AuditLogRepo, CacheStore, CredentialRepo,
    DcrInitialAccessTokenRepo, EmailSmtpConfigRepo, GovernanceSettingsRepo, IdentityRepo,
    InviteListFilter, InviteRepo, KnownDeviceRepo, McpAccessBundleRepo, McpServerRepo, MfaRepo,
    OAuthClientRepo, OidcClientSessionRepo, OutboxListFilter, OutboxRepo, Paginated,
    PersonalAccessTokenRepo, RateLimitOutcome, RefreshTokenRepo, SessionRepo, SigningKeyRepo,
    Storage, TelegramBotRepo, UnitOfWork, UserClientRoleRepo, UserListFilter,
    UserMcpConnectionRepo, UserRepo, WebhookEndpointRepo,
};
use idwick_core::secrets::ExposeSecret;
use std::str::FromStr;
use time::OffsetDateTime;
use tokio::sync::{Mutex, OwnedMutexGuard};

#[derive(Default, Clone)]
struct MemoryDb {
    users: HashMap<UserId, User>,
    identities: HashMap<IdentityId, UserIdentity>,
    credentials: HashMap<CredentialId, UserCredential>,
    oauth_clients: HashMap<ClientId, OAuthClient>,
    sessions: HashMap<SessionId, Session>,
    refresh_tokens: HashMap<RefreshTokenId, RefreshToken>,
    signing_keys: HashMap<KeyId, SigningKey>,
    audit_logs: HashMap<AuditLogId, AuditLogEntry>,
    telegram_bots: HashMap<TelegramBotId, TelegramBot>,
    email_smtp_config: Option<StoredEmailSmtpConfig>,
    governance_settings: Option<StoredGovernanceSettings>,
    registration_invites: HashMap<InviteId, RegistrationInvite>,
    registration_invite_redemptions: HashMap<InviteRedemptionId, RegistrationInviteRedemption>,
    known_devices: HashMap<KnownDeviceId, UserKnownDevice>,
    alert_preferences: HashMap<UserId, UserAlertPreferences>,
    personal_access_tokens: HashMap<PersonalAccessTokenId, PersonalAccessToken>,
    dcr_initial_access_tokens: HashMap<DcrInitialAccessTokenId, DcrInitialAccessToken>,
    mcp_servers: HashMap<McpServerId, McpServer>,
    mcp_access_bundles: HashMap<McpAccessBundleId, McpAccessBundle>,
    user_mcp_connections: HashMap<(UserId, McpServerId), UserMcpConnection>,
    mfa_settings: HashMap<UserId, UserMfaSettings>,
    mfa_backup_codes: HashMap<MfaBackupCodeId, UserMfaBackupCode>,
    user_client_roles: HashMap<(UserId, ClientId, String), ClientRoleAssignment>,
    oidc_client_sessions: HashMap<ClientSessionId, OidcClientSession>,
    outbox_events: HashMap<OutboxEventId, OutboxEvent>,
    webhook_endpoints: HashMap<WebhookEndpointId, WebhookEndpoint>,
}

/// Transactional in-memory `Storage` adapter for fast, Docker-free unit and contract tests.
///
/// Mirrors PostgreSQL uniqueness, foreign-key, check, and partial-unique constraints.
/// Note: `MemoryUnitOfWork` serializes transactions via a single async mutex guard; do not
/// hold two open `MemoryUnitOfWork` transactions simultaneously on the same task.
#[derive(Clone)]
pub struct MemoryStorage {
    db: Arc<Mutex<MemoryDb>>,
    healthy: Arc<AtomicBool>,
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStorage {
    #[must_use]
    pub fn new() -> Self {
        Self {
            db: Arc::new(Mutex::new(MemoryDb::default())),
            healthy: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::SeqCst);
    }
}

/// Active in-memory transaction with atomic commit and rollback-on-drop semantics.
pub struct MemoryUnitOfWork {
    guard: OwnedMutexGuard<MemoryDb>,
    staging: MemoryDb,
}

fn validate_username(username: Option<&str>) -> Result<(), CoreError> {
    if let Some(name) = username
        && name.trim().is_empty()
    {
        return Err(CoreError::InvalidInput(
            "username must not be blank when provided".into(),
        ));
    }
    Ok(())
}

fn upsert_client_in_db(db: &mut MemoryDb, client: &OAuthClient) -> Result<OAuthClient, CoreError> {
    if client.is_public && client.client_secret_hash.is_some() {
        return Err(CoreError::InvalidInput(
            "public oauth client must not have client_secret_hash".into(),
        ));
    }
    if let Some(cfg) = &client.custom_claims_config {
        validate_custom_claims_config(cfg)?;
    }
    validate_default_max_age_secs(client.default_max_age_secs)?;
    validate_default_acr_values(&client.default_acr_values)?;
    let mut stored = client.clone();
    if let Some(existing) = db.oauth_clients.get(&client.client_id) {
        stored.created_at = existing.created_at;
    }
    db.oauth_clients
        .insert(stored.client_id.clone(), stored.clone());
    Ok(stored)
}

fn validate_user_status_fields(user: &User) -> Result<(), CoreError> {
    if let Some(ref reason) = user.suspended_reason {
        let _ = validate_suspended_reason(Some(reason))?;
    }
    match user.status {
        UserAccountStatus::Active => {
            if user.suspended_until.is_some()
                || user.suspended_at.is_some()
                || user.suspended_by.is_some()
                || user.suspended_reason.is_some()
                || user.suspended_reason_public
                || user.deletion_requested_at.is_some()
                || user.scheduled_deletion_at.is_some()
            {
                return Err(CoreError::InvalidInput(
                    "active user must not have suspension or deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::Banned => {
            if user.suspended_until.is_some()
                || user.deletion_requested_at.is_some()
                || user.scheduled_deletion_at.is_some()
            {
                return Err(CoreError::InvalidInput(
                    "banned user must not have suspended_until or deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::Suspended => {
            if user.deletion_requested_at.is_some() || user.scheduled_deletion_at.is_some() {
                return Err(CoreError::InvalidInput(
                    "suspended user must not have deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::PendingDeletion => {
            if user.suspended_until.is_some()
                || user.suspended_at.is_some()
                || user.suspended_by.is_some()
                || user.suspended_reason.is_some()
                || user.suspended_reason_public
            {
                return Err(CoreError::InvalidInput(
                    "pending_deletion user must not have suspension metadata".into(),
                ));
            }
            match (user.deletion_requested_at, user.scheduled_deletion_at) {
                (Some(requested), Some(scheduled)) if scheduled >= requested => {}
                _ => {
                    return Err(CoreError::InvalidInput(
                        "pending_deletion user must have valid deletion_requested_at and scheduled_deletion_at".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[async_trait]
impl UserRepo for MemoryUnitOfWork {
    async fn create_user(&mut self, user: &User) -> Result<User, CoreError> {
        validate_username(user.username.as_deref())?;
        validate_user_preferences(&user.preferences)?;
        validate_user_status_fields(user)?;

        if self.staging.users.contains_key(&user.id) {
            return Err(CoreError::Conflict(format!(
                "user {} already exists",
                user.id
            )));
        }
        if let Some(ref uname) = user.username
            && self.staging.users.values().any(|u| {
                u.username
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(uname))
            })
        {
            return Err(CoreError::Conflict("users_username_key violated".into()));
        }

        self.staging.users.insert(user.id, user.clone());
        Ok(user.clone())
    }

    async fn find_user_by_id(&mut self, id: UserId) -> Result<Option<User>, CoreError> {
        Ok(self.staging.users.get(&id).cloned())
    }

    async fn find_user_by_id_for_update(&mut self, id: UserId) -> Result<Option<User>, CoreError> {
        Ok(self.staging.users.get(&id).cloned())
    }

    async fn find_users_by_ids(&mut self, ids: &[UserId]) -> Result<Vec<User>, CoreError> {
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        let mut items: Vec<User> = ids
            .iter()
            .filter(|id| seen.insert(**id))
            .filter_map(|id| self.staging.users.get(id).cloned())
            .collect();
        items.sort_by_key(|u| std::cmp::Reverse((u.created_at, u.id)));
        Ok(items)
    }

    async fn find_user_by_username(&mut self, username: &str) -> Result<Option<User>, CoreError> {
        Ok(self
            .staging
            .users
            .values()
            .find(|u| {
                u.username
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(username))
            })
            .cloned())
    }

    async fn find_users_by_email(&mut self, email: &str) -> Result<Vec<User>, CoreError> {
        let needle = email.to_lowercase();
        let mut items: Vec<User> = self
            .staging
            .users
            .values()
            .filter(|u| {
                u.email
                    .as_deref()
                    .is_some_and(|e| e.to_lowercase() == needle)
            })
            .cloned()
            .collect();
        items.sort_by_key(|u| (u.created_at, u.id));
        Ok(items)
    }

    async fn list_users(&mut self, filter: &UserListFilter) -> Result<Paginated<User>, CoreError> {
        let needle = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let mut items: Vec<User> = self
            .staging
            .users
            .values()
            .filter(|u| filter.role.is_none_or(|r| u.role == r))
            .filter(|u| {
                filter.status.is_none_or(|target_status| {
                    let effective = match filter.now {
                        Some(now) => u.effective_status(now),
                        None => u.status,
                    };
                    effective == target_status
                })
            })
            .filter(|u| {
                needle.as_ref().is_none_or(|q| {
                    u.username
                        .as_deref()
                        .is_some_and(|v| v.to_lowercase().contains(q))
                        || u.email
                            .as_deref()
                            .is_some_and(|v| v.to_lowercase().contains(q))
                        || u.display_name
                            .as_deref()
                            .is_some_and(|v| v.to_lowercase().contains(q))
                })
            })
            .cloned()
            .collect();
        items.sort_by_key(|u| std::cmp::Reverse((u.created_at, u.id)));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        if i64::try_from(filter.offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let offset = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(filter.limit).unwrap_or(usize::MAX);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn count_admins(&mut self) -> Result<u64, CoreError> {
        let count = self
            .staging
            .users
            .values()
            .filter(|u| u.role == UserRole::Admin)
            .count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn count_active_admins(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let count = self
            .staging
            .users
            .values()
            .filter(|u| u.role == UserRole::Admin && u.is_active(now))
            .count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn lock_admin_role_changes(&mut self) -> Result<(), CoreError> {
        // MemoryUnitOfWork already holds the exclusive Mutex guard for the full transaction.
        Ok(())
    }

    async fn update_user(&mut self, user: &User) -> Result<User, CoreError> {
        validate_username(user.username.as_deref())?;
        validate_user_preferences(&user.preferences)?;
        validate_user_status_fields(user)?;

        let existing_created_at = self
            .staging
            .users
            .get(&user.id)
            .map(|u| u.created_at)
            .ok_or_else(|| CoreError::NotFound(format!("user {}", user.id)))?;

        if let Some(ref uname) = user.username
            && self.staging.users.values().any(|u| {
                u.id != user.id
                    && u.username
                        .as_deref()
                        .is_some_and(|existing| existing.eq_ignore_ascii_case(uname))
            })
        {
            return Err(CoreError::Conflict("users_username_key violated".into()));
        }

        let mut updated = user.clone();
        updated.created_at = existing_created_at;
        self.staging.users.insert(updated.id, updated.clone());
        Ok(updated)
    }

    async fn suspend_user(
        &mut self,
        id: UserId,
        suspended_until: Option<OffsetDateTime>,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let validated_reason = validate_suspended_reason(reason)?;
        let Some(user) = self.staging.users.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("user {id}")));
        };
        user.status = UserAccountStatus::Suspended;
        user.suspended_until = suspended_until;
        user.suspended_reason_public = reason_public && validated_reason.is_some();
        user.suspended_reason = validated_reason;
        user.suspended_by = actor_id;
        user.suspended_at = Some(now);
        user.deletion_requested_at = None;
        user.scheduled_deletion_at = None;
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn ban_user(
        &mut self,
        id: UserId,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let validated_reason = validate_suspended_reason(reason)?;
        let Some(user) = self.staging.users.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("user {id}")));
        };
        user.status = UserAccountStatus::Banned;
        user.suspended_until = None;
        user.suspended_reason_public = reason_public && validated_reason.is_some();
        user.suspended_reason = validated_reason;
        user.suspended_by = actor_id;
        user.suspended_at = Some(now);
        user.deletion_requested_at = None;
        user.scheduled_deletion_at = None;
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn unsuspend_user(&mut self, id: UserId, now: OffsetDateTime) -> Result<User, CoreError> {
        let Some(user) = self.staging.users.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("user {id}")));
        };
        user.status = UserAccountStatus::Active;
        user.suspended_until = None;
        user.suspended_reason = None;
        user.suspended_reason_public = false;
        user.suspended_by = None;
        user.suspended_at = None;
        user.deletion_requested_at = None;
        user.scheduled_deletion_at = None;
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn reset_expired_suspensions(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let mut count = 0_u64;
        for user in self.staging.users.values_mut() {
            if user.is_suspension_expired(now) {
                user.status = UserAccountStatus::Active;
                user.suspended_until = None;
                user.suspended_reason = None;
                user.suspended_reason_public = false;
                user.suspended_by = None;
                user.suspended_at = None;
                user.deletion_requested_at = None;
                user.scheduled_deletion_at = None;
                user.updated_at = now;
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    async fn schedule_user_deletion(
        &mut self,
        id: UserId,
        requested_at: OffsetDateTime,
        scheduled_deletion_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        if scheduled_deletion_at < requested_at {
            return Err(CoreError::InvalidInput(
                "scheduled_deletion_at must not be before deletion_requested_at".into(),
            ));
        }
        let Some(user) = self.staging.users.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("user {id}")));
        };
        user.status = UserAccountStatus::PendingDeletion;
        user.suspended_until = None;
        user.suspended_reason = None;
        user.suspended_reason_public = false;
        user.suspended_by = None;
        user.suspended_at = None;
        user.deletion_requested_at = Some(requested_at);
        user.scheduled_deletion_at = Some(scheduled_deletion_at);
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn cancel_user_deletion(
        &mut self,
        id: UserId,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let Some(user) = self.staging.users.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("user {id}")));
        };
        user.status = UserAccountStatus::Active;
        user.suspended_until = None;
        user.suspended_reason = None;
        user.suspended_reason_public = false;
        user.suspended_by = None;
        user.suspended_at = None;
        user.deletion_requested_at = None;
        user.scheduled_deletion_at = None;
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn find_users_due_for_deletion(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<User>, CoreError> {
        let cap = usize::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let mut due: Vec<User> = self
            .staging
            .users
            .values()
            .filter(|u| {
                u.status == UserAccountStatus::PendingDeletion
                    && u.scheduled_deletion_at.is_some_and(|at| at <= now)
            })
            .cloned()
            .collect();
        due.sort_by_key(|u| (u.scheduled_deletion_at, u.id));
        due.truncate(cap);
        Ok(due)
    }

    async fn delete_user(&mut self, id: UserId) -> Result<bool, CoreError> {
        let existed = self.staging.users.remove(&id).is_some();
        if existed {
            self.staging.identities.retain(|_, row| row.user_id != id);
            self.staging.credentials.retain(|_, row| row.user_id != id);
            self.staging.sessions.retain(|_, row| row.user_id != id);
            self.staging
                .refresh_tokens
                .retain(|_, row| row.user_id != id);
            self.staging
                .oidc_client_sessions
                .retain(|_, row| row.user_id != id);
            self.staging
                .personal_access_tokens
                .retain(|_, row| row.user_id != id);
            self.staging
                .user_mcp_connections
                .retain(|(uid, _), _| *uid != id);
            self.staging.mfa_settings.remove(&id);
            self.staging
                .mfa_backup_codes
                .retain(|_, row| row.user_id != id);
            self.staging
                .user_client_roles
                .retain(|(uid, _, _), _| *uid != id);
            for assignment in self.staging.user_client_roles.values_mut() {
                if assignment.granted_by == Some(id) {
                    assignment.granted_by = None;
                }
            }
            for session in self.staging.sessions.values_mut() {
                if session.impersonated_by == Some(id) {
                    session.impersonated_by = None;
                }
            }
            for log in self.staging.audit_logs.values_mut() {
                if log.user_id == Some(id) {
                    log.user_id = None;
                }
            }
            for other_user in self.staging.users.values_mut() {
                if other_user.suspended_by == Some(id) {
                    other_user.suspended_by = None;
                }
            }
            for invite in self.staging.registration_invites.values_mut() {
                if invite.created_by == Some(id) {
                    invite.created_by = None;
                }
            }
            self.staging
                .registration_invite_redemptions
                .retain(|_, row| row.user_id != id);
            self.staging
                .known_devices
                .retain(|_, row| row.user_id != id);
            self.staging.alert_preferences.remove(&id);
        }
        Ok(existed)
    }
}

#[async_trait]
impl IdentityRepo for MemoryUnitOfWork {
    async fn create_identity(
        &mut self,
        identity: &UserIdentity,
    ) -> Result<UserIdentity, CoreError> {
        if !self.staging.users.contains_key(&identity.user_id) {
            return Err(CoreError::InvalidInput(
                "user_identities_user_id_fkey violated".into(),
            ));
        }
        if self.staging.identities.contains_key(&identity.id) {
            return Err(CoreError::Conflict("user_identities_pkey violated".into()));
        }
        if self.staging.identities.values().any(|i| {
            i.provider == identity.provider && i.provider_user_id == identity.provider_user_id
        }) {
            return Err(CoreError::Conflict(
                "user_identities_provider_user_unique violated".into(),
            ));
        }
        self.staging
            .identities
            .insert(identity.id, identity.clone());
        Ok(identity.clone())
    }

    async fn find_identity_by_provider(
        &mut self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentity>, CoreError> {
        Ok(self
            .staging
            .identities
            .values()
            .find(|i| i.provider == provider && i.provider_user_id == provider_user_id)
            .cloned())
    }

    async fn list_identities_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserIdentity>, CoreError> {
        let mut items: Vec<UserIdentity> = self
            .staging
            .identities
            .values()
            .filter(|i| i.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by_key(|i| (i.linked_at, i.id));
        Ok(items)
    }

    async fn delete_identity(&mut self, id: IdentityId) -> Result<bool, CoreError> {
        Ok(self.staging.identities.remove(&id).is_some())
    }
}

#[async_trait]
impl CredentialRepo for MemoryUnitOfWork {
    async fn create_credential(
        &mut self,
        credential: &UserCredential,
    ) -> Result<UserCredential, CoreError> {
        if !self.staging.users.contains_key(&credential.user_id) {
            return Err(CoreError::InvalidInput(
                "user_credentials_user_id_fkey violated".into(),
            ));
        }
        if self.staging.credentials.contains_key(&credential.id) {
            return Err(CoreError::Conflict("user_credentials_pkey violated".into()));
        }
        if let Some(ext_id) = credential.external_id.as_deref()
            && self.staging.credentials.values().any(|existing| {
                existing.kind == credential.kind && existing.external_id.as_deref() == Some(ext_id)
            })
        {
            return Err(CoreError::Conflict(
                "idx_user_credentials_kind_external_id violated".into(),
            ));
        }
        self.staging
            .credentials
            .insert(credential.id, credential.clone());
        Ok(credential.clone())
    }

    async fn find_credential_by_external_id(
        &mut self,
        kind: &str,
        external_id: &str,
    ) -> Result<Option<UserCredential>, CoreError> {
        Ok(self
            .staging
            .credentials
            .values()
            .find(|c| c.kind == kind && c.external_id.as_deref() == Some(external_id))
            .cloned())
    }

    async fn find_credential_by_id_for_update(
        &mut self,
        id: CredentialId,
    ) -> Result<Option<UserCredential>, CoreError> {
        Ok(self.staging.credentials.get(&id).cloned())
    }

    async fn list_credentials_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserCredential>, CoreError> {
        let mut items: Vec<UserCredential> = self
            .staging
            .credentials
            .values()
            .filter(|c| c.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by_key(|c| (c.created_at, c.id));
        Ok(items)
    }

    async fn list_credentials_by_kind(
        &mut self,
        kind: &str,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserCredential>, CoreError> {
        if i64::try_from(offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let mut items: Vec<UserCredential> = self
            .staging
            .credentials
            .values()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect();
        items.sort_by_key(|c| (c.created_at, c.id));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn touch_credential_last_used(
        &mut self,
        id: CredentialId,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(cred) = self.staging.credentials.get_mut(&id) {
            cred.last_used_at = Some(used_at);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn update_credential_secret_data(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
    ) -> Result<bool, CoreError> {
        if let Some(cred) = self.staging.credentials.get_mut(&id) {
            cred.secret_data =
                idwick_core::secrets::SecretBox::new(secret_data.to_vec().into_boxed_slice());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn update_credential_secret_and_last_used(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
        backup_eligible: Option<bool>,
        backup_state: Option<bool>,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(cred) = self.staging.credentials.get_mut(&id) {
            cred.secret_data =
                idwick_core::secrets::SecretBox::new(secret_data.to_vec().into_boxed_slice());
            cred.backup_eligible = backup_eligible;
            cred.backup_state = backup_state;
            cred.last_used_at = Some(used_at);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn update_credential_label(
        &mut self,
        id: CredentialId,
        label: Option<&str>,
    ) -> Result<Option<UserCredential>, CoreError> {
        if let Some(cred) = self.staging.credentials.get_mut(&id) {
            cred.label = label.map(str::to_owned);
            Ok(Some(cred.clone()))
        } else {
            Ok(None)
        }
    }

    async fn delete_credential(&mut self, id: CredentialId) -> Result<bool, CoreError> {
        Ok(self.staging.credentials.remove(&id).is_some())
    }
}

#[async_trait]
impl OAuthClientRepo for MemoryUnitOfWork {
    async fn create_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if client.is_public && client.client_secret_hash.is_some() {
            return Err(CoreError::InvalidInput(
                "public oauth client must not have client_secret_hash".into(),
            ));
        }
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        validate_default_max_age_secs(client.default_max_age_secs)?;
        validate_default_acr_values(&client.default_acr_values)?;
        if self.staging.oauth_clients.contains_key(&client.client_id) {
            return Err(CoreError::Conflict("oauth_clients_pkey violated".into()));
        }
        self.staging
            .oauth_clients
            .insert(client.client_id.clone(), client.clone());
        Ok(client.clone())
    }

    async fn upsert_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        upsert_client_in_db(&mut self.staging, client)
    }

    async fn update_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if client.is_public && client.client_secret_hash.is_some() {
            return Err(CoreError::InvalidInput(
                "public oauth client must not have client_secret_hash".into(),
            ));
        }
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        validate_default_max_age_secs(client.default_max_age_secs)?;
        validate_default_acr_values(&client.default_acr_values)?;
        let existing_created_at = self
            .staging
            .oauth_clients
            .get(&client.client_id)
            .map(|c| c.created_at)
            .ok_or_else(|| CoreError::NotFound(format!("oauth client {}", client.client_id)))?;
        let mut updated = client.clone();
        updated.created_at = existing_created_at;
        self.staging
            .oauth_clients
            .insert(updated.client_id.clone(), updated.clone());
        Ok(updated)
    }

    async fn find_oauth_client(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError> {
        Ok(self.staging.oauth_clients.get(client_id).cloned())
    }

    async fn find_oauth_client_for_update(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError> {
        Ok(self.staging.oauth_clients.get(client_id).cloned())
    }

    async fn list_oauth_clients(&mut self) -> Result<Vec<OAuthClient>, CoreError> {
        let mut items: Vec<OAuthClient> = self.staging.oauth_clients.values().cloned().collect();
        items.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(items)
    }

    async fn count_oauth_clients(&mut self) -> Result<u64, CoreError> {
        Ok(self.staging.oauth_clients.len() as u64)
    }

    async fn count_active_dcr_clients(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let count = self
            .staging
            .oauth_clients
            .values()
            .filter(|c| c.dynamically_registered && c.dcr_expires_at.is_none_or(|exp| exp > now))
            .count();
        Ok(count as u64)
    }

    async fn touch_dcr_client_expiry(
        &mut self,
        client_id: &ClientId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), CoreError> {
        if let Some(client) = self.staging.oauth_clients.get_mut(client_id)
            && client.dynamically_registered
        {
            client.dcr_expires_at = Some(new_expires_at);
            client.updated_at = now;
        }
        Ok(())
    }

    async fn delete_oauth_client(&mut self, client_id: &ClientId) -> Result<bool, CoreError> {
        let existed = self.staging.oauth_clients.remove(client_id).is_some();
        if existed {
            self.staging
                .refresh_tokens
                .retain(|_, row| &row.client_id != client_id);
            self.staging
                .user_client_roles
                .retain(|(_, cid, _), _| cid != client_id);
        }
        Ok(existed)
    }
}

#[async_trait]
impl SessionRepo for MemoryUnitOfWork {
    async fn create_session(&mut self, session: &Session) -> Result<Session, CoreError> {
        if !self.staging.users.contains_key(&session.user_id) {
            return Err(CoreError::InvalidInput(
                "sessions_user_id_fkey violated".into(),
            ));
        }
        if let Some(actor_id) = session.impersonated_by {
            if actor_id == session.user_id {
                return Err(CoreError::InvalidInput(
                    "sessions_no_self_impersonation violated".into(),
                ));
            }
            if !self.staging.users.contains_key(&actor_id) {
                return Err(CoreError::InvalidInput(
                    "sessions_impersonated_by_fkey violated".into(),
                ));
            }
        }
        if let Some(reason) = &session.impersonation_reason
            && reason.chars().count() > idwick_core::domain::MAX_IMPERSONATION_REASON_CHARS
        {
            return Err(CoreError::InvalidInput(
                "sessions_impersonation_reason_check violated".into(),
            ));
        }
        if AuthAssuranceLevel::from_str(&session.acr).is_err() {
            return Err(CoreError::InvalidInput(
                "sessions_acr_check violated".into(),
            ));
        }
        if self.staging.sessions.contains_key(&session.id) {
            return Err(CoreError::Conflict("sessions_pkey violated".into()));
        }
        if self
            .staging
            .sessions
            .values()
            .any(|s| s.session_hash.expose_secret() == session.session_hash.expose_secret())
        {
            return Err(CoreError::Conflict(
                "sessions_session_hash_key violated".into(),
            ));
        }
        self.staging.sessions.insert(session.id, session.clone());
        Ok(session.clone())
    }

    async fn find_session_by_id(&mut self, id: SessionId) -> Result<Option<Session>, CoreError> {
        Ok(self.staging.sessions.get(&id).cloned())
    }

    async fn find_session_by_hash(
        &mut self,
        session_hash: &str,
    ) -> Result<Option<Session>, CoreError> {
        Ok(self
            .staging
            .sessions
            .values()
            .find(|s| s.session_hash.expose_secret() == session_hash)
            .cloned())
    }

    async fn list_sessions_for_user(&mut self, user_id: UserId) -> Result<Vec<Session>, CoreError> {
        let mut items: Vec<Session> = self
            .staging
            .sessions
            .values()
            .filter(|s| s.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        Ok(items)
    }

    async fn list_active_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError> {
        let mut items: Vec<Session> = self
            .staging
            .sessions
            .values()
            .filter(|s| s.user_id == user_id && s.revoked_at.is_none() && s.expires_at > now)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        items.truncate(500);
        Ok(items)
    }

    async fn list_active_impersonation_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError> {
        let mut items: Vec<Session> = self
            .staging
            .sessions
            .values()
            .filter(|s| {
                s.user_id == user_id
                    && s.impersonated_by.is_some()
                    && s.revoked_at.is_none()
                    && s.expires_at > now
            })
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.expires_at, a.id)));
        items.truncate(50);
        Ok(items)
    }

    async fn touch_session_last_seen(
        &mut self,
        id: SessionId,
        last_seen_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(session) = self.staging.sessions.get_mut(&id)
            && session.revoked_at.is_none()
            && session.expires_at > last_seen_at
        {
            session.last_seen_at = last_seen_at;
            return Ok(true);
        }
        Ok(false)
    }

    async fn rotate_session_step_up(
        &mut self,
        session_id: SessionId,
        new_session_hash: &str,
        auth_time: OffsetDateTime,
        step_up_at: OffsetDateTime,
        acr: &str,
        amr: &[String],
    ) -> Result<Option<Session>, CoreError> {
        AuthAssuranceLevel::from_str(acr)?;
        if self
            .staging
            .sessions
            .iter()
            .any(|(id, s)| *id != session_id && s.session_hash.expose_secret() == new_session_hash)
        {
            return Err(CoreError::Conflict(
                "sessions_session_hash_key violated".into(),
            ));
        }
        if let Some(session) = self.staging.sessions.get_mut(&session_id)
            && session.revoked_at.is_none()
            && session.expires_at > step_up_at
        {
            session.session_hash =
                idwick_core::secrets::SecretString::from(new_session_hash.to_owned());
            session.auth_time = auth_time;
            session.step_up_at = Some(step_up_at);
            session.acr = acr.to_owned();
            session.amr = amr.to_vec();
            session.last_seen_at = step_up_at;
            return Ok(Some(session.clone()));
        }
        Ok(None)
    }

    async fn revoke_session(
        &mut self,
        id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(session) = self.staging.sessions.get_mut(&id)
            && session.revoked_at.is_none()
        {
            session.revoked_at = Some(revoked_at);
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_other_user_sessions(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let mut count = 0u64;
        for session in self.staging.sessions.values_mut() {
            if session.user_id == user_id
                && session.id != keep_session_id
                && session.revoked_at.is_none()
                && session.expires_at > revoked_at
            {
                session.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        Ok(count)
    }

    async fn revoke_all_user_sessions(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let mut count = 0u64;
        for session in self.staging.sessions.values_mut() {
            if session.user_id == user_id && session.revoked_at.is_none() {
                session.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        Ok(count)
    }
}

#[async_trait]
impl RefreshTokenRepo for MemoryUnitOfWork {
    async fn create_refresh_token(
        &mut self,
        token: &RefreshToken,
    ) -> Result<RefreshToken, CoreError> {
        if !self.staging.users.contains_key(&token.user_id) {
            return Err(CoreError::InvalidInput(
                "refresh_tokens_user_id_fkey violated".into(),
            ));
        }
        if !self.staging.oauth_clients.contains_key(&token.client_id) {
            return Err(CoreError::InvalidInput(
                "refresh_tokens_client_id_fkey violated".into(),
            ));
        }
        if self.staging.refresh_tokens.contains_key(&token.id) {
            return Err(CoreError::Conflict("refresh_tokens_pkey violated".into()));
        }
        if self
            .staging
            .refresh_tokens
            .values()
            .any(|t| t.token_hash.expose_secret() == token.token_hash.expose_secret())
        {
            return Err(CoreError::Conflict(
                "refresh_tokens_token_hash_key violated".into(),
            ));
        }
        self.staging.refresh_tokens.insert(token.id, token.clone());
        Ok(token.clone())
    }

    async fn find_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, CoreError> {
        Ok(self
            .staging
            .refresh_tokens
            .values()
            .find(|t| t.token_hash.expose_secret() == token_hash)
            .cloned())
    }

    async fn consume_refresh_token(
        &mut self,
        id: RefreshTokenId,
        used_at: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, CoreError> {
        if let Some(token) = self.staging.refresh_tokens.get_mut(&id)
            && token.used_at.is_none()
            && token.revoked_at.is_none()
            && token.expires_at > used_at
        {
            token.used_at = Some(used_at);
            return Ok(Some(token.clone()));
        }
        Ok(None)
    }

    async fn revoke_refresh_token_family(
        &mut self,
        family_id: TokenFamilyId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let mut count = 0u64;
        for token in self.staging.refresh_tokens.values_mut() {
            if token.family_id == family_id && token.revoked_at.is_none() {
                token.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        Ok(count)
    }

    async fn revoke_all_user_refresh_tokens(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let mut count = 0u64;
        for token in self.staging.refresh_tokens.values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        Ok(count)
    }
}

#[async_trait]
impl SigningKeyRepo for MemoryUnitOfWork {
    async fn lock_signing_keys(&mut self) -> Result<(), CoreError> {
        // `MemoryUnitOfWork` already holds the exclusive `OwnedMutexGuard<MemoryDb>`
        // for the full transaction lifetime, mirroring `pg_advisory_xact_lock`.
        Ok(())
    }

    async fn create_signing_key(&mut self, key: &SigningKey) -> Result<SigningKey, CoreError> {
        if key.kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "signing_keys_kek_version_check violated".into(),
            ));
        }
        if self.staging.signing_keys.contains_key(&key.kid) {
            return Err(CoreError::Conflict("signing_keys_pkey violated".into()));
        }
        if key.status == SigningKeyStatus::Active
            && self
                .staging
                .signing_keys
                .values()
                .any(|k| k.algorithm == key.algorithm && k.status == SigningKeyStatus::Active)
        {
            return Err(CoreError::Conflict(
                "idx_signing_keys_active_algorithm violated".into(),
            ));
        }
        self.staging
            .signing_keys
            .insert(key.kid.clone(), key.clone());
        Ok(key.clone())
    }

    async fn find_signing_key(&mut self, kid: &KeyId) -> Result<Option<SigningKey>, CoreError> {
        Ok(self.staging.signing_keys.get(kid).cloned())
    }

    async fn find_active_signing_key(
        &mut self,
        algorithm: &str,
    ) -> Result<Option<SigningKey>, CoreError> {
        Ok(self
            .staging
            .signing_keys
            .values()
            .find(|k| k.algorithm == algorithm && k.status == SigningKeyStatus::Active)
            .cloned())
    }

    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey>, CoreError> {
        let mut items: Vec<SigningKey> = self.staging.signing_keys.values().cloned().collect();
        items.sort_by(|a, b| (b.created_at, &b.kid).cmp(&(a.created_at, &a.kid)));
        Ok(items)
    }

    async fn update_signing_key_status(
        &mut self,
        kid: &KeyId,
        status: SigningKeyStatus,
        rotated_at: Option<OffsetDateTime>,
    ) -> Result<Option<SigningKey>, CoreError> {
        let Some(algorithm) = self
            .staging
            .signing_keys
            .get(kid)
            .map(|k| k.algorithm.clone())
        else {
            return Ok(None);
        };

        if status == SigningKeyStatus::Active
            && self.staging.signing_keys.values().any(|k| {
                &k.kid != kid && k.algorithm == algorithm && k.status == SigningKeyStatus::Active
            })
        {
            return Err(CoreError::Conflict(
                "idx_signing_keys_active_algorithm violated".into(),
            ));
        }

        if let Some(key) = self.staging.signing_keys.get_mut(kid) {
            key.status = status;
            if let Some(ts) = rotated_at {
                key.rotated_at = Some(ts);
            }
            return Ok(Some(key.clone()));
        }
        Ok(None)
    }

    async fn update_signing_key_encryption(
        &mut self,
        kid: &KeyId,
        kek_version: i16,
        private_key_encrypted: &[u8],
    ) -> Result<Option<SigningKey>, CoreError> {
        if kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "signing_keys_kek_version_check violated".into(),
            ));
        }
        if let Some(key) = self.staging.signing_keys.get_mut(kid) {
            key.kek_version = kek_version;
            key.private_key_encrypted = private_key_encrypted.to_vec();
            return Ok(Some(key.clone()));
        }
        Ok(None)
    }
}

#[async_trait]
impl AuditLogRepo for MemoryUnitOfWork {
    async fn insert_audit_log(
        &mut self,
        entry: &AuditLogEntry,
    ) -> Result<AuditLogEntry, CoreError> {
        if let Some(uid) = entry.user_id
            && !self.staging.users.contains_key(&uid)
        {
            return Err(CoreError::InvalidInput(
                "audit_logs_user_id_fkey violated".into(),
            ));
        }
        if self.staging.audit_logs.contains_key(&entry.id) {
            return Err(CoreError::Conflict("audit_logs_pkey violated".into()));
        }
        self.staging.audit_logs.insert(entry.id, entry.clone());
        Ok(entry.clone())
    }

    async fn list_audit_logs_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<AuditLogEntry>, CoreError> {
        let mut items: Vec<AuditLogEntry> = self
            .staging
            .audit_logs
            .values()
            .filter(|e| e.user_id == Some(user_id))
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(items)
    }

    async fn list_user_activity_logs(
        &mut self,
        user_id: UserId,
        event_types: &[&str],
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<AuditLogEntry>, CoreError> {
        if i64::try_from(offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        if event_types.is_empty() {
            return Ok(Paginated {
                items: Vec::new(),
                total: 0,
            });
        }
        let mut items: Vec<AuditLogEntry> = self
            .staging
            .audit_logs
            .values()
            .filter(|e| {
                e.user_id == Some(user_id) && event_types.iter().any(|et| *et == e.event_type)
            })
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(limit.min(500)).unwrap_or(usize::MAX);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn list_audit_logs(
        &mut self,
        filter: &AuditLogFilter,
    ) -> Result<Paginated<AuditLogEntry>, CoreError> {
        let event_type = filter
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut items: Vec<AuditLogEntry> = self
            .staging
            .audit_logs
            .values()
            .filter(|e| filter.user_id.is_none_or(|uid| e.user_id == Some(uid)))
            .filter(|e| event_type.is_none_or(|et| e.event_type == et))
            .filter(|e| filter.from.is_none_or(|from| e.created_at >= from))
            .filter(|e| filter.to.is_none_or(|to| e.created_at <= to))
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        if i64::try_from(filter.offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let offset = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(filter.limit).unwrap_or(usize::MAX);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }
}

fn validate_telegram_bot_record(bot: &TelegramBot) -> Result<(), CoreError> {
    if bot.bot_username.trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "telegram_bots bot_username must not be blank".into(),
        ));
    }
    if bot.kek_version <= 0 {
        return Err(CoreError::InvalidInput(
            "telegram_bots_kek_version_check violated".into(),
        ));
    }
    Ok(())
}

fn upsert_telegram_bot_in_db(
    db: &mut MemoryDb,
    bot: &TelegramBot,
) -> Result<TelegramBot, CoreError> {
    validate_telegram_bot_record(bot)?;
    let stored = match db.telegram_bots.get(&bot.bot_id) {
        Some(existing) => TelegramBot {
            created_at: existing.created_at,
            ..bot.clone()
        },
        None => bot.clone(),
    };
    db.telegram_bots
        .insert(stored.bot_id.clone(), stored.clone());
    Ok(stored)
}

#[async_trait]
impl TelegramBotRepo for MemoryUnitOfWork {
    async fn create_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        validate_telegram_bot_record(bot)?;
        if self.staging.telegram_bots.contains_key(&bot.bot_id) {
            return Err(CoreError::Conflict("telegram_bots_pkey violated".into()));
        }
        self.staging
            .telegram_bots
            .insert(bot.bot_id.clone(), bot.clone());
        Ok(bot.clone())
    }

    async fn upsert_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        upsert_telegram_bot_in_db(&mut self.staging, bot)
    }

    async fn update_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        validate_telegram_bot_record(bot)?;
        let Some(existing) = self.staging.telegram_bots.get(&bot.bot_id) else {
            return Err(CoreError::NotFound("telegram bot not found".into()));
        };
        let updated = TelegramBot {
            created_at: existing.created_at,
            ..bot.clone()
        };
        self.staging
            .telegram_bots
            .insert(updated.bot_id.clone(), updated.clone());
        Ok(updated)
    }

    async fn find_telegram_bot(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError> {
        Ok(self.staging.telegram_bots.get(bot_id).cloned())
    }

    async fn find_telegram_bot_for_update(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError> {
        Ok(self.staging.telegram_bots.get(bot_id).cloned())
    }

    async fn list_telegram_bots(&mut self) -> Result<Vec<TelegramBot>, CoreError> {
        let mut items: Vec<TelegramBot> = self.staging.telegram_bots.values().cloned().collect();
        items.sort_by(|a, b| (a.created_at, &a.bot_id).cmp(&(b.created_at, &b.bot_id)));
        Ok(items)
    }

    async fn count_telegram_bots(&mut self) -> Result<u64, CoreError> {
        Ok(self.staging.telegram_bots.len() as u64)
    }

    async fn delete_telegram_bot(&mut self, bot_id: &TelegramBotId) -> Result<bool, CoreError> {
        Ok(self.staging.telegram_bots.remove(bot_id).is_some())
    }
}

#[async_trait]
impl EmailSmtpConfigRepo for MemoryUnitOfWork {
    async fn get_email_smtp_config(&mut self) -> Result<Option<StoredEmailSmtpConfig>, CoreError> {
        Ok(self.staging.email_smtp_config.clone())
    }

    async fn upsert_email_smtp_config(
        &mut self,
        config: &StoredEmailSmtpConfig,
    ) -> Result<StoredEmailSmtpConfig, CoreError> {
        if config.host.trim().is_empty() || config.from_address.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "SMTP host and from_address must not be empty".into(),
            ));
        }
        if config.port == 0 || config.timeout_secs == 0 || config.timeout_secs > 120 {
            return Err(CoreError::InvalidInput(
                "SMTP port or timeout_secs out of range".into(),
            ));
        }
        if config.password_encrypted.is_some() != config.kek_version.is_some() {
            return Err(CoreError::InvalidInput(
                "SMTP password_encrypted and kek_version must be set together".into(),
            ));
        }
        self.staging.email_smtp_config = Some(config.clone());
        Ok(config.clone())
    }

    async fn delete_email_smtp_config(&mut self) -> Result<bool, CoreError> {
        Ok(self.staging.email_smtp_config.take().is_some())
    }
}

#[async_trait]
impl GovernanceSettingsRepo for MemoryUnitOfWork {
    async fn get_governance_settings(
        &mut self,
    ) -> Result<Option<StoredGovernanceSettings>, CoreError> {
        Ok(self.staging.governance_settings.clone())
    }

    async fn upsert_governance_settings(
        &mut self,
        settings: &StoredGovernanceSettings,
    ) -> Result<StoredGovernanceSettings, CoreError> {
        validate_sensitive_action_max_age_secs(settings.sensitive_action_max_age_secs)?;
        validate_security_alerts_revoke_link_ttl_secs(
            settings.security_alerts_revoke_link_ttl_secs,
        )?;
        validate_security_alerts_cooldown_secs(settings.security_alerts_cooldown_secs)?;
        validate_privacy_deletion_grace_period_days(settings.privacy_deletion_grace_period_days)?;
        validate_pat_max_active_per_user(settings.pat_max_active_per_user)?;
        validate_pat_max_ttl_days(settings.pat_max_ttl_days)?;
        let normalized_scopes =
            normalize_and_validate_pat_custom_scopes(&settings.pat_custom_scopes)?;
        validate_dcr_max_active_clients(settings.mcp_dcr_max_active_clients)?;
        validate_dcr_idle_ttl_days(settings.mcp_dcr_idle_ttl_days)?;
        validate_dcr_rate_limit_per_hour(settings.mcp_dcr_rate_limit_per_hour)?;
        let mut stored = settings.clone();
        stored.pat_custom_scopes = normalized_scopes;
        self.staging.governance_settings = Some(stored.clone());
        Ok(stored)
    }

    async fn delete_governance_settings(&mut self) -> Result<bool, CoreError> {
        Ok(self.staging.governance_settings.take().is_some())
    }
}

#[async_trait]
impl DcrInitialAccessTokenRepo for MemoryUnitOfWork {
    async fn create_dcr_token(&mut self, token: &DcrInitialAccessToken) -> Result<(), CoreError> {
        validate_dcr_token_name(&token.name)?;
        if token.max_uses.is_some_and(|m| m < 1) {
            return Err(CoreError::InvalidInput("max_uses must be >= 1".into()));
        }
        if self
            .staging
            .dcr_initial_access_tokens
            .contains_key(&token.id)
        {
            return Err(CoreError::Conflict(
                "dcr_initial_access_tokens_pkey violated".into(),
            ));
        }
        if self
            .staging
            .dcr_initial_access_tokens
            .values()
            .any(|t| t.token_hash.expose_secret() == token.token_hash.expose_secret())
        {
            return Err(CoreError::Conflict(
                "dcr_initial_access_tokens_token_hash_key violated".into(),
            ));
        }
        self.staging
            .dcr_initial_access_tokens
            .insert(token.id, token.clone());
        Ok(())
    }

    async fn find_dcr_token_by_id(
        &mut self,
        id: DcrInitialAccessTokenId,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        Ok(self.staging.dcr_initial_access_tokens.get(&id).cloned())
    }

    async fn find_dcr_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        Ok(self
            .staging
            .dcr_initial_access_tokens
            .values()
            .find(|t| t.token_hash.expose_secret() == token_hash)
            .cloned())
    }

    async fn list_dcr_tokens(&mut self) -> Result<Vec<DcrInitialAccessToken>, CoreError> {
        let mut items: Vec<DcrInitialAccessToken> = self
            .staging
            .dcr_initial_access_tokens
            .values()
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(items)
    }

    async fn consume_dcr_token(
        &mut self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        let Some(token) = self
            .staging
            .dcr_initial_access_tokens
            .values_mut()
            .find(|t| t.token_hash.expose_secret() == token_hash)
        else {
            return Ok(None);
        };
        if !token.is_active_at(now) {
            return Ok(None);
        }
        token.uses_count = token.uses_count.saturating_add(1);
        token.last_used_at = Some(now);
        Ok(Some(token.clone()))
    }

    async fn revoke_dcr_token(
        &mut self,
        id: DcrInitialAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let Some(token) = self.staging.dcr_initial_access_tokens.get_mut(&id) else {
            return Ok(false);
        };
        if token.revoked_at.is_some() {
            return Ok(false);
        }
        token.revoked_at = Some(revoked_at);
        Ok(true)
    }
}

#[async_trait]
impl McpServerRepo for MemoryUnitOfWork {
    async fn create_mcp_server(&mut self, server: &McpServer) -> Result<(), CoreError> {
        validate_mcp_server_slug(&server.slug)?;
        validate_mcp_server_name(&server.name)?;
        validate_mcp_server_timeout_secs(server.timeout_secs)?;
        if server.encrypted_credentials.is_some() != server.kek_version.is_some()
            || server.kek_version.is_some_and(|v| v <= 0)
        {
            return Err(CoreError::InvalidInput(
                "encrypted_credentials and positive kek_version must be set together".into(),
            ));
        }
        if self.staging.mcp_servers.contains_key(&server.id) {
            return Err(CoreError::Conflict(
                "mcp_gateway_servers_pkey violated".into(),
            ));
        }
        if self
            .staging
            .mcp_servers
            .values()
            .any(|s| s.slug == server.slug)
        {
            return Err(CoreError::Conflict(
                "mcp_gateway_servers_slug_key violated".into(),
            ));
        }
        self.staging.mcp_servers.insert(server.id, server.clone());
        Ok(())
    }

    async fn find_mcp_server_by_id(
        &mut self,
        id: McpServerId,
    ) -> Result<Option<McpServer>, CoreError> {
        Ok(self.staging.mcp_servers.get(&id).cloned())
    }

    async fn find_mcp_server_by_slug(
        &mut self,
        slug: &str,
    ) -> Result<Option<McpServer>, CoreError> {
        Ok(self
            .staging
            .mcp_servers
            .values()
            .find(|s| s.slug == slug)
            .cloned())
    }

    async fn list_mcp_servers(&mut self) -> Result<Vec<McpServer>, CoreError> {
        let mut items: Vec<McpServer> = self.staging.mcp_servers.values().cloned().collect();
        items.sort_by(|a, b| a.slug.cmp(&b.slug).then_with(|| a.id.cmp(&b.id)));
        Ok(items)
    }

    async fn update_mcp_server(&mut self, server: &McpServer) -> Result<bool, CoreError> {
        validate_mcp_server_slug(&server.slug)?;
        validate_mcp_server_name(&server.name)?;
        validate_mcp_server_timeout_secs(server.timeout_secs)?;
        if server.encrypted_credentials.is_some() != server.kek_version.is_some()
            || server.kek_version.is_some_and(|v| v <= 0)
        {
            return Err(CoreError::InvalidInput(
                "encrypted_credentials and positive kek_version must be set together".into(),
            ));
        }
        if !self.staging.mcp_servers.contains_key(&server.id) {
            return Ok(false);
        }
        if self
            .staging
            .mcp_servers
            .values()
            .any(|s| s.id != server.id && s.slug == server.slug)
        {
            return Err(CoreError::Conflict(
                "mcp_gateway_servers_slug_key violated".into(),
            ));
        }
        self.staging.mcp_servers.insert(server.id, server.clone());
        Ok(true)
    }

    async fn delete_mcp_server(&mut self, id: McpServerId) -> Result<bool, CoreError> {
        let removed = self.staging.mcp_servers.remove(&id).is_some();
        if removed {
            self.staging
                .user_mcp_connections
                .retain(|(_, sid), _| *sid != id);
        }
        Ok(removed)
    }
}

#[async_trait]
impl McpAccessBundleRepo for MemoryUnitOfWork {
    async fn create_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<(), CoreError> {
        validate_mcp_server_slug(&bundle.slug)?;
        validate_mcp_server_name(&bundle.name)?;
        validate_mcp_bundle_description(bundle.description.as_deref())?;
        if self.staging.mcp_access_bundles.contains_key(&bundle.id) {
            return Err(CoreError::Conflict(
                "mcp_access_bundles_pkey violated".into(),
            ));
        }
        if self
            .staging
            .mcp_access_bundles
            .values()
            .any(|b| b.slug == bundle.slug)
        {
            return Err(CoreError::Conflict(
                "mcp_access_bundles_slug_key violated".into(),
            ));
        }
        self.staging
            .mcp_access_bundles
            .insert(bundle.id, bundle.clone());
        Ok(())
    }

    async fn find_mcp_access_bundle_by_id(
        &mut self,
        id: McpAccessBundleId,
    ) -> Result<Option<McpAccessBundle>, CoreError> {
        Ok(self.staging.mcp_access_bundles.get(&id).cloned())
    }

    async fn find_mcp_access_bundle_by_slug(
        &mut self,
        slug: &str,
    ) -> Result<Option<McpAccessBundle>, CoreError> {
        Ok(self
            .staging
            .mcp_access_bundles
            .values()
            .find(|b| b.slug == slug)
            .cloned())
    }

    async fn list_mcp_access_bundles(&mut self) -> Result<Vec<McpAccessBundle>, CoreError> {
        let mut items: Vec<McpAccessBundle> =
            self.staging.mcp_access_bundles.values().cloned().collect();
        items.sort_by(|a, b| a.slug.cmp(&b.slug).then_with(|| a.id.cmp(&b.id)));
        Ok(items)
    }

    async fn update_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<bool, CoreError> {
        validate_mcp_server_slug(&bundle.slug)?;
        validate_mcp_server_name(&bundle.name)?;
        validate_mcp_bundle_description(bundle.description.as_deref())?;
        if !self.staging.mcp_access_bundles.contains_key(&bundle.id) {
            return Ok(false);
        }
        if self
            .staging
            .mcp_access_bundles
            .values()
            .any(|b| b.id != bundle.id && b.slug == bundle.slug)
        {
            return Err(CoreError::Conflict(
                "mcp_access_bundles_slug_key violated".into(),
            ));
        }
        self.staging
            .mcp_access_bundles
            .insert(bundle.id, bundle.clone());
        Ok(true)
    }

    async fn delete_mcp_access_bundle(&mut self, id: McpAccessBundleId) -> Result<bool, CoreError> {
        Ok(self.staging.mcp_access_bundles.remove(&id).is_some())
    }
}

#[async_trait]
impl UserMcpConnectionRepo for MemoryUnitOfWork {
    async fn upsert_user_mcp_connection(
        &mut self,
        conn: &UserMcpConnection,
    ) -> Result<(), CoreError> {
        if conn.kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "kek_version must be positive".into(),
            ));
        }
        validate_mcp_external_account_label(conn.external_account_label.as_deref())?;
        if !self.staging.users.contains_key(&conn.user_id) {
            return Err(CoreError::NotFound("user not found".into()));
        }
        if !self.staging.mcp_servers.contains_key(&conn.mcp_server_id) {
            return Err(CoreError::NotFound("mcp server not found".into()));
        }
        let key = (conn.user_id, conn.mcp_server_id);
        let entry = match self.staging.user_mcp_connections.get(&key) {
            Some(existing) => UserMcpConnection {
                id: existing.id,
                created_at: existing.created_at,
                ..conn.clone()
            },
            None => conn.clone(),
        };
        self.staging.user_mcp_connections.insert(key, entry);
        Ok(())
    }

    async fn find_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<Option<UserMcpConnection>, CoreError> {
        Ok(self
            .staging
            .user_mcp_connections
            .get(&(user_id, mcp_server_id))
            .cloned())
    }

    async fn list_user_mcp_connections(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserMcpConnection>, CoreError> {
        let mut items: Vec<UserMcpConnection> = self
            .staging
            .user_mcp_connections
            .values()
            .filter(|c| c.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(items)
    }

    async fn list_all_user_mcp_connections(
        &mut self,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserMcpConnection>, CoreError> {
        if i64::try_from(offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let mut items: Vec<UserMcpConnection> = self
            .staging
            .user_mcp_connections
            .values()
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(limit.clamp(1, 1000)).unwrap_or(100);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn delete_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<bool, CoreError> {
        Ok(self
            .staging
            .user_mcp_connections
            .remove(&(user_id, mcp_server_id))
            .is_some())
    }
}

#[async_trait]
impl KnownDeviceRepo for MemoryUnitOfWork {
    async fn record_or_touch_known_device(
        &mut self,
        device: &UserKnownDevice,
    ) -> Result<(UserKnownDevice, bool), CoreError> {
        validate_known_device_fields(
            &device.device_fingerprint_hash,
            &device.ip_prefix,
            &device.device_summary,
        )?;
        if !self.staging.users.contains_key(&device.user_id) {
            return Err(CoreError::NotFound(format!(
                "user {} not found",
                device.user_id
            )));
        }

        if let Some(existing) = self.staging.known_devices.values_mut().find(|d| {
            d.user_id == device.user_id
                && d.device_fingerprint_hash == device.device_fingerprint_hash
                && d.ip_prefix == device.ip_prefix
        }) {
            existing.device_summary = device.device_summary.clone();
            if device.last_seen_at > existing.last_seen_at {
                existing.last_seen_at = device.last_seen_at;
            }
            return Ok((existing.clone(), false));
        }

        if self.staging.known_devices.contains_key(&device.id) {
            return Err(CoreError::Conflict("known device id already exists".into()));
        }
        self.staging.known_devices.insert(device.id, device.clone());
        Ok((device.clone(), true))
    }

    async fn list_known_devices_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<UserKnownDevice>, CoreError> {
        let mut items: Vec<UserKnownDevice> = self
            .staging
            .known_devices
            .values()
            .filter(|d| d.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by_key(|d| std::cmp::Reverse((d.last_seen_at, d.id)));
        items.truncate(usize::try_from(limit.min(500)).unwrap_or(usize::MAX));
        Ok(items)
    }
}

#[async_trait]
impl AlertPreferencesRepo for MemoryUnitOfWork {
    async fn get_alert_preferences(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserAlertPreferences>, CoreError> {
        Ok(self.staging.alert_preferences.get(&user_id).cloned())
    }

    async fn upsert_alert_preferences(
        &mut self,
        prefs: &UserAlertPreferences,
    ) -> Result<UserAlertPreferences, CoreError> {
        if !self.staging.users.contains_key(&prefs.user_id) {
            return Err(CoreError::NotFound(format!(
                "user {} not found",
                prefs.user_id
            )));
        }
        self.staging
            .alert_preferences
            .insert(prefs.user_id, prefs.clone());
        Ok(prefs.clone())
    }
}

#[async_trait]
impl PersonalAccessTokenRepo for MemoryUnitOfWork {
    async fn create_pat(&mut self, token: &PersonalAccessToken) -> Result<(), CoreError> {
        validate_pat_name(&token.name)?;
        if !self.staging.users.contains_key(&token.user_id) {
            return Err(CoreError::NotFound(format!(
                "user {} not found",
                token.user_id
            )));
        }
        if self.staging.personal_access_tokens.contains_key(&token.id) {
            return Err(CoreError::Conflict(
                "personal access token id already exists".into(),
            ));
        }
        if self
            .staging
            .personal_access_tokens
            .values()
            .any(|existing| existing.token_hash.expose_secret() == token.token_hash.expose_secret())
        {
            return Err(CoreError::Conflict(
                "personal access token hash already exists".into(),
            ));
        }
        self.staging
            .personal_access_tokens
            .insert(token.id, token.clone());
        Ok(())
    }

    async fn find_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
    ) -> Result<Option<PersonalAccessToken>, CoreError> {
        Ok(self.staging.personal_access_tokens.get(&id).cloned())
    }

    async fn find_pat_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<PersonalAccessToken>, CoreError> {
        Ok(self
            .staging
            .personal_access_tokens
            .values()
            .find(|t| t.token_hash.expose_secret() == token_hash)
            .cloned())
    }

    async fn list_pats_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<PersonalAccessToken>, CoreError> {
        let mut items: Vec<PersonalAccessToken> = self
            .staging
            .personal_access_tokens
            .values()
            .filter(|t| t.user_id == user_id)
            .cloned()
            .collect();
        items.sort_by_key(|t| std::cmp::Reverse((t.created_at, t.id)));
        Ok(items)
    }

    async fn count_active_pats_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let count = self
            .staging
            .personal_access_tokens
            .values()
            .filter(|t| t.user_id == user_id && t.is_active(now))
            .count();
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn touch_pat_last_used(
        &mut self,
        id: PersonalAccessTokenId,
        now: OffsetDateTime,
        ip_address: Option<&str>,
    ) -> Result<(), CoreError> {
        if let Some(token) = self.staging.personal_access_tokens.get_mut(&id) {
            token.last_used_at = Some(now);
            if let Some(ip) = ip_address {
                token.last_used_ip = Some(ip.to_owned());
            }
        }
        Ok(())
    }

    async fn revoke_pat(
        &mut self,
        id: PersonalAccessTokenId,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(token) = self.staging.personal_access_tokens.get_mut(&id)
            && token.user_id == user_id
            && token.revoked_at.is_none()
        {
            token.revoked_at = Some(revoked_at);
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(token) = self.staging.personal_access_tokens.get_mut(&id)
            && token.revoked_at.is_none()
        {
            token.revoked_at = Some(revoked_at);
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_all_pats_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let mut count = 0_u64;
        for token in self.staging.personal_access_tokens.values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(revoked_at);
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }
}

#[async_trait]
impl InviteRepo for MemoryUnitOfWork {
    async fn create_invite(
        &mut self,
        invite: &RegistrationInvite,
    ) -> Result<RegistrationInvite, CoreError> {
        let prefix_len = invite.code_prefix.chars().count();
        if !(MIN_INVITE_PREFIX_LEN..=MAX_INVITE_PREFIX_LEN).contains(&prefix_len)
            || invite.max_uses < 1
            || invite.uses_count < 0
            || invite.uses_count > invite.max_uses
            || invite
                .bound_email
                .as_ref()
                .is_some_and(|e| e.chars().count() > 320)
            || invite
                .note
                .as_ref()
                .is_some_and(|n| n.chars().count() > MAX_INVITE_NOTE_LEN)
        {
            return Err(CoreError::InvalidInput(
                "registration_invites check constraint violated".into(),
            ));
        }
        if let Some(created_by) = invite.created_by
            && !self.staging.users.contains_key(&created_by)
        {
            return Err(CoreError::InvalidInput(
                "registration_invites_created_by_fkey violated".into(),
            ));
        }
        if self.staging.registration_invites.contains_key(&invite.id)
            || self
                .staging
                .registration_invites
                .values()
                .any(|existing| existing.code_hash == invite.code_hash)
        {
            return Err(CoreError::Conflict("resource already exists".into()));
        }
        self.staging
            .registration_invites
            .insert(invite.id, invite.clone());
        Ok(invite.clone())
    }

    async fn find_invite_by_id(
        &mut self,
        id: InviteId,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        Ok(self.staging.registration_invites.get(&id).cloned())
    }

    async fn find_invite_by_code_hash_for_update(
        &mut self,
        code_hash: &str,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        Ok(self
            .staging
            .registration_invites
            .values()
            .find(|inv| inv.code_hash == code_hash)
            .cloned())
    }

    async fn increment_invite_uses(
        &mut self,
        id: InviteId,
    ) -> Result<RegistrationInvite, CoreError> {
        let Some(invite) = self.staging.registration_invites.get_mut(&id) else {
            return Err(CoreError::NotFound(format!("invite {id}")));
        };
        if invite.revoked_at.is_some() || invite.uses_count >= invite.max_uses {
            return Err(CoreError::Conflict(
                "invite has reached its maximum uses or has been revoked".into(),
            ));
        }
        invite.uses_count += 1;
        Ok(invite.clone())
    }

    async fn record_invite_redemption(
        &mut self,
        redemption: &RegistrationInviteRedemption,
    ) -> Result<RegistrationInviteRedemption, CoreError> {
        if !self
            .staging
            .registration_invites
            .contains_key(&redemption.invite_id)
        {
            return Err(CoreError::InvalidInput(
                "registration_invite_redemptions_invite_id_fkey violated".into(),
            ));
        }
        if !self.staging.users.contains_key(&redemption.user_id) {
            return Err(CoreError::InvalidInput(
                "registration_invite_redemptions_user_id_fkey violated".into(),
            ));
        }
        if self
            .staging
            .registration_invite_redemptions
            .contains_key(&redemption.id)
            || self
                .staging
                .registration_invite_redemptions
                .values()
                .any(|r| r.invite_id == redemption.invite_id && r.user_id == redemption.user_id)
        {
            return Err(CoreError::Conflict("resource already exists".into()));
        }
        self.staging
            .registration_invite_redemptions
            .insert(redemption.id, redemption.clone());
        Ok(redemption.clone())
    }

    async fn list_invites(
        &mut self,
        filter: &InviteListFilter,
    ) -> Result<Paginated<RegistrationInvite>, CoreError> {
        if i64::try_from(filter.offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let mut items: Vec<RegistrationInvite> = self
            .staging
            .registration_invites
            .values()
            .filter(|inv| {
                filter
                    .status
                    .is_none_or(|wanted| inv.status_at(filter.now) == wanted)
            })
            .cloned()
            .collect();
        items.sort_by_key(|inv| std::cmp::Reverse((inv.created_at, inv.id)));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        let offset = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(filter.limit.clamp(1, 200)).unwrap_or(50);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn revoke_invite(
        &mut self,
        id: InviteId,
        revoked_at: OffsetDateTime,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        let Some(invite) = self.staging.registration_invites.get_mut(&id) else {
            return Ok(None);
        };
        if invite.revoked_at.is_none() {
            invite.revoked_at = Some(revoked_at);
        }
        Ok(Some(invite.clone()))
    }

    async fn list_redemptions_for_invite(
        &mut self,
        invite_id: InviteId,
    ) -> Result<Vec<RegistrationInviteRedemption>, CoreError> {
        let mut items: Vec<RegistrationInviteRedemption> = self
            .staging
            .registration_invite_redemptions
            .values()
            .filter(|r| r.invite_id == invite_id)
            .cloned()
            .collect();
        items.sort_by_key(|r| std::cmp::Reverse((r.redeemed_at, r.id)));
        Ok(items)
    }
}

#[async_trait]
impl MfaRepo for MemoryUnitOfWork {
    async fn get_mfa_settings(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserMfaSettings>, CoreError> {
        Ok(self.staging.mfa_settings.get(&user_id).cloned())
    }

    async fn upsert_mfa_settings(
        &mut self,
        settings: &UserMfaSettings,
    ) -> Result<UserMfaSettings, CoreError> {
        if !self.staging.users.contains_key(&settings.user_id) {
            return Err(CoreError::InvalidInput(
                "user_mfa_settings_user_id_fkey violated".into(),
            ));
        }
        self.staging
            .mfa_settings
            .insert(settings.user_id, settings.clone());
        Ok(settings.clone())
    }

    async fn replace_backup_codes(
        &mut self,
        user_id: UserId,
        codes: &[UserMfaBackupCode],
    ) -> Result<(), CoreError> {
        if !self.staging.users.contains_key(&user_id) {
            return Err(CoreError::InvalidInput(
                "user_mfa_backup_codes_user_id_fkey violated".into(),
            ));
        }
        self.staging
            .mfa_backup_codes
            .retain(|_, row| row.user_id != user_id);
        for code in codes {
            if self.staging.mfa_backup_codes.values().any(|existing| {
                existing.user_id == user_id
                    && existing.code_hash.expose_secret() == code.code_hash.expose_secret()
            }) {
                return Err(CoreError::Conflict(
                    "user_mfa_backup_codes_user_hash_unique violated".into(),
                ));
            }
            let mut stored = code.clone();
            stored.user_id = user_id;
            self.staging.mfa_backup_codes.insert(stored.id, stored);
        }
        Ok(())
    }

    async fn count_unused_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let count = self
            .staging
            .mfa_backup_codes
            .values()
            .filter(|c| c.user_id == user_id && c.used_at.is_none())
            .count();
        u64::try_from(count).map_err(|_| CoreError::Storage("backup code count overflow".into()))
    }

    async fn consume_backup_code(
        &mut self,
        user_id: UserId,
        code_hash: &str,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        for code in self.staging.mfa_backup_codes.values_mut() {
            if code.user_id == user_id
                && code.used_at.is_none()
                && code.code_hash.expose_secret() == code_hash
            {
                code.used_at = Some(used_at);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn delete_all_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let before = self.staging.mfa_backup_codes.len();
        self.staging
            .mfa_backup_codes
            .retain(|_, row| row.user_id != user_id);
        let removed = before.saturating_sub(self.staging.mfa_backup_codes.len());
        u64::try_from(removed).map_err(|_| CoreError::Storage("backup code delete overflow".into()))
    }
}

#[async_trait]
impl UserClientRoleRepo for MemoryUnitOfWork {
    async fn grant_user_client_role(
        &mut self,
        assignment: &ClientRoleAssignment,
    ) -> Result<ClientRoleAssignment, CoreError> {
        let validated_role = validate_client_role(&assignment.role)?;
        if !self.staging.users.contains_key(&assignment.user_id) {
            return Err(CoreError::InvalidInput(
                "user_client_roles_user_id_fkey violated".into(),
            ));
        }
        if !self
            .staging
            .oauth_clients
            .contains_key(&assignment.client_id)
        {
            return Err(CoreError::InvalidInput(
                "user_client_roles_client_id_fkey violated".into(),
            ));
        }
        if let Some(granter) = assignment.granted_by
            && !self.staging.users.contains_key(&granter)
        {
            return Err(CoreError::InvalidInput(
                "user_client_roles_granted_by_fkey violated".into(),
            ));
        }

        let key = (
            assignment.user_id,
            assignment.client_id.clone(),
            validated_role.clone(),
        );
        if self.staging.user_client_roles.contains_key(&key) {
            return Err(CoreError::Conflict(
                "user_client_roles_pkey violated".into(),
            ));
        }

        let stored = ClientRoleAssignment {
            user_id: assignment.user_id,
            client_id: assignment.client_id.clone(),
            role: validated_role,
            granted_by: assignment.granted_by,
            created_at: assignment.created_at,
        };
        self.staging.user_client_roles.insert(key, stored.clone());
        Ok(stored)
    }

    async fn revoke_user_client_role(
        &mut self,
        user_id: UserId,
        client_id: &ClientId,
        role: &str,
    ) -> Result<bool, CoreError> {
        Ok(self
            .staging
            .user_client_roles
            .remove(&(user_id, client_id.clone(), role.to_owned()))
            .is_some())
    }

    async fn list_user_client_roles(
        &mut self,
        user_id: UserId,
        client_id: Option<&ClientId>,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError> {
        let mut items: Vec<ClientRoleAssignment> = self
            .staging
            .user_client_roles
            .values()
            .filter(|a| a.user_id == user_id && client_id.is_none_or(|cid| &a.client_id == cid))
            .cloned()
            .collect();
        items.sort_by(|a, b| a.client_id.cmp(&b.client_id).then(a.role.cmp(&b.role)));
        Ok(items)
    }

    async fn list_client_role_assignments(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError> {
        let mut items: Vec<ClientRoleAssignment> = self
            .staging
            .user_client_roles
            .values()
            .filter(|a| &a.client_id == client_id)
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            a.role
                .cmp(&b.role)
                .then(b.created_at.cmp(&a.created_at))
                .then(a.user_id.as_uuid().cmp(&b.user_id.as_uuid()))
        });
        Ok(items)
    }
}

fn truncate_outbox_error_mem(raw: &str) -> String {
    if raw.len() <= MAX_OUTBOX_ERROR_LEN {
        return raw.to_owned();
    }
    let mut end = MAX_OUTBOX_ERROR_LEN;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

#[async_trait]
impl OidcClientSessionRepo for MemoryUnitOfWork {
    async fn create_client_session(
        &mut self,
        session: &OidcClientSession,
    ) -> Result<OidcClientSession, CoreError> {
        if !self.staging.sessions.contains_key(&session.session_id) {
            return Err(CoreError::InvalidInput(
                "oidc_client_sessions_session_id_fkey violated".into(),
            ));
        }
        if !self.staging.users.contains_key(&session.user_id) {
            return Err(CoreError::InvalidInput(
                "oidc_client_sessions_user_id_fkey violated".into(),
            ));
        }
        if !self.staging.oauth_clients.contains_key(&session.client_id) {
            return Err(CoreError::InvalidInput(
                "oidc_client_sessions_client_id_fkey violated".into(),
            ));
        }
        if self.staging.oidc_client_sessions.contains_key(&session.sid) {
            return Err(CoreError::Conflict(
                "oidc_client_sessions_pkey violated".into(),
            ));
        }
        self.staging
            .oidc_client_sessions
            .insert(session.sid, session.clone());
        Ok(session.clone())
    }

    async fn find_client_session_by_sid(
        &mut self,
        sid: ClientSessionId,
    ) -> Result<Option<OidcClientSession>, CoreError> {
        Ok(self.staging.oidc_client_sessions.get(&sid).cloned())
    }

    async fn list_active_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let mut items: Vec<OidcClientSession> = self
            .staging
            .oidc_client_sessions
            .values()
            .filter(|s| s.session_id == session_id && s.revoked_at.is_none())
            .cloned()
            .collect();
        items.sort_by_key(|s| (s.created_at, s.sid));
        Ok(items)
    }

    async fn list_active_client_sessions_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let mut items: Vec<OidcClientSession> = self
            .staging
            .oidc_client_sessions
            .values()
            .filter(|s| s.user_id == user_id && s.revoked_at.is_none())
            .cloned()
            .collect();
        items.sort_by_key(|s| (s.created_at, s.sid));
        Ok(items)
    }

    async fn revoke_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let mut revoked = Vec::new();
        for cs in self.staging.oidc_client_sessions.values_mut() {
            if cs.session_id == session_id && cs.revoked_at.is_none() {
                cs.revoked_at = Some(revoked_at);
                revoked.push(cs.clone());
            }
        }
        revoked.sort_by_key(|s| (s.created_at, s.sid));
        Ok(revoked)
    }

    async fn revoke_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let mut revoked = Vec::new();
        for cs in self.staging.oidc_client_sessions.values_mut() {
            if cs.user_id == user_id && cs.revoked_at.is_none() {
                cs.revoked_at = Some(revoked_at);
                revoked.push(cs.clone());
            }
        }
        revoked.sort_by_key(|s| (s.created_at, s.sid));
        Ok(revoked)
    }

    async fn revoke_other_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let mut revoked = Vec::new();
        for cs in self.staging.oidc_client_sessions.values_mut() {
            if cs.user_id == user_id && cs.session_id != keep_session_id && cs.revoked_at.is_none()
            {
                cs.revoked_at = Some(revoked_at);
                revoked.push(cs.clone());
            }
        }
        revoked.sort_by_key(|s| (s.created_at, s.sid));
        Ok(revoked)
    }
}

#[async_trait]
impl OutboxRepo for MemoryUnitOfWork {
    async fn enqueue_outbox_event(
        &mut self,
        event: &OutboxEvent,
    ) -> Result<OutboxEvent, CoreError> {
        if event.topic.is_empty() || event.topic.len() > 128 {
            return Err(CoreError::InvalidInput(
                "outbox topic must be 1..=128 characters".into(),
            ));
        }
        if self.staging.outbox_events.contains_key(&event.id) {
            return Err(CoreError::Conflict("outbox_events_pkey violated".into()));
        }
        let mut stored = event.clone();
        stored.max_attempts = stored.max_attempts.max(1);
        stored.last_error = stored.last_error.as_deref().map(truncate_outbox_error_mem);
        self.staging.outbox_events.insert(stored.id, stored.clone());
        Ok(stored)
    }

    async fn claim_due_outbox_events(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, CoreError> {
        const OUTBOX_LEASE_SECS: i64 = 120;
        let max_items = usize::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let lease_until = now + time::Duration::seconds(OUTBOX_LEASE_SECS);
        let mut due_ids: Vec<(OffsetDateTime, OffsetDateTime, OutboxEventId)> = self
            .staging
            .outbox_events
            .values()
            .filter(|e| {
                matches!(e.status, OutboxStatus::Pending | OutboxStatus::Processing)
                    && e.next_attempt_at <= now
            })
            .map(|e| (e.next_attempt_at, e.created_at, e.id))
            .collect();
        due_ids.sort();
        due_ids.truncate(max_items);

        let mut claimed = Vec::with_capacity(due_ids.len());
        for (_, _, id) in due_ids {
            if let Some(ev) = self.staging.outbox_events.get_mut(&id) {
                ev.status = OutboxStatus::Processing;
                ev.next_attempt_at = lease_until;
                claimed.push(ev.clone());
            }
        }
        Ok(claimed)
    }

    async fn mark_outbox_delivered(
        &mut self,
        id: OutboxEventId,
        delivered_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        if let Some(ev) = self.staging.outbox_events.get_mut(&id)
            && ev.status == OutboxStatus::Processing
        {
            ev.status = OutboxStatus::Delivered;
            ev.delivered_at = Some(delivered_at);
            ev.last_error = None;
            return Ok(true);
        }
        Ok(false)
    }

    async fn mark_outbox_failed(
        &mut self,
        id: OutboxEventId,
        attempts: u32,
        next_attempt_at: OffsetDateTime,
        dead_letter: bool,
        last_error: &str,
    ) -> Result<bool, CoreError> {
        if let Some(ev) = self.staging.outbox_events.get_mut(&id)
            && ev.status == OutboxStatus::Processing
        {
            ev.status = if dead_letter {
                OutboxStatus::DeadLetter
            } else {
                OutboxStatus::Pending
            };
            ev.attempts = attempts;
            ev.next_attempt_at = next_attempt_at;
            ev.last_error = Some(truncate_outbox_error_mem(last_error));
            return Ok(true);
        }
        Ok(false)
    }

    async fn retry_outbox_event(
        &mut self,
        id: OutboxEventId,
        now: OffsetDateTime,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        if let Some(ev) = self.staging.outbox_events.get_mut(&id)
            && matches!(ev.status, OutboxStatus::DeadLetter | OutboxStatus::Pending)
        {
            ev.status = OutboxStatus::Pending;
            ev.attempts = 0;
            ev.next_attempt_at = now;
            ev.last_error = None;
            ev.delivered_at = None;
            return Ok(Some(ev.clone()));
        }
        Ok(None)
    }

    async fn find_outbox_event(
        &mut self,
        id: OutboxEventId,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        Ok(self.staging.outbox_events.get(&id).cloned())
    }

    async fn list_outbox_events(
        &mut self,
        filter: &OutboxListFilter,
    ) -> Result<Paginated<OutboxEvent>, CoreError> {
        let mut items: Vec<OutboxEvent> = self
            .staging
            .outbox_events
            .values()
            .filter(|e| filter.status.is_none_or(|s| e.status == s))
            .filter(|e| filter.topic.as_deref().is_none_or(|t| e.topic == t))
            .cloned()
            .collect();
        items.sort_by_key(|e| std::cmp::Reverse((e.created_at, e.id)));
        let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
        if i64::try_from(filter.offset).is_err() {
            return Err(CoreError::InvalidInput("offset out of range".into()));
        }
        let offset = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(filter.limit.clamp(1, 200)).unwrap_or(50);
        let page = items.into_iter().skip(offset).take(limit).collect();
        Ok(Paginated { items: page, total })
    }

    async fn update_outbox_payload(
        &mut self,
        id: OutboxEventId,
        payload: &serde_json::Value,
    ) -> Result<bool, CoreError> {
        if let Some(ev) = self.staging.outbox_events.get_mut(&id) {
            ev.payload = payload.clone();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn count_outbox_by_status(&mut self) -> Result<OutboxStatusCounts, CoreError> {
        let mut counts = OutboxStatusCounts::default();
        for ev in self.staging.outbox_events.values() {
            match ev.status {
                OutboxStatus::Pending => counts.pending = counts.pending.saturating_add(1),
                OutboxStatus::Processing => counts.processing = counts.processing.saturating_add(1),
                OutboxStatus::Delivered => counts.delivered = counts.delivered.saturating_add(1),
                OutboxStatus::DeadLetter => {
                    counts.dead_letter = counts.dead_letter.saturating_add(1)
                }
            }
        }
        Ok(counts)
    }
}

#[async_trait]
impl WebhookEndpointRepo for MemoryUnitOfWork {
    async fn create_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        if endpoint.kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "webhook_endpoints_kek_version_check violated".into(),
            ));
        }
        if self.staging.webhook_endpoints.contains_key(&endpoint.id) {
            return Err(CoreError::Conflict(
                "webhook_endpoints_pkey violated".into(),
            ));
        }
        self.staging
            .webhook_endpoints
            .insert(endpoint.id, endpoint.clone());
        Ok(endpoint.clone())
    }

    async fn find_webhook_endpoint(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        Ok(self.staging.webhook_endpoints.get(&id).cloned())
    }

    async fn find_webhook_endpoint_for_update(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        Ok(self.staging.webhook_endpoints.get(&id).cloned())
    }

    async fn list_webhook_endpoints(&mut self) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let mut items: Vec<WebhookEndpoint> =
            self.staging.webhook_endpoints.values().cloned().collect();
        items.sort_by_key(|e| std::cmp::Reverse((e.created_at, e.id)));
        Ok(items)
    }

    async fn count_webhook_endpoints(&mut self) -> Result<u64, CoreError> {
        Ok(self.staging.webhook_endpoints.len() as u64)
    }

    async fn list_enabled_webhooks_for_event(
        &mut self,
        event_type: &str,
    ) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let mut items: Vec<WebhookEndpoint> = self
            .staging
            .webhook_endpoints
            .values()
            .filter(|e| e.enabled && e.events.iter().any(|ev| ev == event_type))
            .cloned()
            .collect();
        items.sort_by_key(|e| (e.created_at, e.id));
        Ok(items)
    }

    async fn update_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        if endpoint.kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "webhook_endpoints_kek_version_check violated".into(),
            ));
        }
        let Some(existing) = self.staging.webhook_endpoints.get(&endpoint.id) else {
            return Err(CoreError::NotFound(format!(
                "webhook endpoint {}",
                endpoint.id
            )));
        };
        let updated = WebhookEndpoint {
            created_at: existing.created_at,
            ..endpoint.clone()
        };
        self.staging
            .webhook_endpoints
            .insert(updated.id, updated.clone());
        Ok(updated)
    }

    async fn delete_webhook_endpoint(&mut self, id: WebhookEndpointId) -> Result<bool, CoreError> {
        Ok(self.staging.webhook_endpoints.remove(&id).is_some())
    }
}

#[async_trait]
impl UnitOfWork for MemoryUnitOfWork {
    async fn commit(mut self: Box<Self>) -> Result<(), CoreError> {
        *self.guard = self.staging;
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> Result<(), CoreError> {
        Ok(())
    }
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        let guard = Arc::clone(&self.db).lock_owned().await;
        let staging = guard.clone();
        Ok(Box::new(MemoryUnitOfWork { guard, staging }))
    }

    async fn find_active_session_with_user(
        &self,
        session_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(Session, User)>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        let guard = self.db.lock().await;
        let Some(session) = guard.sessions.values().find(|s| {
            s.session_hash.expose_secret() == session_hash
                && s.revoked_at.is_none()
                && s.expires_at > now
        }) else {
            return Ok(None);
        };
        let Some(user) = guard.users.get(&session.user_id) else {
            return Ok(None);
        };
        Ok(Some((session.clone(), user.clone())))
    }

    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
        if clients.is_empty() {
            return Ok(0);
        }
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        let mut guard = self.db.lock().await;
        let mut staging = guard.clone();
        for client in clients {
            upsert_client_in_db(&mut staging, client)?;
        }
        *guard = staging;
        Ok(clients.len())
    }

    async fn sync_telegram_bots(&self, bots: &[TelegramBot]) -> Result<usize, CoreError> {
        if bots.is_empty() {
            return Ok(0);
        }
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        let mut guard = self.db.lock().await;
        let mut staging = guard.clone();
        for bot in bots {
            upsert_telegram_bot_in_db(&mut staging, bot)?;
        }
        *guard = staging;
        Ok(bots.len())
    }

    async fn cleanup_expired(
        &self,
        now: OffsetDateTime,
        audit_retention: time::Duration,
    ) -> Result<RetentionCleanupReport, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        if audit_retention <= time::Duration::ZERO {
            return Err(CoreError::InvalidInput(
                "audit_retention must be greater than zero".into(),
            ));
        }

        let audit_cutoff = now
            .checked_sub(audit_retention)
            .ok_or_else(|| CoreError::InvalidInput("audit_retention out of range".into()))?;
        let mut db = self.db.lock().await;

        let sessions_before = db.sessions.len();
        db.sessions.retain(|_, s| s.expires_at >= now);
        let expired_sessions = u64::try_from(sessions_before - db.sessions.len()).unwrap_or(0);

        let tokens_before = db.refresh_tokens.len();
        db.refresh_tokens.retain(|_, t| t.expires_at >= now);
        let expired_refresh_tokens =
            u64::try_from(tokens_before - db.refresh_tokens.len()).unwrap_or(0);

        let logs_before = db.audit_logs.len();
        db.audit_logs.retain(|_, l| l.created_at >= audit_cutoff);
        let expired_audit_logs = u64::try_from(logs_before - db.audit_logs.len()).unwrap_or(0);

        let outbox_before = db.outbox_events.len();
        db.outbox_events.retain(|_, ev| match ev.status {
            OutboxStatus::Delivered => ev.delivered_at.is_none_or(|d| d >= audit_cutoff),
            OutboxStatus::DeadLetter => ev.created_at >= audit_cutoff,
            OutboxStatus::Pending | OutboxStatus::Processing => true,
        });
        let expired_outbox_events =
            u64::try_from(outbox_before - db.outbox_events.len()).unwrap_or(0);

        let pats_before = db.personal_access_tokens.len();
        db.personal_access_tokens.retain(|_, t| {
            let revoked_old = t.revoked_at.is_some_and(|r| r < audit_cutoff);
            let expired_old = t.expires_at.is_some_and(|e| e < audit_cutoff);
            !revoked_old && !expired_old
        });
        let expired_personal_access_tokens =
            u64::try_from(pats_before - db.personal_access_tokens.len()).unwrap_or(0);

        let dcr_clients_before = db.oauth_clients.len();
        let expired_client_ids: Vec<ClientId> = db
            .oauth_clients
            .iter()
            .filter(|(_, c)| {
                c.dynamically_registered && c.dcr_expires_at.is_some_and(|exp| exp <= now)
            })
            .map(|(cid, _)| cid.clone())
            .collect();
        for cid in &expired_client_ids {
            db.oauth_clients.remove(cid);
            db.refresh_tokens.retain(|_, rt| &rt.client_id != cid);
            db.user_client_roles.retain(|(_, c, _), _| c != cid);
        }
        let expired_dcr_clients =
            u64::try_from(dcr_clients_before - db.oauth_clients.len()).unwrap_or(0);

        let dcr_tokens_before = db.dcr_initial_access_tokens.len();
        db.dcr_initial_access_tokens.retain(|_, t| {
            let revoked_old = t.revoked_at.is_some_and(|r| r < audit_cutoff);
            let expired_old = t.expires_at.is_some_and(|e| e < audit_cutoff);
            !revoked_old && !expired_old
        });
        let expired_dcr_tokens =
            u64::try_from(dcr_tokens_before - db.dcr_initial_access_tokens.len()).unwrap_or(0);

        for user in db.users.values_mut() {
            if user.is_suspension_expired(now) {
                user.status = UserAccountStatus::Active;
                user.suspended_until = None;
                user.suspended_reason = None;
                user.suspended_reason_public = false;
                user.suspended_by = None;
                user.suspended_at = None;
                user.updated_at = now;
            }
        }

        Ok(RetentionCleanupReport {
            expired_sessions,
            expired_refresh_tokens,
            expired_audit_logs,
            expired_outbox_events,
            expired_personal_access_tokens,
            expired_dcr_clients,
            expired_dcr_tokens,
        })
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ))
        }
    }
}

struct CacheEntry {
    value: String,
    expires_at: OffsetDateTime,
}

#[derive(Clone, Copy)]
struct RateLimitHit {
    recorded_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

const MAX_MEMORY_RATE_LIMIT_KEYS: usize = 65_536;
const MEMORY_CACHE_SWEEP_INTERVAL: u64 = 128;
const MEMORY_CACHE_LARGE_SWEEP_INTERVAL: u64 = 16;
const MEMORY_CACHE_SWEEP_THRESHOLD: usize = 4_096;

/// In-memory `CacheStore` adapter with `Clock`-driven TTL expiration for deterministic unit tests.
#[derive(Clone)]
pub struct MemoryCache {
    entries: Arc<RwLock<HashMap<String, CacheEntry>>>,
    rate_limits: Arc<RwLock<HashMap<String, VecDeque<RateLimitHit>>>>,
    clock: Arc<dyn Clock>,
    healthy: Arc<AtomicBool>,
    writes_since_sweep: Arc<AtomicU64>,
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            rate_limits: Arc::new(RwLock::new(HashMap::new())),
            clock,
            healthy: Arc::new(AtomicBool::new(true)),
            writes_since_sweep: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::SeqCst);
    }

    fn maybe_sweep_expired(&self, guard: &mut HashMap<String, CacheEntry>, now: OffsetDateTime) {
        let count = self
            .writes_since_sweep
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let interval = if guard.len() > MEMORY_CACHE_SWEEP_THRESHOLD {
            MEMORY_CACHE_LARGE_SWEEP_INTERVAL
        } else {
            MEMORY_CACHE_SWEEP_INTERVAL
        };
        if count.is_multiple_of(interval) {
            guard.retain(|_, entry| entry.expires_at > now);
        }
    }
}

#[async_trait]
impl CacheStore for MemoryCache {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        let now = self.clock.now();
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        match guard.get(key) {
            Some(entry) if entry.expires_at > now => Ok(Some(entry.value.clone())),
            Some(_) => {
                guard.remove(key);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let time_ttl = time::Duration::try_from(ttl)
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let now = self.clock.now();
        let expires_at = now
            .checked_add(time_ttl)
            .ok_or_else(|| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        guard.insert(
            key.to_owned(),
            CacheEntry {
                value: value.to_owned(),
                expires_at,
            },
        );
        self.maybe_sweep_expired(&mut guard, now);
        Ok(())
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let time_ttl = time::Duration::try_from(ttl)
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let now = self.clock.now();
        let expires_at = now
            .checked_add(time_ttl)
            .ok_or_else(|| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        if let Some(existing) = guard.get(key)
            && existing.expires_at > now
        {
            return Ok(false);
        }
        guard.insert(
            key.to_owned(),
            CacheEntry {
                value: value.to_owned(),
                expires_at,
            },
        );
        self.maybe_sweep_expired(&mut guard, now);
        Ok(true)
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: &str,
        new_value: &str,
        ttl: Duration,
    ) -> Result<bool, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let time_ttl = time::Duration::try_from(ttl)
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let now = self.clock.now();
        let expires_at = now
            .checked_add(time_ttl)
            .ok_or_else(|| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        let swapped = match guard.get_mut(key) {
            Some(entry) if entry.expires_at > now && entry.value == expected => {
                entry.value = new_value.to_owned();
                entry.expires_at = expires_at;
                true
            }
            Some(entry) if entry.expires_at <= now => {
                guard.remove(key);
                false
            }
            _ => false,
        };
        if swapped {
            self.maybe_sweep_expired(&mut guard, now);
        }
        Ok(swapped)
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        let now = self.clock.now();
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        match guard.remove(key) {
            Some(entry) if entry.expires_at > now => Ok(Some(entry.value)),
            _ => Ok(None),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        guard.remove(key);
        Ok(())
    }

    async fn check_rate_limit(
        &self,
        key: &str,
        limit: u64,
        window: Duration,
        now: OffsetDateTime,
    ) -> Result<RateLimitOutcome, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        if limit == 0 || window.is_zero() {
            return Err(CoreError::InvalidInput(
                "rate limit and window must be greater than zero".into(),
            ));
        }
        let time_window = time::Duration::try_from(window)
            .map_err(|_| CoreError::InvalidInput("rate limit window out of range".into()))?;
        let cutoff = now - time_window;
        let hit_expires_at = now
            .checked_add(time_window)
            .ok_or_else(|| CoreError::InvalidInput("rate limit window out of range".into()))?;

        let mut guard = self
            .rate_limits
            .write()
            .map_err(|_| CoreError::Cache("rate limit lock poisoned".into()))?;
        // Prune using each hit's own `expires_at` so short-window buckets never evict
        // longer-window buckets (such as Telegram replay guards or daily quotas).
        if !guard.contains_key(key) && guard.len() >= MAX_MEMORY_RATE_LIMIT_KEYS {
            guard.retain(|_, b| {
                b.retain(|hit| hit.expires_at > now);
                !b.is_empty()
            });
            if guard.len() >= MAX_MEMORY_RATE_LIMIT_KEYS
                && let Some(evict_key) = guard
                    .iter()
                    .min_by_key(|(_, b)| b.back().map_or(now, |h| h.expires_at))
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
        let bucket = guard.entry(key.to_owned()).or_default();
        bucket.retain(|hit| hit.recorded_at > cutoff && hit.expires_at > now);

        let current = bucket.len() as u64;
        if current >= limit {
            let oldest_ts = bucket.iter().map(|hit| hit.recorded_at).min();
            let reset_ms = oldest_ts.map_or_else(
                || window.as_millis().max(1),
                |oldest| {
                    let remaining = (oldest + time_window) - now;
                    u128::try_from(remaining.whole_milliseconds().max(1)).unwrap_or(1)
                },
            );
            let reset_after_secs = u64::try_from(reset_ms).unwrap_or(1).div_ceil(1000).max(1);
            return Ok(RateLimitOutcome {
                allowed: false,
                remaining: 0,
                reset_after_secs,
            });
        }

        bucket.push_back(RateLimitHit {
            recorded_at: now,
            expires_at: hit_expires_at,
        });
        let reset_after_secs = u64::try_from(window.as_millis().max(1))
            .unwrap_or(1)
            .div_ceil(1000)
            .max(1);
        Ok(RateLimitOutcome {
            allowed: true,
            remaining: limit.saturating_sub(current + 1),
            reset_after_secs,
        })
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CoreError::Cache("in-memory cache marked unhealthy".into()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use idwick_core::clock::FakeClock;

    use super::*;

    #[tokio::test]
    async fn memory_cache_roundtrip_ttl_get_del_and_health() {
        let clock = Arc::new(FakeClock::new(OffsetDateTime::UNIX_EPOCH));
        let cache = MemoryCache::with_clock(clock.clone());
        assert!(cache.health_check().await.is_ok());

        // Zero TTL must be rejected.
        assert!(cache.set_ex("k0", "v0", Duration::ZERO).await.is_err());

        cache
            .set_ex("k1", "v1", Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(cache.get("k1").await.unwrap().as_deref(), Some("v1"));

        // Deterministic expiration via FakeClock.
        clock.advance(time::Duration::seconds(61));
        assert_eq!(cache.get("k1").await.unwrap(), None);

        // Single-use GETDEL.
        cache
            .set_ex("auth_code:1", "payload", Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(
            cache.get_del("auth_code:1").await.unwrap().as_deref(),
            Some("payload")
        );
        assert_eq!(cache.get_del("auth_code:1").await.unwrap(), None);

        cache
            .set_ex("k2", "v2", Duration::from_secs(60))
            .await
            .unwrap();
        cache.delete("k2").await.unwrap();
        assert_eq!(cache.get("k2").await.unwrap(), None);

        // Deterministic set_nx_ex and compare_and_swap via FakeClock.
        assert!(
            cache
                .set_nx_ex("nx:1", "a", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert!(
            !cache
                .set_nx_ex("nx:1", "b", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert_eq!(cache.get("nx:1").await.unwrap().as_deref(), Some("a"));
        assert!(
            !cache
                .compare_and_swap("nx:1", "wrong", "c", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert!(
            cache
                .compare_and_swap("nx:1", "a", "c", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert_eq!(cache.get("nx:1").await.unwrap().as_deref(), Some("c"));
        clock.advance(time::Duration::seconds(11));
        assert!(
            !cache
                .compare_and_swap("nx:1", "c", "d", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert!(
            cache
                .set_nx_ex("nx:1", "reborn", Duration::from_secs(10))
                .await
                .unwrap()
        );
        assert_eq!(cache.get("nx:1").await.unwrap().as_deref(), Some("reborn"));

        cache.set_healthy(false);
        assert!(cache.health_check().await.is_err());
    }

    #[tokio::test]
    async fn memory_storage_uow_and_health() {
        let storage = MemoryStorage::new();
        assert!(storage.health_check().await.is_ok());

        let tx = storage.begin().await.unwrap();
        tx.commit().await.unwrap();

        storage.set_healthy(false);
        assert!(storage.health_check().await.is_err());
    }

    #[tokio::test]
    async fn memory_cache_short_window_never_evicts_longer_window_buckets() {
        let clock = Arc::new(FakeClock::new(
            OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
        ));
        let cache = MemoryCache::with_clock(clock.clone());

        // Record a 300-second replay-protection bucket (e.g. Telegram Login Widget).
        let first = cache
            .check_rate_limit("tg:replay:abc", 1, Duration::from_secs(300), clock.now())
            .await
            .unwrap();
        assert!(first.allowed);

        // Advance 90s (still within the 300s window, but older than a 60s window).
        clock.advance(time::Duration::seconds(90));

        // Trigger many 60s short-window buckets.
        for i in 0..1_100 {
            let _ = cache
                .check_rate_limit(
                    &format!("short:ip:{i}"),
                    5,
                    Duration::from_secs(60),
                    clock.now(),
                )
                .await
                .unwrap();
        }

        // The 300s replay-protection bucket must still block replays.
        let replay = cache
            .check_rate_limit("tg:replay:abc", 1, Duration::from_secs(300), clock.now())
            .await
            .unwrap();
        assert!(
            !replay.allowed,
            "60s rate-limit pruning must never wipe active 300s buckets"
        );
    }
}
