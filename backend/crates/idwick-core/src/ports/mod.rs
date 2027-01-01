use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use time::OffsetDateTime;

use crate::CoreError;
use crate::domain::{
    AuditLogEntry, ClientRoleAssignment, DcrInitialAccessToken, InviteStatus, McpAccessBundle,
    McpServer, OAuthClient, OidcClientSession, OutboxEvent, OutboxStatus, OutboxStatusCounts,
    PersonalAccessToken, RefreshToken, RegistrationInvite, RegistrationInviteRedemption,
    RetentionCleanupReport, Session, SigningKey, SigningKeyStatus, StoredEmailSmtpConfig,
    StoredGovernanceSettings, TelegramBot, User, UserAccountStatus, UserAlertPreferences,
    UserCredential, UserIdentity, UserKnownDevice, UserMcpConnection, UserMfaBackupCode,
    UserMfaSettings, UserRole, WebhookEndpoint,
};
use crate::ids::{
    ClientId, ClientSessionId, CredentialId, DcrInitialAccessTokenId, IdentityId, InviteId, KeyId,
    McpAccessBundleId, McpServerId, OutboxEventId, PersonalAccessTokenId, RefreshTokenId,
    SessionId, TelegramBotId, TokenFamilyId, UserId, WebhookEndpointId,
};
use crate::secrets::{SecretBox, SecretString};

/// Generic paginated query result returned by storage repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paginated<T> {
    pub items: Vec<T>,
    pub total: u64,
}

/// Filter and pagination parameters for listing users.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserListFilter {
    /// Optional case-insensitive substring search against `username`, `email`, and `display_name`.
    pub query: Option<String>,
    /// Optional exact role filter.
    pub role: Option<UserRole>,
    /// Optional effective account status filter (`active`, `suspended`, `banned`).
    pub status: Option<UserAccountStatus>,
    /// Optional reference timestamp for evaluating expired temporary suspensions.
    /// When `Some(now)`, expired suspensions (`suspended_until <= now`) match `Active` instead of `Suspended`.
    pub now: Option<OffsetDateTime>,
    /// Maximum number of users to return.
    pub limit: u32,
    /// Zero-based offset into the ordered result set.
    pub offset: u64,
}

/// Filter and pagination parameters for listing audit log entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditLogFilter {
    pub user_id: Option<UserId>,
    pub event_type: Option<String>,
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    pub limit: u32,
    pub offset: u64,
}

/// Transactional repository for `users`.
#[async_trait]
pub trait UserRepo: Send {
    async fn create_user(&mut self, user: &User) -> Result<User, CoreError>;
    async fn find_user_by_id(&mut self, id: UserId) -> Result<Option<User>, CoreError>;
    /// Finds a user by ID while locking the row (`SELECT ... FOR UPDATE`) inside the active
    /// transaction to prevent lost updates during concurrent profile/role mutations.
    async fn find_user_by_id_for_update(&mut self, id: UserId) -> Result<Option<User>, CoreError>;
    async fn find_users_by_ids(&mut self, ids: &[UserId]) -> Result<Vec<User>, CoreError>;
    async fn find_user_by_username(&mut self, username: &str) -> Result<Option<User>, CoreError>;
    /// Finds all users matching `email` case-insensitively (multiple accounts may share an email).
    async fn find_users_by_email(&mut self, email: &str) -> Result<Vec<User>, CoreError>;
    async fn list_users(&mut self, filter: &UserListFilter) -> Result<Paginated<User>, CoreError>;
    async fn count_admins(&mut self) -> Result<u64, CoreError>;
    /// Counts administrators whose effective account status is `Active` at `now`.
    async fn count_active_admins(&mut self, now: OffsetDateTime) -> Result<u64, CoreError>;
    /// Acquires a transaction-scoped exclusive lock serializing admin role promotions/demotions
    /// so concurrent requests cannot violate the last-admin invariant.
    async fn lock_admin_role_changes(&mut self) -> Result<(), CoreError>;
    async fn update_user(&mut self, user: &User) -> Result<User, CoreError>;
    /// Temporarily suspends a user account (optionally until `suspended_until`).
    async fn suspend_user(
        &mut self,
        id: UserId,
        suspended_until: Option<OffsetDateTime>,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError>;
    /// Permanently bans a user account (`suspended_until` is cleared).
    async fn ban_user(
        &mut self,
        id: UserId,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError>;
    /// Restores a suspended or banned user account to `Active`, clearing all moderation fields.
    async fn unsuspend_user(&mut self, id: UserId, now: OffsetDateTime) -> Result<User, CoreError>;
    /// Resets expired temporary suspensions (`status = 'suspended' AND suspended_until <= now`)
    /// back to `Active`, returning the number of restored accounts.
    async fn reset_expired_suspensions(&mut self, now: OffsetDateTime) -> Result<u64, CoreError>;
    /// Marks a user account as `PendingDeletion` with request and scheduled deletion timestamps,
    /// clearing any suspension metadata.
    async fn schedule_user_deletion(
        &mut self,
        id: UserId,
        requested_at: OffsetDateTime,
        scheduled_deletion_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<User, CoreError>;
    /// Cancels a pending account deletion and restores the user account to `Active`.
    async fn cancel_user_deletion(
        &mut self,
        id: UserId,
        now: OffsetDateTime,
    ) -> Result<User, CoreError>;
    /// Lists users whose `status = 'pending_deletion'` and `scheduled_deletion_at <= now`,
    /// ordered oldest-due first, up to `limit`.
    async fn find_users_due_for_deletion(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<User>, CoreError>;
    async fn delete_user(&mut self, id: UserId) -> Result<bool, CoreError>;
}

/// Transactional repository for `user_identities`.
#[async_trait]
pub trait IdentityRepo: Send {
    async fn create_identity(&mut self, identity: &UserIdentity)
    -> Result<UserIdentity, CoreError>;
    async fn find_identity_by_provider(
        &mut self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentity>, CoreError>;
    async fn list_identities_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserIdentity>, CoreError>;
    async fn delete_identity(&mut self, id: IdentityId) -> Result<bool, CoreError>;
}

/// Transactional repository for `user_credentials`.
#[async_trait]
pub trait CredentialRepo: Send {
    async fn create_credential(
        &mut self,
        credential: &UserCredential,
    ) -> Result<UserCredential, CoreError>;
    async fn find_credential_by_external_id(
        &mut self,
        kind: &str,
        external_id: &str,
    ) -> Result<Option<UserCredential>, CoreError>;
    /// Fetches a credential with an exclusive row lock (`SELECT ... FOR UPDATE`) for safe
    /// counter updates, label edits, and ownership-checked deletions.
    async fn find_credential_by_id_for_update(
        &mut self,
        id: CredentialId,
    ) -> Result<Option<UserCredential>, CoreError>;
    async fn list_credentials_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserCredential>, CoreError>;
    /// Lists paginated credentials matching `kind` (e.g. `"totp"`), ordered deterministically
    /// by `(created_at ASC, id ASC)`.
    async fn list_credentials_by_kind(
        &mut self,
        kind: &str,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserCredential>, CoreError>;
    async fn touch_credential_last_used(
        &mut self,
        id: CredentialId,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    /// Updates only `secret_data` without modifying `last_used_at` or passkey backup flags
    /// (used by zero-downtime KEK rotation).
    async fn update_credential_secret_data(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
    ) -> Result<bool, CoreError>;
    async fn update_credential_secret_and_last_used(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
        backup_eligible: Option<bool>,
        backup_state: Option<bool>,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn update_credential_label(
        &mut self,
        id: CredentialId,
        label: Option<&str>,
    ) -> Result<Option<UserCredential>, CoreError>;
    async fn delete_credential(&mut self, id: CredentialId) -> Result<bool, CoreError>;
}

/// Transactional repository for `oauth_clients`.
#[async_trait]
pub trait OAuthClientRepo: Send {
    async fn create_oauth_client(&mut self, client: &OAuthClient)
    -> Result<OAuthClient, CoreError>;
    async fn upsert_oauth_client(&mut self, client: &OAuthClient)
    -> Result<OAuthClient, CoreError>;
    async fn update_oauth_client(&mut self, client: &OAuthClient)
    -> Result<OAuthClient, CoreError>;
    async fn find_oauth_client(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError>;
    /// Fetches an OAuth client with an exclusive row lock (`SELECT ... FOR UPDATE`) for safe
    /// read-modify-write transitions (e.g. admin PATCH and secret rotation).
    async fn find_oauth_client_for_update(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError>;
    async fn list_oauth_clients(&mut self) -> Result<Vec<OAuthClient>, CoreError>;
    async fn count_oauth_clients(&mut self) -> Result<u64, CoreError>;
    /// Counts currently active (non-expired) dynamically registered OAuth clients.
    async fn count_active_dcr_clients(&mut self, now: OffsetDateTime) -> Result<u64, CoreError>;
    /// Refreshes the sliding idle expiry timestamp on a dynamically registered OAuth client.
    async fn touch_dcr_client_expiry(
        &mut self,
        client_id: &ClientId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), CoreError>;
    async fn delete_oauth_client(&mut self, client_id: &ClientId) -> Result<bool, CoreError>;
}

/// Transactional repository for `sessions`.
#[async_trait]
pub trait SessionRepo: Send {
    async fn create_session(&mut self, session: &Session) -> Result<Session, CoreError>;
    async fn find_session_by_id(&mut self, id: SessionId) -> Result<Option<Session>, CoreError>;
    async fn find_session_by_hash(
        &mut self,
        session_hash: &str,
    ) -> Result<Option<Session>, CoreError>;
    async fn list_sessions_for_user(&mut self, user_id: UserId) -> Result<Vec<Session>, CoreError>;
    async fn list_active_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError>;
    async fn list_active_impersonation_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError>;
    async fn touch_session_last_seen(
        &mut self,
        id: SessionId,
        last_seen_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    /// Atomically rotates `session_hash` and elevates/refreshes `auth_time`, `step_up_at`, `acr`,
    /// and `amr` for an active (unrevoked, unexpired) session to prevent session fixation.
    async fn rotate_session_step_up(
        &mut self,
        session_id: SessionId,
        new_session_hash: &str,
        auth_time: OffsetDateTime,
        step_up_at: OffsetDateTime,
        acr: &str,
        amr: &[String],
    ) -> Result<Option<Session>, CoreError>;
    async fn revoke_session(
        &mut self,
        id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn revoke_other_user_sessions(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError>;
    async fn revoke_all_user_sessions(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError>;
}

/// Transactional repository for `refresh_tokens`.
#[async_trait]
pub trait RefreshTokenRepo: Send {
    async fn create_refresh_token(
        &mut self,
        token: &RefreshToken,
    ) -> Result<RefreshToken, CoreError>;
    async fn find_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, CoreError>;
    /// Atomically marks an unused, unrevoked, unexpired refresh token as used and returns it.
    ///
    /// Returns `Ok(None)` if the token does not exist, has already been consumed,
    /// has been revoked, or has expired (`expires_at <= used_at`).
    async fn consume_refresh_token(
        &mut self,
        id: RefreshTokenId,
        used_at: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, CoreError>;
    /// Revokes every unrevoked token in `family_id` (used on refresh-token reuse detection).
    async fn revoke_refresh_token_family(
        &mut self,
        family_id: TokenFamilyId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError>;
    /// Revokes every unrevoked refresh token owned by `user_id` across all token families
    /// (used on password reset or full account lockout/revocation).
    async fn revoke_all_user_refresh_tokens(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError>;
}

/// Transactional repository for `signing_keys`.
#[async_trait]
pub trait SigningKeyRepo: Send {
    /// Acquires an exclusive transaction-scoped lock guarding signing-key bootstrap and rotation
    /// (e.g. `pg_advisory_xact_lock` in PostgreSQL).
    async fn lock_signing_keys(&mut self) -> Result<(), CoreError>;
    async fn create_signing_key(&mut self, key: &SigningKey) -> Result<SigningKey, CoreError>;
    async fn find_signing_key(&mut self, kid: &KeyId) -> Result<Option<SigningKey>, CoreError>;
    async fn find_active_signing_key(
        &mut self,
        algorithm: &str,
    ) -> Result<Option<SigningKey>, CoreError>;
    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey>, CoreError>;
    async fn update_signing_key_status(
        &mut self,
        kid: &KeyId,
        status: SigningKeyStatus,
        rotated_at: Option<OffsetDateTime>,
    ) -> Result<Option<SigningKey>, CoreError>;
    /// Re-encrypts an existing signing key's ciphertext under a new `kek_version` without
    /// modifying its `status`, `public_jwk`, or rotation timestamps.
    async fn update_signing_key_encryption(
        &mut self,
        kid: &KeyId,
        kek_version: i16,
        private_key_encrypted: &[u8],
    ) -> Result<Option<SigningKey>, CoreError>;
}

/// Transactional repository for `audit_logs`.
#[async_trait]
pub trait AuditLogRepo: Send {
    async fn insert_audit_log(&mut self, entry: &AuditLogEntry)
    -> Result<AuditLogEntry, CoreError>;
    async fn list_audit_logs_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<AuditLogEntry>, CoreError>;
    /// Lists paginated audit log entries strictly scoped to `user_id` and allowlisted `event_types`.
    async fn list_user_activity_logs(
        &mut self,
        user_id: UserId,
        event_types: &[&str],
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<AuditLogEntry>, CoreError>;
    async fn list_audit_logs(
        &mut self,
        filter: &AuditLogFilter,
    ) -> Result<Paginated<AuditLogEntry>, CoreError>;
}

/// Transactional repository for `telegram_bots`.
#[async_trait]
pub trait TelegramBotRepo: Send {
    async fn create_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError>;
    async fn upsert_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError>;
    async fn update_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError>;
    async fn find_telegram_bot(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError>;
    async fn find_telegram_bot_for_update(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError>;
    async fn list_telegram_bots(&mut self) -> Result<Vec<TelegramBot>, CoreError>;
    async fn count_telegram_bots(&mut self) -> Result<u64, CoreError>;
    async fn delete_telegram_bot(&mut self, bot_id: &TelegramBotId) -> Result<bool, CoreError>;
}

/// Transactional repository for Admin-managed singleton `email_smtp_config`.
#[async_trait]
pub trait EmailSmtpConfigRepo: Send {
    async fn get_email_smtp_config(&mut self) -> Result<Option<StoredEmailSmtpConfig>, CoreError>;
    async fn upsert_email_smtp_config(
        &mut self,
        config: &StoredEmailSmtpConfig,
    ) -> Result<StoredEmailSmtpConfig, CoreError>;
    async fn delete_email_smtp_config(&mut self) -> Result<bool, CoreError>;
}

/// Transactional repository for per-user MFA settings (`user_mfa_settings`) and single-use backup
/// codes (`user_mfa_backup_codes`).
#[async_trait]
pub trait MfaRepo: Send {
    async fn get_mfa_settings(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserMfaSettings>, CoreError>;
    async fn upsert_mfa_settings(
        &mut self,
        settings: &UserMfaSettings,
    ) -> Result<UserMfaSettings, CoreError>;
    /// Atomically replaces all backup codes for `user_id` with `codes`.
    async fn replace_backup_codes(
        &mut self,
        user_id: UserId,
        codes: &[UserMfaBackupCode],
    ) -> Result<(), CoreError>;
    async fn count_unused_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError>;
    /// Atomically marks an unused backup code matching `(user_id, code_hash)` as used.
    ///
    /// Returns `Ok(true)` if a code was consumed, or `Ok(false)` if no unused code matched.
    async fn consume_backup_code(
        &mut self,
        user_id: UserId,
        code_hash: &str,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn delete_all_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError>;
}

/// Transactional repository for per-client RBAC role assignments (`user_client_roles`).
#[async_trait]
pub trait UserClientRoleRepo: Send {
    async fn grant_user_client_role(
        &mut self,
        assignment: &ClientRoleAssignment,
    ) -> Result<ClientRoleAssignment, CoreError>;
    async fn revoke_user_client_role(
        &mut self,
        user_id: UserId,
        client_id: &ClientId,
        role: &str,
    ) -> Result<bool, CoreError>;
    async fn list_user_client_roles(
        &mut self,
        user_id: UserId,
        client_id: Option<&ClientId>,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError>;
    async fn list_client_role_assignments(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError>;
}

/// Filter and pagination parameters for listing outbox events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxListFilter {
    pub status: Option<OutboxStatus>,
    pub topic: Option<String>,
    pub limit: u32,
    pub offset: u64,
}

/// Transactional repository for `oidc_client_sessions` (OIDC Back-Channel Logout `sid` tracking).
#[async_trait]
pub trait OidcClientSessionRepo: Send {
    async fn create_client_session(
        &mut self,
        session: &OidcClientSession,
    ) -> Result<OidcClientSession, CoreError>;
    async fn find_client_session_by_sid(
        &mut self,
        sid: ClientSessionId,
    ) -> Result<Option<OidcClientSession>, CoreError>;
    async fn list_active_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
    ) -> Result<Vec<OidcClientSession>, CoreError>;
    async fn list_active_client_sessions_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<OidcClientSession>, CoreError>;
    /// Marks all active client sessions linked to `session_id` as revoked and returns them.
    async fn revoke_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError>;
    /// Marks all active client sessions owned by `user_id` as revoked and returns them.
    async fn revoke_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError>;
    /// Marks all active client sessions owned by `user_id` except those linked to `keep_session_id`
    /// as revoked and returns them.
    async fn revoke_other_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError>;
}

/// Transactional repository for `outbox_events` (`SKIP LOCKED` delivery queue).
#[async_trait]
pub trait OutboxRepo: Send {
    async fn enqueue_outbox_event(&mut self, event: &OutboxEvent)
    -> Result<OutboxEvent, CoreError>;
    /// Atomically claims up to `limit` due pending outbox events (`next_attempt_at <= now`)
    /// or expired `processing` leases (`status = 'processing' AND next_attempt_at <= now`)
    /// using `SELECT ... FOR UPDATE SKIP LOCKED`, transitions them to `processing`, and sets
    /// `next_attempt_at = now + lease_ttl` for automatic crash recovery.
    async fn claim_due_outbox_events(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, CoreError>;
    /// Marks an outbox event as delivered only if it is currently `processing` (claim-fenced).
    /// Returns `Ok(true)` if the row was updated, or `Ok(false)` if the lease was already lost
    /// or the row was no longer in `processing`.
    async fn mark_outbox_delivered(
        &mut self,
        id: OutboxEventId,
        delivered_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    /// Records a failed delivery attempt (scheduling retry or dead-lettering) only if the row
    /// is currently `processing` (claim-fenced). Returns `Ok(false)` if the lease was already lost
    /// (for example, another worker reclaimed and delivered it).
    async fn mark_outbox_failed(
        &mut self,
        id: OutboxEventId,
        attempts: u32,
        next_attempt_at: OffsetDateTime,
        dead_letter: bool,
        last_error: &str,
    ) -> Result<bool, CoreError>;
    /// Resets a `pending` or `dead_letter` outbox event back to `pending` for immediate retry.
    /// Refuses to reset rows that are `delivered` or currently `processing`.
    async fn retry_outbox_event(
        &mut self,
        id: OutboxEventId,
        now: OffsetDateTime,
    ) -> Result<Option<OutboxEvent>, CoreError>;
    async fn find_outbox_event(
        &mut self,
        id: OutboxEventId,
    ) -> Result<Option<OutboxEvent>, CoreError>;
    async fn list_outbox_events(
        &mut self,
        filter: &OutboxListFilter,
    ) -> Result<Paginated<OutboxEvent>, CoreError>;
    /// Updates only `payload` for an existing outbox event without changing delivery `status`,
    /// `attempts`, or scheduling metadata (used by zero-downtime KEK rotation).
    async fn update_outbox_payload(
        &mut self,
        id: OutboxEventId,
        payload: &Value,
    ) -> Result<bool, CoreError>;
    async fn count_outbox_by_status(&mut self) -> Result<OutboxStatusCounts, CoreError>;
}

/// Transactional repository for `webhook_endpoints`.
#[async_trait]
pub trait WebhookEndpointRepo: Send {
    async fn create_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError>;
    async fn find_webhook_endpoint(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError>;
    async fn find_webhook_endpoint_for_update(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError>;
    async fn list_webhook_endpoints(&mut self) -> Result<Vec<WebhookEndpoint>, CoreError>;
    async fn count_webhook_endpoints(&mut self) -> Result<u64, CoreError>;
    async fn list_enabled_webhooks_for_event(
        &mut self,
        event_type: &str,
    ) -> Result<Vec<WebhookEndpoint>, CoreError>;
    async fn update_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError>;
    async fn delete_webhook_endpoint(&mut self, id: WebhookEndpointId) -> Result<bool, CoreError>;
}

/// Filter and pagination parameters for listing `registration_invites`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteListFilter {
    /// Optional derived status filter evaluated at `now`.
    pub status: Option<InviteStatus>,
    /// Reference timestamp used to evaluate invite expiration.
    pub now: OffsetDateTime,
    pub limit: u64,
    pub offset: u64,
}

/// Transactional repository for Admin-managed singleton `governance_settings`.
#[async_trait]
pub trait GovernanceSettingsRepo: Send {
    async fn get_governance_settings(
        &mut self,
    ) -> Result<Option<StoredGovernanceSettings>, CoreError>;
    async fn upsert_governance_settings(
        &mut self,
        settings: &StoredGovernanceSettings,
    ) -> Result<StoredGovernanceSettings, CoreError>;
    async fn delete_governance_settings(&mut self) -> Result<bool, CoreError>;
}

/// Transactional repository for `registration_invites` and `registration_invite_redemptions`.
#[async_trait]
pub trait InviteRepo: Send {
    async fn create_invite(
        &mut self,
        invite: &RegistrationInvite,
    ) -> Result<RegistrationInvite, CoreError>;
    async fn find_invite_by_id(
        &mut self,
        id: InviteId,
    ) -> Result<Option<RegistrationInvite>, CoreError>;
    /// Looks up a registration invite by `code_hash` acquiring a row-level lock (`FOR UPDATE`)
    /// for atomic concurrent redemption checks.
    async fn find_invite_by_code_hash_for_update(
        &mut self,
        code_hash: &str,
    ) -> Result<Option<RegistrationInvite>, CoreError>;
    /// Atomically increments `uses_count` while enforcing `uses_count < max_uses`.
    async fn increment_invite_uses(
        &mut self,
        id: InviteId,
    ) -> Result<RegistrationInvite, CoreError>;
    async fn record_invite_redemption(
        &mut self,
        redemption: &RegistrationInviteRedemption,
    ) -> Result<RegistrationInviteRedemption, CoreError>;
    async fn list_invites(
        &mut self,
        filter: &InviteListFilter,
    ) -> Result<Paginated<RegistrationInvite>, CoreError>;
    /// Revokes an invite by setting `revoked_at` (idempotent if already revoked).
    async fn revoke_invite(
        &mut self,
        id: InviteId,
        revoked_at: OffsetDateTime,
    ) -> Result<Option<RegistrationInvite>, CoreError>;
    async fn list_redemptions_for_invite(
        &mut self,
        invite_id: InviteId,
    ) -> Result<Vec<RegistrationInviteRedemption>, CoreError>;
}

/// Transactional repository for `user_known_devices`.
#[async_trait]
pub trait KnownDeviceRepo: Send {
    /// Atomically inserts a new `(user_id, device_fingerprint_hash, ip_prefix)` entry or updates
    /// `last_seen_at` and `device_summary` on an existing entry.
    ///
    /// Returns `(device, is_new)` where `is_new` is `true` only when a brand-new row was inserted.
    async fn record_or_touch_known_device(
        &mut self,
        device: &UserKnownDevice,
    ) -> Result<(UserKnownDevice, bool), CoreError>;

    async fn list_known_devices_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<UserKnownDevice>, CoreError>;
}

/// Transactional repository for per-user login alert preferences (`user_alert_preferences`).
#[async_trait]
pub trait AlertPreferencesRepo: Send {
    async fn get_alert_preferences(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserAlertPreferences>, CoreError>;

    async fn upsert_alert_preferences(
        &mut self,
        prefs: &UserAlertPreferences,
    ) -> Result<UserAlertPreferences, CoreError>;
}

#[async_trait]
pub trait PersonalAccessTokenRepo: Send {
    async fn create_pat(&mut self, token: &PersonalAccessToken) -> Result<(), CoreError>;
    async fn find_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
    ) -> Result<Option<PersonalAccessToken>, CoreError>;
    async fn find_pat_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<PersonalAccessToken>, CoreError>;
    async fn list_pats_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<PersonalAccessToken>, CoreError>;
    async fn count_active_pats_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<u64, CoreError>;
    async fn touch_pat_last_used(
        &mut self,
        id: PersonalAccessTokenId,
        now: OffsetDateTime,
        ip_address: Option<&str>,
    ) -> Result<(), CoreError>;
    async fn revoke_pat(
        &mut self,
        id: PersonalAccessTokenId,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn revoke_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn revoke_all_pats_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError>;
}

/// Transactional repository for `dcr_initial_access_tokens` (RFC 7591 Initial Access Tokens).
#[async_trait]
pub trait DcrInitialAccessTokenRepo: Send {
    async fn create_dcr_token(&mut self, token: &DcrInitialAccessToken) -> Result<(), CoreError>;
    async fn find_dcr_token_by_id(
        &mut self,
        id: DcrInitialAccessTokenId,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError>;
    async fn find_dcr_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError>;
    async fn list_dcr_tokens(&mut self) -> Result<Vec<DcrInitialAccessToken>, CoreError>;
    /// Atomically verifies that the token matching `token_hash` is active (not revoked, not expired,
    /// and below `max_uses` if set), increments `uses_count`, and updates `last_used_at`.
    /// Returns `Ok(Some(token))` if consumed, or `Ok(None)` if not found / inactive / exhausted.
    async fn consume_dcr_token(
        &mut self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError>;
    async fn revoke_dcr_token(
        &mut self,
        id: DcrInitialAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
}

/// Repository for Unified MCP Gateway upstream server registrations (`mcp_gateway_servers`).
#[async_trait]
pub trait McpServerRepo: Send {
    async fn create_mcp_server(&mut self, server: &McpServer) -> Result<(), CoreError>;
    async fn find_mcp_server_by_id(
        &mut self,
        id: McpServerId,
    ) -> Result<Option<McpServer>, CoreError>;
    async fn find_mcp_server_by_slug(&mut self, slug: &str)
    -> Result<Option<McpServer>, CoreError>;
    async fn list_mcp_servers(&mut self) -> Result<Vec<McpServer>, CoreError>;
    async fn update_mcp_server(&mut self, server: &McpServer) -> Result<bool, CoreError>;
    async fn delete_mcp_server(&mut self, id: McpServerId) -> Result<bool, CoreError>;
}

/// Repository for Unified MCP Gateway access bundles (`mcp_access_bundles`).
#[async_trait]
pub trait McpAccessBundleRepo: Send {
    async fn create_mcp_access_bundle(&mut self, bundle: &McpAccessBundle)
    -> Result<(), CoreError>;
    async fn find_mcp_access_bundle_by_id(
        &mut self,
        id: McpAccessBundleId,
    ) -> Result<Option<McpAccessBundle>, CoreError>;
    async fn find_mcp_access_bundle_by_slug(
        &mut self,
        slug: &str,
    ) -> Result<Option<McpAccessBundle>, CoreError>;
    async fn list_mcp_access_bundles(&mut self) -> Result<Vec<McpAccessBundle>, CoreError>;
    async fn update_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<bool, CoreError>;
    async fn delete_mcp_access_bundle(&mut self, id: McpAccessBundleId) -> Result<bool, CoreError>;
}

/// Repository for per-user delegated OAuth connections to `oauth_delegated` MCP servers
/// (`user_mcp_connections`).
#[async_trait]
pub trait UserMcpConnectionRepo: Send {
    async fn upsert_user_mcp_connection(
        &mut self,
        conn: &UserMcpConnection,
    ) -> Result<(), CoreError>;
    async fn find_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<Option<UserMcpConnection>, CoreError>;
    async fn list_user_mcp_connections(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserMcpConnection>, CoreError>;
    /// Lists paginated per-user MCP connections across all users, ordered deterministically
    /// by `(created_at ASC, id ASC)`.
    async fn list_all_user_mcp_connections(
        &mut self,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserMcpConnection>, CoreError>;
    async fn delete_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<bool, CoreError>;
}

/// Transactional unit of work ensuring multi-table mutations commit atomically.
#[async_trait]
pub trait UnitOfWork:
    UserRepo
    + IdentityRepo
    + CredentialRepo
    + OAuthClientRepo
    + SessionRepo
    + RefreshTokenRepo
    + SigningKeyRepo
    + AuditLogRepo
    + TelegramBotRepo
    + EmailSmtpConfigRepo
    + GovernanceSettingsRepo
    + InviteRepo
    + KnownDeviceRepo
    + AlertPreferencesRepo
    + PersonalAccessTokenRepo
    + DcrInitialAccessTokenRepo
    + McpServerRepo
    + McpAccessBundleRepo
    + UserMcpConnectionRepo
    + MfaRepo
    + UserClientRoleRepo
    + OidcClientSessionRepo
    + OutboxRepo
    + WebhookEndpointRepo
    + Send
{
    async fn commit(self: Box<Self>) -> Result<(), CoreError>;
    async fn rollback(self: Box<Self>) -> Result<(), CoreError>;
}

/// Persistent storage port (implemented by PostgreSQL and in-memory adapters).
///
/// Timestamps persisted through `Storage` are guaranteed to preserve at least
/// microsecond precision (matching PostgreSQL `TIMESTAMPTZ`).
#[async_trait]
pub trait Storage: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError>;
    /// Starts a read-only unit of work.
    ///
    /// On SQLite WAL this acquires a connection from the concurrent `reader_pool` instead of
    /// serializing behind the single-writer `BEGIN IMMEDIATE` pool. Default delegates to `begin()`.
    async fn begin_read(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        self.begin().await
    }
    /// Read-only pool-level lookup of an active (non-revoked, non-expired) session joined with its user.
    ///
    /// Pool-backed implementations (e.g. PostgreSQL) override this with a single `SELECT ... JOIN`
    /// query without `BEGIN`/`COMMIT` transaction overhead.
    async fn find_active_session_with_user(
        &self,
        session_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(Session, User)>, CoreError> {
        let mut tx = self.begin().await?;
        let result = match tx.find_session_by_hash(session_hash).await? {
            Some(session) if session.revoked_at.is_none() && session.expires_at > now => tx
                .find_user_by_id(session.user_id)
                .await?
                .map(|user| (session, user)),
            _ => None,
        };
        tx.commit().await?;
        Ok(result)
    }
    /// Idempotently synchronizes declaratively configured OAuth clients.
    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError>;
    /// Idempotently synchronizes declaratively configured Telegram bots.
    async fn sync_telegram_bots(&self, bots: &[TelegramBot]) -> Result<usize, CoreError>;
    /// Prunes expired `sessions`, expired `refresh_tokens`, and `audit_logs` older than `audit_retention`.
    ///
    /// `audit_retention` must be strictly positive (`> 0`) to prevent accidental full-table wipes.
    async fn cleanup_expired(
        &self,
        now: OffsetDateTime,
        audit_retention: time::Duration,
    ) -> Result<RetentionCleanupReport, CoreError>;
    async fn health_check(&self) -> Result<(), CoreError>;
}

/// Outcome of a sliding-window rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitOutcome {
    pub allowed: bool,
    pub remaining: u64,
    pub reset_after_secs: u64,
}

/// Ephemeral key-value cache store port (implemented by Valkey/Redis and in-memory adapters).
#[async_trait]
pub trait CacheStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError>;
    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError>;
    /// Atomically sets `key` to `value` with expiration `ttl` only if `key` does not currently
    /// exist (Valkey `SET ... PX ... NX`). Returns `Ok(true)` if set, or `Ok(false)` otherwise.
    async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError>;
    /// Atomically updates `key` to `new_value` with expiration `ttl` only if its current value
    /// equals `expected`. Returns `Ok(true)` if swapped, or `Ok(false)` if missing or mismatched.
    async fn compare_and_swap(
        &self,
        key: &str,
        expected: &str,
        new_value: &str,
        ttl: Duration,
    ) -> Result<bool, CoreError>;
    /// Atomically fetches and deletes `key` in a single operation (Valkey `GETDEL`).
    async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError>;
    async fn delete(&self, key: &str) -> Result<(), CoreError>;
    /// Atomically evaluates a sliding-window rate limit for `key` at timestamp `now`.
    async fn check_rate_limit(
        &self,
        key: &str,
        limit: u64,
        window: Duration,
        now: OffsetDateTime,
    ) -> Result<RateLimitOutcome, CoreError>;
    async fn health_check(&self) -> Result<(), CoreError>;
}

/// Envelope cipher for encrypting private signing keys at rest with versioned KEKs.
///
/// Decrypted key material is always returned inside `SecretBox<[u8]>` so it is
/// redacted in debug output and zeroized on drop.
pub trait KeyCipher: Send + Sync {
    /// Active KEK version used for all new encryptions.
    fn active_kek_version(&self) -> i16;
    /// Returns `true` if `kek_version` is loaded in this cipher's keyring for decryption.
    fn has_kek_version(&self, kek_version: i16) -> bool;
    fn encrypt(&self, plaintext: &[u8]) -> Result<(i16, Vec<u8>), CoreError>;
    fn decrypt(&self, kek_version: i16, ciphertext: &[u8]) -> Result<SecretBox<[u8]>, CoreError>;
}

/// Category of an authentication provider exposed to headless API clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Oidc,
    OAuth2,
    Telegram,
    WebAuthn,
    Password,
    Dev,
}

impl ProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::OAuth2 => "oauth2",
            Self::Telegram => "telegram",
            Self::WebAuthn => "webauthn",
            Self::Password => "password",
            Self::Dev => "dev",
        }
    }
}

/// Parameters passed to `IdentityProvider::start_auth` to build an upstream authorization redirect.
#[derive(Debug, Clone)]
pub struct ProviderAuthStartRequest {
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub code_challenge: String,
    pub prompt: Option<String>,
}

/// Result of `IdentityProvider::start_auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAuthStart {
    pub authorization_url: String,
}

/// Parameters passed to `IdentityProvider::complete_auth` on upstream callback.
pub struct ProviderAuthCompleteRequest {
    pub code: SecretString,
    pub redirect_uri: String,
    pub code_verifier: SecretString,
    pub expected_nonce: String,
}

impl std::fmt::Debug for ProviderAuthCompleteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderAuthCompleteRequest")
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"[REDACTED]")
            .field("expected_nonce", &"[REDACTED]")
            .finish()
    }
}

/// Normalized external identity returned after verifying an upstream provider callback.
///
/// Accounts are matched strictly by `(provider, provider_user_id)` — never by `email`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalIdentity {
    pub provider: String,
    pub provider_user_id: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub locale: Option<String>,
    pub metadata: Value,
}

/// Pluggable external or local identity provider port.
#[async_trait]
pub trait IdentityProvider: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn kind(&self) -> ProviderKind;

    /// Returns `true` if this provider delivers its callback via `POST` (`response_mode=form_post`),
    /// such as Sign in with Apple when `name` or `email` scopes are requested.
    fn uses_form_post(&self) -> bool {
        false
    }

    async fn start_auth(
        &self,
        _req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        Err(CoreError::InvalidInput(format!(
            "provider '{}' does not support redirect-based authentication",
            self.id()
        )))
    }

    async fn complete_auth(
        &self,
        _req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        Err(CoreError::InvalidInput(format!(
            "provider '{}' does not support redirect-based callback completion",
            self.id()
        )))
    }
}

/// Pluggable credential factor port (passkey, password, TOTP, etc.).
#[async_trait]
pub trait CredentialFactor: Send + Sync {
    fn kind(&self) -> &'static str;
}

/// Outbound email message passed to pluggable `EmailSender` adapters.
///
/// Custom `Debug` redacts message bodies so Magic Link tokens and OTP codes never leak to logs.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: Option<String>,
}

impl std::fmt::Debug for EmailMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailMessage")
            .field("to", &self.to)
            .field("subject", &self.subject)
            .field("text_body", &"[REDACTED]")
            .field("html_body", &self.html_body.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Pluggable transactional email sender port (SMTP, Resend, SES, or no-op/memory in tests).
#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send(&self, message: EmailMessage) -> Result<(), CoreError>;
}

/// Request payload passed to an `AntiAbuseGuard` adapter.
#[derive(Clone, Copy)]
pub struct AntiAbuseVerificationRequest<'a> {
    /// Captcha response token (Cloudflare Turnstile or hCaptcha).
    pub token: Option<&'a str>,
    /// Issued SHA-256 Proof-of-Work challenge string.
    pub pow_challenge: Option<&'a str>,
    /// Client-computed SHA-256 Proof-of-Work nonce.
    pub pow_nonce: Option<&'a str>,
    /// Client IP address (forwarded to Turnstile/hCaptcha `remoteip` when available).
    pub client_ip: Option<std::net::IpAddr>,
    /// Logical action name (e.g., `"password_register"`, `"password_reset"`, `"email_auth"`).
    pub action: &'a str,
}

impl std::fmt::Debug for AntiAbuseVerificationRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiAbuseVerificationRequest")
            .field("token", &self.token.map(|_| "[REDACTED]"))
            .field("pow_challenge", &self.pow_challenge)
            .field("pow_nonce", &self.pow_nonce)
            .field("client_ip", &self.client_ip)
            .field("action", &self.action)
            .finish()
    }
}

/// Pluggable anti-abuse verification port (None, Cloudflare Turnstile, hCaptcha, or built-in PoW).
#[async_trait]
pub trait AntiAbuseGuard: Send + Sync {
    fn provider_id(&self) -> &'static str;
    async fn verify(&self, req: &AntiAbuseVerificationRequest<'_>) -> Result<(), CoreError>;
}

/// Default no-op `AntiAbuseGuard` used when anti-abuse protection is disabled (`provider = "none"`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAntiAbuseGuard;

#[async_trait]
impl AntiAbuseGuard for NoopAntiAbuseGuard {
    fn provider_id(&self) -> &'static str {
        "none"
    }

    async fn verify(&self, _req: &AntiAbuseVerificationRequest<'_>) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Context passed to `ClaimsEnricher` when minting OIDC tokens.
#[derive(Debug, Clone)]
pub struct ClaimsContext {
    pub user: User,
    pub client_id: ClientId,
    /// Optional pre-loaded `OAuthClient` to avoid a redundant `find_oauth_client` lookup when
    /// the caller already fetched it.
    pub client: Option<OAuthClient>,
    pub scopes: Vec<String>,
}

/// Per-surface custom claims returned by `ClaimsEnricher`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct EnrichedClaims {
    pub id_token: BTreeMap<String, Value>,
    pub access_token: BTreeMap<String, Value>,
    pub userinfo: BTreeMap<String, Value>,
}

/// Extensibility hook for adding custom claims (e.g., per-client RBAC roles, orgs, tenant IDs)
/// to minted OIDC tokens and `/oauth/userinfo` without coupling `idwick-oidc` to admin internals.
///
/// Reserved standard JWT/OIDC claims (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `nonce`,
/// `auth_time`, `amr`, `at_hash`, `scope`, `token_use`, `azp`, `client_id`, `act`) are protected
/// and stripped by `idwick-oidc` if returned.
#[async_trait]
pub trait ClaimsEnricher: Send + Sync {
    async fn enrich(&self, ctx: &ClaimsContext) -> Result<EnrichedClaims, CoreError>;
}

/// Default no-op `ClaimsEnricher` emitting no additional custom claims.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopClaimsEnricher;

#[async_trait]
impl ClaimsEnricher for NoopClaimsEnricher {
    async fn enrich(&self, _ctx: &ClaimsContext) -> Result<EnrichedClaims, CoreError> {
        Ok(EnrichedClaims::default())
    }
}

/// Action being evaluated by `AuthPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPolicyAction {
    Authorize,
    TokenExchange,
    TokenRefresh,
}

/// Context passed to `AuthPolicy` for authorization and adaptive policy checks.
#[derive(Debug, Clone)]
pub struct AuthPolicyContext {
    pub user_id: UserId,
    pub client_id: ClientId,
    pub scopes: Vec<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub action: AuthPolicyAction,
}

/// Authorization policy evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicyDecision {
    Allow,
    Deny { reason: String },
}

/// Extensibility hook for enforcing custom authorization policies (e.g. allowlists, adaptive MFA,
/// org membership, future CEL/Lua/Wasm policies) without coupling into `idwick-oidc`.
#[async_trait]
pub trait AuthPolicy: Send + Sync {
    async fn evaluate(&self, ctx: &AuthPolicyContext) -> Result<AuthPolicyDecision, CoreError>;
}

/// Default no-op `AuthPolicy` that allows all authenticated requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuthPolicy;

#[async_trait]
impl AuthPolicy for NoopAuthPolicy {
    async fn evaluate(&self, _ctx: &AuthPolicyContext) -> Result<AuthPolicyDecision, CoreError> {
        Ok(AuthPolicyDecision::Allow)
    }
}
