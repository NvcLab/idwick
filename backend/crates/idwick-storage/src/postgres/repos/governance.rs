use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    RegistrationInvite, RegistrationInviteRedemption, StoredGovernanceSettings,
    normalize_and_validate_pat_custom_scopes, validate_dcr_idle_ttl_days,
    validate_dcr_max_active_clients, validate_dcr_rate_limit_per_hour,
    validate_pat_max_active_per_user, validate_pat_max_ttl_days,
    validate_privacy_deletion_grace_period_days, validate_security_alerts_cooldown_secs,
    validate_security_alerts_revoke_link_ttl_secs, validate_sensitive_action_max_age_secs,
};
use idwick_core::ids::InviteId;
use idwick_core::ports::{GovernanceSettingsRepo, InviteListFilter, InviteRepo, Paginated};
use time::OffsetDateTime;

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{
    GovernanceSettingsRow, RegistrationInviteRedemptionRow, RegistrationInviteRow, map_sqlx_error,
};

#[async_trait]
impl GovernanceSettingsRepo for PostgresUnitOfWork {
    async fn get_governance_settings(
        &mut self,
    ) -> Result<Option<StoredGovernanceSettings>, CoreError> {
        let row = sqlx::query_as::<_, GovernanceSettingsRow>(
            r#"
            SELECT
                registration_mode,
                allowed_email_domains,
                allow_existing_users_outside_domains,
                sensitive_action_max_age_secs,
                security_alerts_enabled,
                security_alerts_revoke_link_ttl_secs,
                security_alerts_cooldown_secs,
                privacy_data_export_enabled,
                privacy_account_deletion_mode,
                privacy_deletion_grace_period_days,
                pat_enabled,
                pat_max_active_per_user,
                pat_max_ttl_days,
                pat_allow_non_expiring,
                pat_custom_scopes,
                mcp_dcr_mode,
                mcp_dcr_max_active_clients,
                mcp_dcr_idle_ttl_days,
                mcp_dcr_rate_limit_per_hour,
                mcp_protected_resource_metadata_enabled,
                updated_at
            FROM governance_settings
            WHERE id = 'default'
            "#,
        )
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "get_governance_settings"))?;

        row.map(StoredGovernanceSettings::try_from).transpose()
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
        let pat_custom_scopes =
            normalize_and_validate_pat_custom_scopes(&settings.pat_custom_scopes)?;
        validate_dcr_max_active_clients(settings.mcp_dcr_max_active_clients)?;
        validate_dcr_idle_ttl_days(settings.mcp_dcr_idle_ttl_days)?;
        validate_dcr_rate_limit_per_hour(settings.mcp_dcr_rate_limit_per_hour)?;

        let sensitive_max_age_i32 =
            i32::try_from(settings.sensitive_action_max_age_secs).map_err(|_| {
                CoreError::InvalidInput("sensitive_action_max_age_secs out of range".into())
            })?;
        let revoke_link_ttl_i32 = i32::try_from(settings.security_alerts_revoke_link_ttl_secs)
            .map_err(|_| {
                CoreError::InvalidInput("security_alerts_revoke_link_ttl_secs out of range".into())
            })?;
        let cooldown_secs_i32 =
            i32::try_from(settings.security_alerts_cooldown_secs).map_err(|_| {
                CoreError::InvalidInput("security_alerts_cooldown_secs out of range".into())
            })?;
        let grace_days_i32 =
            i32::try_from(settings.privacy_deletion_grace_period_days).map_err(|_| {
                CoreError::InvalidInput("privacy_deletion_grace_period_days out of range".into())
            })?;
        let pat_max_active_i32 = i32::try_from(settings.pat_max_active_per_user)
            .map_err(|_| CoreError::InvalidInput("pat_max_active_per_user out of range".into()))?;
        let pat_max_ttl_i32 = i32::try_from(settings.pat_max_ttl_days)
            .map_err(|_| CoreError::InvalidInput("pat_max_ttl_days out of range".into()))?;
        let mcp_dcr_max_active_i32 =
            i32::try_from(settings.mcp_dcr_max_active_clients).map_err(|_| {
                CoreError::InvalidInput("mcp_dcr_max_active_clients out of range".into())
            })?;
        let mcp_dcr_idle_ttl_i32 = i32::try_from(settings.mcp_dcr_idle_ttl_days)
            .map_err(|_| CoreError::InvalidInput("mcp_dcr_idle_ttl_days out of range".into()))?;
        let mcp_dcr_rate_limit_i32 =
            i32::try_from(settings.mcp_dcr_rate_limit_per_hour).map_err(|_| {
                CoreError::InvalidInput("mcp_dcr_rate_limit_per_hour out of range".into())
            })?;

        let row = sqlx::query_as::<_, GovernanceSettingsRow>(
            r#"
            INSERT INTO governance_settings (
                id,
                registration_mode,
                allowed_email_domains,
                allow_existing_users_outside_domains,
                sensitive_action_max_age_secs,
                security_alerts_enabled,
                security_alerts_revoke_link_ttl_secs,
                security_alerts_cooldown_secs,
                privacy_data_export_enabled,
                privacy_account_deletion_mode,
                privacy_deletion_grace_period_days,
                pat_enabled,
                pat_max_active_per_user,
                pat_max_ttl_days,
                pat_allow_non_expiring,
                pat_custom_scopes,
                mcp_dcr_mode,
                mcp_dcr_max_active_clients,
                mcp_dcr_idle_ttl_days,
                mcp_dcr_rate_limit_per_hour,
                mcp_protected_resource_metadata_enabled,
                updated_at
            )
            VALUES ('default', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
            ON CONFLICT (id) DO UPDATE SET
                registration_mode = EXCLUDED.registration_mode,
                allowed_email_domains = EXCLUDED.allowed_email_domains,
                allow_existing_users_outside_domains = EXCLUDED.allow_existing_users_outside_domains,
                sensitive_action_max_age_secs = EXCLUDED.sensitive_action_max_age_secs,
                security_alerts_enabled = EXCLUDED.security_alerts_enabled,
                security_alerts_revoke_link_ttl_secs = EXCLUDED.security_alerts_revoke_link_ttl_secs,
                security_alerts_cooldown_secs = EXCLUDED.security_alerts_cooldown_secs,
                privacy_data_export_enabled = EXCLUDED.privacy_data_export_enabled,
                privacy_account_deletion_mode = EXCLUDED.privacy_account_deletion_mode,
                privacy_deletion_grace_period_days = EXCLUDED.privacy_deletion_grace_period_days,
                pat_enabled = EXCLUDED.pat_enabled,
                pat_max_active_per_user = EXCLUDED.pat_max_active_per_user,
                pat_max_ttl_days = EXCLUDED.pat_max_ttl_days,
                pat_allow_non_expiring = EXCLUDED.pat_allow_non_expiring,
                pat_custom_scopes = EXCLUDED.pat_custom_scopes,
                mcp_dcr_mode = EXCLUDED.mcp_dcr_mode,
                mcp_dcr_max_active_clients = EXCLUDED.mcp_dcr_max_active_clients,
                mcp_dcr_idle_ttl_days = EXCLUDED.mcp_dcr_idle_ttl_days,
                mcp_dcr_rate_limit_per_hour = EXCLUDED.mcp_dcr_rate_limit_per_hour,
                mcp_protected_resource_metadata_enabled = EXCLUDED.mcp_protected_resource_metadata_enabled,
                updated_at = EXCLUDED.updated_at
            RETURNING
                registration_mode,
                allowed_email_domains,
                allow_existing_users_outside_domains,
                sensitive_action_max_age_secs,
                security_alerts_enabled,
                security_alerts_revoke_link_ttl_secs,
                security_alerts_cooldown_secs,
                privacy_data_export_enabled,
                privacy_account_deletion_mode,
                privacy_deletion_grace_period_days,
                pat_enabled,
                pat_max_active_per_user,
                pat_max_ttl_days,
                pat_allow_non_expiring,
                pat_custom_scopes,
                mcp_dcr_mode,
                mcp_dcr_max_active_clients,
                mcp_dcr_idle_ttl_days,
                mcp_dcr_rate_limit_per_hour,
                mcp_protected_resource_metadata_enabled,
                updated_at
            "#,
        )
        .bind(settings.registration_mode.as_str())
        .bind(&settings.allowed_email_domains)
        .bind(settings.allow_existing_users_outside_domains)
        .bind(sensitive_max_age_i32)
        .bind(settings.security_alerts_enabled)
        .bind(revoke_link_ttl_i32)
        .bind(cooldown_secs_i32)
        .bind(settings.privacy_data_export_enabled)
        .bind(settings.privacy_account_deletion_mode.as_str())
        .bind(grace_days_i32)
        .bind(settings.pat_enabled)
        .bind(pat_max_active_i32)
        .bind(pat_max_ttl_i32)
        .bind(settings.pat_allow_non_expiring)
        .bind(&pat_custom_scopes)
        .bind(settings.mcp_dcr_mode.as_str())
        .bind(mcp_dcr_max_active_i32)
        .bind(mcp_dcr_idle_ttl_i32)
        .bind(mcp_dcr_rate_limit_i32)
        .bind(settings.mcp_protected_resource_metadata_enabled)
        .bind(settings.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "upsert_governance_settings"))?;

        StoredGovernanceSettings::try_from(row)
    }

    async fn delete_governance_settings(&mut self) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM governance_settings WHERE id = 'default'")
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_governance_settings"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl InviteRepo for PostgresUnitOfWork {
    async fn create_invite(
        &mut self,
        invite: &RegistrationInvite,
    ) -> Result<RegistrationInvite, CoreError> {
        let row = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            INSERT INTO registration_invites (
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            "#,
        )
        .bind(invite.id.as_uuid())
        .bind(&invite.code_hash)
        .bind(&invite.code_prefix)
        .bind(&invite.bound_email)
        .bind(invite.max_uses)
        .bind(invite.uses_count)
        .bind(&invite.note)
        .bind(invite.created_by.map(|u| u.as_uuid()))
        .bind(invite.expires_at)
        .bind(invite.revoked_at)
        .bind(invite.created_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_invite"))?;

        Ok(row.into())
    }

    async fn find_invite_by_id(
        &mut self,
        id: InviteId,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        let row = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            SELECT
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            FROM registration_invites
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_invite_by_id"))?;

        Ok(row.map(Into::into))
    }

    async fn find_invite_by_code_hash_for_update(
        &mut self,
        code_hash: &str,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        let row = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            SELECT
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            FROM registration_invites
            WHERE code_hash = $1
            FOR UPDATE
            "#,
        )
        .bind(code_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_invite_by_code_hash_for_update"))?;

        Ok(row.map(Into::into))
    }

    async fn increment_invite_uses(
        &mut self,
        id: InviteId,
    ) -> Result<RegistrationInvite, CoreError> {
        let updated = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            UPDATE registration_invites
            SET uses_count = uses_count + 1
            WHERE id = $1 AND uses_count < max_uses AND revoked_at IS NULL
            RETURNING
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "increment_invite_uses"))?;

        if let Some(row) = updated {
            return Ok(row.into());
        }

        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM registration_invites WHERE id = $1)",
        )
        .bind(id.as_uuid())
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "increment_invite_uses_exists"))?;

        if exists {
            Err(CoreError::Conflict(
                "invite has reached its maximum uses or has been revoked".into(),
            ))
        } else {
            Err(CoreError::NotFound(format!("invite {id}")))
        }
    }

    async fn record_invite_redemption(
        &mut self,
        redemption: &RegistrationInviteRedemption,
    ) -> Result<RegistrationInviteRedemption, CoreError> {
        let row = sqlx::query_as::<_, RegistrationInviteRedemptionRow>(
            r#"
            INSERT INTO registration_invite_redemptions (id, invite_id, user_id, redeemed_at)
            VALUES ($1, $2, $3, $4)
            RETURNING id, invite_id, user_id, redeemed_at
            "#,
        )
        .bind(redemption.id.as_uuid())
        .bind(redemption.invite_id.as_uuid())
        .bind(redemption.user_id.as_uuid())
        .bind(redemption.redeemed_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "record_invite_redemption"))?;

        Ok(row.into())
    }

    async fn list_invites(
        &mut self,
        filter: &InviteListFilter,
    ) -> Result<Paginated<RegistrationInvite>, CoreError> {
        let limit = i64::try_from(filter.limit.clamp(1, 200))
            .map_err(|_| CoreError::InvalidInput("limit out of range".into()))?;
        let offset = i64::try_from(filter.offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;
        let status_str = filter.status.map(|s| s.as_str());

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM registration_invites
            WHERE (
                $1::text IS NULL
                OR ($1 = 'revoked' AND revoked_at IS NOT NULL)
                OR ($1 = 'used' AND revoked_at IS NULL AND uses_count >= max_uses)
                OR ($1 = 'expired' AND revoked_at IS NULL AND uses_count < max_uses AND expires_at IS NOT NULL AND expires_at <= $2)
                OR ($1 = 'active' AND revoked_at IS NULL AND uses_count < max_uses AND (expires_at IS NULL OR expires_at > $2))
            )
            "#,
        )
        .bind(status_str)
        .bind(filter.now)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_invites_count"))?;

        let rows = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            SELECT
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            FROM registration_invites
            WHERE (
                $1::text IS NULL
                OR ($1 = 'revoked' AND revoked_at IS NOT NULL)
                OR ($1 = 'used' AND revoked_at IS NULL AND uses_count >= max_uses)
                OR ($1 = 'expired' AND revoked_at IS NULL AND uses_count < max_uses AND expires_at IS NOT NULL AND expires_at <= $2)
                OR ($1 = 'active' AND revoked_at IS NULL AND uses_count < max_uses AND (expires_at IS NULL OR expires_at > $2))
            )
            ORDER BY created_at DESC, id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(status_str)
        .bind(filter.now)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_invites"))?;

        Ok(Paginated {
            items: rows.into_iter().map(Into::into).collect(),
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn revoke_invite(
        &mut self,
        id: InviteId,
        revoked_at: OffsetDateTime,
    ) -> Result<Option<RegistrationInvite>, CoreError> {
        let row = sqlx::query_as::<_, RegistrationInviteRow>(
            r#"
            UPDATE registration_invites
            SET revoked_at = COALESCE(revoked_at, $2)
            WHERE id = $1
            RETURNING
                id, code_hash, code_prefix, bound_email, max_uses, uses_count,
                note, created_by, expires_at, revoked_at, created_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(revoked_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_invite"))?;

        Ok(row.map(Into::into))
    }

    async fn list_redemptions_for_invite(
        &mut self,
        invite_id: InviteId,
    ) -> Result<Vec<RegistrationInviteRedemption>, CoreError> {
        let rows = sqlx::query_as::<_, RegistrationInviteRedemptionRow>(
            r#"
            SELECT id, invite_id, user_id, redeemed_at
            FROM registration_invite_redemptions
            WHERE invite_id = $1
            ORDER BY redeemed_at DESC, id DESC
            "#,
        )
        .bind(invite_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_redemptions_for_invite"))?;

        Ok(rows.into_iter().map(Into::into).collect())
    }
}
