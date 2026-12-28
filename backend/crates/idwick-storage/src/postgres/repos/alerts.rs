use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{UserAlertPreferences, UserKnownDevice, validate_known_device_fields};
use idwick_core::ids::UserId;
use idwick_core::ports::{AlertPreferencesRepo, KnownDeviceRepo};

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{
    UserAlertPreferencesRow, UserKnownDeviceRow, UserKnownDeviceUpsertRow, map_sqlx_error,
};

#[async_trait]
impl KnownDeviceRepo for PostgresUnitOfWork {
    async fn record_or_touch_known_device(
        &mut self,
        device: &UserKnownDevice,
    ) -> Result<(UserKnownDevice, bool), CoreError> {
        validate_known_device_fields(
            &device.device_fingerprint_hash,
            &device.ip_prefix,
            &device.device_summary,
        )?;

        let row = sqlx::query_as::<_, UserKnownDeviceUpsertRow>(
            r#"
            INSERT INTO user_known_devices (
                id,
                user_id,
                device_fingerprint_hash,
                ip_prefix,
                device_summary,
                first_seen_at,
                last_seen_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (user_id, device_fingerprint_hash, ip_prefix) DO UPDATE SET
                device_summary = EXCLUDED.device_summary,
                last_seen_at = GREATEST(user_known_devices.last_seen_at, EXCLUDED.last_seen_at)
            RETURNING
                id,
                user_id,
                device_fingerprint_hash,
                ip_prefix,
                device_summary,
                first_seen_at,
                last_seen_at,
                (xmax = 0) AS is_new
            "#,
        )
        .bind(device.id.as_uuid())
        .bind(device.user_id.as_uuid())
        .bind(&device.device_fingerprint_hash)
        .bind(&device.ip_prefix)
        .bind(&device.device_summary)
        .bind(device.first_seen_at)
        .bind(device.last_seen_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "record_or_touch_known_device"))?;

        let is_new = row.is_new;
        Ok((UserKnownDevice::from(row), is_new))
    }

    async fn list_known_devices_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<UserKnownDevice>, CoreError> {
        let limit = i64::from(limit.min(500));
        let rows = sqlx::query_as::<_, UserKnownDeviceRow>(
            r#"
            SELECT
                id,
                user_id,
                device_fingerprint_hash,
                ip_prefix,
                device_summary,
                first_seen_at,
                last_seen_at
            FROM user_known_devices
            WHERE user_id = $1
            ORDER BY last_seen_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_known_devices_for_user"))?;

        Ok(rows.into_iter().map(UserKnownDevice::from).collect())
    }
}

#[async_trait]
impl AlertPreferencesRepo for PostgresUnitOfWork {
    async fn get_alert_preferences(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserAlertPreferences>, CoreError> {
        let row = sqlx::query_as::<_, UserAlertPreferencesRow>(
            r#"
            SELECT user_id, new_login_email, new_login_telegram, updated_at
            FROM user_alert_preferences
            WHERE user_id = $1
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "get_alert_preferences"))?;

        Ok(row.map(UserAlertPreferences::from))
    }

    async fn upsert_alert_preferences(
        &mut self,
        prefs: &UserAlertPreferences,
    ) -> Result<UserAlertPreferences, CoreError> {
        let row = sqlx::query_as::<_, UserAlertPreferencesRow>(
            r#"
            INSERT INTO user_alert_preferences (
                user_id,
                new_login_email,
                new_login_telegram,
                updated_at
            )
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (user_id) DO UPDATE SET
                new_login_email = EXCLUDED.new_login_email,
                new_login_telegram = EXCLUDED.new_login_telegram,
                updated_at = EXCLUDED.updated_at
            RETURNING user_id, new_login_email, new_login_telegram, updated_at
            "#,
        )
        .bind(prefs.user_id.as_uuid())
        .bind(prefs.new_login_email)
        .bind(prefs.new_login_telegram)
        .bind(prefs.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "upsert_alert_preferences"))?;

        Ok(UserAlertPreferences::from(row))
    }
}
