use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{UserAlertPreferences, UserKnownDevice, validate_known_device_fields};
use idwick_core::ids::UserId;
use idwick_core::ports::{AlertPreferencesRepo, KnownDeviceRepo};

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    UserAlertPreferencesRow, UserKnownDeviceRow, map_sqlite_error, to_db_ts,
};

#[async_trait]
impl KnownDeviceRepo for SqliteUnitOfWork {
    async fn record_or_touch_known_device(
        &mut self,
        device: &UserKnownDevice,
    ) -> Result<(UserKnownDevice, bool), CoreError> {
        validate_known_device_fields(
            &device.device_fingerprint_hash,
            &device.ip_prefix,
            &device.device_summary,
        )?;

        let id_str = device.id.as_uuid().to_string();
        let user_id_str = device.user_id.as_uuid().to_string();
        let first_seen_us = to_db_ts(device.first_seen_at)?;
        let last_seen_us = to_db_ts(device.last_seen_at)?;

        let inserted = sqlx::query_as::<_, UserKnownDeviceRow>(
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
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (user_id, device_fingerprint_hash, ip_prefix) DO NOTHING
            RETURNING
                id,
                user_id,
                device_fingerprint_hash,
                ip_prefix,
                device_summary,
                first_seen_at,
                last_seen_at
            "#,
        )
        .bind(&id_str)
        .bind(&user_id_str)
        .bind(&device.device_fingerprint_hash)
        .bind(&device.ip_prefix)
        .bind(&device.device_summary)
        .bind(first_seen_us)
        .bind(last_seen_us)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "record_or_touch_known_device.insert"))?;

        if let Some(row) = inserted {
            return Ok((UserKnownDevice::try_from(row)?, true));
        }

        let updated = sqlx::query_as::<_, UserKnownDeviceRow>(
            r#"
            UPDATE user_known_devices
            SET
                device_summary = ?4,
                last_seen_at = MAX(last_seen_at, ?5)
            WHERE user_id = ?1
              AND device_fingerprint_hash = ?2
              AND ip_prefix = ?3
            RETURNING
                id,
                user_id,
                device_fingerprint_hash,
                ip_prefix,
                device_summary,
                first_seen_at,
                last_seen_at
            "#,
        )
        .bind(&user_id_str)
        .bind(&device.device_fingerprint_hash)
        .bind(&device.ip_prefix)
        .bind(&device.device_summary)
        .bind(last_seen_us)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "record_or_touch_known_device.update"))?;

        Ok((UserKnownDevice::try_from(updated)?, false))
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
            WHERE user_id = ?1
            ORDER BY last_seen_at DESC, id DESC
            LIMIT ?2
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_known_devices_for_user"))?;

        rows.into_iter().map(UserKnownDevice::try_from).collect()
    }
}

#[async_trait]
impl AlertPreferencesRepo for SqliteUnitOfWork {
    async fn get_alert_preferences(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserAlertPreferences>, CoreError> {
        let row = sqlx::query_as::<_, UserAlertPreferencesRow>(
            r#"
            SELECT user_id, new_login_email, new_login_telegram, updated_at
            FROM user_alert_preferences
            WHERE user_id = ?1
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "get_alert_preferences"))?;

        row.map(UserAlertPreferences::try_from).transpose()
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
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT (user_id) DO UPDATE SET
                new_login_email = EXCLUDED.new_login_email,
                new_login_telegram = EXCLUDED.new_login_telegram,
                updated_at = EXCLUDED.updated_at
            RETURNING user_id, new_login_email, new_login_telegram, updated_at
            "#,
        )
        .bind(prefs.user_id.as_uuid().to_string())
        .bind(prefs.new_login_email)
        .bind(prefs.new_login_telegram)
        .bind(to_db_ts(prefs.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "upsert_alert_preferences"))?;

        UserAlertPreferences::try_from(row)
    }
}
