//! New-device / new-IP login detection, per-user cooldown enforcement, and encrypted outbox
//! alert enqueueing for multi-channel (Email & Telegram) security notifications.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::domain::{
    OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OutboxEvent, OutboxStatus, UserKnownDevice,
    parse_user_agent,
};
use idwick_core::ids::{KnownDeviceId, OutboxEventId, SessionId, UserId};
use idwick_core::ports::UnitOfWork;
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{generate_opaque_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::http::problem::ApiProblem;
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::registration::resolve_effective_registration_policy_in_tx;
use crate::state::AppState;

/// Cache key prefix for single-use one-click session revoke tokens (`alert:revoke:<sha256>`).
pub const ALERT_REVOKE_CACHE_PREFIX: &str = "alert:revoke:";
/// Cache key prefix for per-user new-login alert cooldown (`alert:new_login:cooldown:<user_id>`).
pub const ALERT_COOLDOWN_CACHE_PREFIX: &str = "alert:new_login:cooldown:";

/// Ephemeral payload stored in `CacheStore` behind `alert:revoke:<sha256(token)>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAlertRevokeToken {
    pub session_id: SessionId,
    pub user_id: UserId,
    pub created_at_unix: i64,
}

/// Computes an IPv4 `/24` or IPv6 `/64` subnet prefix string (reusing `normalize_rate_limit_ip`,
/// zero external GeoIP calls).
#[must_use]
pub fn compute_ip_prefix(ip: IpAddr) -> String {
    match normalize_rate_limit_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{}/24", Ipv4Addr::new(a, b, c, 0))
        }
        IpAddr::V6(v6) => format!("{v6}/64"),
    }
}

/// Parses an optional IP string into an IPv4 `/24` or IPv6 `/64` prefix, falling back to `"unknown"`.
#[must_use]
pub fn compute_ip_prefix_from_opt(ip_str: Option<&str>) -> String {
    ip_str
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map_or_else(|| "unknown".to_owned(), compute_ip_prefix)
}

/// Computes a stable `(device_fingerprint_hash, device_summary)` pair from a raw `User-Agent`
/// header. Intentionally excludes browser/OS version numbers so routine updates never spam alerts.
#[must_use]
pub fn compute_device_fingerprint(user_agent: Option<&str>) -> (String, String) {
    let parsed = parse_user_agent(user_agent);
    let fingerprint_input = format!(
        "{}|{}|{}",
        parsed.device_type.as_str(),
        parsed.os_family(),
        parsed.browser_family()
    );
    (sha256_hex(&fingerprint_input), parsed.device_summary())
}

/// Input parameters for `maybe_record_device_and_enqueue_login_alert`.
pub struct LoginAlertContext<'a> {
    pub user_id: UserId,
    pub session_id: SessionId,
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub sign_in_method: &'a str,
    pub locale_hint: Option<&'a str>,
    pub is_new_user: bool,
    pub now: OffsetDateTime,
}

/// Records or touches the user's `(device_fingerprint_hash, ip_prefix)` pair inside the active
/// session-creation transaction, and—when this is an existing user signing in from an unseen
/// `(device, subnet)` pair—enqueues encrypted per-channel `security_alert.new_login` outbox events.
///
/// Returns `Ok(true)` if one or more alert outbox events were enqueued (caller should invoke
/// `state.notify_outbox()` after committing the transaction).
///
/// Never fails a login due to transient cache/alert errors: baseline device recording always runs,
/// while alert delivery stays strictly asynchronous via the transactional outbox.
pub async fn maybe_record_device_and_enqueue_login_alert(
    state: &AppState,
    tx: &mut dyn UnitOfWork,
    ctx: LoginAlertContext<'_>,
) -> Result<bool, ApiProblem> {
    let (device_fingerprint_hash, device_summary) = compute_device_fingerprint(ctx.user_agent);
    let ip_prefix = compute_ip_prefix_from_opt(ctx.ip_address);

    let known_device = UserKnownDevice {
        id: KnownDeviceId::new_at(ctx.now),
        user_id: ctx.user_id,
        device_fingerprint_hash,
        ip_prefix: ip_prefix.clone(),
        device_summary: device_summary.clone(),
        first_seen_at: ctx.now,
        last_seen_at: ctx.now,
    };

    let (_device, is_new_device) = tx
        .record_or_touch_known_device(&known_device)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if ctx.is_new_user || !is_new_device {
        return Ok(false);
    }

    let policy = resolve_effective_registration_policy_in_tx(state, tx).await?;
    if !policy.security_alerts_enabled {
        return Ok(false);
    }

    let prefs = tx
        .get_alert_preferences(ctx.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let email_enabled = prefs.as_ref().is_none_or(|p| p.new_login_email);
    let telegram_enabled = prefs.as_ref().is_none_or(|p| p.new_login_telegram);
    if !email_enabled && !telegram_enabled {
        return Ok(false);
    }

    let Some(user) = tx
        .find_user_by_id(ctx.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Ok(false);
    };
    let identities = tx
        .list_identities_for_user(ctx.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let wants_email = email_enabled && user.email.is_some() && user.email_verified_at.is_some();
    let wants_telegram =
        telegram_enabled && identities.iter().any(|ident| ident.provider == "telegram");

    let mut channels: Vec<&'static str> = Vec::with_capacity(2);
    if wants_email {
        channels.push("email");
    }
    if wants_telegram {
        channels.push("telegram");
    }
    if channels.is_empty() {
        return Ok(false);
    }

    // Per-user cooldown in CacheStore to prevent alert storms during rapid device/network switches.
    if policy.security_alerts_cooldown_secs > 0 {
        let cooldown_key = format!("{ALERT_COOLDOWN_CACHE_PREFIX}{}", ctx.user_id);
        match state
            .cache
            .set_nx_ex(
                &cooldown_key,
                "1",
                Duration::from_secs(policy.security_alerts_cooldown_secs),
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    user_id = %ctx.user_id,
                    "cache unavailable during security alert cooldown check; skipping alert"
                );
                return Ok(false);
            }
        }
    }

    let raw_token = match generate_opaque_token(32) {
        Ok(tok) => tok,
        Err(err) => {
            tracing::warn!(error = %err, "failed to generate security alert revoke token");
            return Ok(false);
        }
    };
    let token_hash = sha256_hex(raw_token.expose_secret());
    let revoke_cache_key = format!("{ALERT_REVOKE_CACHE_PREFIX}{token_hash}");
    let stored_token = StoredAlertRevokeToken {
        session_id: ctx.session_id,
        user_id: ctx.user_id,
        created_at_unix: ctx.now.unix_timestamp(),
    };
    let serialized_token = match serde_json::to_string(&stored_token) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed to serialize alert revoke token payload");
            return Ok(false);
        }
    };
    if let Err(err) = state
        .cache
        .set_ex(
            &revoke_cache_key,
            &serialized_token,
            Duration::from_secs(policy.security_alerts_revoke_link_ttl_secs),
        )
        .await
    {
        tracing::warn!(
            error = %err,
            user_id = %ctx.user_id,
            "failed to persist alert revoke token in cache; skipping alert"
        );
        return Ok(false);
    }

    let (kek_version, ciphertext) = match state
        .key_manager
        .cipher()
        .encrypt(raw_token.expose_secret().as_bytes())
    {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(error = %err, "failed to encrypt security alert revoke token");
            return Ok(false);
        }
    };
    let revoke_token_encrypted = BASE64_STANDARD.encode(&ciphertext);
    let occurred_at_rfc3339 = ctx
        .now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ctx.now.to_string());
    let locale = ctx
        .locale_hint
        .or(user.locale.as_deref())
        .map(str::to_owned);
    let ip_display = ctx.ip_address.unwrap_or("unknown");

    let max_attempts = state
        .runtime_config
        .load()
        .outbound
        .outbox_max_attempts
        .max(1);

    for channel in channels {
        tx.enqueue_outbox_event(&OutboxEvent {
            id: OutboxEventId::new_at(ctx.now),
            topic: OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN.to_owned(),
            payload: json!({
                "channel": channel,
                "user_id": ctx.user_id.as_uuid(),
                "session_id": ctx.session_id.as_uuid(),
                "device_summary": device_summary,
                "ip_address": ip_display,
                "ip_prefix": ip_prefix,
                "sign_in_method": ctx.sign_in_method,
                "occurred_at": occurred_at_rfc3339,
                "locale": locale,
                "revoke_token_encrypted": revoke_token_encrypted,
                "kek_version": kek_version,
            }),
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts,
            next_attempt_at: ctx.now,
            last_error: None,
            created_at: ctx.now,
            delivered_at: None,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ip_prefix_masks_ipv4_24_and_ipv6_64() {
        assert_eq!(
            compute_ip_prefix("198.51.100.42".parse().unwrap()),
            "198.51.100.0/24"
        );
        assert_eq!(
            compute_ip_prefix("198.51.100.254".parse().unwrap()),
            "198.51.100.0/24"
        );
        assert_eq!(
            compute_ip_prefix("2001:db8:abcd:12:ffff::1".parse().unwrap()),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(compute_ip_prefix_from_opt(None), "unknown");
        assert_eq!(compute_ip_prefix_from_opt(Some("not-an-ip")), "unknown");
    }

    #[test]
    fn device_fingerprint_is_stable_across_browser_version_bumps() {
        let ua_132 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
        let ua_133 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.1.2.3 Safari/537.36";
        let ua_ff =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:134.0) Gecko/20100101 Firefox/134.0";

        let (fp_132, sum_132) = compute_device_fingerprint(Some(ua_132));
        let (fp_133, sum_133) = compute_device_fingerprint(Some(ua_133));
        let (fp_ff, sum_ff) = compute_device_fingerprint(Some(ua_ff));

        assert_eq!(fp_132, fp_133);
        assert_ne!(fp_132, fp_ff);
        assert_eq!(sum_132, "Chrome 132 on macOS");
        assert_eq!(sum_133, "Chrome 133 on macOS");
        assert_eq!(sum_ff, "Firefox 134 on macOS");
    }
}
