//! RBAC-protected Admin API for managing SMTP email configuration (`/api/v1/admin/email/smtp`)
//! with KEK-encrypted SMTP passwords at rest, CSRF protection, and transactional `audit_logs`.

use std::net::IpAddr;
use std::str::FromStr;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use idwick_core::domain::{
    AuditLogEntry, SmtpTlsMode, StoredEmailSmtpConfig, normalize_and_validate_email,
};
use idwick_core::ids::AuditLogId;
use idwick_core::ports::EmailMessage;
use idwick_providers::{EmailLocale, render_smtp_test};
use serde_json::json;

use crate::config::{DEFAULT_SMTP_PORT, DEFAULT_SMTP_TIMEOUT_SECS, EmailProviderKind};
use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::outbox::{resolve_and_validate_outbound_host, validate_outbound_host};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AdminEmailSmtpConfigResponse, DeleteAdminEmailSmtpResponse, TestAdminEmailSmtpRequest,
    TestAdminEmailSmtpResponse, UpsertAdminEmailSmtpRequest,
};
use crate::routes::v1::email::{build_sender_from_db_config, resolve_effective_email};
use crate::state::AppState;

fn extract_ip_and_ua(
    state: &AppState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> (IpAddr, Option<String>) {
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (client_ip, user_agent)
}

fn db_config_to_response(cfg: &StoredEmailSmtpConfig) -> AdminEmailSmtpConfigResponse {
    AdminEmailSmtpConfigResponse {
        source: "database".to_owned(),
        enabled: cfg.enabled,
        host: cfg.host.clone(),
        port: cfg.port,
        username: cfg.username.clone(),
        has_password: cfg.password_encrypted.is_some(),
        tls_mode: cfg.tls_mode.as_str().to_owned(),
        from_address: cfg.from_address.clone(),
        from_name: cfg.from_name.clone(),
        timeout_secs: cfg.timeout_secs,
        magic_link_enabled: cfg.magic_link_enabled,
        otp_enabled: cfg.otp_enabled,
        updated_at: Some(cfg.updated_at),
    }
}

/// Returns the effective SMTP email configuration (never exposes plaintext passwords).
#[utoipa::path(
    get,
    path = "/api/v1/admin/email/smtp",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Effective SMTP email configuration", body = AdminEmailSmtpConfigResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_admin_email_smtp(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminEmailSmtpConfigResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let db_cfg = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(cfg) = db_cfg {
        return Ok(Json(db_config_to_response(&cfg)));
    }

    let runtime = state.runtime_config.load();
    match runtime.email.provider {
        EmailProviderKind::Smtp => {
            if let Some(summary) = &runtime.email.smtp_summary {
                Ok(Json(AdminEmailSmtpConfigResponse {
                    source: "config".to_owned(),
                    enabled: true,
                    host: summary.host.clone(),
                    port: summary.port,
                    username: summary.username.clone(),
                    has_password: summary.has_password,
                    tls_mode: summary.tls_mode.as_str().to_owned(),
                    from_address: summary.from_address.clone(),
                    from_name: summary.from_name.clone(),
                    timeout_secs: summary.timeout_secs,
                    magic_link_enabled: runtime.email.magic_link_enabled,
                    otp_enabled: runtime.email.otp_enabled,
                    updated_at: None,
                }))
            } else {
                Ok(Json(AdminEmailSmtpConfigResponse {
                    source: "config".to_owned(),
                    enabled: true,
                    host: String::new(),
                    port: DEFAULT_SMTP_PORT,
                    username: None,
                    has_password: false,
                    tls_mode: SmtpTlsMode::Starttls.as_str().to_owned(),
                    from_address: String::new(),
                    from_name: None,
                    timeout_secs: DEFAULT_SMTP_TIMEOUT_SECS,
                    magic_link_enabled: runtime.email.magic_link_enabled,
                    otp_enabled: runtime.email.otp_enabled,
                    updated_at: None,
                }))
            }
        }
        EmailProviderKind::DevLog => Ok(Json(AdminEmailSmtpConfigResponse {
            source: "dev_log".to_owned(),
            enabled: true,
            host: String::new(),
            port: DEFAULT_SMTP_PORT,
            username: None,
            has_password: false,
            tls_mode: SmtpTlsMode::Starttls.as_str().to_owned(),
            from_address: String::new(),
            from_name: None,
            timeout_secs: DEFAULT_SMTP_TIMEOUT_SECS,
            magic_link_enabled: runtime.email.magic_link_enabled,
            otp_enabled: runtime.email.otp_enabled,
            updated_at: None,
        })),
        EmailProviderKind::None => Ok(Json(AdminEmailSmtpConfigResponse {
            source: "none".to_owned(),
            enabled: false,
            host: String::new(),
            port: DEFAULT_SMTP_PORT,
            username: None,
            has_password: false,
            tls_mode: SmtpTlsMode::Starttls.as_str().to_owned(),
            from_address: String::new(),
            from_name: None,
            timeout_secs: DEFAULT_SMTP_TIMEOUT_SECS,
            magic_link_enabled: true,
            otp_enabled: true,
            updated_at: None,
        })),
    }
}

/// Creates or updates the database-backed SMTP configuration (encrypting any SMTP password
/// with the active KEK). Immediately takes precedence over env/YAML defaults without restart.
#[utoipa::path(
    put,
    path = "/api/v1/admin/email/smtp",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = UpsertAdminEmailSmtpRequest,
    responses(
        (status = 200, description = "SMTP configuration saved", body = AdminEmailSmtpConfigResponse),
        (status = 400, description = "Invalid SMTP settings", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn upsert_admin_email_smtp(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<UpsertAdminEmailSmtpRequest>, JsonRejection>,
) -> Result<Json<AdminEmailSmtpConfigResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let host = req.host.trim();
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ApiProblem::bad_request(
            "invalid_smtp_host",
            "host must be a valid non-empty hostname without whitespace",
        ));
    }
    let runtime = state.runtime_config.load();
    validate_outbound_host(host, runtime.outbound.allow_private_ips)
        .map_err(|err| ApiProblem::bad_request("invalid_smtp_host", err.to_string()))?;
    if req.port == 0 {
        return Err(ApiProblem::bad_request(
            "invalid_smtp_port",
            "port must be between 1 and 65535",
        ));
    }
    let tls_mode =
        SmtpTlsMode::from_str(&req.tls_mode).map_err(|err| ApiProblem::from_core_error(&err))?;
    let from_address = normalize_and_validate_email(&req.from_address)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let from_name = req
        .from_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 128 || s.chars().any(char::is_control) {
                Err(ApiProblem::bad_request(
                    "invalid_from_name",
                    "from_name must be <= 128 printable characters",
                ))
            } else {
                Ok(s.to_owned())
            }
        })
        .transpose()?;
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 256 || s.chars().any(char::is_control) {
                Err(ApiProblem::bad_request(
                    "invalid_smtp_username",
                    "username must be <= 256 printable characters",
                ))
            } else {
                Ok(s.to_owned())
            }
        })
        .transpose()?;
    let timeout_secs = req.timeout_secs.unwrap_or(DEFAULT_SMTP_TIMEOUT_SECS);
    if timeout_secs == 0 || timeout_secs > 120 {
        return Err(ApiProblem::bad_request(
            "invalid_smtp_timeout",
            "timeout_secs must be between 1 and 120",
        ));
    }

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let existing = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (kek_version, password_encrypted) = if req.clear_password {
        (None, None)
    } else if let Some(raw_pass) = req.password.as_deref().filter(|s| !s.is_empty()) {
        if raw_pass.len() > 1024 || raw_pass.chars().any(char::is_control) {
            let _ = tx.rollback().await;
            return Err(ApiProblem::bad_request(
                "invalid_smtp_password",
                "password must be <= 1024 printable characters",
            ));
        }
        let (kv, ct) = state
            .key_manager
            .cipher()
            .encrypt(raw_pass.as_bytes())
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        (Some(kv), Some(ct))
    } else if let Some(prev) = existing {
        (prev.kek_version, prev.password_encrypted)
    } else {
        (None, None)
    };

    let candidate = StoredEmailSmtpConfig {
        enabled: req.enabled,
        host: host.to_owned(),
        port: req.port,
        username,
        kek_version,
        password_encrypted,
        tls_mode,
        from_address,
        from_name,
        timeout_secs,
        magic_link_enabled: req.magic_link_enabled.unwrap_or(true),
        otp_enabled: req.otp_enabled.unwrap_or(true),
        updated_at: now,
    };

    // Validate that `SmtpEmailSender` constructs cleanly before persisting.
    if candidate.enabled {
        let _ = build_sender_from_db_config(&state, &candidate)?;
    }

    let saved = tx
        .upsert_email_smtp_config(&candidate)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.email_smtp.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "enabled": saved.enabled,
            "host": saved.host,
            "port": saved.port,
            "tls_mode": saved.tls_mode.as_str(),
            "magic_link_enabled": saved.magic_link_enabled,
            "otp_enabled": saved.otp_enabled,
            "has_password": saved.password_encrypted.is_some(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(db_config_to_response(&saved)))
}

/// Removes the database-backed SMTP override so idwick falls back to env/YAML defaults.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/email/smtp",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Database SMTP override deleted", body = DeleteAdminEmailSmtpResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_admin_email_smtp(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
) -> Result<Json<DeleteAdminEmailSmtpResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deleted = tx
        .delete_email_smtp_config()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if deleted {
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(admin.user.id),
            event_type: "admin.email_smtp.deleted".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({ "fallback": "env_or_yaml" }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteAdminEmailSmtpResponse { deleted }))
}

/// Sends a test email using the currently active email configuration to verify SMTP connectivity.
#[utoipa::path(
    post,
    path = "/api/v1/admin/email/smtp/test",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = TestAdminEmailSmtpRequest,
    responses(
        (status = 200, description = "Test email delivered", body = TestAdminEmailSmtpResponse),
        (status = 400, description = "Invalid recipient or email not configured", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn test_admin_email_smtp(
    State(state): State<AppState>,
    _admin: AdminSession,
    headers: HeaderMap,
    payload: Result<Json<TestAdminEmailSmtpRequest>, JsonRejection>,
) -> Result<Json<TestAdminEmailSmtpResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let to =
        normalize_and_validate_email(&req.to).map_err(|err| ApiProblem::from_core_error(&err))?;

    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.verification_enabled {
        return Err(ApiProblem::bad_request(
            "email_disabled",
            "email delivery is currently disabled; enable SMTP first",
        ));
    }

    let runtime = state.runtime_config.load();

    // Enforce outbound SSRF policy against the active SMTP host (including DNS resolution)
    // before opening an outbound SMTP connection.
    let active_smtp_target: Option<(String, u16)> = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let db_cfg = tx
            .get_email_smtp_config()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if let Some(cfg) = db_cfg {
            cfg.enabled.then_some((cfg.host, cfg.port))
        } else if runtime.email.provider == EmailProviderKind::Smtp {
            runtime
                .email
                .smtp_summary
                .as_ref()
                .map(|s| (s.host.clone(), s.port))
        } else {
            None
        }
    };
    if let Some((ref smtp_host, smtp_port)) = active_smtp_target {
        resolve_and_validate_outbound_host(
            smtp_host,
            smtp_port,
            runtime.outbound.allow_private_ips,
        )
        .await
        .map_err(|err| ApiProblem::bad_request("invalid_smtp_host", err.to_string()))?;
    }

    let locale = EmailLocale::from_hint(req.locale.as_deref());
    let rendered = render_smtp_test(locale, &runtime.branding.name);

    effective
        .sender
        .send(EmailMessage {
            to: to.clone(),
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(TestAdminEmailSmtpResponse { sent: true, to }))
}
