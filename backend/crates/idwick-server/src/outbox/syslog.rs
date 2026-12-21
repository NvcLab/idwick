//! RFC 5424 Syslog formatter and async UDP / TCP / TLS transport for optional `audit_logs` export.

use std::sync::Arc;
use std::time::Duration;

use idwick_core::CoreError;
use idwick_core::domain::AuditLogEntry;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use crate::config::{AuditExportSyslogConfig, SyslogTransport};
use crate::outbox::ssrf::is_blocked_ip;

/// Sanitizes an RFC 5424 header token (printable ASCII without whitespace, max `max_len`).
fn sanitize_token(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        cleaned
    }
}

/// Formats an `AuditLogEntry` as a compliant RFC 5424 Syslog message:
/// `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - JSON_PAYLOAD`
#[must_use]
pub fn format_rfc5424_syslog(entry: &AuditLogEntry, cfg: &AuditExportSyslogConfig) -> String {
    let facility = cfg.facility.min(23);
    let severity = cfg.severity.min(7);
    let pri = u16::from(facility) * 8 + u16::from(severity);

    let timestamp = entry
        .created_at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "-".to_owned());
    let hostname = cfg
        .hostname
        .as_deref()
        .map(|h| sanitize_token(h, 255))
        .unwrap_or_else(|| "-".to_owned());
    let app_name = sanitize_token(&cfg.app_name, 48);
    let procid = std::process::id().to_string();
    let msgid = sanitize_token(&entry.event_type, 32);

    let msg = serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_owned());
    format!("<{pri}>1 {timestamp} {hostname} {app_name} {procid} {msgid} - {msg}")
}

/// Sends a formatted RFC 5424 Syslog message over UDP, TCP (RFC 6587 octet-counting), or TLS.
pub async fn send_rfc5424_syslog(
    message: &str,
    cfg: &AuditExportSyslogConfig,
    allow_private_ips: bool,
    timeout: Duration,
) -> Result<(), CoreError> {
    let host = cfg.host.trim();
    if host.is_empty() {
        return Err(CoreError::InvalidInput(
            "audit_export.syslog.host must be configured".into(),
        ));
    }

    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, cfg.port))
        .await
        .map_err(|err| CoreError::Internal(format!("syslog DNS lookup failed: {err}")))?
        .collect();

    let Some(target_addr) = addrs.first().copied() else {
        return Err(CoreError::Internal(
            "syslog host resolved to zero addresses".into(),
        ));
    };

    if !allow_private_ips && addrs.iter().any(|a| is_blocked_ip(a.ip())) {
        return Err(CoreError::InvalidInput(
            "syslog host resolved to a blocked private/loopback/link-local IP (set outbound.allow_private_ips=true to allow)".into(),
        ));
    }

    match cfg.transport {
        SyslogTransport::Udp => {
            let bind_addr = if target_addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr)
                .await
                .map_err(|err| CoreError::Internal(format!("syslog UDP bind failed: {err}")))?;
            tokio::time::timeout(timeout, socket.send_to(message.as_bytes(), target_addr))
                .await
                .map_err(|_| CoreError::Internal("syslog UDP send timed out".into()))?
                .map_err(|err| CoreError::Internal(format!("syslog UDP send failed: {err}")))?;
            Ok(())
        }
        SyslogTransport::Tcp => {
            // RFC 6587 octet-counting framing: `<length> <message>`
            let framed = format!("{} {message}", message.len());
            let mut stream = tokio::time::timeout(timeout, TcpStream::connect(target_addr))
                .await
                .map_err(|_| CoreError::Internal("syslog TCP connect timed out".into()))?
                .map_err(|err| CoreError::Internal(format!("syslog TCP connect failed: {err}")))?;
            tokio::time::timeout(timeout, stream.write_all(framed.as_bytes()))
                .await
                .map_err(|_| CoreError::Internal("syslog TCP write timed out".into()))?
                .map_err(|err| CoreError::Internal(format!("syslog TCP write failed: {err}")))?;
            let _ = stream.shutdown().await;
            Ok(())
        }
        SyslogTransport::Tls => {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                CoreError::Internal(format!("failed to initialize syslog TLS config: {err}"))
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));

            let server_name_raw = cfg
                .tls_server_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(host);
            let server_name = ServerName::try_from(server_name_raw.to_owned())
                .map_err(|_| CoreError::InvalidInput("invalid syslog TLS server name".into()))?;

            let tcp = tokio::time::timeout(timeout, TcpStream::connect(target_addr))
                .await
                .map_err(|_| CoreError::Internal("syslog TLS TCP connect timed out".into()))?
                .map_err(|err| {
                    CoreError::Internal(format!("syslog TLS TCP connect failed: {err}"))
                })?;

            let mut tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| CoreError::Internal("syslog TLS handshake timed out".into()))?
                .map_err(|err| {
                    CoreError::Internal(format!("syslog TLS handshake failed: {err}"))
                })?;

            let framed = format!("{} {message}", message.len());
            tokio::time::timeout(timeout, tls_stream.write_all(framed.as_bytes()))
                .await
                .map_err(|_| CoreError::Internal("syslog TLS write timed out".into()))?
                .map_err(|err| CoreError::Internal(format!("syslog TLS write failed: {err}")))?;
            let _ = tls_stream.shutdown().await;
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use idwick_core::ids::AuditLogId;
    use serde_json::json;
    use time::OffsetDateTime;

    use super::*;

    #[test]
    fn formats_rfc5424_syslog_message() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let entry = AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: None,
            event_type: "session.revoked".to_owned(),
            ip_address: Some("198.51.100.1".to_owned()),
            user_agent: None,
            metadata: json!({"ok": true}),
            created_at: now,
        };
        let cfg = AuditExportSyslogConfig {
            hostname: Some("auth.example.com".to_owned()),
            app_name: "idwick".to_owned(),
            facility: 10,
            severity: 6,
            ..Default::default()
        };
        let formatted = format_rfc5424_syslog(&entry, &cfg);
        assert!(formatted.starts_with("<86>1 2023-11-14T22:13:20Z auth.example.com idwick "));
        assert!(formatted.contains(" session.revoked - {"));
    }
}
