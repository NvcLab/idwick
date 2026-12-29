use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{SmtpTlsMode, normalize_and_validate_email};
use idwick_core::ports::{EmailMessage, EmailSender};
use idwick_core::secrets::{ExposeSecret, SecretString};
use lettre::message::{Mailbox, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// Default SMTP network timeout in seconds.
pub const DEFAULT_SMTP_TIMEOUT_SECS: u64 = 10;
/// Default SMTP port for STARTTLS submission.
pub const DEFAULT_SMTP_PORT: u16 = 587;

/// Configuration for `SmtpEmailSender` (compatible with Mailpit, Resend SMTP, SES, Postmark,
/// and any standard RFC 5321/6409 SMTP relay).
#[derive(Clone)]
pub struct SmtpEmailConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub tls_mode: SmtpTlsMode,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: u64,
}

impl fmt::Debug for SmtpEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpEmailConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tls_mode", &self.tls_mode)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Async SMTP `EmailSender` backed by `lettre` + `rustls` (zero OpenSSL dependency).
#[derive(Clone)]
pub struct SmtpEmailSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl fmt::Debug for SmtpEmailSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpEmailSender")
            .field("from", &self.from.email.to_string())
            .finish()
    }
}

impl SmtpEmailSender {
    /// Builds and validates an `SmtpEmailSender` from `SmtpEmailConfig`.
    pub fn new(config: &SmtpEmailConfig) -> Result<Self, CoreError> {
        let host = config.host.trim();
        if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::InvalidInput(
                "SMTP host must be a non-empty hostname without whitespace".into(),
            ));
        }
        if config.port == 0 {
            return Err(CoreError::InvalidInput(
                "SMTP port must be between 1 and 65535".into(),
            ));
        }
        let timeout_secs = config.timeout_secs.clamp(1, 120);

        let normalized_from = normalize_and_validate_email(&config.from_address)?;
        let from_addr: lettre::Address = normalized_from
            .parse()
            .map_err(|_| CoreError::InvalidInput("invalid SMTP from_address".into()))?;
        let from_name = config
            .from_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.chars().any(char::is_control) {
                    Err(CoreError::InvalidInput(
                        "SMTP from_name must not contain control characters".into(),
                    ))
                } else {
                    Ok(s.to_owned())
                }
            })
            .transpose()?;
        let from = Mailbox::new(from_name, from_addr);

        let mut builder = match config.tls_mode {
            SmtpTlsMode::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                .map_err(|err| {
                    CoreError::InvalidInput(format!("invalid SMTP STARTTLS relay '{host}': {err}"))
                })?,
            SmtpTlsMode::Smtps => {
                AsyncSmtpTransport::<Tokio1Executor>::relay(host).map_err(|err| {
                    CoreError::InvalidInput(format!("invalid SMTPS relay '{host}': {err}"))
                })?
            }
            SmtpTlsMode::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        };

        builder = builder
            .port(config.port)
            .timeout(Some(Duration::from_secs(timeout_secs)));

        let username = config
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let password = config
            .password
            .as_ref()
            .map(|p| p.expose_secret())
            .filter(|s| !s.is_empty());

        let is_loopback_host = matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1" | "[::1]"
        );
        if matches!(config.tls_mode, SmtpTlsMode::None)
            && !is_loopback_host
            && (username.is_some() || password.is_some())
        {
            return Err(CoreError::InvalidInput(
                "plaintext SMTP authentication (tls_mode = none) is only permitted for loopback hosts"
                    .into(),
            ));
        }

        if let (Some(user), Some(pass)) = (username, password) {
            builder = builder.credentials(Credentials::new(user.to_owned(), pass.to_owned()));
        } else if let Some(user) = username {
            builder = builder.credentials(Credentials::new(user.to_owned(), String::new()));
        }

        Ok(Self {
            transport: builder.build(),
            from,
        })
    }
}

#[async_trait]
impl EmailSender for SmtpEmailSender {
    async fn send(&self, message: EmailMessage) -> Result<(), CoreError> {
        let normalized_to = normalize_and_validate_email(&message.to)?;
        let to_addr: lettre::Address = normalized_to
            .parse()
            .map_err(|_| CoreError::InvalidInput("invalid recipient email address".into()))?;
        if message.subject.chars().any(char::is_control) {
            return Err(CoreError::InvalidInput(
                "email subject must not contain control characters".into(),
            ));
        }

        let builder = Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, to_addr))
            .subject(message.subject);

        let email = match message.html_body {
            Some(html) => builder
                .multipart(
                    MultiPart::alternative()
                        .singlepart(
                            SinglePart::builder()
                                .header(ContentType::TEXT_PLAIN)
                                .body(message.text_body),
                        )
                        .singlepart(
                            SinglePart::builder()
                                .header(ContentType::TEXT_HTML)
                                .body(html),
                        ),
                )
                .map_err(|err| {
                    CoreError::Internal(format!("failed to build multipart email: {err}"))
                })?,
            None => builder
                .header(ContentType::TEXT_PLAIN)
                .body(message.text_body)
                .map_err(|err| {
                    CoreError::Internal(format!("failed to build plain-text email: {err}"))
                })?,
        };

        self.transport.send(email).await.map_err(|err| {
            tracing::warn!(error = %err, "SMTP email delivery failed");
            CoreError::Internal("failed to deliver email via SMTP".into())
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smtp_config_debug_redacts_password() {
        let cfg = SmtpEmailConfig {
            host: "smtp.example.com".into(),
            port: 587,
            username: Some("resend".into()),
            password: Some(SecretString::from("super-secret-smtp-password")),
            tls_mode: SmtpTlsMode::Starttls,
            from_address: "noreply@example.com".into(),
            from_name: Some("idwick".into()),
            timeout_secs: 10,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-smtp-password"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn smtp_sender_builds_for_all_tls_modes() {
        for tls_mode in [SmtpTlsMode::Starttls, SmtpTlsMode::Smtps, SmtpTlsMode::None] {
            let cfg = SmtpEmailConfig {
                host: "127.0.0.1".into(),
                port: 1025,
                username: None,
                password: None,
                tls_mode,
                from_address: "noreply@example.com".into(),
                from_name: Some("idwick".into()),
                timeout_secs: 5,
            };
            let sender = SmtpEmailSender::new(&cfg);
            assert!(sender.is_ok(), "failed to build for mode {tls_mode:?}");
        }
    }
}
