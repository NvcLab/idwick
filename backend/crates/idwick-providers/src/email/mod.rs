//! Pluggable transactional email senders (SMTP via `lettre`, dev-mode logger, in-memory test
//! double, no-op) and localized EN/RU email templates.

#[cfg(feature = "email-smtp")]
pub mod smtp;
pub mod templates;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::ports::{EmailMessage, EmailSender};

#[cfg(feature = "email-smtp")]
pub use smtp::{SmtpEmailConfig, SmtpEmailSender};
pub use templates::{
    EmailLocale, RenderedEmail, render_account_deletion_scheduled, render_email_otp,
    render_email_verification, render_magic_link, render_mfa_email_otp, render_new_login_alert,
    render_password_recovery, render_password_reset, render_registration_invite, render_smtp_test,
};

/// No-op `EmailSender` used when `email.provider` is `none`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEmailSender;

#[async_trait]
impl EmailSender for NoopEmailSender {
    async fn send(&self, _message: EmailMessage) -> Result<(), CoreError> {
        Err(CoreError::InvalidInput(
            "email delivery is not configured".into(),
        ))
    }
}

/// Development-only `EmailSender` that prints rendered emails (including Magic Links and OTPs)
/// to stderr so local developers can test flows without an external SMTP relay.
///
/// Must ONLY be constructed when `idwick serve --dev` is active.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevLogEmailSender;

#[async_trait]
impl EmailSender for DevLogEmailSender {
    async fn send(&self, message: EmailMessage) -> Result<(), CoreError> {
        eprintln!(
            "\n================ [DEV EMAIL] ================\nTo: {}\nSubject: {}\n\n{}\n=============================================\n",
            message.to, message.subject, message.text_body
        );
        Ok(())
    }
}

/// Deterministic in-memory `EmailSender` for automated tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryEmailSender {
    sent: Arc<Mutex<Vec<EmailMessage>>>,
}

impl MemoryEmailSender {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn sent_messages(&self) -> Vec<EmailMessage> {
        match self.sent.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    #[must_use]
    pub fn last_message(&self) -> Option<EmailMessage> {
        match self.sent.lock() {
            Ok(guard) => guard.last().cloned(),
            Err(poisoned) => poisoned.into_inner().last().cloned(),
        }
    }

    pub fn clear(&self) {
        match self.sent.lock() {
            Ok(mut guard) => guard.clear(),
            Err(mut poisoned) => poisoned.get_mut().clear(),
        }
    }
}

#[async_trait]
impl EmailSender for MemoryEmailSender {
    async fn send(&self, message: EmailMessage) -> Result<(), CoreError> {
        match self.sent.lock() {
            Ok(mut guard) => guard.push(message),
            Err(mut poisoned) => poisoned.get_mut().push(message),
        }
        Ok(())
    }
}
