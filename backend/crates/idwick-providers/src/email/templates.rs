//! HTML and plain-text transactional email templates (EN/RU).
//!
//! No external images, fonts, stylesheets, or tracking pixels. All dynamic inputs are
//! HTML-escaped before interpolation.

/// Supported email template locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EmailLocale {
    #[default]
    En,
    Ru,
}

impl EmailLocale {
    /// Resolves a locale hint (e.g. `"ru"`, `"ru-RU"`, `"en-US"`) to a supported template locale.
    #[must_use]
    pub fn from_hint(raw: Option<&str>) -> Self {
        let Some(value) = raw else {
            return Self::En;
        };
        let lower = value.trim().to_ascii_lowercase();
        if lower == "ru" || lower.starts_with("ru-") || lower.starts_with("ru_") {
            Self::Ru
        } else {
            Self::En
        }
    }

    /// Returns the canonical lowercase ISO 639-1 tag for this locale.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }
}

/// Rendered subject, plain-text body, and HTML body ready for `EmailMessage`.
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
}

impl std::fmt::Debug for RenderedEmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedEmail")
            .field("subject", &self.subject)
            .field("text_body", &"[REDACTED]")
            .field("html_body", &"[REDACTED]")
            .finish()
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn wrap_html(brand: &str, heading: &str, body_html: &str, footer: &str) -> String {
    let brand_esc = escape_html(brand);
    let heading_esc = escape_html(heading);
    let footer_esc = escape_html(footer);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px;background-color:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;line-height:1.5;">
  <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:32px;">
    <div style="font-size:14px;font-weight:600;color:#475569;margin-bottom:16px;">{brand_esc}</div>
    <h1 style="font-size:20px;font-weight:600;margin:0 0 12px 0;color:#0f172a;">{heading_esc}</h1>
    {body_html}
    <hr style="border:none;border-top:1px solid #e2e8f0;margin:24px 0 16px 0;">
    <p style="font-size:12px;color:#64748b;margin:0;">{footer_esc}</p>
  </div>
</body>
</html>"#
    )
}

/// Renders a Magic Link sign-in email.
#[must_use]
pub fn render_magic_link(
    locale: EmailLocale,
    brand: &str,
    action_url: &str,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    let url_esc = escape_html(action_url);
    match locale {
        EmailLocale::En => {
            let subject = format!("Sign in to {brand}");
            let text_body = format!(
                "Sign in to {brand}\n\nOpen the link below to sign in:\n{action_url}\n\nThis single-use link expires in {ttl_mins} minutes.\nIf you did not request this email, you can safely ignore it."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Click the button below to sign in to your account. This single-use link expires in <strong>{ttl_mins} minutes</strong>.</p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Sign in</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Or copy this URL: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Sign in with Magic Link",
                &body_html,
                "If you did not request this sign-in link, you can safely ignore this email.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Вход в {brand}");
            let text_body = format!(
                "Вход в {brand}\n\nПерейдите по ссылке ниже для входа:\n{action_url}\n\nОдноразовая ссылка действительна {ttl_mins} мин.\nЕсли вы не запрашивали вход, просто проигнорируйте это письмо."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Нажмите кнопку ниже, чтобы войти в аккаунт. Одноразовая ссылка действительна <strong>{ttl_mins} мин.</strong></p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Войти</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Или скопируйте ссылку: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Вход по одноразовой ссылке",
                &body_html,
                "Если вы не запрашивали вход, просто проигнорируйте это письмо.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders a 6-digit Email OTP sign-in email.
#[must_use]
pub fn render_email_otp(
    locale: EmailLocale,
    brand: &str,
    code: &str,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    let code_esc = escape_html(code);
    match locale {
        EmailLocale::En => {
            let subject = format!("Your {brand} sign-in code");
            let text_body = format!(
                "Your {brand} sign-in code is: {code}\n\nThis code expires in {ttl_mins} minutes. Do not share it with anyone.\nIf you did not request this code, you can safely ignore this email."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Use the one-time code below to sign in. It expires in <strong>{ttl_mins} minutes</strong>.</p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:14px 20px;text-align:center;color:#0f172a;margin:0 0 16px 0;">{code_esc}</div>"#
            );
            let html_body = wrap_html(
                brand,
                "Your sign-in code",
                &body_html,
                "Do not share this code. If you did not request it, you can safely ignore this email.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Код входа в {brand}");
            let text_body = format!(
                "Ваш код для входа в {brand}: {code}\n\nКод действителен {ttl_mins} мин. Никому не сообщайте его.\nЕсли вы не запрашивали код, просто проигнорируйте это письмо."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Используйте одноразовый код ниже для входа. Код действителен <strong>{ttl_mins} мин.</strong></p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:14px 20px;text-align:center;color:#0f172a;margin:0 0 16px 0;">{code_esc}</div>"#
            );
            let html_body = wrap_html(
                brand,
                "Одноразовый код входа",
                &body_html,
                "Никому не передавайте этот код. Если вы его не запрашивали, просто проигнорируйте письмо.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders an email address verification email.
#[must_use]
pub fn render_email_verification(
    locale: EmailLocale,
    brand: &str,
    action_url: &str,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    let url_esc = escape_html(action_url);
    match locale {
        EmailLocale::En => {
            let subject = format!("Verify your email for {brand}");
            let text_body = format!(
                "Verify your email address for {brand}\n\nOpen the link below to confirm your email:\n{action_url}\n\nThis link expires in {ttl_mins} minutes.\nIf you did not request this, you can safely ignore this email."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Confirm your email address by clicking the button below. This link expires in <strong>{ttl_mins} minutes</strong>.</p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Verify email</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Or copy this URL: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Verify your email address",
                &body_html,
                "If you did not request email verification, you can safely ignore this message.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Подтверждение email в {brand}");
            let text_body = format!(
                "Подтвердите ваш адрес электронной почты в {brand}\n\nПерейдите по ссылке ниже:\n{action_url}\n\nСсылка действительна {ttl_mins} мин.\nЕсли вы не запрашивали подтверждение, просто проигнорируйте это письмо."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Нажмите кнопку ниже, чтобы подтвердить адрес электронной почты. Ссылка действительна <strong>{ttl_mins} мин.</strong></p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Подтвердить email</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Или скопируйте ссылку: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Подтверждение адреса электронной почты",
                &body_html,
                "Если вы не запрашивали подтверждение, просто проигнорируйте это письмо.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders a password reset email (ready for password credential flows).
#[must_use]
pub fn render_password_reset(
    locale: EmailLocale,
    brand: &str,
    action_url: &str,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    let url_esc = escape_html(action_url);
    match locale {
        EmailLocale::En => {
            let subject = format!("Reset your {brand} password");
            let text_body = format!(
                "Reset your {brand} password\n\nOpen the link below to set a new password:\n{action_url}\n\nThis single-use link expires in {ttl_mins} minutes.\nIf you did not request a password reset, you can safely ignore this email."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Click the button below to reset your password. This single-use link expires in <strong>{ttl_mins} minutes</strong>.</p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Reset password</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Or copy this URL: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Reset your password",
                &body_html,
                "If you did not request a password reset, you can safely ignore this email.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Сброс пароля в {brand}");
            let text_body = format!(
                "Сброс пароля в {brand}\n\nПерейдите по ссылке ниже, чтобы задать новый пароль:\n{action_url}\n\nОдноразовая ссылка действительна {ttl_mins} мин.\nЕсли вы не запрашивали сброс пароля, просто проигнорируйте это письмо."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Нажмите кнопку ниже, чтобы задать новый пароль. Одноразовая ссылка действительна <strong>{ttl_mins} мин.</strong></p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Сбросить пароль</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Или скопируйте ссылку: {url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Сброс пароля",
                &body_html,
                "Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders an account recovery email containing a password reset link and/or a quick single-use Magic Link.
#[must_use]
pub fn render_password_recovery(
    locale: EmailLocale,
    brand: &str,
    reset_url: Option<&str>,
    magic_link_url: Option<&str>,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    match (reset_url, magic_link_url) {
        (Some(r_url), Some(m_url)) => {
            let r_esc = escape_html(r_url);
            let m_esc = escape_html(m_url);
            match locale {
                EmailLocale::En => {
                    let subject = format!("Sign in or reset your {brand} password");
                    let text_body = format!(
                        "Account recovery for {brand}\n\nQuick single-use sign-in link:\n{m_url}\n\nOr reset your password:\n{r_url}\n\nBoth single-use links expire in {ttl_mins} minutes.\nIf you did not request this email, you can safely ignore it."
                    );
                    let body_html = format!(
                        r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Choose how you want to regain access to your account. Both single-use links expire in <strong>{ttl_mins} minutes</strong>.</p>
    <p style="margin:0 0 12px 0;"><a href="{m_esc}" style="display:inline-block;background:#f9631b;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Sign in directly (Magic Link)</a></p>
    <p style="margin:0 0 20px 0;"><a href="{r_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Reset password</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0 0 8px 0;">Quick sign-in URL: {m_esc}</p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Reset password URL: {r_esc}</p>"#
                    );
                    let html_body = wrap_html(
                        brand,
                        "Account recovery",
                        &body_html,
                        "If you did not request account recovery, you can safely ignore this email.",
                    );
                    RenderedEmail {
                        subject,
                        text_body,
                        html_body,
                    }
                }
                EmailLocale::Ru => {
                    let subject = format!("Вход или сброс пароля в {brand}");
                    let text_body = format!(
                        "Восстановление доступа к {brand}\n\nБыстрый вход по одноразовой ссылке:\n{m_url}\n\nИли сбросьте пароль:\n{r_url}\n\nОбе одноразовые ссылки действительны {ttl_mins} мин.\nЕсли вы не запрашивали восстановление, просто проигнорируйте это письмо."
                    );
                    let body_html = format!(
                        r#"<p style="font-size:14px;color:#334155;margin:0 0 20px 0;">Выберите способ восстановления доступа. Обе одноразовые ссылки действительны <strong>{ttl_mins} мин.</strong></p>
    <p style="margin:0 0 12px 0;"><a href="{m_esc}" style="display:inline-block;background:#f9631b;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Войти сразу (быстрая ссылка)</a></p>
    <p style="margin:0 0 20px 0;"><a href="{r_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:8px;font-size:14px;font-weight:600;">Сбросить пароль</a></p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0 0 8px 0;">Ссылка для быстрого входа: {m_esc}</p>
    <p style="font-size:12px;color:#64748b;word-break:break-all;margin:0;">Ссылка для сброса пароля: {r_esc}</p>"#
                    );
                    let html_body = wrap_html(
                        brand,
                        "Восстановление доступа",
                        &body_html,
                        "Если вы не запрашивали восстановление доступа, просто проигнорируйте это письмо.",
                    );
                    RenderedEmail {
                        subject,
                        text_body,
                        html_body,
                    }
                }
            }
        }
        (Some(r_url), None) => render_password_reset(locale, brand, r_url, ttl_mins),
        (None, Some(m_url)) => render_magic_link(locale, brand, m_url, ttl_mins),
        (None, None) => render_password_reset(locale, brand, "", ttl_mins),
    }
}

/// Renders a 6-digit 2FA (Multi-Factor Authentication) verification code email.
#[must_use]
pub fn render_mfa_email_otp(
    locale: EmailLocale,
    brand: &str,
    code: &str,
    ttl_mins: u64,
) -> RenderedEmail {
    let ttl_mins = ttl_mins.max(1);
    let code_esc = escape_html(code);
    match locale {
        EmailLocale::En => {
            let subject = format!("Your {brand} 2FA verification code");
            let text_body = format!(
                "Your {brand} two-factor verification code is: {code}\n\nThis code expires in {ttl_mins} minutes. Do not share it with anyone.\nIf you did not try to sign in, change your password immediately."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Enter the 6-digit verification code below to complete your two-factor sign-in. It expires in <strong>{ttl_mins} minutes</strong>.</p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:14px 20px;text-align:center;color:#0f172a;margin:0 0 16px 0;">{code_esc}</div>"#
            );
            let html_body = wrap_html(
                brand,
                "Two-factor verification code",
                &body_html,
                "Never share this code. If you did not try to sign in, secure your account immediately.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Код подтверждения 2FA в {brand}");
            let text_body = format!(
                "Ваш код двухфакторной аутентификации в {brand}: {code}\n\nКод действителен {ttl_mins} мин. Никому не сообщайте его.\nЕсли вы не пытались войти, немедленно смените пароль."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Введите 6-значный код ниже для завершения двухфакторного входа. Код действителен <strong>{ttl_mins} мин.</strong></p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:14px 20px;text-align:center;color:#0f172a;margin:0 0 16px 0;">{code_esc}</div>"#
            );
            let html_body = wrap_html(
                brand,
                "Код двухфакторной аутентификации",
                &body_html,
                "Никому не сообщайте этот код. Если вы не пытались войти, немедленно защитите аккаунт.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders a localized registration invite email containing both a one-click signup URL and
/// the copyable invite code.
#[must_use]
pub fn render_registration_invite(
    locale: EmailLocale,
    brand: &str,
    invite_code: &str,
    invite_url: &str,
    expires_at_display: Option<&str>,
) -> RenderedEmail {
    let url_esc = escape_html(invite_url);
    let code_esc = escape_html(invite_code);
    match locale {
        EmailLocale::En => {
            let subject = format!("You're invited to join {brand}");
            let expiry_text = expires_at_display
                .map(|ts| format!("\nThis invitation expires on {ts} UTC."))
                .unwrap_or_default();
            let expiry_html = expires_at_display
                .map(|ts| {
                    format!(
                        r#"<p style="font-size:13px;color:#475569;margin:0 0 16px 0;">This invitation expires on <strong>{} UTC</strong>.</p>"#,
                        escape_html(ts)
                    )
                })
                .unwrap_or_default();
            let text_body = format!(
                "You have been invited to create an account on {brand}.\n\nAccept your invitation:\n{invite_url}\n\nOr enter this invite code manually:\n{invite_code}{expiry_text}\n\nIf you weren't expecting this invitation, you can safely ignore this email."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">You have been invited to create an account on <strong>{}</strong>.</p>
    {expiry_html}
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">Accept Invitation</a></p>
    <p style="font-size:13px;color:#475569;margin:0 0 8px 0;">Or enter this invite code manually:</p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:15px;font-weight:600;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;text-align:center;color:#0f172a;margin:0 0 16px 0;word-break:break-all;">{code_esc}</div>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">If the button doesn't work, paste this link into your browser:<br>{url_esc}</p>"#,
                escape_html(brand)
            );
            let html_body = wrap_html(
                brand,
                "You're invited",
                &body_html,
                "If you were not expecting this invitation, you can safely ignore this message.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Приглашение в {brand}");
            let expiry_text = expires_at_display
                .map(|ts| format!("\nПриглашение действует до {ts} UTC."))
                .unwrap_or_default();
            let expiry_html = expires_at_display
                .map(|ts| {
                    format!(
                        r#"<p style="font-size:13px;color:#475569;margin:0 0 16px 0;">Приглашение действует до <strong>{} UTC</strong>.</p>"#,
                        escape_html(ts)
                    )
                })
                .unwrap_or_default();
            let text_body = format!(
                "Вас пригласили создать аккаунт в {brand}.\n\nПерейдите по ссылке для регистрации:\n{invite_url}\n\nИли введите код приглашения вручную:\n{invite_code}{expiry_text}\n\nЕсли вы не ожидали это приглашение, просто проигнорируйте письмо."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Вас пригласили создать аккаунт в <strong>{}</strong>.</p>
    {expiry_html}
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">Принять приглашение</a></p>
    <p style="font-size:13px;color:#475569;margin:0 0 8px 0;">Или введите код приглашения вручную:</p>
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:15px;font-weight:600;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;text-align:center;color:#0f172a;margin:0 0 16px 0;word-break:break-all;">{code_esc}</div>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">Если кнопка не работает, откройте ссылку в браузере:<br>{url_esc}</p>"#,
                escape_html(brand)
            );
            let html_body = wrap_html(
                brand,
                "Приглашение на регистрацию",
                &body_html,
                "Если вы не ожидали это приглашение, просто проигнорируйте письмо.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders a localized new-device / new-IP login security alert email with a prefetch-safe
/// one-click session revoke link.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn render_new_login_alert(
    locale: EmailLocale,
    brand: &str,
    device_summary: &str,
    ip_address: &str,
    location: Option<&str>,
    occurred_at_display: &str,
    sign_in_method: &str,
    revoke_url: &str,
) -> RenderedEmail {
    let url_esc = escape_html(revoke_url);
    let device_esc = escape_html(device_summary);
    let ip_esc = escape_html(ip_address);
    let time_esc = escape_html(occurred_at_display);
    let method_esc = escape_html(sign_in_method);
    let clean_location = location.map(str::trim).filter(|s| !s.is_empty());

    match locale {
        EmailLocale::En => {
            let subject = format!("New sign-in to your {brand} account");
            let location_text = clean_location
                .map(|loc| format!("\nLocation: {loc}"))
                .unwrap_or_default();
            let location_html = clean_location
                .map(|loc| {
                    let loc_esc = escape_html(loc);
                    format!(
                        "\n      <tr><td style=\"padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;\"><strong>Location:</strong> {loc_esc}</td></tr>"
                    )
                })
                .unwrap_or_default();
            let text_body = format!(
                "We noticed a new sign-in to your {brand} account from an unrecognized device or location.\n\nDevice: {device_summary}\nIP address: {ip_address}{location_text}\nTime (UTC): {occurred_at_display}\nSign-in method: {sign_in_method}\n\nIf this was you, you can safely ignore this email.\n\nIf this wasn't you, revoke this session immediately:\n{revoke_url}"
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">We noticed a new sign-in to your <strong>{}</strong> account from an unrecognized device or network.</p>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;margin:0 0 20px 0;">
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>Device:</strong> {device_esc}</td></tr>
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>IP address:</strong> <span style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">{ip_esc}</span></td></tr>{location_html}
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>Time (UTC):</strong> {time_esc}</td></tr>
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;"><strong>Sign-in method:</strong> {method_esc}</td></tr>
    </table>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#dc2626;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">This wasn't me — revoke session</a></p>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">If the button doesn't work, open this link in your browser:<br>{url_esc}</p>"#,
                escape_html(brand)
            );
            let html_body = wrap_html(
                brand,
                "New sign-in detected",
                &body_html,
                "If this was you, you can safely ignore this security alert.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Новый вход в ваш аккаунт {brand}");
            let location_text = clean_location
                .map(|loc| format!("\nМестоположение: {loc}"))
                .unwrap_or_default();
            let location_html = clean_location
                .map(|loc| {
                    let loc_esc = escape_html(loc);
                    format!(
                        "\n      <tr><td style=\"padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;\"><strong>Местоположение:</strong> {loc_esc}</td></tr>"
                    )
                })
                .unwrap_or_default();
            let text_body = format!(
                "Зафиксирован новый вход в ваш аккаунт {brand} с нового устройства или из новой сети.\n\nУстройство: {device_summary}\nIP-адрес: {ip_address}{location_text}\nВремя (UTC): {occurred_at_display}\nСпособ входа: {sign_in_method}\n\nЕсли это были вы, просто проигнорируйте это письмо.\n\nЕсли это были не вы, немедленно отзовите эту сессию:\n{revoke_url}"
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Зафиксирован новый вход в ваш аккаунт <strong>{}</strong> с нового устройства или из новой сети.</p>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;margin:0 0 20px 0;">
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>Устройство:</strong> {device_esc}</td></tr>
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>IP-адрес:</strong> <span style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">{ip_esc}</span></td></tr>{location_html}
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;border-bottom:1px solid #e2e8f0;"><strong>Время (UTC):</strong> {time_esc}</td></tr>
      <tr><td style="padding:12px 16px;font-size:13px;color:#475569;"><strong>Способ входа:</strong> {method_esc}</td></tr>
    </table>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#dc2626;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">Это был не я — отозвать сессию</a></p>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">Если кнопка не работает, откройте эту ссылку в браузере:<br>{url_esc}</p>"#,
                escape_html(brand)
            );
            let html_body = wrap_html(
                brand,
                "Обнаружен новый вход",
                &body_html,
                "Если это были вы, просто проигнорируйте это уведомление безопасности.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders an account-deletion-scheduled confirmation email (grace period mode).
#[must_use]
pub fn render_account_deletion_scheduled(
    locale: EmailLocale,
    brand: &str,
    scheduled_at_display: &str,
    cancel_url: &str,
) -> RenderedEmail {
    let brand_esc = escape_html(brand);
    let scheduled_esc = escape_html(scheduled_at_display);
    let url_esc = escape_html(cancel_url);

    match locale {
        EmailLocale::En => {
            let subject = format!("Account deletion scheduled for your {brand} account");
            let text_body = format!(
                "Your {brand} account has been scheduled for permanent deletion.\n\nScheduled deletion time (UTC): {scheduled_at_display}\n\nAll other active sessions and connected app authorizations have been signed out. You can still sign in to your profile before the scheduled time to cancel deletion or download a copy of your personal data:\n{cancel_url}\n\nIf you did not request this, sign in immediately and cancel the deletion."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Your <strong>{brand_esc}</strong> account has been scheduled for permanent deletion.</p>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;margin:0 0 20px 0;">
      <tr><td style="padding:12px 16px;font-size:13px;color:#991b1b;"><strong>Scheduled deletion (UTC):</strong> {scheduled_esc}</td></tr>
    </table>
    <p style="font-size:14px;color:#334155;margin:0 0 20px 0;">You can sign in to your profile before this time to cancel deletion or download a copy of your personal data.</p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">Manage deletion request</a></p>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">If the button does not work, open this link in your browser:<br>{url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Account deletion scheduled",
                &body_html,
                "If you did not request account deletion, sign in immediately to cancel it and secure your account.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Запланировано удаление вашего аккаунта {brand}");
            let text_body = format!(
                "Ваш аккаунт {brand} запланирован к безвозвратному удалению.\n\nЗапланированное время удаления (UTC): {scheduled_at_display}\n\nВсе остальные активные сессии и авторизации подключённых приложений были завершены. До наступления указанного времени вы можете войти в профиль, чтобы отменить удаление или скачать копию ваших данных:\n{cancel_url}\n\nЕсли вы не запрашивали удаление, немедленно войдите в профиль и отмените запрос."
            );
            let body_html = format!(
                r#"<p style="font-size:14px;color:#334155;margin:0 0 16px 0;">Ваш аккаунт <strong>{brand_esc}</strong> запланирован к безвозвратному удалению.</p>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;margin:0 0 20px 0;">
      <tr><td style="padding:12px 16px;font-size:13px;color:#991b1b;"><strong>Запланированное удаление (UTC):</strong> {scheduled_esc}</td></tr>
    </table>
    <p style="font-size:14px;color:#334155;margin:0 0 20px 0;">До этого момента вы можете войти в профиль, чтобы отменить удаление или скачать копию ваших персональных данных.</p>
    <p style="margin:0 0 20px 0;"><a href="{url_esc}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 22px;border-radius:8px;">Управлять запросом на удаление</a></p>
    <p style="font-size:12px;color:#64748b;margin:0;word-break:break-all;">Если кнопка не работает, откройте эту ссылку в браузере:<br>{url_esc}</p>"#
            );
            let html_body = wrap_html(
                brand,
                "Запланировано удаление аккаунта",
                &body_html,
                "Если вы не запрашивали удаление аккаунта, немедленно войдите и отмените запрос.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

/// Renders an Admin SMTP connectivity test email.
#[must_use]
pub fn render_smtp_test(locale: EmailLocale, brand: &str) -> RenderedEmail {
    match locale {
        EmailLocale::En => {
            let subject = format!("{brand} SMTP test email");
            let text_body = format!(
                "This is a test email from {brand}.\n\nYour SMTP configuration is working properly."
            );
            let body_html = r#"<p style="font-size:14px;color:#334155;margin:0;">Your SMTP configuration is working properly.</p>"#;
            let html_body = wrap_html(
                brand,
                "SMTP test successful",
                body_html,
                "Sent from the idwick Admin console.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
        EmailLocale::Ru => {
            let subject = format!("Тестовое письмо SMTP от {brand}");
            let text_body =
                format!("Это тестовое письмо от {brand}.\n\nНастройки SMTP работают корректно.");
            let body_html = r#"<p style="font-size:14px;color:#334155;margin:0;">Настройки SMTP работают корректно.</p>"#;
            let html_body = wrap_html(
                brand,
                "Проверка SMTP прошла успешно",
                body_html,
                "Отправлено из панели администратора idwick.",
            );
            RenderedEmail {
                subject,
                text_body,
                html_body,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_escape_html_and_have_zero_external_assets() {
        let rendered = render_magic_link(
            EmailLocale::En,
            "Acme <script>alert(1)</script>",
            "https://auth.example.com/login/magic-link?token=abc&x=1",
            10,
        );
        assert!(!rendered.html_body.contains("<script>"));
        assert!(rendered.html_body.contains("&lt;script&gt;"));
        assert!(!rendered.html_body.contains("<img"));
        assert!(!rendered.html_body.contains("@import"));
    }

    #[test]
    fn locale_resolves_ru_and_defaults_to_en() {
        assert_eq!(EmailLocale::from_hint(Some("ru-RU")), EmailLocale::Ru);
        assert_eq!(EmailLocale::from_hint(Some("RU")), EmailLocale::Ru);
        assert_eq!(EmailLocale::from_hint(Some("en-US")), EmailLocale::En);
        assert_eq!(EmailLocale::from_hint(None), EmailLocale::En);
    }

    #[test]
    fn rendered_email_debug_redacts_bodies() {
        let rendered = render_email_otp(EmailLocale::Ru, "idwick", "123456", 5);
        let dbg = format!("{rendered:?}");
        assert!(!dbg.contains("123456"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn registration_invite_template_escapes_and_localizes() {
        let en = render_registration_invite(
            EmailLocale::En,
            "Acme <Corp>",
            "inv_secret123",
            "https://auth.example.com/login?invite=inv_secret123",
            Some("2027-01-01 00:00"),
        );
        assert!(en.subject.contains("Acme <Corp>"));
        assert!(en.text_body.contains("inv_secret123"));
        assert!(en.html_body.contains("Acme &lt;Corp&gt;"));
        assert!(en.html_body.contains("2027-01-01 00:00 UTC"));
        assert!(!format!("{en:?}").contains("inv_secret123"));

        let ru = render_registration_invite(
            EmailLocale::Ru,
            "idwick",
            "inv_ru_999",
            "https://auth.example.com/login?invite=inv_ru_999",
            None,
        );
        assert!(ru.subject.contains("Приглашение"));
        assert!(ru.text_body.contains("inv_ru_999"));
    }
}
