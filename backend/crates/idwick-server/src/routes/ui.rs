use std::path::{Component, Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::config::{AntiAbuseProviderKind, RuntimeConfig};
use crate::state::AppState;

const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");

/// Strict CSP without `unsafe-inline` scripts or `unsafe-eval`.
/// `style-src` allows `'unsafe-inline'` for Radix UI positioning & runtime primary accent CSS variables.
pub const UI_CSP_HEADER: &str = "default-src 'self'; \
    script-src 'self'; \
    style-src 'self' 'unsafe-inline'; \
    img-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self'; \
    frame-ancestors 'none'; \
    base-uri 'self'; \
    form-action 'self' https:; \
    object-src 'none'";

/// CSP used only when legacy Telegram Login Widget is enabled (`telegram.enabled && !oidc_enabled`).
pub const UI_CSP_HEADER_TELEGRAM_WIDGET: &str = "default-src 'self'; \
    script-src 'self' https://telegram.org; \
    frame-src https://oauth.telegram.org; \
    style-src 'self' 'unsafe-inline'; \
    img-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self'; \
    frame-ancestors 'none'; \
    base-uri 'self'; \
    form-action 'self' https:; \
    object-src 'none'";

/// Mounts the optional bundled React + Vite SPA routes.
///
/// Only called when `runtime.serve_ui == true` and the `bundled-ui` Cargo feature is enabled.
/// Unknown `/api/*`, `/oauth/*`, `/internal/*`, and `/.well-known/*` paths are NEVER swallowed.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(serve_spa_index))
        .route("/login", get(serve_spa_index))
        .route("/login/magic-link", get(serve_spa_index))
        .route("/verify-email", get(serve_spa_index))
        .route("/reset-password", get(serve_spa_index))
        .route("/consent", get(serve_spa_index))
        .route("/profile", get(serve_spa_index))
        .route("/admin", get(serve_spa_index))
        .route("/admin/{*rest}", get(serve_spa_index))
        .route("/assets/{*path}", get(serve_static_asset))
        .route("/favicon.ico", get(serve_static_asset))
        .route("/logo.svg", get(serve_static_asset))
        .route("/manifest.webmanifest", get(serve_static_asset))
}

/// Builds a strict Content-Security-Policy header tailored to the enabled UI widgets.
///
/// Zero `unsafe-inline` scripts or `unsafe-eval`. External origins are added ONLY when the
/// corresponding widget (legacy Telegram Widget, Cloudflare Turnstile, or hCaptcha) is enabled.
pub fn build_ui_csp_header(runtime: &RuntimeConfig) -> String {
    let telegram_widget = runtime.telegram.enabled && !runtime.telegram.oidc_enabled;
    let anti_abuse = runtime.anti_abuse.provider;

    if !telegram_widget
        && matches!(
            anti_abuse,
            AntiAbuseProviderKind::None | AntiAbuseProviderKind::Pow
        )
    {
        return UI_CSP_HEADER.to_owned();
    }

    let mut script_src = vec!["'self'"];
    let mut frame_src: Vec<&str> = Vec::new();
    let mut style_src = vec!["'self'", "'unsafe-inline'"];
    let mut connect_src = vec!["'self'"];

    if telegram_widget {
        script_src.push("https://telegram.org");
        frame_src.push("https://oauth.telegram.org");
    }

    match anti_abuse {
        AntiAbuseProviderKind::Turnstile => {
            script_src.push("https://challenges.cloudflare.com");
            frame_src.push("https://challenges.cloudflare.com");
        }
        AntiAbuseProviderKind::Hcaptcha => {
            script_src.push("https://js.hcaptcha.com");
            frame_src.push("https://newassets.hcaptcha.com");
            frame_src.push("https://hcaptcha.com");
            frame_src.push("https://*.hcaptcha.com");
            style_src.push("https://newassets.hcaptcha.com");
            connect_src.push("https://hcaptcha.com");
            connect_src.push("https://*.hcaptcha.com");
        }
        AntiAbuseProviderKind::None | AntiAbuseProviderKind::Pow => {}
    }

    let frame_clause = if frame_src.is_empty() {
        String::new()
    } else {
        format!("frame-src {}; ", frame_src.join(" "))
    };

    format!(
        "default-src 'self'; script-src {}; {frame_clause}style-src {}; img-src 'self' https:; font-src 'self'; connect-src {}; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https:; object-src 'none'",
        script_src.join(" "),
        style_src.join(" "),
        connect_src.join(" "),
    )
}

fn attach_security_headers(response: &mut Response, cache_control: &'static str, csp_header: &str) {
    let headers = response.headers_mut();
    let csp_value = HeaderValue::from_str(csp_header)
        .unwrap_or_else(|_| HeaderValue::from_static(UI_CSP_HEADER));
    headers.insert(CONTENT_SECURITY_POLICY, csp_value);
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        PERMISSIONS_POLICY,
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("json" | "webmanifest") => "application/json; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Safely resolves a relative URI path inside `ui_dir`, blocking traversal (`..`, symlinks escaping root).
async fn resolve_safe_asset_path(ui_dir: &Path, uri_path: &str) -> Option<PathBuf> {
    let trimmed = uri_path.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return None;
    }

    let rel = Path::new(trimmed);
    for component in rel.components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => return None,
        }
    }

    let canonical_root = tokio::fs::canonicalize(ui_dir).await.ok()?;
    let candidate = tokio::fs::canonicalize(canonical_root.join(rel))
        .await
        .ok()?;
    if !candidate.starts_with(&canonical_root) {
        return None;
    }
    let meta = tokio::fs::metadata(&candidate).await.ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(candidate)
}

async fn serve_file(path: PathBuf, cache_control: &'static str, csp_header: &str) -> Response {
    let mime = content_type_for_path(&path);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
            attach_security_headers(&mut resp, cache_control, csp_header);
            resp
        }
        Err(_) => {
            let mut resp = StatusCode::NOT_FOUND.into_response();
            attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
            resp
        }
    }
}

async fn serve_spa_index(State(state): State<AppState>) -> Response {
    let runtime = state.runtime_config.load();
    let ui_dir = runtime.ui_dir.clone();
    let csp_header = build_ui_csp_header(&runtime);
    let Some(index_path) = resolve_safe_asset_path(&ui_dir, "index.html").await else {
        tracing::warn!(
            ui_dir = %ui_dir.display(),
            "SERVE_UI=true but index.html was not found in UI directory"
        );
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            "UI assets are not available; build frontend/dist or configure UI_DIR",
        )
            .into_response();
        attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
        return resp;
    };
    serve_file(index_path, "no-cache", &csp_header).await
}

async fn serve_static_asset(State(state): State<AppState>, uri: Uri) -> Response {
    let ui_dir = state.runtime_config.load().ui_dir.clone();
    let req_path = uri.path();
    let Some(asset_path) = resolve_safe_asset_path(&ui_dir, req_path).await else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
        return resp;
    };

    let cache_control = if req_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };
    serve_file(asset_path, cache_control, UI_CSP_HEADER).await
}
