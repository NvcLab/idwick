use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG,
    HeaderName, IF_NONE_MATCH, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use idwick_crypto::sha256_bytes;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentEncoding {
    Brotli,
    Gzip,
}

impl ContentEncoding {
    const fn header_value(self) -> HeaderValue {
        match self {
            Self::Brotli => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
        }
    }

    const fn extension(self) -> &'static str {
        match self {
            Self::Brotli => ".br",
            Self::Gzip => ".gz",
        }
    }

    const fn etag_suffix(self) -> &'static str {
        match self {
            Self::Brotli => "-br",
            Self::Gzip => "-gz",
        }
    }
}

/// Parses `Accept-Encoding` (RFC 9110 §12.5.3) and returns acceptable encodings in preference order.
/// Respects quality values (`q=0` rejects an encoding), supports `*` wildcard and `x-gzip` alias,
/// and prefers `br` over `gzip` on equal quality weights.
fn preferred_encodings(headers: &HeaderMap) -> [Option<ContentEncoding>; 2] {
    let mut br_q: Option<f32> = None;
    let mut gzip_q: Option<f32> = None;
    let mut star_q: Option<f32> = None;

    for raw_value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(value) = raw_value.to_str() else {
            continue;
        };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let Some(coding_raw) = parts.next() else {
                continue;
            };
            let coding = coding_raw.trim().to_ascii_lowercase();
            if coding.is_empty() {
                continue;
            }

            let mut q = 1.0_f32;
            let mut valid = true;
            for param in parts {
                let Some((k, v)) = param.split_once('=') else {
                    continue;
                };
                if k.trim().eq_ignore_ascii_case("q") {
                    match v.trim().parse::<f32>() {
                        Ok(parsed) if parsed.is_finite() && (0.0..=1.0).contains(&parsed) => {
                            q = parsed;
                        }
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
            }
            if !valid {
                continue;
            }

            match coding.as_str() {
                "br" => br_q = Some(q),
                "gzip" | "x-gzip" => gzip_q = Some(q),
                "*" => star_q = Some(q),
                _ => {}
            }
        }
    }

    let eff_br = br_q.or(star_q).unwrap_or(0.0);
    let eff_gzip = gzip_q.or(star_q).unwrap_or(0.0);

    match (eff_br > 0.0, eff_gzip > 0.0) {
        (true, true) if eff_br >= eff_gzip => {
            [Some(ContentEncoding::Brotli), Some(ContentEncoding::Gzip)]
        }
        (true, true) => [Some(ContentEncoding::Gzip), Some(ContentEncoding::Brotli)],
        (true, false) => [Some(ContentEncoding::Brotli), None],
        (false, true) => [Some(ContentEncoding::Gzip), None],
        (false, false) => [None, None],
    }
}

/// Computes a strong ETag with encoding suffix so `br`, `gzip`, and uncompressed variants never collide.
fn compute_etag(bytes: &[u8], encoding: Option<ContentEncoding>) -> String {
    let digest = sha256_bytes(bytes);
    let suffix = encoding.map_or("", ContentEncoding::etag_suffix);
    let mut etag = String::with_capacity(2 + 32 + suffix.len());
    etag.push('"');
    for byte in &digest[..16] {
        let _ = write!(etag, "{byte:02x}");
    }
    etag.push_str(suffix);
    etag.push('"');
    etag
}

/// Evaluates `If-None-Match` using weak comparison per RFC 9110 §13.1.2.
fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let target = etag.strip_prefix("W/").unwrap_or(etag);
    for raw_value in headers.get_all(IF_NONE_MATCH) {
        let Ok(value) = raw_value.to_str() else {
            continue;
        };
        for candidate in value.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed);
            if normalized == target {
                return true;
            }
        }
    }
    false
}

/// Safely resolves a relative URI path inside `ui_dir`, blocking traversal (`..`, symlinks escaping root)
/// and direct requests for precompressed `.br` / `.gz` sidecar files.
async fn resolve_safe_asset_path(ui_dir: &Path, uri_path: &str) -> Option<(PathBuf, PathBuf)> {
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

    if matches!(
        rel.extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("br" | "gz")
    ) {
        return None;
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
    Some((canonical_root, candidate))
}

/// Resolves a precompressed sidecar file (`<asset>.br` or `<asset>.gz`) while enforcing `canonical_root` containment.
async fn resolve_sidecar_path(
    canonical_root: &Path,
    asset_path: &Path,
    encoding: ContentEncoding,
) -> Option<PathBuf> {
    let mut sidecar_os = asset_path.as_os_str().to_os_string();
    sidecar_os.push(encoding.extension());
    let candidate = tokio::fs::canonicalize(PathBuf::from(sidecar_os))
        .await
        .ok()?;
    if !candidate.starts_with(canonical_root) {
        return None;
    }
    let meta = tokio::fs::metadata(&candidate).await.ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(candidate)
}

async fn serve_file(
    canonical_root: &Path,
    asset_path: PathBuf,
    request_headers: &HeaderMap,
    cache_control: &'static str,
    csp_header: &str,
) -> Response {
    let mime = content_type_for_path(&asset_path);

    let mut selected: Option<(Vec<u8>, Option<ContentEncoding>)> = None;
    for encoding in preferred_encodings(request_headers).into_iter().flatten() {
        if let Some(sidecar_path) =
            resolve_sidecar_path(canonical_root, &asset_path, encoding).await
            && let Ok(bytes) = tokio::fs::read(&sidecar_path).await
        {
            selected = Some((bytes, Some(encoding)));
            break;
        }
    }

    let (bytes, encoding) = match selected {
        Some(pair) => pair,
        None => match tokio::fs::read(&asset_path).await {
            Ok(bytes) => (bytes, None),
            Err(_) => {
                let mut resp = StatusCode::NOT_FOUND.into_response();
                attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
                return resp;
            }
        },
    };

    let etag = compute_etag(&bytes, encoding);
    if if_none_match_matches(request_headers, &etag) {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let headers = resp.headers_mut();
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        if let Ok(etag_val) = HeaderValue::from_str(&etag) {
            headers.insert(ETAG, etag_val);
        }
        if let Some(enc) = encoding {
            headers.insert(CONTENT_ENCODING, enc.header_value());
        }
        attach_security_headers(&mut resp, cache_control, csp_header);
        return resp;
    }

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Ok(etag_val) = HeaderValue::from_str(&etag) {
        headers.insert(ETAG, etag_val);
    }
    if let Some(enc) = encoding {
        headers.insert(CONTENT_ENCODING, enc.header_value());
    }
    attach_security_headers(&mut resp, cache_control, csp_header);
    resp
}

async fn serve_spa_index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let runtime = state.runtime_config.load();
    let ui_dir = runtime.ui_dir.clone();
    let csp_header = build_ui_csp_header(&runtime);
    let Some((canonical_root, index_path)) = resolve_safe_asset_path(&ui_dir, "index.html").await
    else {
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
    serve_file(
        &canonical_root,
        index_path,
        &headers,
        "no-cache",
        &csp_header,
    )
    .await
}

async fn serve_static_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let ui_dir = state.runtime_config.load().ui_dir.clone();
    let req_path = uri.path();
    let Some((canonical_root, asset_path)) = resolve_safe_asset_path(&ui_dir, req_path).await
    else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
        return resp;
    };

    let cache_control = if req_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };
    serve_file(
        &canonical_root,
        asset_path,
        &headers,
        cache_control,
        UI_CSP_HEADER,
    )
    .await
}

#[cfg(test)]
mod tests {
    use axum::http::header::{ACCEPT_ENCODING, IF_NONE_MATCH};
    use axum::http::{HeaderMap, HeaderValue};

    use super::{ContentEncoding, compute_etag, if_none_match_matches, preferred_encodings};

    fn headers_with_accept_encoding(val: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(val) {
            map.insert(ACCEPT_ENCODING, hv);
        }
        map
    }

    #[test]
    fn accept_encoding_prefers_br_then_gzip_on_equal_quality() {
        let headers = headers_with_accept_encoding("gzip, deflate, br, zstd");
        assert_eq!(
            preferred_encodings(&headers),
            [Some(ContentEncoding::Brotli), Some(ContentEncoding::Gzip)]
        );
    }

    #[test]
    fn accept_encoding_respects_quality_values_and_q_zero() {
        let gzip_preferred = headers_with_accept_encoding("br;q=0.5, gzip;q=0.9");
        assert_eq!(
            preferred_encodings(&gzip_preferred),
            [Some(ContentEncoding::Gzip), Some(ContentEncoding::Brotli)]
        );

        let br_disabled = headers_with_accept_encoding("br;q=0, gzip;q=1.0");
        assert_eq!(
            preferred_encodings(&br_disabled),
            [Some(ContentEncoding::Gzip), None]
        );

        let br_disabled_with_wildcard = headers_with_accept_encoding("br;q=0, *");
        assert_eq!(
            preferred_encodings(&br_disabled_with_wildcard),
            [Some(ContentEncoding::Gzip), None]
        );

        let both_disabled = headers_with_accept_encoding("br;q=0, gzip;q=0");
        assert_eq!(preferred_encodings(&both_disabled), [None, None]);

        let absent = HeaderMap::new();
        assert_eq!(preferred_encodings(&absent), [None, None]);
    }

    #[test]
    fn etag_differs_across_encodings_and_matches_if_none_match() {
        let sample = b"<!doctype html><html></html>";
        let plain = compute_etag(sample, None);
        let br = compute_etag(sample, Some(ContentEncoding::Brotli));
        let gz = compute_etag(sample, Some(ContentEncoding::Gzip));

        assert_ne!(plain, br);
        assert_ne!(plain, gz);
        assert_ne!(br, gz);
        assert!(br.ends_with("-br\""));
        assert!(gz.ends_with("-gz\""));

        let mut headers = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&format!("\"other\", W/{br}")) {
            headers.insert(IF_NONE_MATCH, hv);
        }
        assert!(if_none_match_matches(&headers, &br));
        assert!(!if_none_match_matches(&headers, &gz));
        assert!(!if_none_match_matches(&headers, &plain));
    }
}
