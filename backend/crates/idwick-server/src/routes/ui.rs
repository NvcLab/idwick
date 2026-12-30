use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG,
    HeaderName, IF_NONE_MATCH, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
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

/// Maximum number of static SPA asset entries retained in RAM per router instance.
/// A typical Vite production bundle contains 20-80 files; this bound prevents unbounded growth.
const MAX_UI_CACHE_ENTRIES: usize = 256;

/// Maximum total uncompressed + compressed bytes retained in RAM by `UiAssetCache` (32 MiB).
const MAX_UI_CACHE_BYTES: usize = 32 * 1024 * 1024;

struct CachedVariant {
    bytes: Bytes,
    etag: String,
    etag_header: Option<HeaderValue>,
    encoding: Option<ContentEncoding>,
}

struct CachedUiAsset {
    content_type: &'static str,
    plain: CachedVariant,
    br: Option<CachedVariant>,
    gz: Option<CachedVariant>,
}

impl CachedUiAsset {
    fn byte_size(&self) -> usize {
        self.plain
            .bytes
            .len()
            .saturating_add(self.br.as_ref().map_or(0, |v| v.bytes.len()))
            .saturating_add(self.gz.as_ref().map_or(0, |v| v.bytes.len()))
    }

    fn select(&self, request_headers: &HeaderMap) -> &CachedVariant {
        for encoding in preferred_encodings(request_headers).into_iter().flatten() {
            match encoding {
                ContentEncoding::Brotli => {
                    if let Some(ref variant) = self.br {
                        return variant;
                    }
                }
                ContentEncoding::Gzip => {
                    if let Some(ref variant) = self.gz {
                        return variant;
                    }
                }
            }
        }
        &self.plain
    }
}

#[derive(Default)]
struct UiAssetCacheInner {
    entries: HashMap<PathBuf, Arc<CachedUiAsset>>,
    total_bytes: usize,
}

struct UiAssetCache {
    inner: RwLock<UiAssetCacheInner>,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for UiAssetCache {
    fn default() -> Self {
        Self::with_limits(MAX_UI_CACHE_ENTRIES, MAX_UI_CACHE_BYTES)
    }
}

impl UiAssetCache {
    fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: RwLock::new(UiAssetCacheInner::default()),
            max_entries,
            max_bytes,
        }
    }

    fn get(&self, canonical_path: &Path) -> Option<Arc<CachedUiAsset>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.get(canonical_path).map(Arc::clone)
    }

    fn insert(&self, canonical_path: PathBuf, asset: Arc<CachedUiAsset>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.contains_key(&canonical_path) {
            return;
        }
        let asset_bytes = asset.byte_size();
        if guard.entries.len() < self.max_entries
            && guard.total_bytes.saturating_add(asset_bytes) <= self.max_bytes
        {
            guard.total_bytes = guard.total_bytes.saturating_add(asset_bytes);
            guard.entries.insert(canonical_path, asset);
        }
    }
}

/// Mounts the optional bundled React + Vite SPA routes.
///
/// Only called when `runtime.serve_ui == true` and the `bundled-ui` Cargo feature is enabled.
/// Unknown `/api/*`, `/oauth/*`, `/internal/*`, and `/.well-known/*` paths are NEVER swallowed.
pub fn router() -> Router<AppState> {
    let asset_cache = Arc::new(UiAssetCache::default());
    Router::new()
        .route("/", get(serve_spa_index))
        .route("/overview", get(serve_spa_index))
        .route("/login", get(serve_spa_index))
        .route("/login/magic-link", get(serve_spa_index))
        .route("/verify-email", get(serve_spa_index))
        .route("/reset-password", get(serve_spa_index))
        .route("/consent", get(serve_spa_index))
        .route("/device", get(serve_spa_index))
        .route("/step-up", get(serve_spa_index))
        .route("/security/revoke-session", get(serve_spa_index))
        .route("/profile", get(serve_spa_index))
        .route("/profile/details", get(serve_spa_index))
        .route("/profile/{*rest}", get(serve_spa_index))
        .route("/admin", get(serve_spa_index))
        .route("/admin/{*rest}", get(serve_spa_index))
        .route("/assets/{*path}", get(serve_static_asset))
        .route("/favicon.ico", get(serve_static_asset))
        .route("/logo.svg", get(serve_static_asset))
        .route("/manifest.webmanifest", get(serve_static_asset))
        .layer(Extension(asset_cache))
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

/// Validates that a URI path is a safe relative path without traversal (`..`, `.`, root/prefix,
/// consecutive slashes `//`, NUL, backslashes) or direct requests for precompressed `.br` / `.gz` sidecars.
fn validate_relative_asset_path(uri_path: &str) -> Option<&str> {
    if uri_path.contains("//") {
        return None;
    }
    let trimmed = uri_path.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains("//")
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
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

    Some(trimmed)
}

/// Safely resolves a relative URI path inside `ui_dir`, blocking traversal (`..`, symlinks escaping root)
/// and direct requests for precompressed `.br` / `.gz` sidecar files.
async fn resolve_safe_asset_path(ui_dir: &Path, uri_path: &str) -> Option<(PathBuf, PathBuf)> {
    let trimmed = validate_relative_asset_path(uri_path)?;
    let rel = Path::new(trimmed);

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

fn build_cached_variant(bytes: Vec<u8>, encoding: Option<ContentEncoding>) -> CachedVariant {
    let etag = compute_etag(&bytes, encoding);
    let etag_header = HeaderValue::from_str(&etag).ok();
    CachedVariant {
        bytes: Bytes::from(bytes),
        etag,
        etag_header,
        encoding,
    }
}

async fn load_or_get_cached_asset(
    cache: &UiAssetCache,
    ui_dir: &Path,
    uri_path: &str,
) -> Option<Arc<CachedUiAsset>> {
    let rel_path = validate_relative_asset_path(uri_path)?;
    let canonical_root = tokio::fs::canonicalize(ui_dir).await.ok()?;
    let direct_canonical_key = canonical_root.join(rel_path);
    if let Some(cached) = cache.get(&direct_canonical_key) {
        return Some(cached);
    }

    let (canonical_root, asset_path) = resolve_safe_asset_path(ui_dir, rel_path).await?;
    if let Some(cached) = cache.get(&asset_path) {
        return Some(cached);
    }

    let plain_bytes = tokio::fs::read(&asset_path).await.ok()?;
    let content_type = content_type_for_path(&asset_path);
    let plain = build_cached_variant(plain_bytes, None);

    let br = match resolve_sidecar_path(&canonical_root, &asset_path, ContentEncoding::Brotli).await
    {
        Some(sidecar) => tokio::fs::read(&sidecar)
            .await
            .ok()
            .map(|bytes| build_cached_variant(bytes, Some(ContentEncoding::Brotli))),
        None => None,
    };

    let gz = match resolve_sidecar_path(&canonical_root, &asset_path, ContentEncoding::Gzip).await {
        Some(sidecar) => tokio::fs::read(&sidecar)
            .await
            .ok()
            .map(|bytes| build_cached_variant(bytes, Some(ContentEncoding::Gzip))),
        None => None,
    };

    let asset = Arc::new(CachedUiAsset {
        content_type,
        plain,
        br,
        gz,
    });
    cache.insert(asset_path, Arc::clone(&asset));
    Some(asset)
}

fn serve_cached_asset(
    asset: &CachedUiAsset,
    request_headers: &HeaderMap,
    cache_control: &'static str,
    csp_header: &str,
) -> Response {
    let variant = asset.select(request_headers);

    if if_none_match_matches(request_headers, &variant.etag) {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let headers = resp.headers_mut();
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        if let Some(ref etag_val) = variant.etag_header {
            headers.insert(ETAG, etag_val.clone());
        }
        if let Some(enc) = variant.encoding {
            headers.insert(CONTENT_ENCODING, enc.header_value());
        }
        attach_security_headers(&mut resp, cache_control, csp_header);
        return resp;
    }

    let mut resp = Response::new(Body::from(variant.bytes.clone()));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Some(ref etag_val) = variant.etag_header {
        headers.insert(ETAG, etag_val.clone());
    }
    if let Some(enc) = variant.encoding {
        headers.insert(CONTENT_ENCODING, enc.header_value());
    }
    attach_security_headers(&mut resp, cache_control, csp_header);
    resp
}

async fn serve_spa_index(
    State(state): State<AppState>,
    Extension(cache): Extension<Arc<UiAssetCache>>,
    headers: HeaderMap,
) -> Response {
    let runtime = state.runtime_config.load();
    let ui_dir = runtime.ui_dir.clone();
    let csp_header = build_ui_csp_header(&runtime);
    let Some(asset) = load_or_get_cached_asset(&cache, &ui_dir, "index.html").await else {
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
    serve_cached_asset(&asset, &headers, "no-cache", &csp_header)
}

async fn serve_static_asset(
    State(state): State<AppState>,
    Extension(cache): Extension<Arc<UiAssetCache>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let ui_dir = state.runtime_config.load().ui_dir.clone();
    let req_path = uri.path();
    let Some(asset) = load_or_get_cached_asset(&cache, &ui_dir, req_path).await else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        attach_security_headers(&mut resp, "no-store", UI_CSP_HEADER);
        return resp;
    };

    let cache_control = if req_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };
    serve_cached_asset(&asset, &headers, cache_control, UI_CSP_HEADER)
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

    #[tokio::test]
    async fn asset_cache_serves_from_ram_and_rejects_traversal_and_sidecars() {
        let dir =
            std::env::temp_dir().join(format!("idwick-ui-cache-test-{}", uuid::Uuid::now_v7()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let index_path = dir.join("index.html");
        assert!(std::fs::write(&index_path, b"<html>cached</html>").is_ok());
        assert!(std::fs::write(dir.join("index.html.br"), b"fake-br-bytes").is_ok());

        let cache = super::UiAssetCache::default();
        let first = super::load_or_get_cached_asset(&cache, &dir, "index.html").await;
        assert!(first.is_some());
        if let Some(first) = first {
            assert_eq!(first.plain.bytes.as_ref(), b"<html>cached</html>");
            assert_eq!(
                first.br.as_ref().map(|v| v.bytes.as_ref()),
                Some(b"fake-br-bytes".as_slice())
            );

            // Remove files on disk; subsequent lookup must be served purely from RAM.
            assert!(std::fs::remove_file(&index_path).is_ok());
            let second = super::load_or_get_cached_asset(&cache, &dir, "index.html").await;
            assert!(second.is_some());
            if let Some(second) = second {
                assert_eq!(second.plain.bytes.as_ref(), b"<html>cached</html>");
                assert_eq!(second.plain.etag, first.plain.etag);
            }
        }

        // Traversal and direct sidecar access remain blocked.
        assert!(
            super::load_or_get_cached_asset(&cache, &dir, "../etc/passwd")
                .await
                .is_none()
        );
        assert!(
            super::load_or_get_cached_asset(&cache, &dir, "index.html.br")
                .await
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn asset_cache_rejects_double_slashes_deduplicates_keys_and_enforces_byte_budget() {
        assert!(super::validate_relative_asset_path("/assets//app.js").is_none());
        assert!(super::validate_relative_asset_path("//index.html").is_none());
        assert!(super::validate_relative_asset_path("assets//app.js").is_none());
        assert_eq!(
            super::validate_relative_asset_path("/assets/app.js"),
            Some("assets/app.js")
        );

        let dir = std::env::temp_dir().join(format!(
            "idwick-ui-cache-budget-test-{}",
            uuid::Uuid::now_v7()
        ));
        assert!(std::fs::create_dir_all(dir.join("assets")).is_ok());
        assert!(std::fs::write(dir.join("assets/small.js"), b"1234567890").is_ok()); // 10 bytes
        assert!(std::fs::write(dir.join("assets/large.js"), vec![b'x'; 24]).is_ok()); // 24 bytes

        // Cache budget of 20 bytes: small.js (10 bytes) fits, large.js (24 bytes) is served without caching.
        let cache = super::UiAssetCache::with_limits(256, 20);
        let first = super::load_or_get_cached_asset(&cache, &dir, "/assets/small.js").await;
        assert!(first.is_some());
        let dup = super::load_or_get_cached_asset(&cache, &dir, "assets/small.js").await;
        assert!(dup.is_some());

        // Consecutive slashes must be rejected.
        assert!(
            super::load_or_get_cached_asset(&cache, &dir, "/assets//small.js")
                .await
                .is_none()
        );

        // Large file is still served, but NOT stored in cache because it exceeds the 20-byte budget.
        let large = super::load_or_get_cached_asset(&cache, &dir, "/assets/large.js").await;
        assert!(large.is_some());

        let (entry_count, total_bytes) = {
            let guard = cache
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.entries.len(), guard.total_bytes)
        };
        assert_eq!(
            entry_count, 1,
            "only small.js should be cached and deduplicated"
        );
        assert_eq!(total_bytes, 10, "cached byte total must stay within budget");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
