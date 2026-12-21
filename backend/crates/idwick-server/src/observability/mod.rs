pub mod metrics;
pub mod otlp;
pub mod sentry;

use anyhow::Context;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

pub use metrics::{
    DependencyLabel, Metrics, MetricsEventBus, OidcAuthorizeOutcome, OidcGrantType,
    OidcTokenOutcome, RateLimitBackendLabel, RateLimitBucketLabel, build_metrics_router,
    http_metrics_middleware,
};
pub use otlp::{
    OtlpGuard, attach_parent_trace_context, init_otlp, inject_reqwest_trace_context,
    inject_trace_headers, is_sensitive_header_name, sanitize_uri_path, scrub_query_string,
    scrub_span_attribute,
};
pub use sentry::{REDACTED, SentryGuard, init_sentry, scrub_text};

/// Initializes structured tracing logs (JSON by default, pretty optional for local dev).
///
/// When `sentry_enabled` is `true` and the `obs-sentry` feature is compiled in, also attaches
/// `sentry::integrations::tracing::ErrorLayer` so `error!` events are forwarded through
/// `scrub_event`. When `otlp_guard` is `Some` and the `obs-otlp` feature is compiled in, attaches
/// `tracing_opentelemetry::layer()` backed by the configured OTLP tracer provider.
pub fn init_tracing(
    log_level: &str,
    log_format: &str,
    sentry_enabled: bool,
    otlp_guard: Option<&OtlpGuard>,
) -> anyhow::Result<()> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(env_filter) => env_filter,
        Err(_) => {
            let directive = format!(
                "warn,idwick={log_level},idwick_server={log_level},idwick_storage={log_level},idwick_oidc={log_level},idwick_providers={log_level},idwick_crypto={log_level},idwick_core={log_level},tower_http={log_level}"
            );
            EnvFilter::try_new(&directive)
                .with_context(|| format!("invalid observability.log_level '{log_level}'"))?
        }
    };

    #[cfg(not(feature = "obs-sentry"))]
    let _ = sentry_enabled;

    #[cfg(not(feature = "obs-otlp"))]
    let _ = otlp_guard;

    if log_format.eq_ignore_ascii_case("pretty") {
        let registry = tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().pretty());
        #[cfg(feature = "obs-otlp")]
        let registry = registry.with(
            otlp_guard
                .and_then(OtlpGuard::tracer)
                .map(|tracer| tracing_opentelemetry::layer().with_tracer(tracer)),
        );
        #[cfg(feature = "obs-sentry")]
        let _ = registry
            .with(sentry_enabled.then(|| {
                use tracing_subscriber::Layer;
                ::sentry::integrations::tracing::ErrorLayer::new()
                    .with_filter(tracing_subscriber::filter::LevelFilter::ERROR)
            }))
            .try_init();
        #[cfg(not(feature = "obs-sentry"))]
        let _ = registry.try_init();
    } else {
        let registry = tracing_subscriber::registry().with(filter).with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .flatten_event(true),
        );
        #[cfg(feature = "obs-otlp")]
        let registry = registry.with(
            otlp_guard
                .and_then(OtlpGuard::tracer)
                .map(|tracer| tracing_opentelemetry::layer().with_tracer(tracer)),
        );
        #[cfg(feature = "obs-sentry")]
        let _ = registry
            .with(sentry_enabled.then(|| {
                use tracing_subscriber::Layer;
                ::sentry::integrations::tracing::ErrorLayer::new()
                    .with_filter(tracing_subscriber::filter::LevelFilter::ERROR)
            }))
            .try_init();
        #[cfg(not(feature = "obs-sentry"))]
        let _ = registry.try_init();
    }

    Ok(())
}
