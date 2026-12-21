//! Optional OpenTelemetry (OTLP) distributed tracing export with strict PII/secret scrubbing.
//!
//! Disabled by default: when `OTEL_EXPORTER_OTLP_ENDPOINT` (`observability.otlp_endpoint`) is
//! unset or empty, zero OTLP exporters are initialized and zero outbound network calls are made.
//! When enabled (with the `obs-otlp` Cargo feature), spans are exported over OTLP/HTTP, W3C
//! `traceparent` / `tracestate` context is propagated across incoming Axum requests and outbound
//! `reqwest` calls, and sensitive headers/query parameters/attributes are scrubbed.

use axum::http::{HeaderMap, Uri};
use tracing::Span;

use crate::config::ObservabilityConfig;
use crate::observability::sentry::{REDACTED, scrub_text};

#[cfg(feature = "obs-otlp")]
use opentelemetry::propagation::TextMapPropagator;
#[cfg(feature = "obs-otlp")]
use opentelemetry::trace::TracerProvider as _;
#[cfg(feature = "obs-otlp")]
use opentelemetry_http::{HeaderExtractor, HeaderInjector};
#[cfg(feature = "obs-otlp")]
use opentelemetry_otlp::WithExportConfig;
#[cfg(feature = "obs-otlp")]
use opentelemetry_sdk::Resource;
#[cfg(feature = "obs-otlp")]
use opentelemetry_sdk::propagation::TraceContextPropagator;
#[cfg(feature = "obs-otlp")]
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
#[cfg(feature = "obs-otlp")]
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Header names whose values must never be attached to OpenTelemetry spans.
const SENSITIVE_SPAN_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-csrf-token",
    "x-idwick-email",
    "x-idwick-user-id",
    "x-idwick-username",
];

/// Span attribute key substrings that mark a field as secret or PII.
const SENSITIVE_SPAN_ATTRIBUTE_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "password",
    "passwd",
    "secret",
    "otp",
    "kek",
    "encryption_key",
    "private_key",
    "code_verifier",
    "api_key",
    "session",
    "email",
    "id_token_hint",
    "x-csrf-token",
];

/// Query parameter keys whose values must be redacted before any URI/query enters a span.
const SENSITIVE_QUERY_PARAM_NAMES: &[&str] = &[
    "code",
    "token",
    "state",
    "client_secret",
    "id_token_hint",
    "refresh_token",
    "access_token",
    "code_verifier",
    "session",
    "password",
    "passwd",
    "otp",
    "email",
    "kek",
    "init_data",
];

/// Guard managing the OpenTelemetry tracer provider lifecycle.
///
/// Call [`OtlpGuard::shutdown`] during graceful shutdown (`SIGTERM`/`SIGINT`) to flush pending
/// spans before process exit. Dropping the guard also performs a best-effort shutdown if not
/// already shut down.
pub struct OtlpGuard {
    #[cfg(feature = "obs-otlp")]
    provider: Option<SdkTracerProvider>,
}

impl OtlpGuard {
    /// Returns a tracer for constructing the `tracing-opentelemetry` subscriber layer.
    #[cfg(feature = "obs-otlp")]
    #[must_use]
    pub fn tracer(&self) -> Option<opentelemetry_sdk::trace::Tracer> {
        self.provider
            .as_ref()
            .map(|provider| provider.tracer("idwick"))
    }

    /// Flushes pending spans and shuts down the OTLP tracer provider cleanly.
    pub fn shutdown(&mut self) {
        #[cfg(feature = "obs-otlp")]
        if let Some(provider) = self.provider.take() {
            if let Err(err) = provider.force_flush() {
                tracing::warn!(error = %err, "failed to flush OTLP tracer provider");
            }
            if let Err(err) = provider.shutdown() {
                tracing::warn!(error = %err, "failed to shut down OTLP tracer provider");
            }
        }
    }
}

impl Drop for OtlpGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Initializes OpenTelemetry OTLP trace export when `config.otlp_endpoint` is non-empty.
///
/// **Zero outbound calls when disabled:** returns `Ok(None)` immediately when `otlp_endpoint` is
/// `None` or blank, without constructing any exporter or HTTP client.
pub fn init_otlp(config: &ObservabilityConfig) -> anyhow::Result<Option<OtlpGuard>> {
    let endpoint = config
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|ep| !ep.is_empty());

    let Some(endpoint) = endpoint else {
        return Ok(None);
    };

    #[cfg(feature = "obs-otlp")]
    {
        let service_name = {
            let trimmed = config.otel_service_name.trim();
            if trimmed.is_empty() {
                "idwick".to_owned()
            } else {
                trimmed.to_owned()
            }
        };

        let sample_ratio = config.otel_traces_sampler_arg.clamp(0.0, 1.0);
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint.to_owned())
            .build()
            .map_err(|err| anyhow::anyhow!("failed to build OTLP span exporter: {err}"))?;

        let resource = Resource::builder().with_service_name(service_name).build();
        let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(sample_ratio)));

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(resource)
            .with_sampler(sampler)
            .build();

        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        opentelemetry::global::set_tracer_provider(provider.clone());

        Ok(Some(OtlpGuard {
            provider: Some(provider),
        }))
    }

    #[cfg(not(feature = "obs-otlp"))]
    {
        let _ = endpoint;
        tracing::warn!(
            "OTEL_EXPORTER_OTLP_ENDPOINT is set, but idwick was compiled without the 'obs-otlp' feature"
        );
        Ok(None)
    }
}

/// Extracts W3C `traceparent` / `tracestate` headers from an incoming HTTP request and attaches
/// them as the parent OpenTelemetry context of `span`.
pub fn attach_parent_trace_context(span: &Span, headers: &HeaderMap) {
    #[cfg(feature = "obs-otlp")]
    {
        let parent_cx = opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.extract(&HeaderExtractor(headers))
        });
        let _ = span.set_parent(parent_cx);
    }

    #[cfg(not(feature = "obs-otlp"))]
    {
        let _ = (span, headers);
    }
}

/// Injects the current span's W3C `traceparent` / `tracestate` headers into an HTTP header map.
pub fn inject_trace_headers(headers: &mut HeaderMap) {
    #[cfg(feature = "obs-otlp")]
    {
        let cx = Span::current().context();
        let propagator = TraceContextPropagator::new();
        propagator.inject_context(&cx, &mut HeaderInjector(headers));
    }

    #[cfg(not(feature = "obs-otlp"))]
    {
        let _ = headers;
    }
}

/// Injects W3C `traceparent` / `tracestate` headers from the current tracing span into an
/// outbound `reqwest::RequestBuilder`.
pub fn inject_reqwest_trace_context(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    let mut trace_headers = HeaderMap::new();
    inject_trace_headers(&mut trace_headers);
    if trace_headers.is_empty() {
        return request;
    }
    request.headers(trace_headers)
}

/// Returns `true` if `name` is a sensitive HTTP header that must never be recorded on spans.
#[must_use]
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_SPAN_HEADERS.contains(&lower.as_str())
}

/// Returns the URI path only, stripping query strings and fragments so sensitive parameters
/// (`code`, `token`, `state`, `client_secret`, `id_token_hint`, etc.) never enter span attributes.
#[must_use]
pub fn sanitize_uri_path(uri: &Uri) -> String {
    scrub_text(uri.path())
}

/// Scrubs sensitive query parameters (`code`, `token`, `state`, `client_secret`, `otp`, `email`,
/// etc.) from a raw query string while preserving non-sensitive parameters for diagnostics.
#[must_use]
pub fn scrub_query_string(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }

    query
        .split('&')
        .map(|pair| {
            if let Some((raw_key, raw_val)) = pair.split_once('=') {
                let key_lower = raw_key.trim().to_ascii_lowercase();
                if SENSITIVE_QUERY_PARAM_NAMES
                    .iter()
                    .any(|sensitive| key_lower == *sensitive || key_lower.ends_with(sensitive))
                {
                    format!("{raw_key}={REDACTED}")
                } else {
                    format!("{raw_key}={}", scrub_text(raw_val))
                }
            } else {
                scrub_text(pair)
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Scrubs a span attribute value based on both attribute key name and value contents.
///
/// Sensitive keys (cookies, `Authorization`, tokens, passwords, OTP codes, KEKs, emails, etc.)
/// are unconditionally replaced with `[REDACTED]`; all other values pass through [`scrub_text`].
#[must_use]
pub fn scrub_span_attribute(key: &str, value: &str) -> String {
    let lower = key.trim().to_ascii_lowercase();
    if is_sensitive_header_name(&lower)
        || SENSITIVE_SPAN_ATTRIBUTE_KEYS
            .iter()
            .any(|part| lower.contains(part))
    {
        return REDACTED.to_owned();
    }
    scrub_text(value)
}
