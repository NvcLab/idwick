//! Prometheus / OpenMetrics telemetry for `idwick-server`.
//!
//! Strictly enforces zero-PII, bounded-cardinality labels:
//! - Never includes `user_id`, `email`, `ip`, `token`, or raw `client_id`.
//! - HTTP routes are derived exclusively from Axum's `MatchedPath` template (or `"unmatched"`).

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use idwick_core::CoreError;
use idwick_core::events::{DomainEvent, EventBus};
use idwick_crypto::JwksCacheStats;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue, LabelValueEncoder};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use std::fmt::Write as _;

use crate::state::AppState;

const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum HttpMethodLabel {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Other,
}

impl From<&Method> for HttpMethodLabel {
    fn from(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::POST => Self::Post,
            Method::PUT => Self::Put,
            Method::PATCH => Self::Patch,
            Method::DELETE => Self::Delete,
            Method::HEAD => Self::Head,
            Method::OPTIONS => Self::Options,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum StatusClassLabel {
    #[allow(non_camel_case_types)]
    S1xx,
    #[allow(non_camel_case_types)]
    S2xx,
    #[allow(non_camel_case_types)]
    S3xx,
    #[allow(non_camel_case_types)]
    S4xx,
    #[allow(non_camel_case_types)]
    S5xx,
}

impl From<StatusCode> for StatusClassLabel {
    fn from(status: StatusCode) -> Self {
        match status.as_u16() {
            100..=199 => Self::S1xx,
            200..=299 => Self::S2xx,
            300..=399 => Self::S3xx,
            400..=499 => Self::S4xx,
            _ => Self::S5xx,
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct HttpRequestLabels {
    method: HttpMethodLabel,
    route: Cow<'static, str>,
    status_class: StatusClassLabel,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct HttpDurationLabels {
    method: HttpMethodLabel,
    route: Cow<'static, str>,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OidcAuthorizeOutcome {
    CodeIssued,
    ConsentRequired,
    LoginRequired,
    StepUpRequired,
    Error,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OidcAuthorizeLabels {
    outcome: OidcAuthorizeOutcome,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OidcGrantType {
    AuthorizationCode,
    RefreshToken,
    ClientCredentials,
    DeviceCode,
    Other,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OidcTokenOutcome {
    Ok,
    InvalidGrant,
    InvalidClient,
    ReuseDetected,
    Error,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OidcTokenLabels {
    grant_type: OidcGrantType,
    outcome: OidcTokenOutcome,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum RateLimitBucketLabel {
    Token,
    Auth,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum RateLimitBackendLabel {
    Valkey,
    LocalFallback,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RateLimitHitLabels {
    bucket: RateLimitBucketLabel,
    backend: RateLimitBackendLabel,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum DependencyLabel {
    Postgres,
    Valkey,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DependencyHealthLabels {
    dependency: DependencyLabel,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OutboxTopicLabel {
    BackchannelLogout,
    Webhook,
    AuditExport,
    EmailInvite,
    SecurityAlertNewLogin,
    Other,
}

impl OutboxTopicLabel {
    #[must_use]
    pub fn from_topic(topic: &str) -> Self {
        match topic {
            idwick_core::domain::OUTBOX_TOPIC_BACKCHANNEL_LOGOUT => Self::BackchannelLogout,
            idwick_core::domain::OUTBOX_TOPIC_WEBHOOK => Self::Webhook,
            idwick_core::domain::OUTBOX_TOPIC_AUDIT_EXPORT => Self::AuditExport,
            idwick_core::domain::OUTBOX_TOPIC_EMAIL_INVITE => Self::EmailInvite,
            idwick_core::domain::OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN => {
                Self::SecurityAlertNewLogin
            }
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum OutboxDeliveryStatusLabel {
    Delivered,
    Retry,
    DeadLetter,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OutboxDeliveryLabels {
    topic: OutboxTopicLabel,
    status: OutboxDeliveryStatusLabel,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum McpToolCallStatusLabel {
    Ok,
    Denied,
    RateLimited,
    StepUpRequired,
    UpstreamError,
}

impl EncodeLabelValue for McpToolCallStatusLabel {
    fn encode(&self, encoder: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
        let s = match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::RateLimited => "rate_limited",
            Self::StepUpRequired => "step_up_required",
            Self::UpstreamError => "upstream_error",
        };
        encoder.write_str(s)
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct McpToolCallLabels {
    status: McpToolCallStatusLabel,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum McpUpstreamErrorReasonLabel {
    Timeout,
    Transport,
    SsrfBlocked,
    ResponseTooLarge,
    InvalidResponse,
    RpcError,
    Credentials,
}

impl EncodeLabelValue for McpUpstreamErrorReasonLabel {
    fn encode(&self, encoder: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
        let s = match self {
            Self::Timeout => "timeout",
            Self::Transport => "transport",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::ResponseTooLarge => "response_too_large",
            Self::InvalidResponse => "invalid_response",
            Self::RpcError => "rpc_error",
            Self::Credentials => "credentials",
        };
        encoder.write_str(s)
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct McpUpstreamErrorLabels {
    reason: McpUpstreamErrorReasonLabel,
}

/// Isolated Prometheus metrics registry and typed instruments for an `idwick-server` instance.
pub struct Metrics {
    registry: Registry,
    http_requests: Family<HttpRequestLabels, Counter>,
    http_request_duration_seconds: Family<HttpDurationLabels, Histogram>,
    oidc_authorize: Family<OidcAuthorizeLabels, Counter>,
    oidc_token: Family<OidcTokenLabels, Counter>,
    refresh_token_reuse_detected: Counter,
    rate_limit_hits: Family<RateLimitHitLabels, Counter>,
    jwks_cache_hits: Counter,
    jwks_reloads: Counter,
    dependency_healthy: Family<DependencyHealthLabels, Gauge>,
    outbox_deliveries: Family<OutboxDeliveryLabels, Counter>,
    outbox_queue_depth: Gauge,
    mcp_tool_calls: Family<McpToolCallLabels, Counter>,
    mcp_upstream_errors: Family<McpUpstreamErrorLabels, Counter>,
    last_jwks_hits: AtomicU64,
    last_jwks_reloads: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    #[must_use]
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let http_requests = Family::<HttpRequestLabels, Counter>::default();
        registry.register(
            "idwick_http_requests",
            "Total HTTP requests handled by idwick (bounded route templates, zero PII)",
            http_requests.clone(),
        );

        let http_request_duration_seconds =
            Family::<HttpDurationLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.001, 2.0, 14))
            });
        registry.register(
            "idwick_http_request_duration_seconds",
            "HTTP request latency distribution in seconds",
            http_request_duration_seconds.clone(),
        );

        let oidc_authorize = Family::<OidcAuthorizeLabels, Counter>::default();
        registry.register(
            "idwick_oidc_authorize",
            "Total OIDC /oauth/authorize outcomes",
            oidc_authorize.clone(),
        );

        let oidc_token = Family::<OidcTokenLabels, Counter>::default();
        registry.register(
            "idwick_oidc_token",
            "Total OIDC /oauth/token outcomes by grant type",
            oidc_token.clone(),
        );

        let refresh_token_reuse_detected = Counter::default();
        registry.register(
            "idwick_refresh_token_reuse_detected",
            "Total refresh token family reuse detections (potential token theft)",
            refresh_token_reuse_detected.clone(),
        );

        let rate_limit_hits = Family::<RateLimitHitLabels, Counter>::default();
        registry.register(
            "idwick_rate_limit_hits",
            "Total requests rejected by rate limiting",
            rate_limit_hits.clone(),
        );

        let jwks_cache_hits = Counter::default();
        registry.register(
            "idwick_jwks_cache_hits",
            "Total in-process JWKS cache hits",
            jwks_cache_hits.clone(),
        );

        let jwks_reloads = Counter::default();
        registry.register(
            "idwick_jwks_reloads",
            "Total JWKS reloads from storage",
            jwks_reloads.clone(),
        );

        let dependency_healthy = Family::<DependencyHealthLabels, Gauge>::default();
        registry.register(
            "idwick_dependency_healthy",
            "Health status of external dependencies (1 = healthy, 0 = unhealthy)",
            dependency_healthy.clone(),
        );

        let outbox_deliveries = Family::<OutboxDeliveryLabels, Counter>::default();
        registry.register(
            "idwick_outbox_deliveries",
            "Total transactional outbox delivery attempts by topic and outcome (zero PII)",
            outbox_deliveries.clone(),
        );

        let outbox_queue_depth = Gauge::default();
        registry.register(
            "idwick_outbox_queue_depth",
            "Current number of pending events in the transactional outbox queue",
            outbox_queue_depth.clone(),
        );

        let mcp_tool_calls = Family::<McpToolCallLabels, Counter>::default();
        registry.register(
            "idwick_mcp_tool_calls",
            "Total Unified MCP Gateway tools/call invocations by bounded outcome status (zero PII)",
            mcp_tool_calls.clone(),
        );

        let mcp_upstream_errors = Family::<McpUpstreamErrorLabels, Counter>::default();
        registry.register(
            "idwick_mcp_upstream_errors",
            "Total Unified MCP Gateway upstream errors by bounded reason category (zero PII)",
            mcp_upstream_errors.clone(),
        );

        Self {
            registry,
            http_requests,
            http_request_duration_seconds,
            oidc_authorize,
            oidc_token,
            refresh_token_reuse_detected,
            rate_limit_hits,
            jwks_cache_hits,
            jwks_reloads,
            dependency_healthy,
            outbox_deliveries,
            outbox_queue_depth,
            mcp_tool_calls,
            mcp_upstream_errors,
            last_jwks_hits: AtomicU64::new(0),
            last_jwks_reloads: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(
        &self,
        method: &Method,
        route: Cow<'static, str>,
        status: StatusCode,
        duration_secs: f64,
    ) {
        let method_label = HttpMethodLabel::from(method);
        self.http_requests
            .get_or_create(&HttpRequestLabels {
                method: method_label,
                route: route.clone(),
                status_class: StatusClassLabel::from(status),
            })
            .inc();
        self.http_request_duration_seconds
            .get_or_create(&HttpDurationLabels {
                method: method_label,
                route,
            })
            .observe(duration_secs);
    }

    pub fn record_oidc_authorize(&self, outcome: OidcAuthorizeOutcome) {
        self.oidc_authorize
            .get_or_create(&OidcAuthorizeLabels { outcome })
            .inc();
    }

    pub fn record_oidc_token(&self, grant_type: OidcGrantType, outcome: OidcTokenOutcome) {
        self.oidc_token
            .get_or_create(&OidcTokenLabels {
                grant_type,
                outcome,
            })
            .inc();
    }

    pub fn record_outbox_delivery(&self, topic: &str, status: OutboxDeliveryStatusLabel) {
        self.outbox_deliveries
            .get_or_create(&OutboxDeliveryLabels {
                topic: OutboxTopicLabel::from_topic(topic),
                status,
            })
            .inc();
    }

    pub fn set_outbox_queue_depth(&self, pending_count: u64) {
        let val = i64::try_from(pending_count).unwrap_or(i64::MAX);
        self.outbox_queue_depth.set(val);
    }

    pub fn record_refresh_token_reuse(&self) {
        self.refresh_token_reuse_detected.inc();
    }

    pub fn record_rate_limit_hit(
        &self,
        bucket: RateLimitBucketLabel,
        backend: RateLimitBackendLabel,
    ) {
        self.rate_limit_hits
            .get_or_create(&RateLimitHitLabels { bucket, backend })
            .inc();
    }

    pub fn set_dependency_health(&self, dependency: DependencyLabel, healthy: bool) {
        self.dependency_healthy
            .get_or_create(&DependencyHealthLabels { dependency })
            .set(i64::from(healthy));
    }

    pub fn record_mcp_tool_call(&self, status: McpToolCallStatusLabel) {
        self.mcp_tool_calls
            .get_or_create(&McpToolCallLabels { status })
            .inc();
    }

    pub fn record_mcp_upstream_error(&self, reason: McpUpstreamErrorReasonLabel) {
        self.mcp_upstream_errors
            .get_or_create(&McpUpstreamErrorLabels { reason })
            .inc();
    }

    /// Synchronizes cumulative JWKS cache counters from `KeyManager` without double-counting.
    pub fn sync_jwks_stats(&self, stats: JwksCacheStats) {
        advance_monotonic_counter(&self.last_jwks_hits, stats.hits, &self.jwks_cache_hits);
        advance_monotonic_counter(&self.last_jwks_reloads, stats.reloads, &self.jwks_reloads);
    }

    /// Encodes all registered metrics in OpenMetrics / Prometheus text exposition format.
    pub fn render_text(&self) -> Result<String, std::fmt::Error> {
        let mut buffer = String::new();
        encode(&mut buffer, &self.registry)?;
        Ok(buffer)
    }
}

fn advance_monotonic_counter(high_water: &AtomicU64, observed: u64, counter: &Counter) {
    let mut prev = high_water.load(Ordering::Relaxed);
    while observed > prev {
        match high_water.compare_exchange_weak(prev, observed, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => {
                counter.inc_by(observed - prev);
                break;
            }
            Err(current) => prev = current,
        }
    }
}

/// EventBus decorator that records domain-level security metrics (e.g. refresh token reuse)
/// without coupling `idwick-oidc` to Prometheus.
pub struct MetricsEventBus {
    inner: Arc<dyn EventBus>,
    metrics: Arc<Metrics>,
}

impl MetricsEventBus {
    #[must_use]
    pub fn new(inner: Arc<dyn EventBus>, metrics: Arc<Metrics>) -> Self {
        Self { inner, metrics }
    }
}

#[async_trait]
impl EventBus for MetricsEventBus {
    async fn publish(&self, event: DomainEvent) -> Result<(), CoreError> {
        if matches!(event, DomainEvent::RefreshTokenReused { .. }) {
            self.metrics.record_refresh_token_reuse();
        }
        self.inner.publish(event).await
    }
}

/// Axum middleware recording HTTP request counts and latencies using bounded route templates.
pub async fn http_metrics_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or(Cow::Borrowed("unmatched"), |p| {
            Cow::Owned(p.as_str().to_owned())
        });

    let started = Instant::now();
    let response = next.run(request).await;
    let elapsed_secs = started.elapsed().as_secs_f64();

    state
        .metrics
        .record_http_request(&method, route, response.status(), elapsed_secs);

    response
}

/// Builds the dedicated internal metrics router exposing only `GET /metrics`.
///
/// Always bind this router to a separate internal/loopback listener so `/metrics`
/// is never accidentally exposed on the public ingress port.
pub fn build_metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(10),
        ))
        .with_state(state)
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    state
        .metrics
        .sync_jwks_stats(state.key_manager.jwks_cache_stats());

    let (pg_res, valkey_res) =
        tokio::join!(state.storage.health_check(), state.cache.health_check());
    state
        .metrics
        .set_dependency_health(DependencyLabel::Postgres, pg_res.is_ok());
    state
        .metrics
        .set_dependency_health(DependencyLabel::Valkey, valkey_res.is_ok());

    match state.metrics.render_text() {
        Ok(body) => {
            let mut response = (StatusCode::OK, body).into_response();
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static(OPENMETRICS_CONTENT_TYPE),
            );
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to encode Prometheus metrics");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
