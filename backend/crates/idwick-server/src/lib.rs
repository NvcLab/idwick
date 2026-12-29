pub mod cli;
pub mod config;
pub mod geoip;
pub mod http;
pub mod observability;
pub mod outbox;
pub mod routes;
pub mod session_events;
pub mod state;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, Request, StatusCode};
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::state::AppState;

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Default)]
struct MakeRequestUuidV7;

impl MakeRequestId for MakeRequestUuidV7 {
    fn make_request_id<B>(&mut self, _request: &Request<B>) -> Option<RequestId> {
        let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
        let id = Uuid::now_v7().as_hyphenated().encode_lower(&mut buf);
        axum::http::HeaderValue::from_bytes(id.as_bytes())
            .ok()
            .map(RequestId::new)
    }
}

/// Builds the complete HTTP application with security defaults, request IDs, timeouts, and tracing.
pub fn build_router(state: AppState) -> Router {
    let x_request_id = HeaderName::from_static("x-request-id");
    let metrics_state = state.clone();

    routes::router(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(axum::middleware::from_fn_with_state(
            metrics_state,
            observability::http_metrics_middleware,
        ))
        .layer(
            // Log only method + sanitized path (NEVER query string, cookies, or Authorization).
            // Propagate incoming W3C `traceparent` / `tracestate` context when OTLP is active.
            TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
                let path = observability::sanitize_uri_path(request.uri());
                let span = tracing::info_span!(
                    "http_request",
                    method = %request.method(),
                    path = %path,
                    "http.request.method" = %request.method(),
                    "url.path" = %path,
                );
                observability::attach_parent_trace_context(&span, request.headers());
                span
            }),
        )
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuidV7))
}

/// Waits for `SIGINT` (Ctrl+C) or `SIGTERM` (container stop) for graceful shutdown.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!(signal = "SIGINT", "shutdown signal received");
        }
        () = terminate => {
            tracing::info!(signal = "SIGTERM", "shutdown signal received");
        }
    }
}
