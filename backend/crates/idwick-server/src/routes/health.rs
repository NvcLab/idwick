use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;
use tokio::sync::Mutex;

use crate::observability::DependencyLabel;
use crate::state::AppState;

/// Short TTL for coalescing `GET /ready` dependency probes so unauthenticated floods
/// cannot saturate the PostgreSQL connection pool.
const READINESS_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct CachedReadiness {
    pg_ok: bool,
    valkey_ok: bool,
    checked_at: Instant,
}

/// Per-router singleflight readiness cache protecting `PgPool` and Valkey from `/ready` floods.
#[derive(Default)]
pub struct ReadinessCache {
    inner: Mutex<Option<CachedReadiness>>,
}

impl ReadinessCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Serialize)]
struct LivenessResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ReadinessChecks {
    postgres: &'static str,
    valkey: &'static str,
}

#[derive(Serialize)]
struct ReadinessResponse {
    status: &'static str,
    checks: ReadinessChecks,
}

/// `GET /health` — lightweight process liveness probe.
pub async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(LivenessResponse { status: "ok" }))
}

/// `GET /ready` — readiness probe verifying PostgreSQL and Valkey connectivity (coalesced per 1s window).
pub async fn ready(
    State(state): State<AppState>,
    Extension(cache): Extension<Arc<ReadinessCache>>,
) -> impl IntoResponse {
    let mut guard = cache.inner.lock().await;
    let now = Instant::now();

    let (pg_ok, valkey_ok) = if let Some(cached) = *guard
        && now.saturating_duration_since(cached.checked_at) < READINESS_CACHE_TTL
    {
        (cached.pg_ok, cached.valkey_ok)
    } else {
        let (pg_res, valkey_res) =
            tokio::join!(state.storage.health_check(), state.cache.health_check());

        let pg_ok = match pg_res {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(component = "postgres", error = %err, "readiness check failed");
                false
            }
        };

        let valkey_ok = match valkey_res {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(component = "valkey", error = %err, "readiness check failed");
                false
            }
        };

        state
            .metrics
            .set_dependency_health(DependencyLabel::Postgres, pg_ok);
        state
            .metrics
            .set_dependency_health(DependencyLabel::Valkey, valkey_ok);

        *guard = Some(CachedReadiness {
            pg_ok,
            valkey_ok,
            checked_at: Instant::now(),
        });
        (pg_ok, valkey_ok)
    };
    drop(guard);

    let status_code = if pg_ok && valkey_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let body = ReadinessResponse {
        status: if pg_ok && valkey_ok {
            "ready"
        } else {
            "not_ready"
        },
        checks: ReadinessChecks {
            postgres: if pg_ok { "ok" } else { "error" },
            valkey: if valkey_ok { "ok" } else { "error" },
        },
    };

    (status_code, Json(body))
}
