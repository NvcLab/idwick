use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;

use crate::observability::DependencyLabel;
use crate::state::AppState;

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

/// `GET /ready` — readiness probe verifying PostgreSQL and Valkey connectivity.
pub async fn ready(State(state): State<AppState>) -> impl IntoResponse {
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
