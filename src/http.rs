use std::{fmt::Write as _, sync::Arc};

use salvo::{http::StatusCode, prelude::*};
use serde::Serialize;

use crate::{db, error::BackendError, rate_limit::RateLimiterBackend, state::AppState};

pub fn state_from_depot(depot: &Depot) -> Result<&AppState, BackendError> {
    depot
        .obtain::<Arc<AppState>>()
        .map(AsRef::as_ref)
        .map_err(|_| BackendError::Config("AppState was not injected.".to_owned()))
}

#[derive(Debug, Serialize)]
struct HealthLiveResponse {
    status: &'static str,
    service: &'static str,
    uptime_ms: u128,
}

#[derive(Debug, Serialize)]
struct HealthReadyResponse {
    status: &'static str,
    service: &'static str,
    database: &'static str,
    migration_version: Option<i64>,
    expected_migration_version: i64,
    migrations_applied: bool,
    crypto_config: &'static str,
    rate_limiter: &'static str,
    pool: PoolHealthResponse,
    uptime_ms: u128,
}

#[derive(Debug, Serialize)]
struct PoolHealthResponse {
    max_connections: u32,
    min_connections: u32,
    size: u32,
    active: u32,
    idle: u32,
    acquire_latency_ms: u64,
    acquire_timeout_count: u64,
}

#[handler]
pub async fn live(depot: &Depot, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        Ok(live_response(state.uptime_ms()))
    }
    .await;
    crate::error::render_result(res, result);
}

#[handler]
pub async fn ready(depot: &Depot, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        ready_response(state).await
    }
    .await;
    match result {
        Ok(response) => {
            if response.status != "ready" {
                res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            }
            res.render(Json(response));
        }
        Err(error) => crate::error::render_error(res, error),
    }
}

#[handler]
pub async fn metrics(depot: &Depot, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        Ok(metrics_text(state))
    }
    .await;
    match result {
        Ok(body) => {
            let _ = res.add_header(
                "Content-Type",
                "text/plain; version=0.0.4; charset=utf-8",
                true,
            );
            res.render(Text::Plain(body));
        }
        Err(error) => crate::error::render_error(res, error),
    }
}

fn live_response(uptime_ms: u128) -> HealthLiveResponse {
    HealthLiveResponse {
        status: "live",
        service: "fun-backend",
        uptime_ms,
    }
}

async fn ready_response(state: &AppState) -> Result<HealthReadyResponse, BackendError> {
    let database = db::readiness(&state.pool, state.config.db_pool, &state.db_pool_metrics).await?;
    let pool = pool_health_response(state);
    let rate_limiter = if state.config.rate_limiter.backend() == RateLimiterBackend::Postgres {
        if database.migrations_applied {
            "ok"
        } else {
            "unavailable"
        }
    } else {
        "local"
    };
    let is_ready =
        database.database_alive && database.migrations_applied && rate_limiter != "unavailable";
    Ok(HealthReadyResponse {
        status: if is_ready { "ready" } else { "not_ready" },
        service: "fun-backend",
        database: if database.database_alive {
            "ok"
        } else {
            "unavailable"
        },
        migration_version: database.migration_version,
        expected_migration_version: database.expected_migration_version,
        migrations_applied: database.migrations_applied,
        crypto_config: "loaded",
        rate_limiter,
        pool,
        uptime_ms: state.uptime_ms(),
    })
}

fn pool_health_response(state: &AppState) -> PoolHealthResponse {
    let snapshot = state
        .db_pool_metrics
        .snapshot(&state.pool, state.config.db_pool);
    PoolHealthResponse {
        max_connections: snapshot.max_connections,
        min_connections: snapshot.min_connections,
        size: snapshot.pool_size,
        active: snapshot.active_connections,
        idle: snapshot.idle_connections,
        acquire_latency_ms: snapshot.acquire_latency_ms,
        acquire_timeout_count: snapshot.acquire_timeout_count,
    }
}

fn metrics_text(state: &AppState) -> String {
    let pool = state
        .db_pool_metrics
        .snapshot(&state.pool, state.config.db_pool);
    let rate_limit = state.rate_limiter.metrics_snapshot();
    let mut body = String::new();
    write_gauge(
        &mut body,
        "fun_backend_db_pool_max_connections",
        "Configured PostgreSQL pool maximum connections.",
        u64::from(pool.max_connections),
    );
    write_gauge(
        &mut body,
        "fun_backend_db_pool_min_connections",
        "Configured PostgreSQL pool minimum connections.",
        u64::from(pool.min_connections),
    );
    write_gauge(
        &mut body,
        "fun_backend_db_pool_size",
        "Current PostgreSQL pool connection count.",
        u64::from(pool.pool_size),
    );
    write_gauge(
        &mut body,
        "fun_backend_db_pool_active_connections",
        "Current active PostgreSQL pool connections.",
        u64::from(pool.active_connections),
    );
    write_gauge(
        &mut body,
        "fun_backend_db_pool_idle_connections",
        "Current idle PostgreSQL pool connections.",
        u64::from(pool.idle_connections),
    );
    write_counter(
        &mut body,
        "fun_backend_db_pool_acquire_total",
        "Observed PostgreSQL pool acquire attempts through backend probes.",
        pool.acquire_count,
    );
    write_gauge(
        &mut body,
        "fun_backend_db_pool_last_acquire_latency_ms",
        "Most recent observed PostgreSQL pool acquire latency in milliseconds.",
        pool.acquire_latency_ms,
    );
    write_counter(
        &mut body,
        "fun_backend_db_pool_acquire_timeout_total",
        "Observed PostgreSQL pool acquire timeouts.",
        pool.acquire_timeout_count,
    );
    write_counter(
        &mut body,
        "fun_backend_rate_limit_allowed_total",
        "Allowed abuse-control checks.",
        rate_limit.allowed_total,
    );
    write_counter(
        &mut body,
        "fun_backend_rate_limit_denied_total",
        "Denied abuse-control checks.",
        rate_limit.denied_total,
    );
    write_gauge(
        &mut body,
        "fun_backend_rate_limit_backend_latency_ms",
        "Most recent abuse-control backend latency in milliseconds.",
        rate_limit.backend_latency_ms,
    );
    write_gauge(
        &mut body,
        "fun_backend_rate_limit_fallback_mode_active",
        "Whether the abuse limiter is using local fallback mode.",
        rate_limit.fallback_mode_active,
    );
    body
}

fn write_gauge(body: &mut String, name: &'static str, help: &'static str, value: u64) {
    write_metric(body, name, help, "gauge", value);
}

fn write_counter(body: &mut String, name: &'static str, help: &'static str, value: u64) {
    write_metric(body, name, help, "counter", value);
}

fn write_metric(
    body: &mut String,
    name: &'static str,
    help: &'static str,
    metric_type: &'static str,
    value: u64,
) {
    let _ = writeln!(body, "# HELP {name} {help}");
    let _ = writeln!(body, "# TYPE {name} {metric_type}");
    let _ = writeln!(body, "{name} {value}");
}

#[cfg(test)]
mod tests {
    use super::{live_response, write_gauge};

    #[test]
    fn liveness_response_has_no_database_fields() {
        let response = live_response(42);
        let body = serde_json::to_value(response).unwrap();

        assert_eq!(body["status"], "live");
        assert_eq!(body["service"], "fun-backend");
        assert!(body.get("database").is_none());
        assert!(body.get("migration_version").is_none());
    }

    #[test]
    fn metrics_output_exposes_pool_saturation_gauges() {
        let mut body = String::new();
        write_gauge(
            &mut body,
            "fun_backend_db_pool_active_connections",
            "active",
            3,
        );

        assert!(body.contains("# TYPE fun_backend_db_pool_active_connections gauge"));
        assert!(body.contains("fun_backend_db_pool_active_connections 3"));
    }
}
