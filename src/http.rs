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
pub(crate) struct HealthLiveResponse {
    pub(crate) status: &'static str,
    pub(crate) service: &'static str,
    pub(crate) uptime_ms: u128,
}

#[derive(Debug, Serialize)]
pub(crate) struct HealthReadyResponse {
    pub(crate) status: &'static str,
    pub(crate) service: &'static str,
    pub(crate) database: &'static str,
    pub(crate) migration_version: Option<i64>,
    pub(crate) expected_migration_version: i64,
    pub(crate) migrations_applied: bool,
    pub(crate) crypto_config: &'static str,
    pub(crate) rate_limiter: &'static str,
    pub(crate) pool: PoolHealthResponse,
    pub(crate) uptime_ms: u128,
}

#[derive(Debug, Serialize)]
pub(crate) struct PoolHealthResponse {
    pub(crate) max_connections: u32,
    pub(crate) min_connections: u32,
    pub(crate) size: u32,
    pub(crate) active: u32,
    pub(crate) idle: u32,
    pub(crate) acquire_latency_ms: u64,
    pub(crate) acquire_timeout_count: u64,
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

pub(crate) fn live_response(uptime_ms: u128) -> HealthLiveResponse {
    HealthLiveResponse {
        status: "live",
        service: "fun-backend",
        uptime_ms,
    }
}

pub(crate) async fn ready_response(state: &AppState) -> Result<HealthReadyResponse, BackendError> {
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

pub(crate) fn metrics_text(state: &AppState) -> String {
    let pool = state
        .db_pool_metrics
        .snapshot(&state.pool, state.config.db_pool);
    let rate_limit = state.rate_limiter.metrics_snapshot();
    let backend = state.metrics.snapshot();
    let password = state.password_work_queue.metrics_snapshot();
    let crypto = state.crypto.metrics_snapshot();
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
    write_rate_limit_bucket_counters(&mut body, &rate_limit.bucket_totals);
    write_counter(
        &mut body,
        "fun_backend_auth_registration_attempt_total",
        "Observed public registration attempts.",
        backend.auth_registration_attempt_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_registration_duplicate_total",
        "Suppressed duplicate registration attempts.",
        backend.auth_registration_duplicate_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_login_success_total",
        "Successful account login attempts.",
        backend.auth_login_success_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_login_failure_total",
        "Failed account login attempts.",
        backend.auth_login_failure_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_ticket_issue_success_total",
        "Successful scoped ticket issuance attempts.",
        backend.auth_ticket_issue_success_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_ticket_issue_failure_total",
        "Failed scoped ticket issuance attempts.",
        backend.auth_ticket_issue_failure_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_queue_wait_micros_total",
        "Total time spent waiting for password worker capacity.",
        password.queue_wait_micros_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_hash_micros_total",
        "Total blocking password hash work time.",
        password.hash_micros_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_verify_micros_total",
        "Total blocking password verification work time.",
        password.verify_micros_total,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_hash_total",
        "Completed password hash work items.",
        password.hash_count,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_verify_total",
        "Completed password verification work items.",
        password.verify_count,
    );
    write_counter(
        &mut body,
        "fun_backend_auth_password_saturation_rejected_total",
        "Password work items rejected because worker capacity was exhausted.",
        password.rejected_due_to_saturation,
    );
    write_gauge(
        &mut body,
        "fun_backend_auth_password_current_in_flight",
        "Current password work items running on blocking workers.",
        password.current_in_flight as u64,
    );
    write_gauge(
        &mut body,
        "fun_backend_auth_password_max_in_flight",
        "Maximum observed concurrent password work items.",
        password.max_in_flight as u64,
    );
    write_counter(
        &mut body,
        "fun_backend_warden_challenge_issued_total",
        "Warden challenges issued.",
        backend.warden_challenge_issued_total,
    );
    write_counter(
        &mut body,
        "fun_backend_warden_attestation_accept_total",
        "Warden attestations accepted for admission.",
        backend.warden_attestation_accept_total,
    );
    write_counter(
        &mut body,
        "fun_backend_warden_attestation_reject_total",
        "Warden attestations rejected or restricted.",
        backend.warden_attestation_reject_total,
    );
    write_counter(
        &mut body,
        "fun_backend_warden_artifact_upload_total",
        "Warden artifact upload records stored.",
        backend.warden_artifact_upload_total,
    );
    write_counter(
        &mut body,
        "fun_backend_warden_artifact_upload_bytes_total",
        "Total accepted Warden artifact bytes.",
        backend.warden_artifact_upload_bytes_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_total",
        "Admin Warden user search requests.",
        backend.admin_user_search_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_latency_ms_total",
        "Total observed admin Warden user search latency in milliseconds.",
        backend.admin_user_search_latency_ms_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_result_empty_total",
        "Admin Warden user searches returning zero users.",
        backend.admin_user_search_result_empty_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_result_small_total",
        "Admin Warden user searches returning one to ten users.",
        backend.admin_user_search_result_small_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_result_medium_total",
        "Admin Warden user searches returning eleven to one hundred users.",
        backend.admin_user_search_result_medium_total,
    );
    write_counter(
        &mut body,
        "fun_backend_admin_user_search_result_large_total",
        "Admin Warden user searches returning more than one hundred users.",
        backend.admin_user_search_result_large_total,
    );
    write_gauge_with_labels(
        &mut body,
        "fun_backend_crypto_active_data_key_info",
        "Active data encryption key identifier as a safe operational label.",
        &[("key_id", state.crypto.active_key_id())],
        1,
    );
    write_counter(
        &mut body,
        "fun_backend_crypto_decrypt_missing_key_total",
        "Decrypt attempts that referenced unavailable key material.",
        crypto.decrypt_missing_key_total,
    );
    write_counter(
        &mut body,
        "fun_backend_crypto_decrypt_failure_total",
        "Decrypt attempts that failed with available key material.",
        crypto.decrypt_failure_total,
    );
    body
}

fn write_gauge(body: &mut String, name: &'static str, help: &'static str, value: u64) {
    write_metric(body, name, help, "gauge", &[], value);
}

fn write_counter(body: &mut String, name: &'static str, help: &'static str, value: u64) {
    write_metric(body, name, help, "counter", &[], value);
}

fn write_gauge_with_labels(
    body: &mut String,
    name: &'static str,
    help: &'static str,
    labels: &[(&str, &str)],
    value: u64,
) {
    write_metric(body, name, help, "gauge", labels, value);
}

fn write_rate_limit_bucket_counters(
    body: &mut String,
    buckets: &[crate::rate_limit::RateLimitBucketMetricSnapshot],
) {
    write_rate_limit_bucket_counter(
        body,
        buckets,
        "allowed",
        "fun_backend_rate_limit_allowed_by_bucket_total",
    );
    write_rate_limit_bucket_counter(
        body,
        buckets,
        "denied",
        "fun_backend_rate_limit_denied_by_bucket_total",
    );
}

fn write_rate_limit_bucket_counter(
    body: &mut String,
    buckets: &[crate::rate_limit::RateLimitBucketMetricSnapshot],
    decision: &'static str,
    metric_name: &'static str,
) {
    let mut wrote_header = false;
    for bucket in buckets.iter().filter(|bucket| bucket.decision == decision) {
        if !wrote_header {
            write_metric_header(
                body,
                metric_name,
                "Abuse-control checks by endpoint and bucket type.",
                "counter",
            );
            wrote_header = true;
        }
        write_metric_sample(
            body,
            metric_name,
            &[
                ("endpoint", bucket.endpoint),
                ("bucket_type", bucket.bucket_type),
            ],
            bucket.total,
        );
    }
}

fn write_metric(
    body: &mut String,
    name: &'static str,
    help: &'static str,
    metric_type: &'static str,
    labels: &[(&str, &str)],
    value: u64,
) {
    write_metric_header(body, name, help, metric_type);
    write_metric_sample(body, name, labels, value);
}

fn write_metric_header(
    body: &mut String,
    name: &'static str,
    help: &'static str,
    metric_type: &'static str,
) {
    let _ = writeln!(body, "# HELP {name} {help}");
    let _ = writeln!(body, "# TYPE {name} {metric_type}");
}

fn write_metric_sample(body: &mut String, name: &'static str, labels: &[(&str, &str)], value: u64) {
    let _ = write!(body, "{name}");
    write_labels(body, labels);
    let _ = writeln!(body, " {value}");
}

fn write_labels(body: &mut String, labels: &[(&str, &str)]) {
    if labels.is_empty() {
        return;
    }
    body.push('{');
    for (index, (key, value)) in labels.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        let _ = write!(body, "{key}=\"");
        write_escaped_label_value(body, value);
        body.push('"');
    }
    body.push('}');
}

fn write_escaped_label_value(body: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '\\' => body.push_str("\\\\"),
            '"' => body.push_str("\\\""),
            '\n' => body.push_str("\\n"),
            _ => body.push(character),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{config::RegistrationDefaultRole, test_support};

    use super::{live_response, metrics_text, write_gauge, write_gauge_with_labels};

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

    #[test]
    fn metric_labels_are_escaped() {
        let mut body = String::new();
        write_gauge_with_labels(
            &mut body,
            "fun_backend_test_info",
            "test",
            &[("key_id", "v1\"\\\n")],
            1,
        );

        assert!(body.contains("fun_backend_test_info{key_id=\"v1\\\"\\\\\\n\"} 1"));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn metrics_output_uses_secret_safe_names(pool: sqlx::PgPool) {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false)
            .await
            .unwrap();
        state.metrics.record_registration_attempt();
        state.metrics.record_ticket_issue_result(false);

        let body = metrics_text(&state);

        assert!(body.contains("fun_backend_crypto_active_data_key_info{key_id=\"v1\"} 1"));
        for forbidden in [
            "session_token",
            "ticket_token",
            "ticket_id",
            "authorization",
            "verification_token",
            "admission_ticket",
            "raw_evidence",
            "email_lookup_hash",
        ] {
            assert!(
                !body.contains(forbidden),
                "metrics output exposed forbidden field name: {forbidden}"
            );
        }
    }
}
