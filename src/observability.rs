use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use salvo::{
    Depot, FlowCtrl, Handler, Request, Response, async_trait,
    http::{HeaderValue, StatusCode},
};
use uuid::Uuid;

use crate::{
    error::BackendError, http::state_from_depot, tokens::LookupHasher, warden::digest_prefix,
};

pub const TELEMETRY_BUDGET_CLASS: &str = "HotPathCounters";
pub const TELEMETRY_RETENTION_CLASS: &str = "KeepSummary";

const REQUEST_ID_HEADER: &str = "x-request-id";
const REQUEST_ORIGIN_HEADER: &str = "x-fun-request-origin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(Uuid);

impl RequestId {
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl std::fmt::Display for RequestId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone)]
pub struct ObservedActor {
    actor_id: String,
    account_hash_prefix: String,
    auth_kind: &'static str,
}

#[derive(Debug, Default)]
pub struct BackendMetrics {
    auth_registration_attempt_total: AtomicU64,
    auth_registration_duplicate_total: AtomicU64,
    auth_login_success_total: AtomicU64,
    auth_login_failure_total: AtomicU64,
    auth_ticket_issue_success_total: AtomicU64,
    auth_ticket_issue_failure_total: AtomicU64,
    warden_challenge_issued_total: AtomicU64,
    warden_attestation_accept_total: AtomicU64,
    warden_attestation_reject_total: AtomicU64,
    warden_artifact_upload_total: AtomicU64,
    warden_artifact_upload_bytes_total: AtomicU64,
    admin_user_search_total: AtomicU64,
    admin_user_search_latency_ms_total: AtomicU64,
    admin_user_search_result_empty_total: AtomicU64,
    admin_user_search_result_small_total: AtomicU64,
    admin_user_search_result_medium_total: AtomicU64,
    admin_user_search_result_large_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendMetricsSnapshot {
    pub auth_registration_attempt_total: u64,
    pub auth_registration_duplicate_total: u64,
    pub auth_login_success_total: u64,
    pub auth_login_failure_total: u64,
    pub auth_ticket_issue_success_total: u64,
    pub auth_ticket_issue_failure_total: u64,
    pub warden_challenge_issued_total: u64,
    pub warden_attestation_accept_total: u64,
    pub warden_attestation_reject_total: u64,
    pub warden_artifact_upload_total: u64,
    pub warden_artifact_upload_bytes_total: u64,
    pub admin_user_search_total: u64,
    pub admin_user_search_latency_ms_total: u64,
    pub admin_user_search_result_empty_total: u64,
    pub admin_user_search_result_small_total: u64,
    pub admin_user_search_result_medium_total: u64,
    pub admin_user_search_result_large_total: u64,
}

impl BackendMetrics {
    pub fn record_registration_attempt(&self) {
        self.auth_registration_attempt_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_registration_duplicate(&self) -> u64 {
        self.auth_registration_duplicate_total
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    pub fn record_login_result(&self, success: bool) {
        let metric = if success {
            &self.auth_login_success_total
        } else {
            &self.auth_login_failure_total
        };
        metric.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ticket_issue_result(&self, success: bool) {
        let metric = if success {
            &self.auth_ticket_issue_success_total
        } else {
            &self.auth_ticket_issue_failure_total
        };
        metric.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warden_challenge_issued(&self) {
        self.warden_challenge_issued_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warden_attestation_decision(&self, decision: &str) {
        let metric = if decision == "allow" {
            &self.warden_attestation_accept_total
        } else {
            &self.warden_attestation_reject_total
        };
        metric.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_artifact_upload(&self, byte_len: usize) {
        self.warden_artifact_upload_total
            .fetch_add(1, Ordering::Relaxed);
        self.warden_artifact_upload_bytes_total.fetch_add(
            u64::try_from(byte_len).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub fn record_admin_user_search(&self, latency_ms: u64, result_count: usize) {
        self.admin_user_search_total.fetch_add(1, Ordering::Relaxed);
        self.admin_user_search_latency_ms_total
            .fetch_add(latency_ms, Ordering::Relaxed);
        match result_count {
            0 => &self.admin_user_search_result_empty_total,
            1..=10 => &self.admin_user_search_result_small_total,
            11..=100 => &self.admin_user_search_result_medium_total,
            _ => &self.admin_user_search_result_large_total,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> BackendMetricsSnapshot {
        BackendMetricsSnapshot {
            auth_registration_attempt_total: self
                .auth_registration_attempt_total
                .load(Ordering::Relaxed),
            auth_registration_duplicate_total: self
                .auth_registration_duplicate_total
                .load(Ordering::Relaxed),
            auth_login_success_total: self.auth_login_success_total.load(Ordering::Relaxed),
            auth_login_failure_total: self.auth_login_failure_total.load(Ordering::Relaxed),
            auth_ticket_issue_success_total: self
                .auth_ticket_issue_success_total
                .load(Ordering::Relaxed),
            auth_ticket_issue_failure_total: self
                .auth_ticket_issue_failure_total
                .load(Ordering::Relaxed),
            warden_challenge_issued_total: self
                .warden_challenge_issued_total
                .load(Ordering::Relaxed),
            warden_attestation_accept_total: self
                .warden_attestation_accept_total
                .load(Ordering::Relaxed),
            warden_attestation_reject_total: self
                .warden_attestation_reject_total
                .load(Ordering::Relaxed),
            warden_artifact_upload_total: self.warden_artifact_upload_total.load(Ordering::Relaxed),
            warden_artifact_upload_bytes_total: self
                .warden_artifact_upload_bytes_total
                .load(Ordering::Relaxed),
            admin_user_search_total: self.admin_user_search_total.load(Ordering::Relaxed),
            admin_user_search_latency_ms_total: self
                .admin_user_search_latency_ms_total
                .load(Ordering::Relaxed),
            admin_user_search_result_empty_total: self
                .admin_user_search_result_empty_total
                .load(Ordering::Relaxed),
            admin_user_search_result_small_total: self
                .admin_user_search_result_small_total
                .load(Ordering::Relaxed),
            admin_user_search_result_medium_total: self
                .admin_user_search_result_medium_total
                .load(Ordering::Relaxed),
            admin_user_search_result_large_total: self
                .admin_user_search_result_large_total
                .load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RequestObservability;

#[async_trait]
impl Handler for RequestObservability {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let request_id = ensure_request_id(req);
        let method = req.method().as_str().to_owned();
        let route = req.uri().path().to_owned();
        let started = Instant::now();
        let client_subnet_hash_prefix = state_from_depot(depot)
            .ok()
            .and_then(|state| {
                let client = state.rate_limiter.client_identity(req);
                client
                    .source_subnet_hash(&state.abuse_hasher)
                    .map(|hash| digest_prefix(&hash))
                    .ok()
            })
            .unwrap_or_else(|| "unavailable".to_owned());

        ctrl.call_next(req, depot, res).await;

        let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let status = response_status(res);
        let actor = observed_actor(req);
        let _ = res.add_header(REQUEST_ID_HEADER, request_id.to_string(), true);
        tracing::info!(
            target: "fun_backend::http",
            event = "http.request",
            request_id = %request_id,
            method = method.as_str(),
            route = route.as_str(),
            status = status.as_u16(),
            latency_ms,
            actor_id = actor.as_ref().map(|actor| actor.actor_id.as_str()).unwrap_or("none"),
            actor_auth_kind = actor.as_ref().map(|actor| actor.auth_kind).unwrap_or("none"),
            account_hash_prefix = actor.as_ref().map(|actor| actor.account_hash_prefix.as_str()).unwrap_or("none"),
            client_subnet_hash_prefix = client_subnet_hash_prefix.as_str(),
            "request handled"
        );
    }
}

pub fn observe_authenticated_actor(
    req: &mut Request,
    hasher: &LookupHasher,
    account_id: Uuid,
    actor_id: Uuid,
    auth_kind: &'static str,
) -> Result<(), BackendError> {
    let account_hash = crate::rate_limit::labeled_discriminator(
        hasher,
        "observability_account",
        account_id.as_bytes(),
    )?;
    req.extensions_mut().insert(ObservedActor {
        actor_id: actor_id.to_string(),
        account_hash_prefix: digest_prefix(&account_hash),
        auth_kind,
    });
    Ok(())
}

#[must_use]
pub fn request_id(req: &Request) -> Option<RequestId> {
    req.extensions().get::<RequestId>().copied()
}

#[must_use]
pub fn request_origin(req: &Request, route: &str) -> &'static str {
    match req
        .headers()
        .get(REQUEST_ORIGIN_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some("frontend_probe") => "frontend_probe",
        Some("admin_action") => "admin_action",
        Some("direct_api") => "direct_api",
        _ if crate::wire_api::is_admin_wire_path(route) => "admin_action",
        _ => "direct_api",
    }
}

#[must_use]
pub fn ensure_request_id(req: &mut Request) -> RequestId {
    let request_id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value.trim()).ok())
        .map(RequestId)
        .unwrap_or_else(|| RequestId(Uuid::new_v4()));
    req.extensions_mut().insert(request_id);
    let header = HeaderValue::from_str(&request_id.to_string())
        .expect("UUID request ID must be a valid HTTP header value");
    req.headers_mut().insert(REQUEST_ID_HEADER, header);
    request_id
}

fn observed_actor(req: &Request) -> Option<ObservedActor> {
    req.extensions().get::<ObservedActor>().cloned()
}

fn response_status(res: &Response) -> StatusCode {
    res.status_code.unwrap_or(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use salvo::{prelude::Router, test::TestClient};

    use super::{ensure_request_id, request_id, request_origin};

    #[test]
    fn request_id_is_uuid_and_reused_when_valid() {
        let expected = uuid::Uuid::new_v4();
        let mut req = TestClient::get("http://127.0.0.1/a7/r4")
            .add_header("x-request-id", expected.to_string(), true)
            .build();

        let observed = ensure_request_id(&mut req);

        assert_eq!(observed.as_uuid(), expected);
        assert_eq!(request_id(&req).unwrap().as_uuid(), expected);
    }

    #[test]
    fn invalid_request_id_is_replaced() {
        let mut req = TestClient::get("http://127.0.0.1/a7/r4")
            .add_header("x-request-id", "raw attacker value", true)
            .build();

        let observed = ensure_request_id(&mut req);

        assert_ne!(observed.to_string(), "raw attacker value");
        assert_eq!(
            req.headers().get("x-request-id").unwrap().to_str().unwrap(),
            observed.to_string()
        );
    }

    #[test]
    fn request_origin_is_bounded_to_safe_labels() {
        let admin_path = format!(
            "/{}",
            crate::wire_api::public_path(crate::wire_api::WireApiRoute::AdminUserRoleGrant)
                .replace("<subject_id>", "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa")
        );
        let direct = TestClient::get("http://127.0.0.1/x1111111111111111").build();
        let admin = TestClient::get(format!("http://127.0.0.1{admin_path}")).build();
        let probe = TestClient::get(format!("http://127.0.0.1{admin_path}"))
            .add_header("x-fun-request-origin", "frontend_probe", true)
            .build();

        assert_eq!(request_origin(&direct, "/x1111111111111111"), "direct_api");
        assert_eq!(request_origin(&admin, &admin_path), "admin_action");
        assert_eq!(request_origin(&probe, &admin_path), "frontend_probe");
    }

    #[tokio::test]
    async fn request_middleware_adds_response_header_without_state() {
        #[salvo::handler]
        async fn ok() -> &'static str {
            "ok"
        }

        let service = salvo::Service::new(
            Router::with_path("test")
                .hoop(super::RequestObservability)
                .get(ok),
        );
        let response = TestClient::get("http://127.0.0.1/test")
            .send(&service)
            .await;

        assert!(response.headers().get("x-request-id").is_some());
    }
}
