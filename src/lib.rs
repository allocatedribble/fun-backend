mod accounts;
mod admin_roles;
mod auth;
pub mod authorization;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
mod frontend;
mod history;
mod http;
mod idempotency;
pub mod lifecycle;
mod metadata;
pub mod model;
mod observability;
mod observer_bridge;
pub mod passwords;
mod profile;
pub mod rate_limit;
pub mod redaction;
mod request_body;
pub mod rotation;
pub mod state;
#[cfg(test)]
mod test_support;
pub mod tokens;
mod validation;
mod warden;
mod wire_api;

pub use observability::{
    TELEMETRY_BUDGET_CLASS as BACKEND_TELEMETRY_BUDGET_CLASS,
    TELEMETRY_RETENTION_CLASS as BACKEND_TELEMETRY_RETENTION_CLASS,
};

use std::sync::Arc;

use fun_data::telemetry::{ProjectTelemetryFunnelConfig, approved_tracing_bridge};
use salvo::{affix_state, http::request::SecureMaxSize, prelude::*};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use crate::{
    config::{Config, RequestBodyLimits},
    state::AppState,
    wire_api::WireApiRoute,
};

pub async fn serve() -> Result<(), error::BackendError> {
    let _ = dotenvy::dotenv();
    install_tracing();

    let config = Arc::new(Config::from_env()?);
    let pool = db::connect(&config).await?;
    db::run_migrations(&pool).await?;
    authorization::seed_default_roles(&pool).await?;
    let state = Arc::new(AppState::try_new(pool, Arc::clone(&config))?);
    let router = router(state);

    tracing::info!(
        target: "fun_backend::lifecycle",
        bind_addr = %config.bind_addr,
        "serving fun backend"
    );
    let acceptor = TcpListener::new(config.bind_addr).bind().await;
    Server::new(acceptor).serve(router).await;
    Ok(())
}

fn install_tracing() {
    let (_funnel, telemetry_layer) =
        approved_tracing_bridge(ProjectTelemetryFunnelConfig::release(0));
    tracing_subscriber::registry()
        .with(EnvFilter::from_default_env())
        .with(tracing_subscriber::fmt::layer().with_target(true).compact())
        .with(telemetry_layer)
        .init();
}

fn router(state: Arc<AppState>) -> Router {
    let body_limits = state.config.request_body_limits;
    let mut api = api_router(body_limits, wire_api::public_path);
    if state.config.enable_readable_api_routes {
        api = api.push(api_router(body_limits, wire_api::readable_path));
    }

    Router::new()
        .hoop(affix_state::inject(state))
        .hoop(observability::RequestObservability)
        .push(Router::with_path("metrics").get(http::metrics))
        .push(api)
        .push(
            Router::with_path("{**wire_path}")
                .get(wire_api::dispatch_warden_wire_route)
                .post(wire_api::dispatch_warden_wire_route),
        )
        .push(frontend::router())
}

fn api_router(
    body_limits: RequestBodyLimits,
    path: impl Fn(WireApiRoute) -> &'static str + Copy,
) -> Router {
    Router::new()
        .hoop(SecureMaxSize::new(body_limits.max_json_body_bytes()))
        .push(Router::with_path(path(WireApiRoute::Health)).get(http::ready))
        .push(Router::with_path(path(WireApiRoute::HealthLive)).get(http::live))
        .push(Router::with_path(path(WireApiRoute::HealthReady)).get(http::ready))
        .push(Router::with_path(path(WireApiRoute::Metrics)).get(http::metrics))
        .push(
            Router::with_path(path(WireApiRoute::AccountRegister)).post(accounts::register_account),
        )
        .push(
            Router::with_path(path(WireApiRoute::AccountVerifyEmail)).post(accounts::verify_email),
        )
        .push(Router::with_path(path(WireApiRoute::AccountLogin)).post(accounts::login_account))
        .push(Router::with_path(path(WireApiRoute::AuthTicketIssue)).post(auth::request_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthTicketVerify)).post(auth::verify_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthTicketRevoke)).post(auth::revoke_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthLogout)).post(auth::logout))
        .push(Router::with_path(path(WireApiRoute::ProfileMe)).get(auth::profile_me))
        .push(
            Router::with_path(path(WireApiRoute::ProfileCapabilities))
                .get(auth::profile_capabilities),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenWireRoutes))
                .get(wire_api::issue_warden_wire_routes),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverRoutes))
                .get(observer_bridge::route_discovery),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverArtifactsCollection))
                .get(observer_bridge::list_artifacts)
                .post(observer_bridge::register_artifact),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverArtifactDetail))
                .get(observer_bridge::get_artifact),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverArtifactRaw))
                .get(observer_bridge::get_raw_artifact),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverTelemetryBundles))
                .post(observer_bridge::ingest_telemetry_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverTelemetryBundleDetail))
                .get(observer_bridge::read_telemetry_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverTelemetryBundleRaw))
                .get(observer_bridge::download_telemetry_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverReportsCollection))
                .get(observer_bridge::list_reports),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverReportGenerate))
                .post(observer_bridge::generate_report),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverReportDetail))
                .get(observer_bridge::get_report),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverBenchmarkRuns))
                .get(observer_bridge::list_benchmark_runs),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverBenchmarkBundles))
                .post(observer_bridge::ingest_benchmark_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverBenchmarkRunDetail))
                .get(observer_bridge::get_benchmark_run),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverBenchmarkCompare))
                .get(observer_bridge::compare_benchmarks),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDiagnosticBundles))
                .post(observer_bridge::ingest_diagnostic_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDx12Parity))
                .get(observer_bridge::dx12_parity),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDx12Regression))
                .get(observer_bridge::dx12_regression),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDatasetsCollection))
                .post(observer_bridge::register_dataset),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDatasetSummary))
                .get(observer_bridge::dataset_summary),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverDatasetTable))
                .get(observer_bridge::dataset_table),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminObserverWardenWorkflowBundles))
                .post(observer_bridge::ingest_warden_workflow_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminUserRoleGrant))
                .post(admin_roles::grant_user_role),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminUserRoleRevoke))
                .delete(admin_roles::revoke_user_role),
        )
}
