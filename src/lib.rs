mod accounts;
mod admin_roles;
mod auth;
pub mod authorization;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod fling_adapter;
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
mod routes;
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
    let api = Router::new().hoop(SecureMaxSize::new(body_limits.max_json_body_bytes()));
    let api = routes::health::register(api, path);
    let api = routes::accounts::register(api, path);
    let api = routes::auth::register(api, path);
    let api = routes::profile::register(api, path);
    let api = routes::warden::register(api, path);
    let api = routes::observer::register(api, path);
    routes::admin::register(api, path)
}
