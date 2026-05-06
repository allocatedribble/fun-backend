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

use std::sync::Arc;

use salvo::{affix_state, http::request::SecureMaxSize, prelude::*};
use tracing_subscriber::EnvFilter;

use crate::{
    config::{Config, RequestBodyLimits},
    state::AppState,
    wire_api::WireApiRoute,
};

pub async fn serve() -> Result<(), error::BackendError> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_target(true)
        .compact()
        .init();

    let config = Arc::new(Config::from_env()?);
    let pool = db::connect(&config).await?;
    db::run_migrations(&pool).await?;
    authorization::seed_default_roles(&pool).await?;
    let state = Arc::new(AppState::new(pool, Arc::clone(&config)));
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
            Router::with_path(path(WireApiRoute::AdminUserRoleGrant))
                .post(admin_roles::grant_user_role),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminUserRoleRevoke))
                .delete(admin_roles::revoke_user_role),
        )
}
