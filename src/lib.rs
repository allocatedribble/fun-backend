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
    wire_api::{DEFAULT_WARDEN_WIRE_VARIANT_ID, WireApiRoute},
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
    for variant in wire_api::warden_wire_variants() {
        if variant.id == DEFAULT_WARDEN_WIRE_VARIANT_ID {
            continue;
        }
        let variant_id = variant.id;
        api = api.push(warden_variant_api_router(body_limits, |route| {
            wire_api::warden_variant_path(route, variant_id)
                .expect("generated Warden variant must contain every Warden route")
        }));
    }

    Router::new()
        .hoop(affix_state::inject(state))
        .hoop(observability::RequestObservability)
        .push(Router::with_path("metrics").get(http::metrics))
        .push(api)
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
        .push(warden_variant_api_router(body_limits, path))
        .push(
            Router::with_path(path(WireApiRoute::AdminUserRoleGrant))
                .post(admin_roles::grant_user_role),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminUserRoleRevoke))
                .delete(admin_roles::revoke_user_role),
        )
}

fn warden_variant_api_router(
    body_limits: RequestBodyLimits,
    path: impl Fn(WireApiRoute) -> &'static str + Copy,
) -> Router {
    Router::new()
        .hoop(SecureMaxSize::new(body_limits.max_json_body_bytes()))
        .push(
            Router::with_path(path(WireApiRoute::WardenChallenge))
                .post(warden::challenge::issue_challenge),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenAttest))
                .post(warden::attest::submit_attestation),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenVariantCatalog))
                .post(warden::variant_service::issue_variant_catalog),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenVariantTicket))
                .post(warden::variant_service::issue_variant_ticket),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenVmProgramUnlock))
                .post(warden::variant_service::issue_vm_program_unlock),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenVmProgramBundle))
                .get(warden::variant_service::get_vm_program_bundle),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenEquivalenceReport))
                .post(warden::variant_service::submit_equivalence_report),
        )
        .push(
            Router::with_path(path(WireApiRoute::WardenRuntimeEvidence))
                .post(warden::variant_service::submit_runtime_evidence),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenUsersList))
                .get(warden::admin::list_users),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenUserDetail))
                .get(warden::admin::get_user),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenUserBlock))
                .post(warden::admin::block_account),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenAccountBlock))
                .post(warden::admin::block_account),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenDeviceDetail))
                .get(warden::device_subjects::get_device),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenDeviceBlock))
                .post(warden::admin::block_device),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenDeviceUnblock))
                .post(warden::admin::unblock_device),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenDeviceUnblockRequest))
                .post(warden::admin::request_device_unblock),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenFlagResolve))
                .post(warden::admin::resolve_flag),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenArtifactsCollection))
                .hoop(SecureMaxSize::new(
                    body_limits.max_artifact_json_body_bytes(),
                ))
                .post(warden::artifacts::upload_artifact)
                .get(warden::artifacts::list_artifacts),
        )
        .push(
            Router::with_path(path(WireApiRoute::AdminWardenArtifactDetail))
                .get(warden::artifacts::get_artifact),
        )
}
