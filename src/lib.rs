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

use std::sync::Arc;

use salvo::{affix_state, http::request::SecureMaxSize, prelude::*};
use tracing_subscriber::EnvFilter;

use crate::{config::Config, state::AppState};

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
    let api = Router::with_path("api")
        .hoop(SecureMaxSize::new(body_limits.max_json_body_bytes()))
        .push(Router::with_path("health").get(http::ready))
        .push(Router::with_path("health/live").get(http::live))
        .push(Router::with_path("health/ready").get(http::ready))
        .push(Router::with_path("metrics").get(http::metrics))
        .push(Router::with_path("account/register").post(accounts::register_account))
        .push(Router::with_path("account/verify-email").post(accounts::verify_email))
        .push(Router::with_path("account/login").post(accounts::login_account))
        .push(Router::with_path("auth/ticket").post(auth::request_ticket))
        .push(Router::with_path("auth/ticket/verify").post(auth::verify_ticket))
        .push(Router::with_path("auth/ticket/revoke").post(auth::revoke_ticket))
        .push(Router::with_path("auth/logout").post(auth::logout))
        .push(Router::with_path("profile/me").get(auth::profile_me))
        .push(Router::with_path("profile/capabilities").get(auth::profile_capabilities))
        .push(Router::with_path("warden/challenge").post(warden::challenge::issue_challenge))
        .push(Router::with_path("warden/attest").post(warden::attest::submit_attestation))
        .push(
            Router::with_path("warden/variant/catalog")
                .post(warden::variant_service::issue_variant_catalog),
        )
        .push(
            Router::with_path("warden/variant/ticket")
                .post(warden::variant_service::issue_variant_ticket),
        )
        .push(
            Router::with_path("warden/vm-program/unlock")
                .post(warden::variant_service::issue_vm_program_unlock),
        )
        .push(
            Router::with_path("warden/vm-program/bundle/<package>/<strategy>")
                .get(warden::variant_service::get_vm_program_bundle),
        )
        .push(
            Router::with_path("warden/equivalence/report")
                .post(warden::variant_service::submit_equivalence_report),
        )
        .push(
            Router::with_path("warden/runtime/evidence")
                .post(warden::variant_service::submit_runtime_evidence),
        )
        .push(
            Router::with_path("admin/users/<subject_id>/roles").post(admin_roles::grant_user_role),
        )
        .push(
            Router::with_path("admin/users/<subject_id>/roles/<role_name>")
                .delete(admin_roles::revoke_user_role),
        )
        .push(
            Router::with_path("admin/warden")
                .push(Router::with_path("users").get(warden::admin::list_users))
                .push(Router::with_path("users/<subject_id>").get(warden::admin::get_user))
                .push(
                    Router::with_path("users/<subject_id>/block")
                        .post(warden::admin::block_account),
                )
                .push(
                    Router::with_path("accounts/<subject_id>/block")
                        .post(warden::admin::block_account),
                )
                .push(
                    Router::with_path("devices/<device_subject_id>")
                        .get(warden::device_subjects::get_device),
                )
                .push(
                    Router::with_path("devices/<device_subject_id>/block")
                        .post(warden::admin::block_device),
                )
                .push(
                    Router::with_path("devices/<device_subject_id>/unblock")
                        .post(warden::admin::unblock_device),
                )
                .push(
                    Router::with_path("devices/<device_subject_id>/unblock-request")
                        .post(warden::admin::request_device_unblock),
                )
                .push(
                    Router::with_path("flags/<flag_id>/resolve").post(warden::admin::resolve_flag),
                )
                .push(
                    Router::with_path("artifacts")
                        .hoop(SecureMaxSize::new(
                            body_limits.max_artifact_json_body_bytes(),
                        ))
                        .post(warden::artifacts::upload_artifact)
                        .get(warden::artifacts::list_artifacts),
                )
                .push(
                    Router::with_path("artifacts/<artifact_id>")
                        .get(warden::artifacts::get_artifact),
                ),
        );

    Router::new()
        .hoop(affix_state::inject(state))
        .hoop(observability::RequestObservability)
        .push(Router::with_path("metrics").get(http::metrics))
        .push(api)
        .push(frontend::router())
}
