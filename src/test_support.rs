use std::{collections::BTreeMap, sync::Arc};

use sqlx::PgPool;

use crate::{
    authorization,
    config::{
        Config, DataRetentionPolicy, RegistrationDefaultRole, RequestBodyLimits,
        WardenRouteVariantConfig,
    },
    db::DbPoolConfig,
    error::BackendError,
    passwords::PasswordWorkConfig,
    rate_limit::AbuseRateLimiterConfig,
    state::AppState,
};

pub async fn app_state(
    pool: PgPool,
    registration_default_role: RegistrationDefaultRole,
    dev_return_verification_token: bool,
) -> Result<AppState, BackendError> {
    authorization::seed_default_roles(&pool).await?;
    AppState::try_new(
        pool,
        Arc::new(config(
            registration_default_role,
            dev_return_verification_token,
        )),
    )
}

pub(crate) fn config(
    registration_default_role: RegistrationDefaultRole,
    dev_return_verification_token: bool,
) -> Config {
    let mut data_keys = BTreeMap::new();
    data_keys.insert("v1".to_owned(), *b"fun-backend-dev-data-key-0000001");
    Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "http://127.0.0.1:0".to_owned(),
        database_url: "postgres://unused".to_owned(),
        token_hash_key: *b"0123456789abcdef0123456789abcdef",
        email_lookup_key: *b"fedcba9876543210fedcba9876543210",
        warden_root_key: *b"fun-warden-root-key-dev-00000001",
        data_keys,
        active_data_key_id: "v1".to_owned(),
        // Tests run on loopback with the in-memory Warden variant store, so
        // dev_mode is the only configuration that lets `AppState::try_new`
        // pass the runtime durability guard.
        dev_mode: true,
        dev_return_verification_token,
        registration_default_role,
        db_pool: DbPoolConfig::test_fast(),
        password_work: PasswordWorkConfig::test_fast(),
        rate_limiter: AbuseRateLimiterConfig::test_in_memory(),
        request_body_limits: RequestBodyLimits::production_default().unwrap(),
        observer_storage_root: "target/fun-backend-test-observer".to_owned(),
        warden_route_variants: WardenRouteVariantConfig::test_default(),
        retention_policy: DataRetentionPolicy::production_default().unwrap(),
        enable_readable_api_routes: false,
    }
}
