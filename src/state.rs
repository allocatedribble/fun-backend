use std::{sync::Arc, time::Instant};

use fun_observer_core::ObserverCore;
use sqlx::PgPool;

use crate::{
    config::Config,
    crypto::CryptoRegistry,
    db::DbPoolMetrics,
    error::BackendError,
    observability::BackendMetrics,
    passwords::PasswordWorkQueue,
    rate_limit::AbuseRateLimiter,
    tokens::{LookupHasher, WardenHmacKeys},
    warden::{stores::WardenVariantStoreDurability, variant_service::WardenVariantServiceState},
    wire_api::{WardenRouteNonceReplayCache, WardenRouteVariantCache},
};

#[derive(Debug, Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub crypto: CryptoRegistry,
    pub token_hasher: LookupHasher,
    pub email_lookup_hasher: LookupHasher,
    pub abuse_hasher: LookupHasher,
    pub warden_hmac: WardenHmacKeys,
    pub warden_variants: Arc<WardenVariantServiceState>,
    pub observer: Arc<ObserverCore>,
    pub password_work_queue: Arc<PasswordWorkQueue>,
    pub rate_limiter: AbuseRateLimiter,
    pub db_pool_metrics: DbPoolMetrics,
    pub metrics: Arc<BackendMetrics>,
    pub warden_route_nonce_cache: Arc<WardenRouteNonceReplayCache>,
    pub warden_route_variant_cache: Arc<WardenRouteVariantCache>,
    started_at: Instant,
}

impl AppState {
    #[must_use]
    pub fn new(pool: PgPool, config: Arc<Config>) -> Self {
        Self::try_new(pool, config).expect("observer storage must initialize")
    }

    pub fn try_new(pool: PgPool, config: Arc<Config>) -> Result<Self, BackendError> {
        let observer =
            ObserverCore::new_local(config.observer_storage_root.clone()).map_err(|_error| {
                BackendError::Config("observer local object store could not initialize.".to_owned())
            })?;
        let warden_hmac = WardenHmacKeys::derive(config.warden_root_key);
        let abuse_hasher = warden_hmac
            .hasher(crate::tokens::WardenHmacDomain::AbuseDiscriminator)
            .clone();
        let warden_variants = Arc::new(WardenVariantServiceState::default());
        enforce_runtime_durability_guard(config.dev_mode, warden_variants.store_durability())?;
        Ok(Self {
            pool,
            crypto: CryptoRegistry::from_config(&config),
            token_hasher: LookupHasher::new(config.token_hash_key),
            email_lookup_hasher: LookupHasher::new(config.email_lookup_key),
            abuse_hasher,
            warden_hmac,
            warden_variants,
            observer: Arc::new(observer),
            password_work_queue: Arc::new(PasswordWorkQueue::new(config.password_work)),
            rate_limiter: AbuseRateLimiter::with_config(config.rate_limiter.clone()),
            db_pool_metrics: DbPoolMetrics::default(),
            metrics: Arc::new(BackendMetrics::default()),
            warden_route_nonce_cache: Arc::new(WardenRouteNonceReplayCache::default()),
            warden_route_variant_cache: Arc::new(WardenRouteVariantCache::default()),
            config,
            started_at: Instant::now(),
        })
    }

    #[must_use]
    pub fn uptime_ms(&self) -> u128 {
        self.started_at.elapsed().as_millis()
    }
}

/// Enforce that production startup uses a durable Warden variant store. The
/// only currently shipped store is the in-memory `EphemeralDevOnly` backend,
/// so production deploys must opt in to dev mode (`FUN_BACKEND_DEV_MODE=true`)
/// until a durable store is wired. Returning an error here makes startup fail
/// loudly rather than silently serving Warden traffic from a process-local
/// catalog that disappears on every restart.
fn enforce_runtime_durability_guard(
    dev_mode: bool,
    durability: WardenVariantStoreDurability,
) -> Result<(), BackendError> {
    if dev_mode || durability.production_safe() {
        return Ok(());
    }
    Err(BackendError::Config(
        "Warden variant store is EphemeralDevOnly but FUN_BACKEND_DEV_MODE=true is not set; \
         production startup requires a durable Warden variant store backend."
            .to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{WardenVariantStoreDurability, enforce_runtime_durability_guard};

    #[test]
    fn ephemeral_store_in_production_fails_runtime_guard() {
        let result =
            enforce_runtime_durability_guard(false, WardenVariantStoreDurability::EphemeralDevOnly);
        let error = result.expect_err("ephemeral store in production must fail startup");
        // The public-facing safe_message must not echo any internal store
        // identifiers; the inner Config error string is for operators.
        assert_eq!(error.code(), "configuration_error");
    }

    #[test]
    fn ephemeral_store_in_dev_mode_passes_runtime_guard() {
        assert!(
            enforce_runtime_durability_guard(true, WardenVariantStoreDurability::EphemeralDevOnly)
                .is_ok()
        );
    }

    #[test]
    fn durable_store_passes_runtime_guard_regardless_of_dev_mode() {
        assert!(
            enforce_runtime_durability_guard(false, WardenVariantStoreDurability::Durable).is_ok()
        );
        assert!(
            enforce_runtime_durability_guard(true, WardenVariantStoreDurability::Durable).is_ok()
        );
    }
}
