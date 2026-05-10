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

/// Root composition object held by every Salvo handler via `affix_state`.
///
/// AppState is the gravitational pull warned against in the project quality
/// audit: handlers reach into 16 fields covering persistence, configuration,
/// HTTP-level cryptographic services, observability, application services,
/// and Warden domain caches. The fields below are grouped by concern so a
/// future split into focused substates (`WardenAppState`, `RateLimitState`,
/// etc.) has an obvious starting line. Until that split lands, new service
/// functions should accept the narrowest dependency set they need rather
/// than the full `&AppState`.
#[derive(Debug, Clone)]
pub struct AppState {
    // -- persistence + configuration -----------------------------------
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub crypto: CryptoRegistry,

    // -- HTTP-level shared dependencies (token + email lookup hashers,
    // -- rate limiter that resolves client identity from request headers) -
    pub token_hasher: LookupHasher,
    pub email_lookup_hasher: LookupHasher,
    pub abuse_hasher: LookupHasher,
    pub rate_limiter: AbuseRateLimiter,

    // -- Warden domain (HMAC roots, variant service, replay/variant
    // -- caches; this cluster is the natural seed for a `WardenAppState`
    // -- substate) -----------------------------------------------------
    pub warden_hmac: WardenHmacKeys,
    pub warden_variants: Arc<WardenVariantServiceState>,
    pub warden_route_nonce_cache: Arc<WardenRouteNonceReplayCache>,
    pub warden_route_variant_cache: Arc<WardenRouteVariantCache>,

    // -- application services (long-lived workers + queues) ------------
    pub password_work_queue: Arc<PasswordWorkQueue>,
    pub observer: Arc<ObserverCore>,

    // -- observability -------------------------------------------------
    pub db_pool_metrics: DbPoolMetrics,
    pub metrics: Arc<BackendMetrics>,

    // -- lifecycle -----------------------------------------------------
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
