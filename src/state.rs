use std::{sync::Arc, time::Instant};

use sqlx::PgPool;

use crate::{
    config::Config,
    crypto::CryptoRegistry,
    db::DbPoolMetrics,
    observability::BackendMetrics,
    passwords::PasswordWorkQueue,
    rate_limit::AbuseRateLimiter,
    tokens::{LookupHasher, WardenHmacKeys},
    warden::variant_service::WardenVariantServiceState,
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
        let warden_hmac = WardenHmacKeys::derive(config.warden_root_key);
        let abuse_hasher = warden_hmac
            .hasher(crate::tokens::WardenHmacDomain::AbuseDiscriminator)
            .clone();
        Self {
            pool,
            crypto: CryptoRegistry::from_config(&config),
            token_hasher: LookupHasher::new(config.token_hash_key),
            email_lookup_hasher: LookupHasher::new(config.email_lookup_key),
            abuse_hasher,
            warden_hmac,
            warden_variants: Arc::new(WardenVariantServiceState::default()),
            password_work_queue: Arc::new(PasswordWorkQueue::new(config.password_work)),
            rate_limiter: AbuseRateLimiter::with_config(config.rate_limiter.clone()),
            db_pool_metrics: DbPoolMetrics::default(),
            metrics: Arc::new(BackendMetrics::default()),
            warden_route_nonce_cache: Arc::new(WardenRouteNonceReplayCache::default()),
            warden_route_variant_cache: Arc::new(WardenRouteVariantCache::default()),
            config,
            started_at: Instant::now(),
        }
    }

    #[must_use]
    pub fn uptime_ms(&self) -> u128 {
        self.started_at.elapsed().as_millis()
    }
}
