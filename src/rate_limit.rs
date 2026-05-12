use hashbrown::HashMap;
use std::{
    fmt::{self, Debug, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use salvo::prelude::Request;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::{error::BackendError, tokens::LookupHasher};

const DEFAULT_MAX_KEYS_PER_BUCKET: usize = 4096;
const DEFAULT_IDLE_EVICTION: Duration = Duration::from_secs(15 * 60);
const DEFAULT_CLIENT_IP_HEADER: &str = "x-forwarded-for";
const DEFAULT_UNKNOWN_CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const GLOBAL_DISCRIMINATOR: [u8; 32] = [0_u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbuseBucket {
    RegisterEmail,
    RegisterResendEmail,
    LoginEmail,
    VerifyEmailToken,
    RequestTicketSession,
    VerifyTicketToken,
    RevokeTicketToken,
    WardenChallenge,
    WardenAttestation,
    WardenArtifactUpload,
}

impl AbuseBucket {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegisterEmail => "register_email",
            Self::RegisterResendEmail => "register_resend_email",
            Self::LoginEmail => "login_email",
            Self::VerifyEmailToken => "verify_email_token",
            Self::RequestTicketSession => "request_ticket_session",
            Self::VerifyTicketToken => "verify_ticket_token",
            Self::RevokeTicketToken => "revoke_ticket_token",
            Self::WardenChallenge => "warden_challenge",
            Self::WardenAttestation => "warden_attestation",
            Self::WardenArtifactUpload => "warden_artifact_upload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbuseDimensionKind {
    Subject,
    ClientSubnet,
    Global,
    Account,
    Session,
    Ticket,
    Challenge,
    Deployment,
    ByteBudget,
}

impl AbuseDimensionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::ClientSubnet => "client_subnet",
            Self::Global => "global",
            Self::Account => "account",
            Self::Session => "session",
            Self::Ticket => "ticket",
            Self::Challenge => "challenge",
            Self::Deployment => "deployment",
            Self::ByteBudget => "byte_budget",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbuseLimit {
    pub max_events: u64,
    pub window: Duration,
}

impl AbuseLimit {
    #[must_use]
    pub const fn new(max_events: u64, window: Duration) -> Self {
        Self { max_events, window }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbuseCheck {
    endpoint: AbuseBucket,
    dimension: AbuseDimensionKind,
    discriminator: [u8; 32],
    limit: AbuseLimit,
    cost: u64,
}

impl AbuseCheck {
    #[must_use]
    pub const fn new(
        endpoint: AbuseBucket,
        dimension: AbuseDimensionKind,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self {
            endpoint,
            dimension,
            discriminator,
            limit,
            cost: 1,
        }
    }

    #[must_use]
    pub const fn with_cost(mut self, cost: u64) -> Self {
        self.cost = if cost == 0 { 1 } else { cost };
        self
    }

    #[must_use]
    pub const fn subject(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(endpoint, AbuseDimensionKind::Subject, discriminator, limit)
    }

    #[must_use]
    pub const fn client_subnet(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(
            endpoint,
            AbuseDimensionKind::ClientSubnet,
            discriminator,
            limit,
        )
    }

    #[must_use]
    pub const fn global(endpoint: AbuseBucket, limit: AbuseLimit) -> Self {
        Self::new(
            endpoint,
            AbuseDimensionKind::Global,
            GLOBAL_DISCRIMINATOR,
            limit,
        )
    }

    #[must_use]
    pub const fn account(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(endpoint, AbuseDimensionKind::Account, discriminator, limit)
    }

    #[must_use]
    pub const fn session(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(endpoint, AbuseDimensionKind::Session, discriminator, limit)
    }

    #[must_use]
    pub const fn ticket(endpoint: AbuseBucket, discriminator: [u8; 32], limit: AbuseLimit) -> Self {
        Self::new(endpoint, AbuseDimensionKind::Ticket, discriminator, limit)
    }

    #[must_use]
    pub const fn challenge(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(
            endpoint,
            AbuseDimensionKind::Challenge,
            discriminator,
            limit,
        )
    }

    #[must_use]
    pub const fn deployment(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
    ) -> Self {
        Self::new(
            endpoint,
            AbuseDimensionKind::Deployment,
            discriminator,
            limit,
        )
    }

    #[must_use]
    pub const fn byte_budget(
        endpoint: AbuseBucket,
        discriminator: [u8; 32],
        limit: AbuseLimit,
        cost: u64,
    ) -> Self {
        Self::new(
            endpoint,
            AbuseDimensionKind::ByteBudget,
            discriminator,
            limit,
        )
        .with_cost(cost)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimiterBackend {
    Postgres,
    InMemory,
}

impl RateLimiterBackend {
    pub fn parse(value: &str) -> Result<Self, BackendError> {
        match value.trim() {
            "postgres" => Ok(Self::Postgres),
            "in_memory" => Ok(Self::InMemory),
            _ => Err(BackendError::Config(
                "FUN_BACKEND_RATE_LIMITER_BACKEND must be postgres or in_memory.".to_owned(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentityConfig {
    trusted_proxies: Vec<TrustedProxy>,
    client_ip_header: Option<String>,
}

impl ClientIdentityConfig {
    #[must_use]
    pub fn new(trusted_proxies: Vec<TrustedProxy>, client_ip_header: Option<String>) -> Self {
        Self {
            trusted_proxies,
            client_ip_header,
        }
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if let Some(header) = self.client_ip_header.as_deref() {
            validate_client_ip_header(header)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn trusted_proxies(&self) -> &[TrustedProxy] {
        &self.trusted_proxies
    }

    #[must_use]
    pub fn client_ip_header(&self) -> Option<&str> {
        self.client_ip_header.as_deref()
    }

    #[must_use]
    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies
            .iter()
            .any(|trusted_proxy| trusted_proxy.contains(ip))
    }
}

impl Default for ClientIdentityConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            client_ip_header: Some(DEFAULT_CLIENT_IP_HEADER.to_owned()),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    source_ip: IpAddr,
    trusted_proxy_chain: Vec<IpAddr>,
    user_agent_hash: Option<[u8; 32]>,
    request_id: Option<String>,
}

impl ClientIdentity {
    #[must_use]
    pub fn from_request(config: &ClientIdentityConfig, req: &Request) -> Self {
        let peer_ip = req.remote_addr().ip().unwrap_or(DEFAULT_UNKNOWN_CLIENT_IP);
        let header_value = config
            .client_ip_header()
            .and_then(|header| req.headers().get(header))
            .and_then(|value| value.to_str().ok());
        let (source_ip, trusted_proxy_chain) = resolve_client_ip(config, peer_ip, header_value);
        let user_agent_hash = req
            .headers()
            .get("user-agent")
            .and_then(|value| value.to_str().ok())
            .map(|value| *blake3::hash(value.as_bytes()).as_bytes());
        let request_id = req
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .and_then(sanitize_request_id);
        Self {
            source_ip,
            trusted_proxy_chain,
            user_agent_hash,
            request_id,
        }
    }

    #[must_use]
    pub(crate) fn from_fling_parts(
        source_ip: IpAddr,
        user_agent: Option<&str>,
        request_id: Option<&str>,
    ) -> Self {
        Self {
            source_ip,
            trusted_proxy_chain: Vec::new(),
            user_agent_hash: user_agent.map(|value| *blake3::hash(value.as_bytes()).as_bytes()),
            request_id: request_id.and_then(sanitize_request_id),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn synthetic(source_ip: IpAddr) -> Self {
        Self {
            source_ip,
            trusted_proxy_chain: Vec::new(),
            user_agent_hash: None,
            request_id: None,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn loopback() -> Self {
        Self::synthetic(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    #[cfg(test)]
    #[must_use]
    pub const fn source_ip(&self) -> IpAddr {
        self.source_ip
    }

    #[cfg(test)]
    #[must_use]
    pub fn trusted_proxy_chain(&self) -> &[IpAddr] {
        &self.trusted_proxy_chain
    }

    #[cfg(test)]
    #[must_use]
    pub const fn user_agent_hash(&self) -> Option<[u8; 32]> {
        self.user_agent_hash
    }

    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    #[cfg(test)]
    pub fn source_ip_hash(&self, hasher: &LookupHasher) -> Result<[u8; 32], BackendError> {
        hasher.hash_bytes(&ip_material("client_ip", self.source_ip))
    }

    pub fn source_subnet_hash(&self, hasher: &LookupHasher) -> Result<[u8; 32], BackendError> {
        hasher.hash_bytes(&subnet_material(self.source_ip))
    }
}

impl Debug for ClientIdentity {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientIdentity")
            .field("source_ip_family", &ip_family(self.source_ip))
            .field("trusted_proxy_count", &self.trusted_proxy_chain.len())
            .field("user_agent_hash", &self.user_agent_hash.is_some())
            .field("request_id", &self.request_id)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxy {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxy {
    pub fn parse(value: &str) -> Result<Self, BackendError> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(BackendError::Config(
                "FUN_BACKEND_TRUSTED_PROXIES contains an empty proxy entry.".to_owned(),
            ));
        }
        let (addr, prefix) = match trimmed.split_once('/') {
            Some((addr, prefix)) => {
                let addr = parse_ip_addr(addr)?;
                let prefix = prefix.parse::<u8>().map_err(|_| {
                    BackendError::Config(
                        "FUN_BACKEND_TRUSTED_PROXIES contains an invalid CIDR prefix.".to_owned(),
                    )
                })?;
                (addr, prefix)
            }
            None => {
                let addr = parse_ip_addr(trimmed)?;
                let prefix = match addr {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                (addr, prefix)
            }
        };
        validate_prefix(addr, prefix)?;
        Ok(Self {
            network: mask_ip(addr, prefix),
            prefix,
        })
    }

    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                mask_v4(ip, self.prefix) == mask_v4(network, self.prefix)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                mask_v6(ip, self.prefix) == mask_v6(network, self.prefix)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbuseRateLimiterConfig {
    backend: RateLimiterBackend,
    allow_in_memory: bool,
    client_identity: ClientIdentityConfig,
    max_keys_per_bucket: usize,
    idle_eviction: Duration,
}

impl AbuseRateLimiterConfig {
    #[must_use]
    pub fn new(
        backend: RateLimiterBackend,
        allow_in_memory: bool,
        client_identity: ClientIdentityConfig,
        max_keys_per_bucket: usize,
        idle_eviction: Duration,
    ) -> Self {
        Self {
            backend,
            allow_in_memory,
            client_identity,
            max_keys_per_bucket: max_keys_per_bucket.max(1),
            idle_eviction,
        }
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        self.client_identity.validate()?;
        if self.backend == RateLimiterBackend::InMemory && !self.allow_in_memory {
            return Err(BackendError::Config(
                "FUN_BACKEND_RATE_LIMITER_BACKEND=in_memory requires FUN_BACKEND_ALLOW_IN_MEMORY_RATE_LIMITER=true."
                    .to_owned(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub const fn backend(&self) -> RateLimiterBackend {
        self.backend
    }

    #[cfg(test)]
    #[must_use]
    pub const fn allow_in_memory(&self) -> bool {
        self.allow_in_memory
    }

    #[must_use]
    pub const fn client_identity(&self) -> &ClientIdentityConfig {
        &self.client_identity
    }

    #[must_use]
    pub const fn max_keys_per_bucket(&self) -> usize {
        self.max_keys_per_bucket
    }

    #[must_use]
    pub const fn idle_eviction(&self) -> Duration {
        self.idle_eviction
    }

    #[cfg(test)]
    #[must_use]
    pub fn test_in_memory() -> Self {
        Self::new(
            RateLimiterBackend::InMemory,
            true,
            ClientIdentityConfig::default(),
            DEFAULT_MAX_KEYS_PER_BUCKET,
            DEFAULT_IDLE_EVICTION,
        )
    }
}

impl Default for AbuseRateLimiterConfig {
    fn default() -> Self {
        Self::new(
            RateLimiterBackend::Postgres,
            false,
            ClientIdentityConfig::default(),
            DEFAULT_MAX_KEYS_PER_BUCKET,
            DEFAULT_IDLE_EVICTION,
        )
    }
}

#[derive(Debug, Default)]
struct AbuseRateLimiterState {
    counters: HashMap<FixedWindowKey, WindowCounter>,
    dropped_key_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FixedWindowKey {
    endpoint: AbuseBucket,
    dimension: AbuseDimensionKind,
    discriminator: [u8; 32],
    window_seconds: u64,
    bucket_start: i64,
}

#[derive(Debug, Clone, Copy)]
struct WindowCounter {
    count: u64,
    updated_at: i64,
}

#[derive(Debug, Default)]
struct RateLimitMetrics {
    allowed_total: AtomicU64,
    denied_total: AtomicU64,
    backend_latency_ms: AtomicU64,
    backend_calls: AtomicU64,
    #[allow(
        dead_code,
        reason = "reserved metric keeps the abuse-control metric contract stable before Redis is added"
    )]
    redis_errors_total: AtomicU64,
    fallback_mode_active: AtomicU64,
    bucket_totals: Mutex<HashMap<RateLimitBucketMetricKey, u64>>,
}

#[allow(
    dead_code,
    reason = "metrics snapshot is an operator/test surface until a metrics exporter is wired"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitMetricsSnapshot {
    pub allowed_total: u64,
    pub denied_total: u64,
    pub backend_latency_ms: u64,
    pub backend_calls: u64,
    pub redis_errors_total: u64,
    pub fallback_mode_active: u64,
    pub bucket_totals: Vec<RateLimitBucketMetricSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitBucketMetricSnapshot {
    pub endpoint: &'static str,
    pub bucket_type: &'static str,
    pub decision: &'static str,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RateLimitBucketMetricKey {
    endpoint: AbuseBucket,
    dimension: AbuseDimensionKind,
    decision: RateLimitDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateLimitDecision {
    Allowed,
    Denied,
}

impl RateLimitDecision {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }
}

impl RateLimitMetrics {
    fn record_bucket(
        &self,
        endpoint: AbuseBucket,
        dimension: AbuseDimensionKind,
        decision: RateLimitDecision,
    ) {
        if let Ok(mut totals) = self.bucket_totals.try_lock() {
            let key = RateLimitBucketMetricKey {
                endpoint,
                dimension,
                decision,
            };
            let total = totals.entry(key).or_insert(0);
            *total = total.saturating_add(1);
        }
    }

    fn bucket_snapshot(&self) -> Vec<RateLimitBucketMetricSnapshot> {
        let Ok(totals) = self.bucket_totals.lock() else {
            return Vec::new();
        };
        let mut snapshot = totals
            .iter()
            .map(|(key, total)| RateLimitBucketMetricSnapshot {
                endpoint: key.endpoint.as_str(),
                bucket_type: key.dimension.as_str(),
                decision: key.decision.as_str(),
                total: *total,
            })
            .collect::<Vec<_>>();
        snapshot.sort_by(|left, right| {
            left.endpoint
                .cmp(right.endpoint)
                .then_with(|| left.bucket_type.cmp(right.bucket_type))
                .then_with(|| left.decision.cmp(right.decision))
        });
        snapshot
    }
}

#[derive(Debug, Clone)]
pub struct AbuseRateLimiter {
    inner: Arc<Mutex<AbuseRateLimiterState>>,
    config: AbuseRateLimiterConfig,
    metrics: Arc<RateLimitMetrics>,
}

impl AbuseRateLimiter {
    #[must_use]
    pub fn with_config(config: AbuseRateLimiterConfig) -> Self {
        let fallback_mode_active = u64::from(config.backend() == RateLimiterBackend::InMemory);
        let metrics = Arc::new(RateLimitMetrics::default());
        metrics
            .fallback_mode_active
            .store(fallback_mode_active, Ordering::Relaxed);
        Self {
            inner: Arc::new(Mutex::new(AbuseRateLimiterState::default())),
            config,
            metrics,
        }
    }

    #[must_use]
    pub fn client_identity(&self, req: &Request) -> ClientIdentity {
        ClientIdentity::from_request(self.config.client_identity(), req)
    }

    pub async fn check_many(
        &self,
        pool: &PgPool,
        checks: &[AbuseCheck],
        client: Option<&ClientIdentity>,
    ) -> Result<(), BackendError> {
        if checks.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let client_subnet_hash_prefix = checks
            .iter()
            .find(|check| check.dimension == AbuseDimensionKind::ClientSubnet)
            .map(|check| crate::warden::digest_prefix(&check.discriminator));

        for check in checks {
            let result = match self.config.backend() {
                RateLimiterBackend::Postgres => self.check_postgres(pool, now, check).await?,
                RateLimiterBackend::InMemory => self.check_in_memory(now, check)?,
            };
            if let CheckOutcome::Denied {
                retry_after_seconds,
            } = result
            {
                self.record_backend_latency(started, check);
                self.metrics.record_bucket(
                    check.endpoint,
                    check.dimension,
                    RateLimitDecision::Denied,
                );
                let denied_total = self
                    .metrics
                    .denied_total
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                tracing::warn!(
                    target: "fun_backend::auth",
                    event = "rate_limit.denied",
                    metric = "rate_limit.denied_total",
                    metric_value = denied_total,
                    endpoint = check.endpoint.as_str(),
                    bucket_type = check.dimension.as_str(),
                    client_subnet_hash_prefix = client_subnet_hash_prefix.as_deref().unwrap_or("none"),
                    request_id = client.and_then(ClientIdentity::request_id).unwrap_or("unavailable"),
                    "rate limit denied"
                );
                return Err(BackendError::rate_limited(retry_after_seconds));
            }
            self.metrics
                .record_bucket(check.endpoint, check.dimension, RateLimitDecision::Allowed);
        }
        self.record_backend_latency(started, &checks[0]);
        let allowed_total = self
            .metrics
            .allowed_total
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::trace!(
            target: "fun_backend::auth",
            metric = "rate_limit.allowed_total",
            metric_value = allowed_total,
            endpoint = checks[0].endpoint.as_str(),
            "rate limit allowed"
        );
        Ok(())
    }

    #[allow(
        dead_code,
        reason = "metrics snapshot is an operator/test surface until a metrics exporter is wired"
    )]
    #[must_use]
    pub fn metrics_snapshot(&self) -> RateLimitMetricsSnapshot {
        RateLimitMetricsSnapshot {
            allowed_total: self.metrics.allowed_total.load(Ordering::Relaxed),
            denied_total: self.metrics.denied_total.load(Ordering::Relaxed),
            backend_latency_ms: self.metrics.backend_latency_ms.load(Ordering::Relaxed),
            backend_calls: self.metrics.backend_calls.load(Ordering::Relaxed),
            redis_errors_total: self.metrics.redis_errors_total.load(Ordering::Relaxed),
            fallback_mode_active: self.metrics.fallback_mode_active.load(Ordering::Relaxed),
            bucket_totals: self.metrics.bucket_snapshot(),
        }
    }

    #[cfg(test)]
    fn dropped_key_count(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.dropped_key_count)
            .unwrap_or_default()
    }

    async fn check_postgres(
        &self,
        pool: &PgPool,
        now: i64,
        check: &AbuseCheck,
    ) -> Result<CheckOutcome, BackendError> {
        let window_seconds = window_seconds(check.limit.window);
        let bucket_start_seconds = bucket_start(now, window_seconds);
        let bucket_start = OffsetDateTime::from_unix_timestamp(bucket_start_seconds)
            .map_err(|_| BackendError::Config("rate limit clock is outside range".to_owned()))?;
        let count = sqlx::query_scalar::<_, i64>(
            r#"
            INSERT INTO abuse_rate_counters (
              bucket_start,
              window_seconds,
              endpoint,
              dimension,
              discriminator,
              count,
              updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, now())
            ON CONFLICT (
              bucket_start,
              window_seconds,
              endpoint,
              dimension,
              discriminator
            )
            DO UPDATE
            SET count = abuse_rate_counters.count + EXCLUDED.count,
                updated_at = now()
            RETURNING count
            "#,
        )
        .bind(bucket_start)
        .bind(i32::try_from(window_seconds).unwrap_or(i32::MAX))
        .bind(check.endpoint.as_str())
        .bind(check.dimension.as_str())
        .bind(check.discriminator.as_slice())
        .bind(i64::try_from(check.cost).unwrap_or(i64::MAX))
        .fetch_one(pool)
        .await?;
        if count > i64::try_from(check.limit.max_events.max(1)).unwrap_or(i64::MAX) {
            return Ok(CheckOutcome::Denied {
                retry_after_seconds: retry_after_seconds(now, bucket_start_seconds, window_seconds),
            });
        }
        Ok(CheckOutcome::Allowed)
    }

    fn check_in_memory(&self, now: i64, check: &AbuseCheck) -> Result<CheckOutcome, BackendError> {
        let window_seconds = window_seconds(check.limit.window);
        let bucket_start = bucket_start(now, window_seconds);
        let key = FixedWindowKey {
            endpoint: check.endpoint,
            dimension: check.dimension,
            discriminator: check.discriminator,
            window_seconds,
            bucket_start,
        };
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| BackendError::Config("rate limiter state is unavailable".to_owned()))?;
        evict_idle_bucket_entries(&mut inner, now, check, self.config.idle_eviction());
        if !inner.counters.contains_key(&key) {
            evict_one_lru_bucket_key(&mut inner, check, self.config.max_keys_per_bucket());
        }
        let counter = inner.counters.entry(key).or_insert(WindowCounter {
            count: 0,
            updated_at: now,
        });
        counter.count = counter.count.saturating_add(check.cost);
        counter.updated_at = now;
        if counter.count > check.limit.max_events.max(1) {
            return Ok(CheckOutcome::Denied {
                retry_after_seconds: retry_after_seconds(now, bucket_start, window_seconds),
            });
        }
        Ok(CheckOutcome::Allowed)
    }

    fn record_backend_latency(&self, started: Instant, check: &AbuseCheck) {
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.metrics
            .backend_latency_ms
            .fetch_add(elapsed_ms, Ordering::Relaxed);
        let calls = self
            .metrics
            .backend_calls
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::trace!(
            target: "fun_backend::auth",
            metric = "rate_limit.backend_latency_ms",
            metric_value = elapsed_ms,
            metric_call_count = calls,
            endpoint = check.endpoint.as_str(),
            "rate limit backend latency"
        );
    }
}

impl Default for AbuseRateLimiter {
    fn default() -> Self {
        Self::with_config(AbuseRateLimiterConfig::default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckOutcome {
    Allowed,
    Denied { retry_after_seconds: u64 },
}

pub fn parse_trusted_proxies(value: Option<&str>) -> Result<Vec<TrustedProxy>, BackendError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    trimmed
        .split(',')
        .map(TrustedProxy::parse)
        .collect::<Result<Vec<_>, BackendError>>()
}

pub fn validate_client_ip_header(value: &str) -> Result<(), BackendError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(BackendError::Config(
            "FUN_BACKEND_CLIENT_IP_HEADER must be a bounded HTTP header token.".to_owned(),
        ));
    }
    Ok(())
}

pub fn labeled_discriminator(
    hasher: &LookupHasher,
    label: &'static str,
    value: &[u8],
) -> Result<[u8; 32], BackendError> {
    let mut material = Vec::with_capacity(label.len() + 1 + value.len());
    material.extend_from_slice(label.as_bytes());
    material.push(0);
    material.extend_from_slice(value);
    hasher.hash_bytes(&material)
}

fn resolve_client_ip(
    config: &ClientIdentityConfig,
    peer_ip: IpAddr,
    header_value: Option<&str>,
) -> (IpAddr, Vec<IpAddr>) {
    if !config.is_trusted_proxy(peer_ip) {
        return (peer_ip, Vec::new());
    }
    let Some(header_value) = header_value else {
        return (peer_ip, vec![peer_ip]);
    };
    let forwarded_ips = parse_forwarded_for(header_value);
    let Some(source_ip) = forwarded_ips.first().copied() else {
        return (peer_ip, vec![peer_ip]);
    };
    let mut trusted_proxy_chain = forwarded_ips.into_iter().skip(1).collect::<Vec<_>>();
    trusted_proxy_chain.push(peer_ip);
    (source_ip, trusted_proxy_chain)
}

fn parse_forwarded_for(value: &str) -> Vec<IpAddr> {
    value
        .split(',')
        .filter_map(|part| parse_ip_addr(part.trim()).ok())
        .collect()
}

fn parse_ip_addr(value: &str) -> Result<IpAddr, BackendError> {
    value.parse::<IpAddr>().map_err(|_| {
        BackendError::Config(
            "FUN_BACKEND_TRUSTED_PROXIES must contain IP addresses or CIDRs.".to_owned(),
        )
    })
}

fn sanitize_request_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(test)]
fn ip_material(label: &'static str, ip: IpAddr) -> Vec<u8> {
    let mut material = Vec::with_capacity(label.len() + 1 + 16);
    material.extend_from_slice(label.as_bytes());
    material.push(0);
    match ip {
        IpAddr::V4(addr) => {
            material.extend_from_slice(b"v4");
            material.extend_from_slice(&addr.octets());
        }
        IpAddr::V6(addr) => {
            material.extend_from_slice(b"v6");
            material.extend_from_slice(&addr.octets());
        }
    }
    material
}

fn subnet_material(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(addr) => {
            let masked = mask_v4(addr, 24);
            let mut material = Vec::with_capacity(16);
            material.extend_from_slice(b"client_subnet:v4/24");
            material.extend_from_slice(&masked.octets());
            material
        }
        IpAddr::V6(addr) => {
            let masked = mask_v6(addr, 64);
            let mut material = Vec::with_capacity(24);
            material.extend_from_slice(b"client_subnet:v6/64");
            material.extend_from_slice(&masked.octets());
            material
        }
    }
}

fn ip_family(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ipv4",
        IpAddr::V6(_) => "ipv6",
    }
}

fn validate_prefix(addr: IpAddr, prefix: u8) -> Result<(), BackendError> {
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return Err(BackendError::Config(
            "FUN_BACKEND_TRUSTED_PROXIES contains an out-of-range CIDR prefix.".to_owned(),
        ));
    }
    Ok(())
}

fn mask_ip(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => IpAddr::V4(mask_v4(addr, prefix)),
        IpAddr::V6(addr) => IpAddr::V6(mask_v6(addr, prefix)),
    }
}

fn mask_v4(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    Ipv4Addr::from(u32::from(addr) & mask)
}

fn mask_v6(addr: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    Ipv6Addr::from(u128::from(addr) & mask)
}

fn evict_idle_bucket_entries(
    inner: &mut AbuseRateLimiterState,
    now: i64,
    check: &AbuseCheck,
    idle_eviction: Duration,
) {
    let idle_seconds = u64_to_i64_saturating(window_seconds(idle_eviction));
    inner.counters.retain(|key, counter| {
        key.endpoint != check.endpoint
            || key.dimension != check.dimension
            || counter.updated_at.saturating_add(idle_seconds) > now
    });
}

fn evict_one_lru_bucket_key(
    inner: &mut AbuseRateLimiterState,
    check: &AbuseCheck,
    max_keys_per_bucket: usize,
) {
    let bucket_key_count = inner
        .counters
        .keys()
        .filter(|key| key.endpoint == check.endpoint && key.dimension == check.dimension)
        .count();
    if bucket_key_count < max_keys_per_bucket {
        return;
    }
    let victim = inner
        .counters
        .iter()
        .filter(|(key, _counter)| {
            key.endpoint == check.endpoint && key.dimension == check.dimension
        })
        .min_by_key(|(_key, counter)| counter.updated_at)
        .map(|(key, _counter)| *key);
    if let Some(victim) = victim {
        inner.counters.remove(&victim);
        inner.dropped_key_count = inner.dropped_key_count.saturating_add(1);
    }
}

fn window_seconds(window: Duration) -> u64 {
    window.as_secs().max(1)
}

fn bucket_start(now: i64, window_seconds: u64) -> i64 {
    let window_seconds = u64_to_i64_saturating(window_seconds).max(1);
    now.div_euclid(window_seconds) * window_seconds
}

fn retry_after_seconds(now: i64, bucket_start: i64, window_seconds: u64) -> u64 {
    let window_seconds = u64_to_i64_saturating(window_seconds).max(1);
    bucket_start
        .saturating_add(window_seconds)
        .saturating_sub(now)
        .max(1) as u64
}

fn u64_to_i64_saturating(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        time::Duration,
    };

    use sqlx::PgPool;

    use super::{
        AbuseBucket, AbuseCheck, AbuseDimensionKind, AbuseLimit, AbuseRateLimiter,
        AbuseRateLimiterConfig, ClientIdentity, ClientIdentityConfig, RateLimiterBackend,
        TrustedProxy, labeled_discriminator, parse_trusted_proxies,
    };
    use crate::tokens::LookupHasher;

    const TEST_LIMIT: AbuseLimit = AbuseLimit::new(2, Duration::from_secs(60));

    fn test_limiter() -> AbuseRateLimiter {
        AbuseRateLimiter::with_config(AbuseRateLimiterConfig::test_in_memory())
    }

    async fn check_subject_and_client(
        limiter: &AbuseRateLimiter,
        pool: &PgPool,
        subject: [u8; 32],
        client: [u8; 32],
        client_limit: AbuseLimit,
    ) -> Result<(), crate::error::BackendError> {
        limiter
            .check_many(
                pool,
                &[
                    AbuseCheck::subject(AbuseBucket::LoginEmail, subject, TEST_LIMIT),
                    AbuseCheck::client_subnet(AbuseBucket::LoginEmail, client, client_limit),
                ],
                None,
            )
            .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn same_ip_changing_email_trips_client_limit(pool: PgPool) {
        let limiter = test_limiter();
        let client = [8_u8; 32];
        let client_limit = AbuseLimit::new(2, Duration::from_secs(60));

        assert!(
            check_subject_and_client(&limiter, &pool, [1_u8; 32], client, client_limit)
                .await
                .is_ok()
        );
        assert!(
            check_subject_and_client(&limiter, &pool, [2_u8; 32], client, client_limit)
                .await
                .is_ok()
        );
        let error = check_subject_and_client(&limiter, &pool, [3_u8; 32], client, client_limit)
            .await
            .expect_err("third email from the same client subnet should be limited");

        assert_eq!(error.code(), "rate_limited");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn same_email_from_many_ips_trips_subject_limit(pool: PgPool) {
        let limiter = test_limiter();
        let subject = [9_u8; 32];

        assert!(
            check_subject_and_client(
                &limiter,
                &pool,
                subject,
                [1_u8; 32],
                AbuseLimit::new(20, Duration::from_secs(60))
            )
            .await
            .is_ok()
        );
        assert!(
            check_subject_and_client(
                &limiter,
                &pool,
                subject,
                [2_u8; 32],
                AbuseLimit::new(20, Duration::from_secs(60))
            )
            .await
            .is_ok()
        );
        let error = check_subject_and_client(
            &limiter,
            &pool,
            subject,
            [3_u8; 32],
            AbuseLimit::new(20, Duration::from_secs(60)),
        )
        .await
        .expect_err("third login for the same subject should be limited");

        assert_eq!(error.code(), "rate_limited");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn postgres_backend_enforces_across_instances(pool: PgPool) {
        let first = AbuseRateLimiter::with_config(AbuseRateLimiterConfig::default());
        let second = AbuseRateLimiter::with_config(AbuseRateLimiterConfig::default());
        let check = AbuseCheck::global(
            AbuseBucket::WardenChallenge,
            AbuseLimit::new(1, Duration::from_secs(60)),
        );

        assert!(first.check_many(&pool, &[check], None).await.is_ok());
        let error = second
            .check_many(&pool, &[check], None)
            .await
            .expect_err("shared Postgres state should rate limit the second instance");

        assert_eq!(error.code(), "rate_limited");
    }

    #[test]
    fn in_memory_backend_requires_explicit_allow() {
        let config = AbuseRateLimiterConfig::new(
            RateLimiterBackend::InMemory,
            false,
            ClientIdentityConfig::default(),
            32,
            Duration::from_secs(60),
        );

        assert!(!config.allow_in_memory());
        assert!(config.validate().is_err());
        assert!(
            AbuseRateLimiterConfig::new(
                RateLimiterBackend::InMemory,
                true,
                ClientIdentityConfig::default(),
                32,
                Duration::from_secs(60),
            )
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn trusted_proxy_header_is_accepted_only_from_trusted_peer() {
        let trusted_proxy = TrustedProxy::parse("10.0.0.0/24").unwrap();
        let config =
            ClientIdentityConfig::new(vec![trusted_proxy], Some("x-forwarded-for".to_owned()));
        let trusted = super::resolve_client_ip(
            &config,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            Some("203.0.113.7, 10.0.0.5"),
        );
        let untrusted = super::resolve_client_ip(
            &config,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            Some("203.0.113.7"),
        );

        assert_eq!(trusted.0, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!(untrusted.0, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
    }

    #[test]
    fn ipv6_subnet_bucket_uses_coarse_prefix() {
        let hasher = LookupHasher::new(*b"0123456789abcdef0123456789abcdef");
        let first = ClientIdentity::synthetic(IpAddr::V6(
            "2001:db8:abcd:1200::1".parse::<Ipv6Addr>().unwrap(),
        ));
        let second = ClientIdentity::synthetic(IpAddr::V6(
            "2001:db8:abcd:1200::ffff".parse::<Ipv6Addr>().unwrap(),
        ));
        let outside = ClientIdentity::synthetic(IpAddr::V6(
            "2001:db8:abcd:1201::1".parse::<Ipv6Addr>().unwrap(),
        ));

        assert_eq!(
            first.source_subnet_hash(&hasher).unwrap(),
            second.source_subnet_hash(&hasher).unwrap()
        );
        assert_ne!(
            first.source_subnet_hash(&hasher).unwrap(),
            outside.source_subnet_hash(&hasher).unwrap()
        );
    }

    #[test]
    fn client_identity_accessors_keep_raw_values_out_of_debug() {
        let hasher = LookupHasher::new(*b"0123456789abcdef0123456789abcdef");
        let identity = ClientIdentity::synthetic(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)));
        let debug = format!("{identity:?}");

        assert_eq!(
            identity.source_ip(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))
        );
        assert!(identity.trusted_proxy_chain().is_empty());
        assert!(identity.user_agent_hash().is_none());
        assert!(!debug.contains("203.0.113.44"));
        assert_ne!(
            identity.source_ip_hash(&hasher).unwrap(),
            identity.source_subnet_hash(&hasher).unwrap()
        );
    }

    #[test]
    fn metrics_expose_required_abuse_counters() {
        let limiter = test_limiter();
        let snapshot = limiter.metrics_snapshot();

        assert_eq!(snapshot.allowed_total, 0);
        assert_eq!(snapshot.denied_total, 0);
        assert_eq!(snapshot.redis_errors_total, 0);
        assert_eq!(snapshot.fallback_mode_active, 1);
    }

    #[tokio::test]
    async fn metrics_break_down_rate_limits_by_bucket_type() {
        let limiter = test_limiter();
        let pool = PgPool::connect_lazy("postgres://unused").unwrap();
        limiter
            .check_many(
                &pool,
                &[
                    AbuseCheck::subject(AbuseBucket::LoginEmail, [1_u8; 32], TEST_LIMIT),
                    AbuseCheck::client_subnet(AbuseBucket::LoginEmail, [2_u8; 32], TEST_LIMIT),
                ],
                None,
            )
            .await
            .unwrap();

        let snapshot = limiter.metrics_snapshot();

        assert!(snapshot.bucket_totals.iter().any(|bucket| {
            bucket.endpoint == "login_email"
                && bucket.bucket_type == "subject"
                && bucket.decision == "allowed"
                && bucket.total == 1
        }));
        assert!(snapshot.bucket_totals.iter().any(|bucket| {
            bucket.endpoint == "login_email"
                && bucket.bucket_type == "client_subnet"
                && bucket.decision == "allowed"
                && bucket.total == 1
        }));
    }

    #[test]
    fn parses_trusted_proxy_list_and_labeled_discriminator() {
        let proxies = parse_trusted_proxies(Some("127.0.0.1, 10.0.0.0/24")).unwrap();
        let hasher = LookupHasher::new(*b"0123456789abcdef0123456789abcdef");
        let account = labeled_discriminator(&hasher, "account", &[7_u8; 16]).unwrap();
        let subject = labeled_discriminator(&hasher, "subject", &[7_u8; 16]).unwrap();

        assert_eq!(proxies.len(), 2);
        assert_ne!(account, subject);
    }

    #[test]
    fn abuse_dimension_names_are_safe_labels() {
        assert_eq!(AbuseDimensionKind::ClientSubnet.as_str(), "client_subnet");
        assert_eq!(AbuseBucket::RegisterEmail.as_str(), "register_email");
    }

    #[tokio::test]
    async fn in_memory_limiter_evicts_idle_keys_and_caps_bucket_memory() {
        let limiter = AbuseRateLimiter::with_config(AbuseRateLimiterConfig::new(
            RateLimiterBackend::InMemory,
            true,
            ClientIdentityConfig::default(),
            2,
            Duration::from_secs(1),
        ));
        let pool = PgPool::connect_lazy("postgres://unused").unwrap();

        for key in [[1_u8; 32], [2_u8; 32], [3_u8; 32]] {
            limiter
                .check_many(
                    &pool,
                    &[AbuseCheck::subject(
                        AbuseBucket::LoginEmail,
                        key,
                        AbuseLimit::new(10, Duration::from_secs(60)),
                    )],
                    None,
                )
                .await
                .unwrap();
        }

        assert_eq!(limiter.dropped_key_count(), 1);
    }
}
