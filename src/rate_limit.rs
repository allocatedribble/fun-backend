use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::error::BackendError;

const DEFAULT_MAX_KEYS_PER_BUCKET: usize = 4096;
const DEFAULT_IDLE_EVICTION: Duration = Duration::from_secs(15 * 60);
const COARSE_DERIVED_KEY_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbuseBucket {
    RegisterEmail,
    RegisterResendEmail,
    LoginEmail,
    VerifyEmailToken,
    RequestTicketSession,
    VerifyTicketToken,
    RevokeTicketToken,
    CoarseNetwork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbuseLimit {
    pub max_events: usize,
    pub window: Duration,
}

impl AbuseLimit {
    #[must_use]
    pub const fn new(max_events: usize, window: Duration) -> Self {
        Self { max_events, window }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AbuseRateKey {
    bucket: AbuseBucket,
    discriminator: [u8; 32],
}

#[derive(Debug)]
struct AbuseRateLimiterState {
    events: HashMap<AbuseRateKey, VecDeque<Instant>>,
    dropped_key_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbuseRateLimiterConfig {
    pub max_keys_per_bucket: usize,
    pub idle_eviction: Duration,
}

impl Default for AbuseRateLimiterConfig {
    fn default() -> Self {
        Self {
            max_keys_per_bucket: DEFAULT_MAX_KEYS_PER_BUCKET,
            idle_eviction: DEFAULT_IDLE_EVICTION,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AbuseRateLimiter {
    inner: Arc<Mutex<AbuseRateLimiterState>>,
    config: AbuseRateLimiterConfig,
}

impl Default for AbuseRateLimiter {
    fn default() -> Self {
        Self::with_config(AbuseRateLimiterConfig::default())
    }
}

impl AbuseRateLimiter {
    #[must_use]
    pub fn with_config(config: AbuseRateLimiterConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AbuseRateLimiterState {
                events: HashMap::new(),
                dropped_key_count: 0,
            })),
            config: AbuseRateLimiterConfig {
                max_keys_per_bucket: config.max_keys_per_bucket.max(1),
                idle_eviction: config.idle_eviction,
            },
        }
    }

    pub fn check(
        &self,
        bucket: AbuseBucket,
        discriminator: &[u8; 32],
        limit: AbuseLimit,
    ) -> Result<(), BackendError> {
        self.check_at(Instant::now(), bucket, discriminator, limit)
    }

    pub fn check_endpoint(
        &self,
        bucket: AbuseBucket,
        discriminator: &[u8; 32],
        limit: AbuseLimit,
        coarse_limit: AbuseLimit,
    ) -> Result<(), BackendError> {
        let coarse_discriminator = derive_coarse_discriminator(discriminator);
        self.check_endpoint_with_coarse_key(
            bucket,
            discriminator,
            &coarse_discriminator,
            limit,
            coarse_limit,
        )
    }

    pub fn check_endpoint_with_coarse_key(
        &self,
        bucket: AbuseBucket,
        discriminator: &[u8; 32],
        coarse_discriminator: &[u8; 32],
        limit: AbuseLimit,
        coarse_limit: AbuseLimit,
    ) -> Result<(), BackendError> {
        self.check(
            AbuseBucket::CoarseNetwork,
            coarse_discriminator,
            coarse_limit,
        )?;
        self.check(bucket, discriminator, limit)
    }

    #[cfg(test)]
    fn dropped_key_count(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.dropped_key_count)
            .unwrap_or_default()
    }

    fn check_at(
        &self,
        now: Instant,
        bucket: AbuseBucket,
        discriminator: &[u8; 32],
        limit: AbuseLimit,
    ) -> Result<(), BackendError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| BackendError::Config("rate limiter state is unavailable".to_owned()))?;
        let key = AbuseRateKey {
            bucket,
            discriminator: *discriminator,
        };
        evict_idle_bucket_entries(&mut inner, now, bucket, self.config.idle_eviction);
        if !inner.events.contains_key(&key) {
            evict_one_lru_bucket_key(&mut inner, bucket, self.config.max_keys_per_bucket);
        }
        let events = inner.events.entry(key).or_default();
        while events
            .front()
            .is_some_and(|event| now.saturating_duration_since(*event) >= limit.window)
        {
            events.pop_front();
        }
        if events.len() >= limit.max_events {
            return Err(BackendError::too_many_requests(
                "rate_limited",
                "Too many attempts. Try again later.",
            ));
        }
        events.push_back(now);
        Ok(())
    }
}

fn derive_coarse_discriminator(discriminator: &[u8; 32]) -> [u8; 32] {
    let mut coarse = [0_u8; 32];
    coarse[..COARSE_DERIVED_KEY_BYTES].copy_from_slice(&discriminator[..COARSE_DERIVED_KEY_BYTES]);
    coarse
}

fn evict_idle_bucket_entries(
    inner: &mut AbuseRateLimiterState,
    now: Instant,
    bucket: AbuseBucket,
    idle_eviction: Duration,
) {
    let mut stale_keys = Vec::new();
    for (key, events) in &mut inner.events {
        if key.bucket != bucket {
            continue;
        }
        while events
            .front()
            .is_some_and(|event| now.saturating_duration_since(*event) >= idle_eviction)
        {
            events.pop_front();
        }
        if events.is_empty() {
            stale_keys.push(*key);
        }
    }
    for key in stale_keys {
        inner.events.remove(&key);
    }
}

fn evict_one_lru_bucket_key(
    inner: &mut AbuseRateLimiterState,
    bucket: AbuseBucket,
    max_keys_per_bucket: usize,
) {
    let bucket_key_count = inner
        .events
        .keys()
        .filter(|key| key.bucket == bucket)
        .count();
    if bucket_key_count < max_keys_per_bucket {
        return;
    }
    let victim = inner
        .events
        .iter()
        .filter(|(key, _events)| key.bucket == bucket)
        .min_by_key(|(_key, events)| events.back().copied())
        .map(|(key, _events)| *key);
    if let Some(victim) = victim {
        inner.events.remove(&victim);
        inner.dropped_key_count = inner.dropped_key_count.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{AbuseBucket, AbuseLimit, AbuseRateLimiter, AbuseRateLimiterConfig};

    #[test]
    fn limiter_rejects_after_window_capacity() {
        let limiter = AbuseRateLimiter::default();
        let key = [7_u8; 32];
        let limit = AbuseLimit::new(2, Duration::from_secs(60));
        let now = Instant::now();

        assert!(
            limiter
                .check_at(now, AbuseBucket::LoginEmail, &key, limit)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(now, AbuseBucket::LoginEmail, &key, limit)
                .is_ok()
        );
        let error = limiter
            .check_at(now, AbuseBucket::LoginEmail, &key, limit)
            .expect_err("third login attempt should be rate limited");

        assert_eq!(error.code(), "rate_limited");
    }

    #[test]
    fn limiter_expires_old_attempts_and_keeps_buckets_separate() {
        let limiter = AbuseRateLimiter::default();
        let key = [9_u8; 32];
        let limit = AbuseLimit::new(1, Duration::from_secs(1));
        let now = Instant::now();

        assert!(
            limiter
                .check_at(now, AbuseBucket::VerifyEmailToken, &key, limit)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(now, AbuseBucket::RevokeTicketToken, &key, limit)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(
                    now + Duration::from_secs(2),
                    AbuseBucket::VerifyEmailToken,
                    &key,
                    limit,
                )
                .is_ok()
        );
    }

    #[test]
    fn limiter_evicts_idle_keys_and_caps_bucket_memory() {
        let limiter = AbuseRateLimiter::with_config(AbuseRateLimiterConfig {
            max_keys_per_bucket: 2,
            idle_eviction: Duration::from_secs(5),
        });
        let limit = AbuseLimit::new(10, Duration::from_secs(60));
        let now = Instant::now();

        assert!(
            limiter
                .check_at(now, AbuseBucket::LoginEmail, &[1_u8; 32], limit)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(now, AbuseBucket::LoginEmail, &[2_u8; 32], limit)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(now, AbuseBucket::LoginEmail, &[3_u8; 32], limit)
                .is_ok()
        );
        assert_eq!(limiter.dropped_key_count(), 1);

        assert!(
            limiter
                .check_at(
                    now + Duration::from_secs(6),
                    AbuseBucket::LoginEmail,
                    &[4_u8; 32],
                    limit,
                )
                .is_ok()
        );
    }

    #[test]
    fn endpoint_limiter_uses_non_global_coarse_keys() {
        let limiter = AbuseRateLimiter::default();
        let limit = AbuseLimit::new(10, Duration::from_secs(60));
        let coarse_limit = AbuseLimit::new(1, Duration::from_secs(60));
        let first = [1_u8; 32];
        let second = [2_u8; 32];

        assert!(
            limiter
                .check_endpoint(
                    AbuseBucket::RequestTicketSession,
                    &first,
                    limit,
                    coarse_limit
                )
                .is_ok()
        );
        assert!(
            limiter
                .check_endpoint(
                    AbuseBucket::RequestTicketSession,
                    &second,
                    limit,
                    coarse_limit
                )
                .is_ok()
        );
        assert!(
            limiter
                .check_endpoint(
                    AbuseBucket::RequestTicketSession,
                    &first,
                    limit,
                    coarse_limit
                )
                .is_err()
        );
    }
}
