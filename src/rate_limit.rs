use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::error::BackendError;

pub const COARSE_NETWORK_KEY: [u8; 32] = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbuseBucket {
    RegisterEmail,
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

#[derive(Debug, Default, Clone)]
pub struct AbuseRateLimiter {
    inner: Arc<Mutex<HashMap<AbuseRateKey, VecDeque<Instant>>>>,
}

impl AbuseRateLimiter {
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
        self.check(
            AbuseBucket::CoarseNetwork,
            &COARSE_NETWORK_KEY,
            coarse_limit,
        )?;
        self.check(bucket, discriminator, limit)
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
        let events = inner.entry(key).or_default();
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{AbuseBucket, AbuseLimit, AbuseRateLimiter};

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
}
