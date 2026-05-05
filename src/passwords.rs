use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use secrecy::{ExposeSecret, SecretString};
use tokio::{sync::Semaphore, task};

use crate::error::BackendError;

pub type PasswordHashString = String;

const DEFAULT_PASSWORD_WORKERS: usize = 4;
const MIN_PASSWORD_WORKERS: usize = 1;
const MAX_PASSWORD_WORKERS: usize = 64;
const DEFAULT_PASSWORD_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_PASSWORD_QUEUE_TIMEOUT: Duration = Duration::from_millis(1);
const MAX_PASSWORD_QUEUE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19 * 1024;
const DEFAULT_ARGON2_TIME_COST: u32 = 2;
const DEFAULT_ARGON2_PARALLELISM: u32 = 1;
const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ARGON2_TIME_COST: u32 = 10;
const MAX_ARGON2_PARALLELISM: u32 = 8;
const ARGON2_VERSION: Version = Version::V0x13;
const ARGON2_VERSION_DECIMAL: u32 = 0x13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2PasswordConfig {
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
}

impl Argon2PasswordConfig {
    pub fn new(memory_kib: u32, time_cost: u32, parallelism: u32) -> Result<Self, BackendError> {
        if memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_ARGON2_MEMORY_KIB must be at most {MAX_ARGON2_MEMORY_KIB}."
            )));
        }
        if time_cost > MAX_ARGON2_TIME_COST {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_ARGON2_TIME_COST must be at most {MAX_ARGON2_TIME_COST}."
            )));
        }
        if parallelism > MAX_ARGON2_PARALLELISM {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_ARGON2_PARALLELISM must be at most {MAX_ARGON2_PARALLELISM}."
            )));
        }
        let config = Self {
            memory_kib,
            time_cost,
            parallelism,
        };
        config.params().map_err(|_| {
            BackendError::Config(
                "FUN_BACKEND_ARGON2_MEMORY_KIB, FUN_BACKEND_ARGON2_TIME_COST, and FUN_BACKEND_ARGON2_PARALLELISM must form valid Argon2id parameters."
                    .to_owned(),
            )
        })?;
        Ok(config)
    }

    #[must_use]
    pub fn production_default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            time_cost: DEFAULT_ARGON2_TIME_COST,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn test_fast() -> Self {
        Self {
            memory_kib: 8,
            time_cost: 1,
            parallelism: 1,
        }
    }

    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    #[must_use]
    pub const fn time_cost(self) -> u32 {
        self.time_cost
    }

    #[must_use]
    pub const fn parallelism(self) -> u32 {
        self.parallelism
    }

    fn params(self) -> Result<Params, argon2::Error> {
        Params::new(self.memory_kib, self.time_cost, self.parallelism, None)
    }
}

impl Default for Argon2PasswordConfig {
    fn default() -> Self {
        Self::production_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordWorkConfig {
    workers: usize,
    queue_timeout: Duration,
    argon2: Argon2PasswordConfig,
}

impl PasswordWorkConfig {
    pub fn new(
        workers: usize,
        queue_timeout: Duration,
        argon2: Argon2PasswordConfig,
    ) -> Result<Self, BackendError> {
        if !(MIN_PASSWORD_WORKERS..=MAX_PASSWORD_WORKERS).contains(&workers) {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_PASSWORD_WORKERS must be between {MIN_PASSWORD_WORKERS} and {MAX_PASSWORD_WORKERS}."
            )));
        }
        if !(MIN_PASSWORD_QUEUE_TIMEOUT..=MAX_PASSWORD_QUEUE_TIMEOUT).contains(&queue_timeout) {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_PASSWORD_QUEUE_TIMEOUT_MS must be between {} and {}.",
                MIN_PASSWORD_QUEUE_TIMEOUT.as_millis(),
                MAX_PASSWORD_QUEUE_TIMEOUT.as_millis()
            )));
        }
        Ok(Self {
            workers,
            queue_timeout,
            argon2,
        })
    }

    pub fn production_default() -> Result<Self, BackendError> {
        Self::new(
            DEFAULT_PASSWORD_WORKERS,
            DEFAULT_PASSWORD_QUEUE_TIMEOUT,
            Argon2PasswordConfig::production_default(),
        )
    }

    #[cfg(test)]
    pub fn test_fast() -> Self {
        Self::new(
            2,
            Duration::from_millis(250),
            Argon2PasswordConfig::test_fast(),
        )
        .expect("test password work config must be valid")
    }

    #[must_use]
    pub const fn workers(self) -> usize {
        self.workers
    }

    #[must_use]
    pub const fn queue_timeout(self) -> Duration {
        self.queue_timeout
    }

    #[must_use]
    pub const fn argon2(self) -> Argon2PasswordConfig {
        self.argon2
    }
}

impl Default for PasswordWorkConfig {
    fn default() -> Self {
        Self::production_default().expect("default password work config must be valid")
    }
}

#[derive(Debug, Clone)]
pub struct PasswordService {
    config: Argon2PasswordConfig,
}

impl PasswordService {
    #[must_use]
    pub const fn new(config: Argon2PasswordConfig) -> Self {
        Self { config }
    }

    fn hash_blocking(&self, password: SecretString) -> Result<PasswordHashString, BackendError> {
        let salt = SaltString::generate(&mut OsRng);
        self.argon2()
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| BackendError::Password)
    }

    fn verify_blocking(
        &self,
        password: SecretString,
        stored_hash: PasswordHashString,
    ) -> Result<bool, BackendError> {
        let Ok(parsed_hash) = PasswordHash::new(&stored_hash) else {
            return Ok(false);
        };
        Ok(self
            .argon2()
            .verify_password(password.expose_secret().as_bytes(), &parsed_hash)
            .is_ok())
    }

    #[must_use]
    pub fn needs_rehash(&self, verifier: &str, flagged: bool) -> bool {
        if flagged {
            return true;
        }
        let Ok(parsed_hash) = PasswordHash::new(verifier) else {
            return true;
        };
        parsed_hash.algorithm.as_str() != "argon2id"
            || parsed_hash.version != Some(ARGON2_VERSION_DECIMAL)
            || parsed_hash.params.get_decimal("m") != Some(self.config.memory_kib)
            || parsed_hash.params.get_decimal("t") != Some(self.config.time_cost)
            || parsed_hash.params.get_decimal("p") != Some(self.config.parallelism)
    }

    fn argon2(&self) -> Argon2<'static> {
        let params = self
            .config
            .params()
            .expect("validated Argon2 parameters must build");
        Argon2::new(Algorithm::Argon2id, ARGON2_VERSION, params)
    }
}

impl Default for PasswordService {
    fn default() -> Self {
        Self::new(Argon2PasswordConfig::production_default())
    }
}

#[derive(Debug, Default)]
struct PasswordWorkMetrics {
    queue_wait_micros_total: AtomicU64,
    hash_micros_total: AtomicU64,
    verify_micros_total: AtomicU64,
    hash_count: AtomicU64,
    verify_count: AtomicU64,
    rejected_due_to_saturation: AtomicU64,
    current_in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordWorkMetricsSnapshot {
    pub queue_wait_micros_total: u64,
    pub hash_micros_total: u64,
    pub verify_micros_total: u64,
    pub hash_count: u64,
    pub verify_count: u64,
    pub rejected_due_to_saturation: u64,
    pub current_in_flight: usize,
    pub max_in_flight: usize,
}

impl PasswordWorkMetrics {
    fn observe_in_flight(&self, value: usize) {
        let mut observed = self.max_in_flight.load(Ordering::Relaxed);
        while value > observed {
            match self.max_in_flight.compare_exchange_weak(
                observed,
                value,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(previous) => observed = previous,
            }
        }
    }

    fn record_duration(&self, operation: PasswordWorkOperation, elapsed: Duration) {
        let micros = duration_micros(elapsed);
        match operation {
            PasswordWorkOperation::Hash => {
                self.hash_micros_total.fetch_add(micros, Ordering::Relaxed);
                self.hash_count.fetch_add(1, Ordering::Relaxed);
            }
            PasswordWorkOperation::Verify => {
                self.verify_micros_total
                    .fetch_add(micros, Ordering::Relaxed);
                self.verify_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    fn snapshot(&self) -> PasswordWorkMetricsSnapshot {
        PasswordWorkMetricsSnapshot {
            queue_wait_micros_total: self.queue_wait_micros_total.load(Ordering::Relaxed),
            hash_micros_total: self.hash_micros_total.load(Ordering::Relaxed),
            verify_micros_total: self.verify_micros_total.load(Ordering::Relaxed),
            hash_count: self.hash_count.load(Ordering::Relaxed),
            verify_count: self.verify_count.load(Ordering::Relaxed),
            rejected_due_to_saturation: self.rejected_due_to_saturation.load(Ordering::Relaxed),
            current_in_flight: self.current_in_flight.load(Ordering::Relaxed),
            max_in_flight: self.max_in_flight.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PasswordWorkQueue {
    service: PasswordService,
    semaphore: Arc<Semaphore>,
    queue_timeout: Duration,
    metrics: Arc<PasswordWorkMetrics>,
    #[cfg(test)]
    blocking_delay: Option<Duration>,
}

impl PasswordWorkQueue {
    #[must_use]
    pub fn new(config: PasswordWorkConfig) -> Self {
        Self {
            service: PasswordService::new(config.argon2()),
            semaphore: Arc::new(Semaphore::new(config.workers())),
            queue_timeout: config.queue_timeout(),
            metrics: Arc::new(PasswordWorkMetrics::default()),
            #[cfg(test)]
            blocking_delay: None,
        }
    }

    pub async fn hash_password(
        &self,
        password: SecretString,
    ) -> Result<PasswordHashString, BackendError> {
        self.run_blocking(PasswordWorkOperation::Hash, move |service| {
            service.hash_blocking(password)
        })
        .await
    }

    pub async fn verify_password(
        &self,
        password: SecretString,
        stored_hash: PasswordHashString,
    ) -> Result<bool, BackendError> {
        self.run_blocking(PasswordWorkOperation::Verify, move |service| {
            service.verify_blocking(password, stored_hash)
        })
        .await
    }

    #[must_use]
    pub fn needs_rehash(&self, verifier: &str, flagged: bool) -> bool {
        self.service.needs_rehash(verifier, flagged)
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_test_blocking_delay(mut self, delay: Duration) -> Self {
        self.blocking_delay = Some(delay);
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn hash_invocation_count(&self) -> u64 {
        self.metrics.hash_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[must_use]
    pub fn metrics_snapshot(&self) -> PasswordWorkMetricsSnapshot {
        self.metrics.snapshot()
    }

    async fn run_blocking<T, F>(
        &self,
        operation: PasswordWorkOperation,
        work: F,
    ) -> Result<T, BackendError>
    where
        T: Send + 'static,
        F: FnOnce(PasswordService) -> Result<T, BackendError> + Send + 'static,
    {
        let wait_started = Instant::now();
        let permit = match tokio::time::timeout(
            self.queue_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_closed)) => {
                return Err(password_work_unavailable());
            }
            Err(_elapsed) => {
                let rejected = self
                    .metrics
                    .rejected_due_to_saturation
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                tracing::warn!(
                    target: "fun_backend::auth",
                    event = "auth.password.capacity_exhausted",
                    metric = "auth.password.rejected_due_to_saturation",
                    metric_value = rejected,
                    operation = operation.as_str(),
                    "password work queue saturated"
                );
                return Err(BackendError::service_unavailable(
                    "auth_capacity_exhausted",
                    "Authentication capacity is temporarily exhausted.",
                ));
            }
        };
        let queue_wait = wait_started.elapsed();
        let queue_wait_micros = duration_micros(queue_wait);
        self.metrics
            .queue_wait_micros_total
            .fetch_add(queue_wait_micros, Ordering::Relaxed);

        let metrics = Arc::clone(&self.metrics);
        let service = self.service.clone();
        #[cfg(test)]
        let blocking_delay = self.blocking_delay;
        let join = task::spawn_blocking(move || {
            let _permit = permit;
            let in_flight = metrics
                .current_in_flight
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            metrics.observe_in_flight(in_flight);
            let started = Instant::now();
            #[cfg(test)]
            if let Some(delay) = blocking_delay {
                std::thread::sleep(delay);
            }
            let result = work(service);
            let elapsed = started.elapsed();
            metrics.record_duration(operation, elapsed);
            metrics.current_in_flight.fetch_sub(1, Ordering::Relaxed);
            tracing::debug!(
                target: "fun_backend::auth",
                event = "auth.password.work_completed",
                operation = operation.as_str(),
                queue_wait_metric = "auth.password.queue_wait_micros",
                queue_wait_micros,
                work_duration_metric = operation.duration_metric(),
                work_micros = duration_micros(elapsed),
                "password work completed"
            );
            result
        });

        match join.await {
            Ok(result) => result,
            Err(_join_error) => Err(password_work_unavailable()),
        }
    }
}

impl Default for PasswordWorkQueue {
    fn default() -> Self {
        Self::new(PasswordWorkConfig::default())
    }
}

#[derive(Debug, Clone, Copy)]
enum PasswordWorkOperation {
    Hash,
    Verify,
}

impl PasswordWorkOperation {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Verify => "verify",
        }
    }

    #[must_use]
    const fn duration_metric(self) -> &'static str {
        match self {
            Self::Hash => "auth.password.hash_micros",
            Self::Verify => "auth.password.verify_micros",
        }
    }
}

fn password_work_unavailable() -> BackendError {
    BackendError::service_unavailable(
        "auth_password_work_unavailable",
        "Authentication work is temporarily unavailable.",
    )
}

fn duration_micros(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use secrecy::SecretString;

    use super::{Argon2PasswordConfig, PasswordService, PasswordWorkConfig, PasswordWorkQueue};

    fn test_queue(workers: usize, queue_timeout: Duration) -> PasswordWorkQueue {
        PasswordWorkQueue::new(
            PasswordWorkConfig::new(workers, queue_timeout, Argon2PasswordConfig::test_fast())
                .unwrap(),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn argon2id_hashes_verify_and_do_not_match_plaintext() {
        let queue = test_queue(2, Duration::from_millis(250));
        let password = SecretString::from("correct horse battery staple");
        let hash = queue.hash_password(password).await.unwrap();

        assert!(hash.starts_with("$argon2id$"));
        assert_ne!(hash, "correct horse battery staple");
        assert!(!queue.needs_rehash(&hash, false));
        assert!(
            queue
                .verify_password(
                    SecretString::from("correct horse battery staple"),
                    hash.clone()
                )
                .await
                .unwrap()
        );
        assert!(
            !queue
                .verify_password(SecretString::from("wrong password"), hash)
                .await
                .unwrap()
        );
    }

    #[test]
    fn legacy_or_flagged_hashes_need_rehash() {
        let service = PasswordService::new(Argon2PasswordConfig::test_fast());
        assert!(service.needs_rehash("fun-backend-v1:legacy-sha256", false));
        assert!(service.needs_rehash("$argon2id$v=19$m=1,t=1,p=1$abc$def", true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_stored_hash_fails_closed() {
        let queue = test_queue(2, Duration::from_millis(250));
        let result = queue
            .verify_password(
                SecretString::from("correct horse battery staple"),
                "not-a-phc-hash".to_owned(),
            )
            .await
            .unwrap();

        assert!(!result);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_password_work_completes_without_deadlock() {
        let queue = test_queue(2, Duration::from_secs(1));
        let first = queue.hash_password(SecretString::from("first password"));
        let second = queue.hash_password(SecretString::from("second password"));
        let third = queue.hash_password(SecretString::from("third password"));
        let fourth = queue.hash_password(SecretString::from("fourth password"));

        let (first, second, third, fourth) = tokio::join!(first, second, third, fourth);

        assert!(first.unwrap().starts_with("$argon2id$"));
        assert!(second.unwrap().starts_with("$argon2id$"));
        assert!(third.unwrap().starts_with("$argon2id$"));
        assert!(fourth.unwrap().starts_with("$argon2id$"));
        assert_eq!(queue.metrics_snapshot().hash_count, 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn worker_semaphore_limit_is_respected() {
        let queue = test_queue(1, Duration::from_secs(1))
            .with_test_blocking_delay(Duration::from_millis(75));
        let first = queue.hash_password(SecretString::from("first password"));
        let second = queue.hash_password(SecretString::from("second password"));
        let third = queue.hash_password(SecretString::from("third password"));

        let (first, second, third) = tokio::join!(first, second, third);

        assert!(first.is_ok());
        assert!(second.is_ok());
        assert!(third.is_ok());
        assert_eq!(queue.metrics_snapshot().max_in_flight, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn password_work_keeps_async_timers_responsive() {
        let queue = test_queue(1, Duration::from_secs(1))
            .with_test_blocking_delay(Duration::from_millis(100));
        let work = tokio::spawn({
            let queue = queue.clone();
            async move {
                queue
                    .hash_password(SecretString::from("first password"))
                    .await
            }
        });

        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_millis(80),
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .expect("async timer should not wait for password work");

        assert!(started.elapsed() < Duration::from_millis(80));
        work.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn queue_timeout_returns_safe_capacity_error() {
        let queue = test_queue(1, Duration::from_millis(10))
            .with_test_blocking_delay(Duration::from_millis(100));
        let first = tokio::spawn({
            let queue = queue.clone();
            async move {
                queue
                    .hash_password(SecretString::from("first password"))
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let error = queue
            .hash_password(SecretString::from("second password"))
            .await
            .expect_err("second password work item should time out");

        assert_eq!(error.code(), "auth_capacity_exhausted");
        assert_eq!(queue.metrics_snapshot().rejected_due_to_saturation, 1);
        first.await.unwrap().unwrap();
    }

    #[test]
    fn config_rejects_nonsensical_argon2_parameters() {
        assert!(Argon2PasswordConfig::new(7, 1, 1).is_err());
        assert!(Argon2PasswordConfig::new(8, 0, 1).is_err());
        assert!(Argon2PasswordConfig::new(8, 1, 0).is_err());
        assert!(Argon2PasswordConfig::new(1024 * 1024 + 1, 1, 1).is_err());
        assert!(Argon2PasswordConfig::new(8, 11, 1).is_err());
        assert!(Argon2PasswordConfig::new(72, 1, 9).is_err());
    }

    #[test]
    fn config_rejects_nonsensical_worker_limits() {
        assert!(
            PasswordWorkConfig::new(
                0,
                Duration::from_millis(100),
                Argon2PasswordConfig::test_fast()
            )
            .is_err()
        );
        assert!(
            PasswordWorkConfig::new(
                65,
                Duration::from_millis(100),
                Argon2PasswordConfig::test_fast()
            )
            .is_err()
        );
        assert!(
            PasswordWorkConfig::new(1, Duration::ZERO, Argon2PasswordConfig::test_fast()).is_err()
        );
    }
}
