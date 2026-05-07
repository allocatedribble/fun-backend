use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sqlx::{PgPool, Postgres, pool::PoolConnection, postgres::PgPoolOptions};

use crate::{config::Config, error::BackendError};

const DEFAULT_DB_MAX_CONNECTIONS: u32 = 8;
const DEFAULT_DB_MIN_CONNECTIONS: u32 = 0;
const DEFAULT_DB_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_DB_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_DB_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const DEFAULT_DB_MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);
const MAX_DB_POOL_CONNECTIONS: u32 = 512;
const MAX_DB_CONNECT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_DB_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_DB_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_DB_MAX_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const EXPECTED_MIGRATION_VERSION: i64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbPoolConfig {
    max_connections: u32,
    min_connections: u32,
    connect_timeout: Duration,
    acquire_timeout: Duration,
    idle_timeout: Duration,
    max_lifetime: Duration,
}

impl DbPoolConfig {
    pub fn new(
        max_connections: u32,
        min_connections: u32,
        connect_timeout: Duration,
        acquire_timeout: Duration,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Result<Self, BackendError> {
        if max_connections == 0 || max_connections > MAX_DB_POOL_CONNECTIONS {
            return Err(BackendError::Config(format!(
                "FUN_BACKEND_DB_MAX_CONNECTIONS must be between 1 and {MAX_DB_POOL_CONNECTIONS}."
            )));
        }
        if min_connections > max_connections {
            return Err(BackendError::Config(
                "FUN_BACKEND_DB_MIN_CONNECTIONS must be less than or equal to FUN_BACKEND_DB_MAX_CONNECTIONS."
                    .to_owned(),
            ));
        }
        validate_duration(
            "FUN_BACKEND_DB_CONNECT_TIMEOUT_SECONDS",
            connect_timeout,
            MAX_DB_CONNECT_TIMEOUT,
        )?;
        validate_duration(
            "FUN_BACKEND_DB_ACQUIRE_TIMEOUT_SECONDS",
            acquire_timeout,
            MAX_DB_ACQUIRE_TIMEOUT,
        )?;
        validate_duration(
            "FUN_BACKEND_DB_IDLE_TIMEOUT_SECONDS",
            idle_timeout,
            MAX_DB_IDLE_TIMEOUT,
        )?;
        validate_duration(
            "FUN_BACKEND_DB_MAX_LIFETIME_SECONDS",
            max_lifetime,
            MAX_DB_MAX_LIFETIME,
        )?;
        Ok(Self {
            max_connections,
            min_connections,
            connect_timeout,
            acquire_timeout,
            idle_timeout,
            max_lifetime,
        })
    }

    pub fn production_default() -> Result<Self, BackendError> {
        Self::new(
            DEFAULT_DB_MAX_CONNECTIONS,
            DEFAULT_DB_MIN_CONNECTIONS,
            DEFAULT_DB_CONNECT_TIMEOUT,
            DEFAULT_DB_ACQUIRE_TIMEOUT,
            DEFAULT_DB_IDLE_TIMEOUT,
            DEFAULT_DB_MAX_LIFETIME,
        )
    }

    #[cfg(test)]
    pub fn test_fast() -> Self {
        Self::new(
            DEFAULT_DB_MAX_CONNECTIONS,
            DEFAULT_DB_MIN_CONNECTIONS,
            Duration::from_millis(200),
            Duration::from_millis(200),
            DEFAULT_DB_IDLE_TIMEOUT,
            DEFAULT_DB_MAX_LIFETIME,
        )
        .expect("test DB pool config must be valid")
    }

    #[must_use]
    pub const fn max_connections(self) -> u32 {
        self.max_connections
    }

    #[must_use]
    pub const fn min_connections(self) -> u32 {
        self.min_connections
    }

    #[must_use]
    pub const fn connect_timeout(self) -> Duration {
        self.connect_timeout
    }

    #[must_use]
    pub const fn acquire_timeout(self) -> Duration {
        self.acquire_timeout
    }

    #[must_use]
    pub const fn idle_timeout(self) -> Duration {
        self.idle_timeout
    }

    #[must_use]
    pub const fn max_lifetime(self) -> Duration {
        self.max_lifetime
    }
}

#[derive(Debug, Default)]
struct DbPoolMetricCounters {
    acquire_count: AtomicU64,
    acquire_latency_ms: AtomicU64,
    acquire_timeout_count: AtomicU64,
}

#[derive(Debug, Default, Clone)]
pub struct DbPoolMetrics {
    counters: Arc<DbPoolMetricCounters>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbPoolMetricsSnapshot {
    pub max_connections: u32,
    pub min_connections: u32,
    pub pool_size: u32,
    pub idle_connections: u32,
    pub active_connections: u32,
    pub acquire_count: u64,
    pub acquire_latency_ms: u64,
    pub acquire_timeout_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseReadiness {
    pub database_alive: bool,
    pub migration_version: Option<i64>,
    pub expected_migration_version: i64,
    pub migrations_applied: bool,
}

pub async fn connect(config: &Config) -> Result<PgPool, BackendError> {
    let options = PgPoolOptions::new()
        .max_connections(config.db_pool.max_connections())
        .min_connections(config.db_pool.min_connections())
        .acquire_timeout(config.db_pool.acquire_timeout())
        .idle_timeout(config.db_pool.idle_timeout())
        .max_lifetime(config.db_pool.max_lifetime());
    tokio::time::timeout(
        config.db_pool.connect_timeout(),
        options.connect(&config.database_url),
    )
    .await
    .map_err(|_| {
        BackendError::service_unavailable(
            "database_connect_timeout",
            "Database connection timed out.",
        )
    })?
    .map_err(BackendError::from)
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), BackendError> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

pub async fn readiness(
    pool: &PgPool,
    config: DbPoolConfig,
    metrics: &DbPoolMetrics,
) -> Result<DatabaseReadiness, BackendError> {
    let mut connection = metrics.acquire(pool, config.acquire_timeout()).await?;
    let database_alive = sqlx::query_scalar!(r#"SELECT true AS "alive!""#)
        .fetch_one(&mut *connection)
        .await?;
    let migration_version =
        sqlx::query_scalar!(r#"SELECT max(version) AS "version" FROM _sqlx_migrations"#)
            .fetch_optional(&mut *connection)
            .await?
            .flatten();
    Ok(DatabaseReadiness {
        database_alive,
        migration_version,
        expected_migration_version: EXPECTED_MIGRATION_VERSION,
        migrations_applied: migration_version
            .is_some_and(|version| version >= EXPECTED_MIGRATION_VERSION),
    })
}

impl DbPoolMetrics {
    pub async fn acquire(
        &self,
        pool: &PgPool,
        acquire_timeout: Duration,
    ) -> Result<PoolConnection<Postgres>, BackendError> {
        let started = Instant::now();
        match tokio::time::timeout(acquire_timeout, pool.acquire()).await {
            Ok(Ok(connection)) => {
                self.record_acquire(started.elapsed());
                Ok(connection)
            }
            Ok(Err(error)) => Err(BackendError::from(error)),
            Err(_elapsed) => {
                self.counters
                    .acquire_timeout_count
                    .fetch_add(1, Ordering::Relaxed);
                Err(BackendError::service_unavailable(
                    "database_pool_saturated",
                    "Database capacity is temporarily exhausted.",
                ))
            }
        }
    }

    #[must_use]
    pub fn snapshot(&self, pool: &PgPool, config: DbPoolConfig) -> DbPoolMetricsSnapshot {
        let pool_size = pool.size();
        let idle_connections = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
        DbPoolMetricsSnapshot {
            max_connections: config.max_connections(),
            min_connections: config.min_connections(),
            pool_size,
            idle_connections,
            active_connections: pool_size.saturating_sub(idle_connections),
            acquire_count: self.counters.acquire_count.load(Ordering::Relaxed),
            acquire_latency_ms: self.counters.acquire_latency_ms.load(Ordering::Relaxed),
            acquire_timeout_count: self.counters.acquire_timeout_count.load(Ordering::Relaxed),
        }
    }

    fn record_acquire(&self, elapsed: Duration) {
        self.counters.acquire_count.fetch_add(1, Ordering::Relaxed);
        self.counters
            .acquire_latency_ms
            .store(duration_millis(elapsed), Ordering::Relaxed);
    }
}

fn validate_duration(
    name: &'static str,
    value: Duration,
    max: Duration,
) -> Result<(), BackendError> {
    if value.is_zero() || value > max {
        return Err(BackendError::Config(format!(
            "{name} must be greater than 0 seconds and no more than {} seconds.",
            max.as_secs()
        )));
    }
    Ok(())
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sqlx::postgres::PgPoolOptions;

    use super::{DbPoolConfig, DbPoolMetrics, readiness};

    #[test]
    fn pool_config_rejects_invalid_bounds() {
        assert!(
            DbPoolConfig::new(
                0,
                0,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .is_err()
        );
        assert!(
            DbPoolConfig::new(
                4,
                5,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .is_err()
        );
        assert!(
            DbPoolConfig::new(
                4,
                1,
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .is_err()
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn readiness_succeeds_when_migrations_are_applied(pool: sqlx::PgPool) {
        let metrics = DbPoolMetrics::default();
        let readiness = readiness(&pool, DbPoolConfig::test_fast(), &metrics)
            .await
            .unwrap();

        assert!(readiness.database_alive);
        assert!(readiness.migrations_applied);
        assert_eq!(
            readiness.migration_version,
            Some(readiness.expected_migration_version)
        );
    }

    #[tokio::test]
    async fn readiness_fails_when_database_is_unavailable() {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .min_connections(0)
            .connect_lazy("postgres://fun_backend:bad@127.0.0.1:1/fun_backend")
            .unwrap();
        let metrics = DbPoolMetrics::default();

        assert!(
            readiness(&pool, DbPoolConfig::test_fast(), &metrics)
                .await
                .is_err()
        );
    }

    #[sqlx::test]
    async fn acquire_timeout_returns_safe_service_error(_: sqlx::PgPool) {
        let database_url = std::env::var("DATABASE_URL").unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&database_url)
            .await
            .unwrap();
        let _held_connection = pool.acquire().await.unwrap();
        let metrics = DbPoolMetrics::default();

        let error = metrics
            .acquire(&pool, Duration::from_millis(25))
            .await
            .unwrap_err();
        let snapshot = metrics.snapshot(&pool, DbPoolConfig::test_fast());

        assert_eq!(error.code(), "database_pool_saturated");
        assert_eq!(error.status(), salvo::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(snapshot.acquire_timeout_count, 1);
    }
}
