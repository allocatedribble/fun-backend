use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::{config::Config, error::BackendError};

pub async fn connect(config: &Config) -> Result<PgPool, BackendError> {
    PgPoolOptions::new()
        .max_connections(8)
        .connect(&config.database_url)
        .await
        .map_err(BackendError::from)
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), BackendError> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

pub async fn health(pool: &PgPool) -> Result<(bool, Option<i64>), BackendError> {
    let alive = sqlx::query_scalar!(r#"SELECT true AS "alive!""#)
        .fetch_one(pool)
        .await?;
    let migration_version =
        sqlx::query_scalar!(r#"SELECT max(version) AS "version" FROM _sqlx_migrations"#)
            .fetch_optional(pool)
            .await?
            .flatten();
    Ok((alive, migration_version))
}
