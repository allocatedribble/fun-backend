use std::sync::Arc;

use salvo::prelude::*;
use serde::Serialize;

use crate::{db, error::BackendError, state::AppState};

pub fn state_from_depot(depot: &Depot) -> Result<&AppState, BackendError> {
    depot
        .obtain::<Arc<AppState>>()
        .map(AsRef::as_ref)
        .map_err(|_| BackendError::Config("AppState was not injected.".to_owned()))
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    database: &'static str,
    migration_version: Option<i64>,
    uptime_ms: u128,
}

#[handler]
pub async fn health(depot: &Depot, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let (database_alive, migration_version) = db::health(&state.pool).await?;
        Ok(HealthResponse {
            status: if database_alive { "ok" } else { "degraded" },
            service: "fun-backend",
            database: if database_alive { "ok" } else { "unavailable" },
            migration_version,
            uptime_ms: state.uptime_ms(),
        })
    }
    .await;
    crate::error::render_result(res, result);
}
