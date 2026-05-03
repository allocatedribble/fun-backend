use serde_json::Value;
use uuid::Uuid;

use crate::{error::BackendError, state::AppState};

pub struct AdminAuditEventInput {
    pub actor_account_id: Uuid,
    pub action: &'static str,
    pub target_account_id: Option<Uuid>,
    pub target_device_subject_id: Option<Uuid>,
    pub target_artifact_id: Option<Uuid>,
    pub request_id: Option<Uuid>,
    pub metadata: Value,
}

pub async fn insert_admin_audit_event(
    state: &AppState,
    input: AdminAuditEventInput,
) -> Result<(), BackendError> {
    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_account_id,
          target_device_subject_id,
          target_artifact_id,
          request_id,
          metadata
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        input.actor_account_id,
        input.action,
        input.target_account_id,
        input.target_device_subject_id,
        input.target_artifact_id,
        input.request_id,
        input.metadata
    )
    .execute(&state.pool)
    .await?;
    Ok(())
}
