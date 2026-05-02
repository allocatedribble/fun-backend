use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    crypto::{CryptoRegistry, account_history_aad},
    error::BackendError,
    model::AccountEventKind,
};

#[derive(Debug, Serialize)]
pub struct AccountRegisteredV1 {
    pub schema_version: u8,
    pub verification_required: bool,
}

#[derive(Debug, Serialize)]
pub struct AccountVerifiedV1 {
    pub schema_version: u8,
}

#[derive(Debug, Serialize)]
pub struct LoginSucceededV1 {
    pub schema_version: u8,
    pub session_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct LoginFailedV1 {
    pub schema_version: u8,
    pub reason_class: &'static str,
}

#[derive(Debug, Serialize)]
pub struct TicketIssuedV1 {
    pub schema_version: u8,
    pub ticket_id: Uuid,
    pub audience: &'static str,
    pub capability_count: usize,
}

#[derive(Debug, Serialize)]
pub struct TicketRevokedV1 {
    pub schema_version: u8,
    pub ticket_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct SessionRevokedV1 {
    pub schema_version: u8,
    pub session_id: Uuid,
}

pub async fn append_account_history<T>(
    tx: &mut Transaction<'_, Postgres>,
    crypto: &CryptoRegistry,
    account_id: Uuid,
    event_kind: AccountEventKind,
    payload: &T,
    actor_subject_id: Option<Uuid>,
    correlation_id: Option<Uuid>,
) -> Result<Uuid, BackendError>
where
    T: Serialize,
{
    let history_id = Uuid::new_v4();
    let aad = account_history_aad(account_id, event_kind, history_id);
    let encrypted = crypto.encrypt_json(payload, &aad)?;
    sqlx::query!(
        r#"
        INSERT INTO account_history (
          id,
          account_id,
          event_kind,
          key_id,
          nonce,
          ciphertext,
          actor_subject_id,
          correlation_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        "#,
        history_id,
        account_id,
        event_kind as AccountEventKind,
        encrypted.key_id,
        encrypted.nonce,
        encrypted.ciphertext,
        actor_subject_id,
        correlation_id
    )
    .execute(&mut **tx)
    .await?;
    Ok(history_id)
}
