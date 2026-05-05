use salvo::Request;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::{error::BackendError, state::AppState};

const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

#[derive(Debug, Clone)]
pub struct IdempotencyReservation {
    actor_account_id: Uuid,
    action: String,
    key: String,
}

#[derive(Debug, Clone)]
pub enum IdempotencyDecision {
    Reserved(Option<IdempotencyReservation>),
    Replay(Value),
}

impl IdempotencyReservation {
    pub async fn complete<T: Serialize>(
        &self,
        state: &AppState,
        response: &T,
    ) -> Result<Value, BackendError> {
        let response = serde_json::to_value(response).map_err(|_| BackendError::Crypto)?;
        sqlx::query!(
            r#"
            UPDATE idempotency_records
            SET response = $4,
                completed_at = now()
            WHERE actor_account_id = $1
              AND action = $2
              AND idempotency_key = $3
            "#,
            self.actor_account_id,
            self.action,
            self.key,
            response
        )
        .execute(&state.pool)
        .await?;
        Ok(response)
    }

    pub async fn abandon(&self, state: &AppState) -> Result<(), BackendError> {
        sqlx::query!(
            r#"
            DELETE FROM idempotency_records
            WHERE actor_account_id = $1
              AND action = $2
              AND idempotency_key = $3
              AND completed_at IS NULL
            "#,
            self.actor_account_id,
            self.action,
            self.key
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }
}

pub async fn reserve(
    state: &AppState,
    req: &Request,
    actor_account_id: Uuid,
    action: String,
) -> Result<IdempotencyDecision, BackendError> {
    validate_action(&action)?;
    let Some(key) = idempotency_key(req)? else {
        return Ok(IdempotencyDecision::Reserved(None));
    };
    let inserted = sqlx::query_scalar!(
        r#"
        INSERT INTO idempotency_records (
          actor_account_id,
          action,
          idempotency_key
        )
        VALUES ($1, $2, $3)
        ON CONFLICT (actor_account_id, action, idempotency_key) DO NOTHING
        RETURNING id
        "#,
        actor_account_id,
        action,
        key
    )
    .fetch_optional(&state.pool)
    .await?;
    if inserted.is_some() {
        return Ok(IdempotencyDecision::Reserved(Some(
            IdempotencyReservation {
                actor_account_id,
                action,
                key,
            },
        )));
    }

    let row = sqlx::query!(
        r#"
        SELECT response
        FROM idempotency_records
        WHERE actor_account_id = $1
          AND action = $2
          AND idempotency_key = $3
        "#,
        actor_account_id,
        action,
        key
    )
    .fetch_one(&state.pool)
    .await?;
    if let Some(response) = row.response {
        return Ok(IdempotencyDecision::Replay(response));
    }
    Err(BackendError::conflict(
        "idempotency_in_progress",
        "An idempotent operation with this key is still in progress.",
    ))
}

pub async fn complete_or_abandon<T: Serialize>(
    state: &AppState,
    reservation: Option<&IdempotencyReservation>,
    result: Result<T, BackendError>,
) -> Result<Value, BackendError> {
    match result {
        Ok(response) => {
            if let Some(reservation) = reservation {
                return reservation.complete(state, &response).await;
            }
            serde_json::to_value(response).map_err(|_| BackendError::Crypto)
        }
        Err(error) => {
            if let Some(reservation) = reservation {
                reservation.abandon(state).await?;
            }
            Err(error)
        }
    }
}

fn idempotency_key(req: &Request) -> Result<Option<String>, BackendError> {
    req.headers()
        .get(IDEMPOTENCY_KEY_HEADER)
        .map(|value| {
            let value = value.to_str().map_err(|_| {
                BackendError::bad_request(
                    "invalid_idempotency_key",
                    "Idempotency key must be visible ASCII.",
                )
            })?;
            validate_key(value)?;
            Ok(value.to_owned())
        })
        .transpose()
}

fn validate_key(value: &str) -> Result<(), BackendError> {
    if (8..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_idempotency_key",
        "Idempotency key must be 8 to 128 visible token characters.",
    ))
}

fn validate_action(value: &str) -> Result<(), BackendError> {
    if (1..=160).contains(&value.len()) {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_idempotency_action",
        "Idempotent action label is invalid.",
    ))
}

#[cfg(test)]
mod tests {
    use salvo::test::TestClient;
    use uuid::Uuid;

    use crate::{config::RegistrationDefaultRole, idempotency::IdempotencyDecision, test_support};

    #[sqlx::test(migrations = "./migrations")]
    async fn completed_idempotency_key_replays_response(pool: sqlx::PgPool) {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false)
            .await
            .unwrap();
        let actor_account_id = insert_actor(&state).await;
        let req = TestClient::post("http://127.0.0.1/api/admin/warden/devices/x/block")
            .add_header("idempotency-key", "block-key-1", true)
            .build();
        let first = super::reserve(
            &state,
            &req,
            actor_account_id,
            "warden.block_device:subject".to_owned(),
        )
        .await
        .unwrap();
        let reservation = match first {
            IdempotencyDecision::Reserved(Some(reservation)) => reservation,
            _ => panic!("first key use should reserve"),
        };
        let response = serde_json::json!({ "status": "blocked" });
        reservation.complete(&state, &response).await.unwrap();

        let replay = super::reserve(
            &state,
            &req,
            actor_account_id,
            "warden.block_device:subject".to_owned(),
        )
        .await
        .unwrap();

        match replay {
            IdempotencyDecision::Replay(value) => assert_eq!(value, response),
            _ => panic!("completed key should replay"),
        }
    }

    #[test]
    fn idempotency_key_validation_is_bounded() {
        let valid = TestClient::post("http://127.0.0.1/api")
            .add_header("idempotency-key", "valid-key_1", true)
            .build();
        let invalid = TestClient::post("http://127.0.0.1/api")
            .add_header("idempotency-key", "raw key with spaces", true)
            .build();

        assert_eq!(
            super::idempotency_key(&valid).unwrap().unwrap(),
            "valid-key_1"
        );
        assert!(super::idempotency_key(&invalid).is_err());
    }

    async fn insert_actor(state: &crate::state::AppState) -> Uuid {
        sqlx::query_scalar!(
            r#"
            INSERT INTO accounts (
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id,
              email_verified_at
            )
            VALUES ('active'::account_status, $1, $2, $3, 'v1', now())
            RETURNING id
            "#,
            [31_u8; 32].as_slice(),
            [32_u8; 16].as_slice(),
            [33_u8; 12].as_slice()
        )
        .fetch_one(&state.pool)
        .await
        .unwrap()
    }
}
