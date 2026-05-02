#![allow(
    dead_code,
    reason = "encrypted metadata repository APIs are ready before public metadata routes are exposed"
)]

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    crypto::{CryptoRegistry, account_metadata_aad},
    error::BackendError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MetadataNamespace {
    AccountPreferencesV1,
    EditorAccountStateV1,
    LauncherPreferencesV1,
}

impl MetadataNamespace {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountPreferencesV1 => "account.preferences.v1",
            Self::EditorAccountStateV1 => "editor.account_state.v1",
            Self::LauncherPreferencesV1 => "launcher.preferences.v1",
        }
    }

    #[must_use]
    pub const fn schema_version(self) -> i32 {
        1
    }
}

impl fmt::Display for MetadataNamespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for MetadataNamespace {
    type Err = BackendError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "account.preferences.v1" => Ok(Self::AccountPreferencesV1),
            "editor.account_state.v1" => Ok(Self::EditorAccountStateV1),
            "launcher.preferences.v1" => Ok(Self::LauncherPreferencesV1),
            _ => Err(BackendError::bad_request(
                "invalid_metadata_namespace",
                "Metadata namespace is not registered.",
            )),
        }
    }
}

pub async fn upsert_account_metadata<T>(
    tx: &mut Transaction<'_, Postgres>,
    crypto: &CryptoRegistry,
    account_id: Uuid,
    namespace: MetadataNamespace,
    payload: &T,
) -> Result<(), BackendError>
where
    T: Serialize,
{
    let plaintext = serde_json::to_vec(payload).map_err(|_| BackendError::Crypto)?;
    if plaintext.len() > 16 * 1024 {
        return Err(BackendError::bad_request(
            "metadata_too_large",
            "Metadata payload is too large.",
        ));
    }
    let encrypted =
        crypto.encrypt_bytes(&plaintext, &account_metadata_aad(account_id, namespace))?;
    sqlx::query!(
        r#"
        INSERT INTO account_private_metadata (
          account_id,
          namespace,
          schema_version,
          key_id,
          nonce,
          ciphertext
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (account_id, namespace)
        DO UPDATE SET
          schema_version = EXCLUDED.schema_version,
          key_id = EXCLUDED.key_id,
          nonce = EXCLUDED.nonce,
          ciphertext = EXCLUDED.ciphertext,
          updated_at = now()
        "#,
        account_id,
        namespace.as_str(),
        namespace.schema_version(),
        encrypted.key_id,
        encrypted.nonce,
        encrypted.ciphertext
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn get_account_metadata<T>(
    pool: &PgPool,
    crypto: &CryptoRegistry,
    account_id: Uuid,
    namespace: MetadataNamespace,
) -> Result<Option<T>, BackendError>
where
    T: for<'de> Deserialize<'de>,
{
    let row = sqlx::query!(
        r#"
        SELECT key_id, nonce, ciphertext
        FROM account_private_metadata
        WHERE account_id = $1 AND namespace = $2
        "#,
        account_id,
        namespace.as_str()
    )
    .fetch_optional(pool)
    .await?;
    row.map(|row| {
        crypto.decrypt_json(
            &row.key_id,
            &row.nonce,
            &row.ciphertext,
            &account_metadata_aad(account_id, namespace),
        )
    })
    .transpose()
}
