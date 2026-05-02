use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{error::BackendError, model::AccountProfileSummary, tokens::generate_public_seed};

#[derive(Debug, Clone)]
pub struct ProfileRecord {
    pub account_id: Uuid,
    pub subject_id: Uuid,
    pub display_name: String,
    pub handle: String,
    pub avatar_seed: String,
    pub email_verified: bool,
}

impl ProfileRecord {
    #[must_use]
    pub fn summary(
        &self,
        authorized: bool,
        email_redacted: Option<String>,
    ) -> AccountProfileSummary {
        AccountProfileSummary {
            subject: self.subject_id.to_string(),
            display_name: self.display_name.clone(),
            handle: self.handle.clone(),
            avatar_url: avatar_data_url(&self.avatar_seed),
            authorized,
            email_redacted,
            email_verified: Some(self.email_verified),
        }
    }
}

pub async fn load_profile_by_account_id(
    pool: &PgPool,
    account_id: Uuid,
) -> Result<ProfileRecord, BackendError> {
    let row = sqlx::query!(
        r#"
        SELECT
          a.id AS "account_id!",
          a.subject_id AS "subject_id!",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM accounts a
        JOIN account_profiles p ON p.account_id = a.id
        WHERE a.id = $1 AND a.deleted_at IS NULL
        "#,
        account_id
    )
    .fetch_one(pool)
    .await?;
    Ok(ProfileRecord {
        account_id: row.account_id,
        subject_id: row.subject_id,
        display_name: row.display_name,
        handle: row.handle,
        avatar_seed: row.avatar_seed,
        email_verified: row.email_verified,
    })
}

#[allow(
    dead_code,
    reason = "subject lookup is part of the auth/profile repository contract before a public route uses it"
)]
pub async fn load_profile_by_subject_id(
    pool: &PgPool,
    subject_id: Uuid,
) -> Result<ProfileRecord, BackendError> {
    let row = sqlx::query!(
        r#"
        SELECT
          a.id AS "account_id!",
          a.subject_id AS "subject_id!",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM accounts a
        JOIN account_profiles p ON p.account_id = a.id
        WHERE a.subject_id = $1 AND a.deleted_at IS NULL
        "#,
        subject_id
    )
    .fetch_one(pool)
    .await?;
    Ok(ProfileRecord {
        account_id: row.account_id,
        subject_id: row.subject_id,
        display_name: row.display_name,
        handle: row.handle,
        avatar_seed: row.avatar_seed,
        email_verified: row.email_verified,
    })
}

pub async fn generate_unique_handle(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<String, BackendError> {
    for _ in 0..16 {
        let seed = generate_public_seed().to_ascii_lowercase();
        let handle = format!(
            "fun_{}",
            seed.replace(['-', '_'], "")
                .chars()
                .take(8)
                .collect::<String>()
        );
        let exists = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM account_profiles WHERE handle = $1) AS "exists!""#,
            handle
        )
        .fetch_one(&mut **tx)
        .await?;
        if !exists {
            return Ok(handle);
        }
    }
    Err(BackendError::conflict(
        "handle_collision",
        "Could not allocate an account handle.",
    ))
}

#[must_use]
pub fn avatar_data_url(seed: &str) -> String {
    let label = seed
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let label = if label.is_empty() {
        "FO".to_owned()
    } else {
        label
    };
    format!(
        "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='96' height='96' viewBox='0 0 96 96'><rect width='96' height='96' rx='48' fill='%233b82a0'/><path d='M18 70L48 16l30 54H18z' fill='%23e7b75f'/><text x='48' y='61' text-anchor='middle' font-family='Arial,sans-serif' font-size='24' font-weight='700' fill='%23080b0e'>{label}</text></svg>"
    )
}
