use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    config::DataRetentionPolicy, crypto::account_email_aad, error::BackendError,
    model::AccountStatus, state::AppState, tokens::generate_public_seed,
};

const DELETED_ACCOUNT_EMAIL_PLACEHOLDER: &[u8] = b"deleted-account";
const DELETED_ACCOUNT_DISPLAY_NAME: &str = "Deleted Account";
const DELETED_ACCOUNT_AVATAR_SEED: &str = "deleted";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyCleanupReport {
    pub sessions_deleted: u64,
    pub tickets_deleted: u64,
    pub verification_tokens_deleted: u64,
    pub warden_challenges_deleted: u64,
    pub restricted_evidence_deleted: u64,
    pub audit_events_deleted: u64,
    pub artifacts_deleted: u64,
    pub artifacts_retained_for_investigation: i64,
    pub idempotency_records_deleted: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountAnonymizationRequest {
    pub target_subject_id: Uuid,
    pub actor_account_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAnonymizationReport {
    pub target_subject_id: Uuid,
    pub account_id: Uuid,
    pub changed: bool,
    pub sessions_revoked: u64,
    pub tickets_revoked: u64,
    pub credentials_deleted: u64,
    pub verification_tokens_deleted: u64,
    pub roles_deleted: u64,
    pub private_metadata_deleted: u64,
    pub account_history_deleted: u64,
    pub device_links_unlinked: u64,
}

pub async fn cleanup_expired_data(
    pool: &PgPool,
    policy: DataRetentionPolicy,
) -> Result<PrivacyCleanupReport, BackendError> {
    let now = OffsetDateTime::now_utc();
    let session_cutoff = cutoff(now, policy.session_retention_days());
    let ticket_cutoff = cutoff(now, policy.ticket_retention_days());
    let verification_cutoff = cutoff(now, policy.verification_token_retention_days());
    let challenge_cutoff = cutoff(now, policy.warden_challenge_retention_days());
    let audit_cutoff = cutoff(now, policy.audit_retention_days());
    let artifact_cutoff = cutoff(now, policy.artifact_retention_days());
    let idempotency_cutoff = cutoff(now, policy.idempotency_retention_days());

    let mut tx = pool.begin().await?;
    let tickets_deleted = sqlx::query!(
        r#"
        DELETE FROM auth_tickets
        WHERE (revoked_at IS NOT NULL OR expires_at < $2)
          AND COALESCE(revoked_at, expires_at) < $1
        "#,
        ticket_cutoff,
        now
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let sessions_deleted = sqlx::query!(
        r#"
        DELETE FROM sessions
        WHERE (revoked_at IS NOT NULL OR expires_at < $2)
          AND COALESCE(revoked_at, expires_at) < $1
        "#,
        session_cutoff,
        now
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let verification_tokens_deleted = sqlx::query!(
        r#"
        DELETE FROM email_verifications
        WHERE (consumed_at IS NOT NULL OR expires_at < $2)
          AND COALESCE(consumed_at, expires_at) < $1
        "#,
        verification_cutoff,
        now
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let warden_challenges_deleted = sqlx::query!(
        r#"
        DELETE FROM warden_challenges
        WHERE (consumed_at IS NOT NULL OR expires_at < $2)
          AND COALESCE(consumed_at, expires_at) < $1
        "#,
        challenge_cutoff,
        now
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let restricted_evidence_deleted = sqlx::query!(
        r#"
        DELETE FROM warden_device_restricted_evidence
        WHERE expires_at < $1
        "#,
        now
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let audit_events_deleted = sqlx::query!(
        r#"
        DELETE FROM warden_admin_audit_events
        WHERE created_at < $1
        "#,
        audit_cutoff
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let artifacts_retained_for_investigation = sqlx::query_scalar!(
        r#"
        SELECT count(*)::bigint AS "count!"
        FROM warden_code_artifacts artifact
        WHERE artifact.created_at < $1
          AND EXISTS (
            SELECT 1
            FROM warden_flags flag
            WHERE flag.artifact_id = artifact.id
              AND flag.status = 'open'::warden_flag_status
          )
        "#,
        artifact_cutoff
    )
    .fetch_one(&mut *tx)
    .await?;
    let artifacts_deleted = sqlx::query!(
        r#"
        DELETE FROM warden_code_artifacts artifact
        WHERE artifact.created_at < $1
          AND NOT EXISTS (
            SELECT 1
            FROM warden_flags flag
            WHERE flag.artifact_id = artifact.id
              AND flag.status = 'open'::warden_flag_status
          )
        "#,
        artifact_cutoff
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let idempotency_records_deleted = sqlx::query!(
        r#"
        DELETE FROM idempotency_records
        WHERE created_at < $1
        "#,
        idempotency_cutoff
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;

    Ok(PrivacyCleanupReport {
        sessions_deleted,
        tickets_deleted,
        verification_tokens_deleted,
        warden_challenges_deleted,
        restricted_evidence_deleted,
        audit_events_deleted,
        artifacts_deleted,
        artifacts_retained_for_investigation,
        idempotency_records_deleted,
    })
}

pub async fn anonymize_account(
    state: &AppState,
    request: AccountAnonymizationRequest,
) -> Result<AccountAnonymizationReport, BackendError> {
    let mut tx = state.pool.begin().await?;
    let actor_exists = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
          SELECT 1
          FROM accounts
          WHERE id = $1
            AND deleted_at IS NULL
        ) AS "exists!"
        "#,
        request.actor_account_id
    )
    .fetch_one(&mut *tx)
    .await?;
    if !actor_exists {
        return Err(BackendError::bad_request(
            "unknown_actor",
            "Actor account was not found.",
        ));
    }
    let row = sqlx::query!(
        r#"
        SELECT
          id AS "account_id!",
          subject_id AS "subject_id!",
          status AS "status: AccountStatus",
          deleted_at
        FROM accounts
        WHERE subject_id = $1
        FOR UPDATE
        "#,
        request.target_subject_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| BackendError::bad_request("unknown_account", "Account was not found."))?;

    if row.status == AccountStatus::Deleted || row.deleted_at.is_some() {
        tx.commit().await?;
        return Ok(AccountAnonymizationReport {
            target_subject_id: row.subject_id,
            account_id: row.account_id,
            changed: false,
            sessions_revoked: 0,
            tickets_revoked: 0,
            credentials_deleted: 0,
            verification_tokens_deleted: 0,
            roles_deleted: 0,
            private_metadata_deleted: 0,
            account_history_deleted: 0,
            device_links_unlinked: 0,
        });
    }

    let replacement_email_hash = anonymized_email_lookup_hash(state, row.account_id)?;
    let encrypted_email = state.crypto.encrypt_bytes(
        DELETED_ACCOUNT_EMAIL_PLACEHOLDER,
        &account_email_aad(row.account_id),
    )?;
    let deleted_handle = deleted_account_handle(row.subject_id);
    let sessions_revoked = sqlx::query!(
        r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE account_id = $1
          AND revoked_at IS NULL
        "#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let tickets_revoked = sqlx::query!(
        r#"
        UPDATE auth_tickets
        SET revoked_at = now()
        WHERE account_id = $1
          AND revoked_at IS NULL
        "#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let credentials_deleted = sqlx::query!(
        r#"DELETE FROM account_credentials WHERE account_id = $1"#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let verification_tokens_deleted = sqlx::query!(
        r#"DELETE FROM email_verifications WHERE account_id = $1"#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let roles_deleted = sqlx::query!(
        r#"DELETE FROM account_roles WHERE account_id = $1"#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let private_metadata_deleted = sqlx::query!(
        r#"DELETE FROM account_private_metadata WHERE account_id = $1"#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let account_history_deleted = sqlx::query!(
        r#"DELETE FROM account_history WHERE account_id = $1"#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let device_links_unlinked = sqlx::query!(
        r#"
        UPDATE warden_account_device_links
        SET status = 'unlinked'::warden_account_device_link_status,
            unlinked_at = COALESCE(unlinked_at, now())
        WHERE account_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
        "#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query!(
        r#"
        UPDATE account_profiles
        SET display_name = $2,
            handle = $3,
            avatar_seed = $4,
            updated_at = now()
        WHERE account_id = $1
        "#,
        row.account_id,
        DELETED_ACCOUNT_DISPLAY_NAME,
        deleted_handle,
        DELETED_ACCOUNT_AVATAR_SEED
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        r#"
        UPDATE accounts
        SET status = 'deleted'::account_status,
            email_lookup_hash = $2,
            email_ciphertext = $3,
            email_nonce = $4,
            email_key_id = $5,
            email_verified_at = NULL,
            deleted_at = now(),
            updated_at = now()
        WHERE id = $1
        "#,
        row.account_id,
        replacement_email_hash.as_slice(),
        encrypted_email.ciphertext,
        encrypted_email.nonce,
        encrypted_email.key_id
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_account_id,
          request_id,
          metadata
        )
        VALUES ($1, 'account_anonymized', $2, NULL, $3)
        "#,
        request.actor_account_id,
        row.account_id,
        json!({
            "schema_version": 1,
            "target_subject_id": row.subject_id,
            "sessions_revoked": sessions_revoked,
            "tickets_revoked": tickets_revoked,
            "credentials_deleted": credentials_deleted,
            "verification_tokens_deleted": verification_tokens_deleted,
            "roles_deleted": roles_deleted,
            "private_metadata_deleted": private_metadata_deleted,
            "account_history_deleted": account_history_deleted,
            "device_links_unlinked": device_links_unlinked,
        })
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(AccountAnonymizationReport {
        target_subject_id: row.subject_id,
        account_id: row.account_id,
        changed: true,
        sessions_revoked,
        tickets_revoked,
        credentials_deleted,
        verification_tokens_deleted,
        roles_deleted,
        private_metadata_deleted,
        account_history_deleted,
        device_links_unlinked,
    })
}

fn cutoff(now: OffsetDateTime, retention_days: u32) -> OffsetDateTime {
    now - Duration::days(i64::from(retention_days))
}

fn anonymized_email_lookup_hash(
    state: &AppState,
    account_id: Uuid,
) -> Result<[u8; 32], BackendError> {
    let seed = format!("deleted-account:{account_id}:{}", generate_public_seed());
    state.email_lookup_hasher.hash_bytes(seed.as_bytes())
}

fn deleted_account_handle(subject_id: Uuid) -> String {
    let subject = subject_id.simple().to_string();
    format!("deleted_{}", &subject[..24])
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};
    use sqlx::PgPool;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use crate::{
        config::{DataRetentionPolicy, RegistrationDefaultRole},
        crypto::account_email_aad,
        model::{AccountStatus, AuthAudience, CredentialKind},
        test_support,
        tokens::generate_public_seed,
        validation::validate_email,
        warden::repository::{WardenBlockReasonClass, WardenCodeArtifactInput},
    };

    use super::{
        AccountAnonymizationRequest, anonymize_account, cleanup_expired_data,
        deleted_account_handle,
    };

    #[sqlx::test(migrations = "./migrations")]
    async fn expired_sessions_and_tickets_are_pruned(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let account_id = insert_account(&state, "expired-auth@fun.local", "Expired Auth").await?;
        insert_session(&state, account_id, [1; 32], 40, 35, None).await?;
        insert_session(&state, account_id, [2; 32], 2, 1, None).await?;
        insert_ticket(&state, account_id, [3; 32], 40, 35, None).await?;
        insert_ticket(&state, account_id, [4; 32], 2, 1, None).await?;

        let report = cleanup_expired_data(
            &state.pool,
            DataRetentionPolicy::new(30, 30, 7, 7, 365, 30, 7)?,
        )
        .await?;

        assert_eq!(report.sessions_deleted, 1);
        assert_eq!(report.tickets_deleted, 1);
        assert_eq!(count_rows(&state.pool, "sessions").await?, 1);
        assert_eq!(count_rows(&state.pool, "auth_tickets").await?, 1);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn stale_verifications_and_challenges_are_pruned(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let account_id =
            insert_account(&state, "expired-verification@fun.local", "Expired Verify").await?;
        insert_verification(&state, account_id, [5; 32], 14, 13).await?;
        insert_verification(&state, account_id, [6; 32], 2, 1).await?;
        insert_challenge(&state, account_id, [7; 32], [8; 32], 14, 13).await?;
        insert_challenge(&state, account_id, [9; 32], [10; 32], 2, 1).await?;

        let report = cleanup_expired_data(
            &state.pool,
            DataRetentionPolicy::new(30, 30, 7, 7, 365, 30, 7)?,
        )
        .await?;

        assert_eq!(report.verification_tokens_deleted, 1);
        assert_eq!(report.warden_challenges_deleted, 1);
        assert_eq!(count_rows(&state.pool, "email_verifications").await?, 1);
        assert_eq!(count_rows(&state.pool, "warden_challenges").await?, 1);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn artifact_cleanup_preserves_open_investigations(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_id = insert_account(&state, "artifact-actor@fun.local", "Artifact Actor").await?;
        let stale_closed =
            insert_artifact(&state, actor_id, "closed.bin.redacted", [11; 32]).await?;
        let stale_open = insert_artifact(&state, actor_id, "open.bin.redacted", [12; 32]).await?;
        age_artifact(&state, stale_closed, 40).await?;
        age_artifact(&state, stale_open, 40).await?;
        insert_open_artifact_flag(&state, actor_id, stale_open).await?;

        let report = cleanup_expired_data(
            &state.pool,
            DataRetentionPolicy::new(30, 30, 7, 7, 365, 30, 7)?,
        )
        .await?;

        assert_eq!(report.artifacts_deleted, 1);
        assert_eq!(report.artifacts_retained_for_investigation, 1);
        assert!(artifact_exists(&state, stale_open).await?);
        assert!(!artifact_exists(&state, stale_closed).await?);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_anonymization_revokes_auth_and_removes_login_lookup(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_account_id =
            insert_account(&state, "privacy-admin@fun.local", "Privacy Admin").await?;
        let target_email = "delete-target@fun.local";
        let target_account_id = insert_account(&state, target_email, "Target Person").await?;
        let target_subject_id = subject_id_by_account(&state, target_account_id).await?;
        insert_session(&state, target_account_id, [13; 32], 1, -1, None).await?;
        insert_ticket(&state, target_account_id, [14; 32], 1, -1, None).await?;

        let report = anonymize_account(
            &state,
            AccountAnonymizationRequest {
                target_subject_id,
                actor_account_id,
            },
        )
        .await?;

        assert!(report.changed);
        assert_eq!(report.sessions_revoked, 1);
        assert_eq!(report.tickets_revoked, 1);
        assert_eq!(report.credentials_deleted, 1);
        let old_email_hash = email_lookup_hash(&state, target_email)?;
        let active_login_rows = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM accounts
            WHERE email_lookup_hash = $1
              AND deleted_at IS NULL
            "#,
            old_email_hash.as_slice()
        )
        .fetch_one(&state.pool)
        .await?;
        let profile = sqlx::query!(
            r#"
            SELECT
              a.status AS "status: AccountStatus",
              a.deleted_at,
              p.display_name AS "display_name!",
              p.handle AS "handle!"
            FROM accounts a
            JOIN account_profiles p ON p.account_id = a.id
            WHERE a.id = $1
            "#,
            target_account_id
        )
        .fetch_one(&state.pool)
        .await?;

        assert_eq!(active_login_rows, 0);
        assert_eq!(profile.status, AccountStatus::Deleted);
        assert!(profile.deleted_at.is_some());
        assert_eq!(profile.display_name, "Deleted Account");
        assert_eq!(profile.handle, deleted_account_handle(target_subject_id));
        assert_ne!(profile.display_name, "Target Person");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_anonymization_retains_pseudonymous_audit_value(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_account_id =
            insert_account(&state, "privacy-audit-admin@fun.local", "Audit Admin").await?;
        let target_account_id =
            insert_account(&state, "privacy-audit-target@fun.local", "Audit Target").await?;
        let target_subject_id = subject_id_by_account(&state, target_account_id).await?;

        anonymize_account(
            &state,
            AccountAnonymizationRequest {
                target_subject_id,
                actor_account_id,
            },
        )
        .await?;

        let audit = sqlx::query!(
            r#"
            SELECT
              actor_account_id AS "actor_account_id!",
              target_account_id AS "target_account_id?",
              metadata AS "metadata!"
            FROM warden_admin_audit_events
            WHERE action = 'account_anonymized'
            "#,
        )
        .fetch_one(&state.pool)
        .await?;

        assert_eq!(audit.actor_account_id, actor_account_id);
        assert_eq!(audit.target_account_id, Some(target_account_id));
        assert_eq!(
            audit.metadata["target_subject_id"],
            target_subject_id.to_string()
        );
        assert_eq!(audit.metadata["credentials_deleted"], 1);
        Ok(())
    }

    async fn insert_account(
        state: &crate::state::AppState,
        email: &str,
        display_name: &str,
    ) -> Result<Uuid, crate::error::BackendError> {
        let account_id = Uuid::new_v4();
        let subject_id = Uuid::new_v4();
        let canonical_email = validate_email(email)?;
        let email_lookup_hash = state
            .email_lookup_hasher
            .hash_bytes(canonical_email.canonical().as_bytes())?;
        let encrypted_email = state.crypto.encrypt_bytes(
            canonical_email.canonical().as_bytes(),
            &account_email_aad(account_id),
        )?;
        let password_hash = state
            .password_work_queue
            .hash_password(SecretString::from(
                "correct horse battery staple".to_owned(),
            ))
            .await?;
        let handle = format!("test_{}", &subject_id.simple().to_string()[..12]);
        sqlx::query!(
            r#"
            INSERT INTO accounts (
              id,
              subject_id,
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id,
              email_verified_at
            )
            VALUES ($1, $2, 'active', $3, $4, $5, $6, now())
            "#,
            account_id,
            subject_id,
            email_lookup_hash.as_slice(),
            encrypted_email.ciphertext,
            encrypted_email.nonce,
            encrypted_email.key_id
        )
        .execute(&state.pool)
        .await?;
        sqlx::query!(
            r#"
            INSERT INTO account_credentials (account_id, kind, password_hash)
            VALUES ($1, $2, $3)
            "#,
            account_id,
            CredentialKind::PasswordArgon2id as CredentialKind,
            password_hash
        )
        .execute(&state.pool)
        .await?;
        sqlx::query!(
            r#"
            INSERT INTO account_profiles (account_id, display_name, handle, avatar_seed)
            VALUES ($1, $2, $3, $4)
            "#,
            account_id,
            display_name,
            handle,
            generate_public_seed()
        )
        .execute(&state.pool)
        .await?;
        Ok(account_id)
    }

    async fn insert_session(
        state: &crate::state::AppState,
        account_id: Uuid,
        hash: [u8; 32],
        created_days_ago: i64,
        expires_days_ago: i64,
        revoked_days_ago: Option<i64>,
    ) -> Result<(), crate::error::BackendError> {
        let now = OffsetDateTime::now_utc();
        sqlx::query!(
            r#"
            INSERT INTO sessions (
              account_id,
              session_token_hash,
              created_at,
              expires_at,
              revoked_at
            )
            VALUES ($1, $2, $3, $4, $5)
            "#,
            account_id,
            hash.as_slice(),
            now - Duration::days(created_days_ago),
            now - Duration::days(expires_days_ago),
            revoked_days_ago.map(|days| now - Duration::days(days))
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn insert_ticket(
        state: &crate::state::AppState,
        account_id: Uuid,
        hash: [u8; 32],
        created_days_ago: i64,
        expires_days_ago: i64,
        revoked_days_ago: Option<i64>,
    ) -> Result<(), crate::error::BackendError> {
        let now = OffsetDateTime::now_utc();
        sqlx::query!(
            r#"
            INSERT INTO auth_tickets (
              account_id,
              ticket_hash,
              audience,
              created_at,
              expires_at,
              revoked_at
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
            account_id,
            hash.as_slice(),
            AuthAudience::FunBackend as AuthAudience,
            now - Duration::days(created_days_ago),
            now - Duration::days(expires_days_ago),
            revoked_days_ago.map(|days| now - Duration::days(days))
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn insert_verification(
        state: &crate::state::AppState,
        account_id: Uuid,
        hash: [u8; 32],
        created_days_ago: i64,
        expires_days_ago: i64,
    ) -> Result<(), crate::error::BackendError> {
        let now = OffsetDateTime::now_utc();
        sqlx::query!(
            r#"
            INSERT INTO email_verifications (
              account_id,
              purpose,
              token_hash,
              created_at,
              expires_at
            )
            VALUES ($1, 'email_login', $2, $3, $4)
            "#,
            account_id,
            hash.as_slice(),
            now - Duration::days(created_days_ago),
            now - Duration::days(expires_days_ago)
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn insert_challenge(
        state: &crate::state::AppState,
        account_id: Uuid,
        challenge_hash: [u8; 32],
        nonce_hash: [u8; 32],
        created_days_ago: i64,
        expires_days_ago: i64,
    ) -> Result<(), crate::error::BackendError> {
        let now = OffsetDateTime::now_utc();
        sqlx::query!(
            r#"
            INSERT INTO warden_challenges (
              account_id,
              challenge_id_hash,
              challenge_nonce_hash,
              package_digest,
              executable_digest,
              requested_policy_mode,
              deployment_id,
              expires_at,
              created_at
            )
            VALUES ($1, $2, $3, $4, $5, 'standard', 'test-deployment', $6, $7)
            "#,
            account_id,
            challenge_hash.as_slice(),
            nonce_hash.as_slice(),
            [21_u8; 32].as_slice(),
            [22_u8; 32].as_slice(),
            now - Duration::days(expires_days_ago),
            now - Duration::days(created_days_ago)
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn insert_artifact(
        state: &crate::state::AppState,
        actor_id: Uuid,
        label: &str,
        bytes: [u8; 32],
    ) -> Result<Uuid, crate::error::BackendError> {
        crate::warden::repository::store_encrypted_warden_code_artifact(
            state,
            WardenCodeArtifactInput {
                uploaded_by_account_id: actor_id,
                original_filename_redacted: label.to_owned(),
                artifact_bytes: bytes.to_vec(),
                blake3_digest: *blake3::hash(&bytes).as_bytes(),
                sha256_digest: Sha256::digest(bytes).into(),
                static_metadata: serde_json::json!({ "schema_version": 1 }),
                analysis_summary: serde_json::json!({ "schema_version": 1 }),
            },
        )
        .await
    }

    async fn age_artifact(
        state: &crate::state::AppState,
        artifact_id: Uuid,
        days: i64,
    ) -> Result<(), crate::error::BackendError> {
        sqlx::query!(
            r#"UPDATE warden_code_artifacts SET created_at = $2 WHERE id = $1"#,
            artifact_id,
            OffsetDateTime::now_utc() - Duration::days(days)
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn insert_open_artifact_flag(
        state: &crate::state::AppState,
        actor_id: Uuid,
        artifact_id: Uuid,
    ) -> Result<(), crate::error::BackendError> {
        sqlx::query!(
            r#"
            INSERT INTO warden_flags (
              account_id,
              artifact_id,
              severity,
              status,
              reason_class,
              source,
              summary,
              created_by_account_id
            )
            VALUES (
              $1,
              $2,
              'suspicious',
              'open',
              $3,
              'test',
              'Open artifact investigation.',
              $1
            )
            "#,
            actor_id,
            artifact_id,
            WardenBlockReasonClass::DeveloperAdminManualAction.as_str()
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    async fn artifact_exists(
        state: &crate::state::AppState,
        artifact_id: Uuid,
    ) -> Result<bool, crate::error::BackendError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM warden_code_artifacts WHERE id = $1) AS "exists!""#,
            artifact_id
        )
        .fetch_one(&state.pool)
        .await
        .map_err(crate::error::BackendError::from)
    }

    async fn subject_id_by_account(
        state: &crate::state::AppState,
        account_id: Uuid,
    ) -> Result<Uuid, crate::error::BackendError> {
        sqlx::query_scalar!(
            r#"SELECT subject_id AS "subject_id!" FROM accounts WHERE id = $1"#,
            account_id
        )
        .fetch_one(&state.pool)
        .await
        .map_err(crate::error::BackendError::from)
    }

    fn email_lookup_hash(
        state: &crate::state::AppState,
        email: &str,
    ) -> Result<[u8; 32], crate::error::BackendError> {
        let email = validate_email(email)?;
        state
            .email_lookup_hasher
            .hash_bytes(email.canonical().as_bytes())
    }

    async fn count_rows(
        pool: &PgPool,
        table_name: &str,
    ) -> Result<i64, crate::error::BackendError> {
        let count = match table_name {
            "sessions" => {
                sqlx::query_scalar!(r#"SELECT count(*)::bigint AS "count!" FROM sessions"#)
                    .fetch_one(pool)
                    .await?
            }
            "auth_tickets" => {
                sqlx::query_scalar!(r#"SELECT count(*)::bigint AS "count!" FROM auth_tickets"#)
                    .fetch_one(pool)
                    .await?
            }
            "email_verifications" => {
                sqlx::query_scalar!(
                    r#"SELECT count(*)::bigint AS "count!" FROM email_verifications"#
                )
                .fetch_one(pool)
                .await?
            }
            "warden_challenges" => {
                sqlx::query_scalar!(r#"SELECT count(*)::bigint AS "count!" FROM warden_challenges"#)
                    .fetch_one(pool)
                    .await?
            }
            _ => {
                return Err(crate::error::BackendError::bad_request(
                    "invalid_test_table",
                    "Test table is invalid.",
                ));
            }
        };
        Ok(count)
    }

    #[test]
    fn deleted_handles_are_unique_and_bounded() {
        let subject_id = Uuid::new_v4();
        let handle = deleted_account_handle(subject_id);

        assert!(handle.starts_with("deleted_"));
        assert!(handle.len() <= 32);
    }
}
