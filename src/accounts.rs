use std::time::Duration as StdDuration;

use salvo::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    auth,
    authorization::{grant_local_operator, grant_user},
    config::RegistrationDefaultRole,
    crypto::account_email_aad,
    error::{BackendError, render_result},
    history::{
        AccountRegisteredV1, AccountVerifiedV1, LoginFailedV1, LoginSucceededV1,
        append_account_history,
    },
    http::state_from_depot,
    model::{
        AccountEventKind, AccountStatus, AuthResponse, CredentialKind, VerificationPurpose,
        VerificationResponse,
    },
    profile::{ProfileRecord, generate_unique_handle, load_profile_by_account_id},
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, ClientIdentity, labeled_discriminator},
    request_body::parse_json_limited,
    state::AppState,
    tokens::generate_secret_token,
    validation::{
        fallback_display_name, validate_audience, validate_capabilities, validate_display_name,
        validate_email, validate_password,
    },
};

const REGISTER_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(5, StdDuration::from_secs(10 * 60));
const REGISTER_RESEND_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(2, StdDuration::from_secs(10 * 60));
const LOGIN_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(10, StdDuration::from_secs(5 * 60));
const LOGIN_ACCOUNT_LIMIT: AbuseLimit = AbuseLimit::new(20, StdDuration::from_secs(5 * 60));
const VERIFY_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(8, StdDuration::from_secs(10 * 60));
const ACCOUNT_CLIENT_LIMIT: AbuseLimit = AbuseLimit::new(300, StdDuration::from_secs(60));
const ACCOUNT_GLOBAL_LIMIT: AbuseLimit = AbuseLimit::new(5_000, StdDuration::from_secs(60));
const REGISTRATION_STATUS: &str = "registration_pending";
const REGISTRATION_MESSAGE: &str =
    "If the address is eligible, verification instructions will be sent.";
const VERIFICATION_TOKEN_TTL_MINUTES: i64 = 30;
const VERIFICATION_RESEND_WINDOW_MINUTES: i64 = 5;

#[derive(Deserialize)]
pub(crate) struct AccountRequest {
    pub(crate) email: String,
    pub(crate) password: String,
    pub(crate) display_name: Option<String>,
    pub(crate) audience: Option<String>,
    pub(crate) requested_capabilities: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(crate) struct VerifyEmailRequest {
    pub(crate) token: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct RegistrationResponse {
    pub(crate) status: &'static str,
    pub(crate) message: &'static str,
    pub(crate) verification_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dev_only_verification_token: Option<String>,
}

#[handler]
pub async fn register_account(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        state.metrics.record_registration_attempt();
        let client = state.rate_limiter.client_identity(req);
        let payload =
            parse_account_request(req, state.config.request_body_limits.max_json_body_bytes())
                .await?;
        register_account_inner(state, &client, payload).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn login_account(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload =
            parse_account_request(req, state.config.request_body_limits.max_json_body_bytes())
                .await?;
        let result = login_account_inner(state, &client, payload).await;
        state.metrics.record_login_result(result.is_ok());
        result
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn verify_email(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<VerifyEmailRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_account_request",
            "Could not parse account request.",
        )
        .await?;
        verify_email_inner(state, &client, payload).await
    }
    .await;
    render_result(res, result);
}

async fn parse_account_request(
    req: &mut Request,
    max_size: usize,
) -> Result<AccountRequest, BackendError> {
    parse_json_limited::<AccountRequest>(
        req,
        max_size,
        "invalid_account_request",
        "Could not parse account request.",
    )
    .await
}

pub(crate) async fn register_account_inner(
    state: &AppState,
    client: &ClientIdentity,
    payload: AccountRequest,
) -> Result<RegistrationResponse, BackendError> {
    let email = validate_email(&payload.email)?;
    let password = validate_password(payload.password)?;
    let display_name = validate_display_name(payload.display_name, &fallback_display_name(&email))?;
    let email_lookup_hash = state
        .email_lookup_hasher
        .hash_bytes(email.canonical().as_bytes())?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::subject(
                    AbuseBucket::RegisterEmail,
                    email_lookup_hash,
                    REGISTER_EMAIL_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::RegisterEmail,
                    client_subnet_hash,
                    ACCOUNT_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::RegisterEmail, ACCOUNT_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;
    let mut tx = state.pool.begin().await?;

    let existing_account = sqlx::query!(
        r#"
        SELECT
          id AS "account_id!",
          status AS "status: AccountStatus"
        FROM accounts
        WHERE email_lookup_hash = $1
        FOR UPDATE
        "#,
        email_lookup_hash.as_slice()
    )
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(row) = existing_account {
        let resend_token = maybe_resend_verification_token(
            &mut tx,
            state,
            client,
            row.account_id,
            row.status,
            &email_lookup_hash,
        )
        .await?;
        tx.commit().await?;
        record_duplicate_registration(
            state,
            &email_lookup_hash,
            row.status,
            resend_token.is_some(),
        );
        return Ok(registration_pending_response(state, resend_token));
    }

    let password_hash = state.password_work_queue.hash_password(password).await?;
    let account_id = Uuid::new_v4();
    let subject_id = Uuid::new_v4();
    let encrypted_email = state
        .crypto
        .encrypt_bytes(email.canonical().as_bytes(), &account_email_aad(account_id))?;
    let verification_token = generate_secret_token();
    let verification_hash = state.token_hasher.hash_secret(&verification_token)?;
    let verification_expires =
        OffsetDateTime::now_utc() + Duration::minutes(VERIFICATION_TOKEN_TTL_MINUTES);
    let avatar_seed = crate::tokens::generate_public_seed();

    sqlx::query!(
        r#"
        INSERT INTO accounts (
          id,
          subject_id,
          status,
          email_lookup_hash,
          email_ciphertext,
          email_nonce,
          email_key_id
        )
        VALUES ($1, $2, 'pending_verification', $3, $4, $5, $6)
        "#,
        account_id,
        subject_id,
        email_lookup_hash.as_slice(),
        encrypted_email.ciphertext,
        encrypted_email.nonce,
        encrypted_email.key_id
    )
    .execute(&mut *tx)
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
    .execute(&mut *tx)
    .await?;

    let handle = generate_unique_handle(&mut tx).await?;
    sqlx::query!(
        r#"
        INSERT INTO account_profiles (account_id, display_name, handle, avatar_seed)
        VALUES ($1, $2, $3, $4)
        "#,
        account_id,
        display_name,
        handle,
        avatar_seed
    )
    .execute(&mut *tx)
    .await?;

    match state.config.registration_default_role {
        RegistrationDefaultRole::None => {}
        RegistrationDefaultRole::User => {
            grant_user(&mut tx, account_id).await?;
        }
        RegistrationDefaultRole::LocalOperatorDevOnly => {
            grant_local_operator(&mut tx, account_id).await?;
        }
    }
    sqlx::query!(
        r#"
        INSERT INTO email_verifications (account_id, purpose, token_hash, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
        account_id,
        VerificationPurpose::EmailLogin as VerificationPurpose,
        verification_hash.as_slice(),
        verification_expires
    )
    .execute(&mut *tx)
    .await?;

    append_account_history(
        &mut tx,
        &state.crypto,
        account_id,
        AccountEventKind::AccountRegistered,
        &AccountRegisteredV1 {
            schema_version: 1,
            verification_required: true,
        },
        None,
        None,
    )
    .await?;

    tx.commit().await?;

    Ok(registration_pending_response(
        state,
        Some(verification_token),
    ))
}

async fn maybe_resend_verification_token(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    client: &ClientIdentity,
    account_id: Uuid,
    status: AccountStatus,
    email_lookup_hash: &[u8; 32],
) -> Result<Option<SecretString>, BackendError> {
    if status != AccountStatus::PendingVerification {
        return Ok(None);
    }

    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    if let Err(error) = state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::subject(
                    AbuseBucket::RegisterResendEmail,
                    *email_lookup_hash,
                    REGISTER_RESEND_EMAIL_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::RegisterResendEmail,
                    client_subnet_hash,
                    ACCOUNT_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::RegisterResendEmail, ACCOUNT_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await
    {
        if error.code() == "rate_limited" {
            return Ok(None);
        }
        return Err(error);
    }

    let now = OffsetDateTime::now_utc();
    let resend_before = now - Duration::minutes(VERIFICATION_RESEND_WINDOW_MINUTES);
    let latest_token = sqlx::query!(
        r#"
        SELECT
          created_at AS "created_at!",
          expires_at AS "expires_at!"
        FROM email_verifications
        WHERE account_id = $1
          AND purpose = $2
          AND consumed_at IS NULL
        ORDER BY created_at DESC
        LIMIT 1
        FOR UPDATE
        "#,
        account_id,
        VerificationPurpose::EmailLogin as VerificationPurpose
    )
    .fetch_optional(&mut **tx)
    .await?;

    let should_issue_token = match latest_token {
        Some(row) => row.expires_at <= now || row.created_at <= resend_before,
        None => true,
    };
    if !should_issue_token {
        return Ok(None);
    }

    let verification_token = generate_secret_token();
    let verification_hash = state.token_hasher.hash_secret(&verification_token)?;
    let verification_expires = now + Duration::minutes(VERIFICATION_TOKEN_TTL_MINUTES);
    sqlx::query!(
        r#"
        INSERT INTO email_verifications (account_id, purpose, token_hash, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
        account_id,
        VerificationPurpose::EmailLogin as VerificationPurpose,
        verification_hash.as_slice(),
        verification_expires
    )
    .execute(&mut **tx)
    .await?;

    Ok(Some(verification_token))
}

fn registration_pending_response(
    state: &AppState,
    verification_token: Option<SecretString>,
) -> RegistrationResponse {
    RegistrationResponse {
        status: REGISTRATION_STATUS,
        message: REGISTRATION_MESSAGE,
        verification_required: true,
        dev_only_verification_token: verification_token.and_then(|token| {
            state
                .config
                .dev_return_verification_token
                .then(|| token.expose_secret().to_owned())
        }),
    }
}

fn record_duplicate_registration(
    state: &AppState,
    email_lookup_hash: &[u8; 32],
    status: AccountStatus,
    resend_issued: bool,
) {
    let duplicate_total = state.metrics.record_registration_duplicate();
    tracing::info!(
        target: "fun_backend::auth",
        event = "registration.duplicate_email_hash",
        metric = "auth.registration.duplicate_total",
        metric_value = duplicate_total,
        email_lookup_hash_prefix = %crate::warden::digest_prefix(email_lookup_hash),
        account_status = status.as_str(),
        resend_issued,
        "duplicate registration suppressed"
    );
}

pub(crate) async fn login_account_inner(
    state: &AppState,
    client: &ClientIdentity,
    payload: AccountRequest,
) -> Result<AuthResponse, BackendError> {
    let email = validate_email(&payload.email)?;
    let password = validate_password(payload.password)?;
    let audience = validate_audience(payload.audience)?;
    let requested_capabilities = validate_capabilities(payload.requested_capabilities)?;
    let email_lookup_hash = state
        .email_lookup_hasher
        .hash_bytes(email.canonical().as_bytes())?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::subject(
                    AbuseBucket::LoginEmail,
                    email_lookup_hash,
                    LOGIN_EMAIL_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::LoginEmail,
                    client_subnet_hash,
                    ACCOUNT_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::LoginEmail, ACCOUNT_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;

    let row = sqlx::query!(
        r#"
        SELECT
          a.id AS "account_id!",
          a.subject_id AS "subject_id!",
          a.status AS "status: AccountStatus",
          c.password_hash AS "password_hash!",
          c.password_needs_rehash AS "password_needs_rehash!",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM accounts a
        JOIN account_credentials c ON c.account_id = a.id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE a.email_lookup_hash = $1 AND a.deleted_at IS NULL
        "#,
        email_lookup_hash.as_slice()
    )
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        return Err(login_failed());
    };
    let account_discriminator =
        labeled_discriminator(&state.abuse_hasher, "account", row.account_id.as_bytes())?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[AbuseCheck::account(
                AbuseBucket::LoginEmail,
                account_discriminator,
                LOGIN_ACCOUNT_LIMIT,
            )],
            Some(client),
        )
        .await?;

    let needs_rehash = state
        .password_work_queue
        .needs_rehash(&row.password_hash, row.password_needs_rehash);
    let password_for_rehash = needs_rehash.then(|| password.clone());
    if !state
        .password_work_queue
        .verify_password(password, row.password_hash)
        .await?
    {
        append_login_failed_if_possible(state, row.account_id).await?;
        return Err(login_failed());
    }

    if row.status != AccountStatus::Active {
        return Err(login_status_error(row.status));
    }

    let profile = ProfileRecord {
        account_id: row.account_id,
        subject_id: row.subject_id,
        display_name: row.display_name,
        handle: row.handle,
        avatar_seed: row.avatar_seed,
        email_verified: row.email_verified,
    };
    let mut tx = state.pool.begin().await?;
    if let Some(password) = password_for_rehash {
        let password_hash = state.password_work_queue.hash_password(password).await?;
        sqlx::query!(
            r#"
            UPDATE account_credentials
            SET password_hash = $2,
                password_needs_rehash = false,
                updated_at = now()
            WHERE account_id = $1
            "#,
            row.account_id,
            password_hash
        )
        .execute(&mut *tx)
        .await?;
    }
    let (session_id, session_token, ticket) = auth::create_session_and_ticket(
        &mut tx,
        state,
        &profile,
        audience,
        &requested_capabilities,
    )
    .await?;
    append_account_history(
        &mut tx,
        &state.crypto,
        row.account_id,
        AccountEventKind::LoginSucceeded,
        &LoginSucceededV1 {
            schema_version: 1,
            session_id,
        },
        Some(row.subject_id),
        None,
    )
    .await?;
    tx.commit().await?;

    Ok(AuthResponse {
        profile: profile.summary(true, Some(email.redacted())),
        session_token: Some(session_token.expose_secret().to_owned()),
        expires_unix_ms: Some(ticket.expires_unix_ms),
        ticket: Some(ticket),
        verification_required: false,
        dev_only_verification_token: None,
    })
}

pub(crate) async fn verify_email_inner(
    state: &AppState,
    client: &ClientIdentity,
    payload: VerifyEmailRequest,
) -> Result<VerificationResponse, BackendError> {
    let token = SecretString::from(payload.token);
    let token_hash = state.token_hasher.hash_secret(&token)?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::subject(
                    AbuseBucket::VerifyEmailToken,
                    token_hash,
                    VERIFY_EMAIL_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::VerifyEmailToken,
                    client_subnet_hash,
                    ACCOUNT_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::VerifyEmailToken, ACCOUNT_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query!(
        r#"
        SELECT id AS "verification_id!", account_id AS "account_id!"
        FROM email_verifications
        WHERE token_hash = $1
          AND expires_at > now()
          AND consumed_at IS NULL
        FOR UPDATE
        "#,
        token_hash.as_slice()
    )
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        sqlx::query!(
            r#"
            UPDATE email_verifications
            SET attempt_count = attempt_count + 1
            WHERE token_hash = $1 AND consumed_at IS NULL
            "#,
            token_hash.as_slice()
        )
        .execute(&mut *tx)
        .await?;
        return Err(BackendError::bad_request(
            "verification_failed",
            "Verification token is invalid or expired.",
        ));
    };

    sqlx::query!(
        r#"
        UPDATE email_verifications
        SET consumed_at = now()
        WHERE id = $1
        "#,
        row.verification_id
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        r#"
        UPDATE accounts
        SET status = CASE
              WHEN status = 'warden_blocked' THEN status
              ELSE 'active'::account_status
            END,
            email_verified_at = COALESCE(email_verified_at, now()),
            updated_at = now()
        WHERE id = $1 AND deleted_at IS NULL
        "#,
        row.account_id
    )
    .execute(&mut *tx)
    .await?;
    append_account_history(
        &mut tx,
        &state.crypto,
        row.account_id,
        AccountEventKind::AccountVerified,
        &AccountVerifiedV1 { schema_version: 1 },
        None,
        None,
    )
    .await?;
    tx.commit().await?;
    let profile = load_profile_by_account_id(&state.pool, row.account_id).await?;
    Ok(VerificationResponse {
        verified: true,
        profile: profile.summary(false, None),
    })
}

async fn append_login_failed_if_possible(
    state: &AppState,
    account_id: Uuid,
) -> Result<(), BackendError> {
    let mut tx = state.pool.begin().await?;
    append_account_history(
        &mut tx,
        &state.crypto,
        account_id,
        AccountEventKind::LoginFailed,
        &LoginFailedV1 {
            schema_version: 1,
            reason_class: "credential_mismatch",
        },
        None,
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn login_failed() -> BackendError {
    BackendError::unauthorized("login_failed", "No account matched these credentials.")
}

fn login_status_error(status: AccountStatus) -> BackendError {
    match status {
        AccountStatus::WardenBlocked => BackendError::forbidden(
            "warden_device_blocked",
            "This account cannot sign in to protected Fun services.",
        ),
        _ => BackendError::forbidden(
            "verification_required",
            "Email verification is required before login.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::{
        config::RegistrationDefaultRole,
        error::BackendError,
        model::{AccountStatus, AuthCapability},
        rate_limit::ClientIdentity,
        state::AppState,
        test_support,
        validation::validate_email,
    };

    use super::{
        AccountRequest, RegistrationResponse, VerifyEmailRequest,
        login_account_inner as login_account_inner_impl,
        register_account_inner as register_account_inner_impl,
        verify_email_inner as verify_email_inner_impl,
    };

    async fn register_account_inner(
        state: &AppState,
        payload: AccountRequest,
    ) -> Result<RegistrationResponse, BackendError> {
        let client = ClientIdentity::loopback();
        register_account_inner_impl(state, &client, payload).await
    }

    async fn login_account_inner(
        state: &AppState,
        payload: AccountRequest,
    ) -> Result<crate::model::AuthResponse, BackendError> {
        let client = ClientIdentity::loopback();
        login_account_inner_impl(state, &client, payload).await
    }

    async fn verify_email_inner(
        state: &AppState,
        payload: VerifyEmailRequest,
    ) -> Result<crate::model::VerificationResponse, BackendError> {
        let client = ClientIdentity::loopback();
        verify_email_inner_impl(state, &client, payload).await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn self_registration_persists_core_rows_without_local_operator(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let email = "no-role-register@fun.local";
        register_account_inner(&state, account_request(email, "fun_backend", Vec::new())).await?;
        let subject_id = subject_id_by_email(&state, email).await?;

        let row = sqlx::query!(
            r#"
            SELECT
              a.id AS "account_id!",
              (
                SELECT count(*)::bigint
                FROM account_credentials c
                WHERE c.account_id = a.id
              ) AS "credential_count!",
              (
                SELECT count(*)::bigint
                FROM account_profiles p
                WHERE p.account_id = a.id
              ) AS "profile_count!",
              (
                SELECT count(*)::bigint
                FROM email_verifications ev
                WHERE ev.account_id = a.id
              ) AS "verification_count!",
              (
                SELECT count(*)::bigint
                FROM account_roles ar
                JOIN roles r ON r.id = ar.role_id
                WHERE ar.account_id = a.id
                  AND r.name = 'local_operator'
              ) AS "local_operator_count!",
              (
                SELECT count(*)::bigint
                FROM account_roles ar
                WHERE ar.account_id = a.id
              ) AS "role_count!"
            FROM accounts a
            WHERE a.subject_id = $1
            "#,
            subject_id
        )
        .fetch_one(&state.pool)
        .await?;

        assert_eq!(row.credential_count, 1);
        assert_eq!(row.profile_count, 1);
        assert_eq!(row.verification_count, 1);
        assert_eq!(row.local_operator_count, 0);
        assert_eq!(row.role_count, 0);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn duplicate_registration_is_generic_and_skips_password_hash(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state =
            test_support::app_state(pool, RegistrationDefaultRole::LocalOperatorDevOnly, false)
                .await?;
        let email = "duplicate-register@fun.local";
        let fresh =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        let after_fresh_hashes = state.password_work_queue.hash_invocation_count();
        let duplicate =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;

        assert_eq!(after_fresh_hashes, 1);
        assert_eq!(
            state.password_work_queue.hash_invocation_count(),
            after_fresh_hashes
        );
        assert_eq!(
            serde_json::to_value(&fresh).unwrap(),
            serde_json::to_value(&duplicate).unwrap()
        );
        assert_generic_registration_body(&duplicate, email);

        let email_lookup_hash = email_lookup_hash(&state, email)?;
        let row = sqlx::query!(
            r#"
            SELECT
              (
                SELECT count(*)::bigint
                FROM accounts
                WHERE email_lookup_hash = $1
              ) AS "account_count!",
              (
                SELECT count(*)::bigint
                FROM account_roles ar
                JOIN accounts a ON a.id = ar.account_id
                JOIN roles r ON r.id = ar.role_id
                WHERE a.email_lookup_hash = $1
                  AND r.name = 'local_operator'
              ) AS "local_operator_count!"
            "#,
            email_lookup_hash.as_slice()
        )
        .fetch_one(&state.pool)
        .await?;

        assert_eq!(row.account_count, 1);
        assert_eq!(row.local_operator_count, 1);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn duplicate_registration_shape_is_stable_for_retained_account_states(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let email = "state-duplicate@fun.local";
        let fresh =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        let account_id = account_id_by_email(&state, email).await?;
        let fresh_json = serde_json::to_value(&fresh).unwrap();

        for status in [
            AccountStatus::Active,
            AccountStatus::Disabled,
            AccountStatus::Deleted,
        ] {
            sqlx::query!(
                r#"
                UPDATE accounts
                SET status = $2,
                    email_verified_at = CASE
                      WHEN $2 = 'active'::account_status THEN now()
                      ELSE email_verified_at
                    END,
                    deleted_at = CASE
                      WHEN $2 = 'deleted'::account_status THEN now()
                      ELSE NULL
                    END,
                    updated_at = now()
                WHERE id = $1
                "#,
                account_id,
                status as AccountStatus
            )
            .execute(&state.pool)
            .await?;
            let duplicate =
                register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                    .await?;

            assert_eq!(fresh_json, serde_json::to_value(&duplicate).unwrap());
            assert_generic_registration_body(&duplicate, email);
        }

        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn pending_verification_resend_is_silent_and_rate_limited(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let email = "resend-register@fun.local";
        let fresh =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        let account_id = account_id_by_email(&state, email).await?;
        assert_eq!(verification_count(&state, account_id).await?, 1);

        age_unconsumed_verifications(&state, account_id).await?;
        let first_resend =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        assert_eq!(
            serde_json::to_value(&fresh).unwrap(),
            serde_json::to_value(&first_resend).unwrap()
        );
        assert_eq!(verification_count(&state, account_id).await?, 2);

        age_unconsumed_verifications(&state, account_id).await?;
        register_account_inner(&state, account_request(email, "fun_backend", Vec::new())).await?;
        assert_eq!(verification_count(&state, account_id).await?, 3);

        age_unconsumed_verifications(&state, account_id).await?;
        let rate_limited_resend =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        assert_eq!(
            serde_json::to_value(&fresh).unwrap(),
            serde_json::to_value(&rate_limited_resend).unwrap()
        );
        assert_generic_registration_body(&rate_limited_resend, email);
        assert_eq!(verification_count(&state, account_id).await?, 3);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn verified_ungranted_account_can_login_but_cannot_request_editor_caps(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, true).await?;
        let email = "verified-no-role@fun.local";
        let registration =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        verify_email_inner(
            &state,
            VerifyEmailRequest {
                token: registration.dev_only_verification_token.unwrap(),
            },
        )
        .await?;

        let login =
            login_account_inner(&state, account_request(email, "fun_backend", Vec::new())).await?;

        assert!(login.session_token.is_some());
        assert!(login.ticket.is_some());
        assert_eq!(
            login.ticket.unwrap().capabilities,
            Vec::<AuthCapability>::new()
        );

        let error = login_account_inner(
            &state,
            account_request(
                email,
                "fun_editor",
                AuthCapability::EDITOR_DEFAULT_CAPABILITIES
                    .iter()
                    .map(|capability| capability.as_str().to_owned())
                    .collect(),
            ),
        )
        .await
        .expect_err("ungranted account must not receive editor capabilities");

        assert_eq!(error.code(), "capability_denied");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_registration_and_login_password_work_does_not_deadlock(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, true).await?;
        let login_email = "concurrent-login@fun.local";
        let registration = register_account_inner(
            &state,
            account_request(login_email, "fun_backend", Vec::new()),
        )
        .await?;
        verify_email_inner(
            &state,
            VerifyEmailRequest {
                token: registration.dev_only_verification_token.unwrap(),
            },
        )
        .await?;

        let login_one = login_account_inner(
            &state,
            account_request(login_email, "fun_backend", Vec::new()),
        );
        let login_two = login_account_inner(
            &state,
            account_request(login_email, "fun_backend", Vec::new()),
        );
        let register_one = register_account_inner(
            &state,
            account_request(
                "concurrent-register-one@fun.local",
                "fun_backend",
                Vec::new(),
            ),
        );
        let register_two = register_account_inner(
            &state,
            account_request(
                "concurrent-register-two@fun.local",
                "fun_backend",
                Vec::new(),
            ),
        );

        let (login_one, login_two, register_one, register_two) =
            tokio::join!(login_one, login_two, register_one, register_two);

        assert!(login_one?.session_token.is_some());
        assert!(login_two?.session_token.is_some());
        assert!(register_one?.verification_required);
        assert!(register_two?.verification_required);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn dev_local_operator_registration_policy_is_explicit(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state =
            test_support::app_state(pool, RegistrationDefaultRole::LocalOperatorDevOnly, true)
                .await?;
        let email = "dev-local-operator@fun.local";
        let registration =
            register_account_inner(&state, account_request(email, "fun_backend", Vec::new()))
                .await?;
        let subject_id = subject_id_by_email(&state, email).await?;
        verify_email_inner(
            &state,
            VerifyEmailRequest {
                token: registration.dev_only_verification_token.unwrap(),
            },
        )
        .await?;

        let local_operator_count = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM accounts a
            JOIN account_roles ar ON ar.account_id = a.id
            JOIN roles r ON r.id = ar.role_id
            WHERE a.subject_id = $1
              AND r.name = 'local_operator'
            "#,
            subject_id
        )
        .fetch_one(&state.pool)
        .await?;
        assert_eq!(local_operator_count, 1);

        let login = login_account_inner(
            &state,
            account_request(
                email,
                "fun_editor",
                AuthCapability::EDITOR_DEFAULT_CAPABILITIES
                    .iter()
                    .map(|capability| capability.as_str().to_owned())
                    .collect(),
            ),
        )
        .await?;
        assert_eq!(login.ticket.unwrap().capabilities, sorted_editor_defaults());
        Ok(())
    }

    fn account_request(
        email: &str,
        audience: &str,
        requested_capabilities: Vec<String>,
    ) -> AccountRequest {
        AccountRequest {
            email: email.to_owned(),
            password: "correct horse battery staple".to_owned(),
            display_name: Some("Test Operator".to_owned()),
            audience: Some(audience.to_owned()),
            requested_capabilities: Some(requested_capabilities),
        }
    }

    fn email_lookup_hash(state: &AppState, email: &str) -> Result<[u8; 32], BackendError> {
        let email = validate_email(email)?;
        state
            .email_lookup_hasher
            .hash_bytes(email.canonical().as_bytes())
    }

    async fn account_id_by_email(state: &AppState, email: &str) -> Result<Uuid, BackendError> {
        let email_lookup_hash = email_lookup_hash(state, email)?;
        sqlx::query_scalar!(
            r#"
            SELECT id AS "account_id!"
            FROM accounts
            WHERE email_lookup_hash = $1
            "#,
            email_lookup_hash.as_slice()
        )
        .fetch_one(&state.pool)
        .await
        .map_err(BackendError::from)
    }

    async fn subject_id_by_email(state: &AppState, email: &str) -> Result<Uuid, BackendError> {
        let email_lookup_hash = email_lookup_hash(state, email)?;
        sqlx::query_scalar!(
            r#"
            SELECT subject_id AS "subject_id!"
            FROM accounts
            WHERE email_lookup_hash = $1
            "#,
            email_lookup_hash.as_slice()
        )
        .fetch_one(&state.pool)
        .await
        .map_err(BackendError::from)
    }

    async fn verification_count(state: &AppState, account_id: Uuid) -> Result<i64, BackendError> {
        sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM email_verifications
            WHERE account_id = $1
            "#,
            account_id
        )
        .fetch_one(&state.pool)
        .await
        .map_err(BackendError::from)
    }

    async fn age_unconsumed_verifications(
        state: &AppState,
        account_id: Uuid,
    ) -> Result<(), BackendError> {
        sqlx::query!(
            r#"
            UPDATE email_verifications
            SET created_at = now() - interval '10 minutes',
                expires_at = now() + interval '20 minutes'
            WHERE account_id = $1
              AND consumed_at IS NULL
            "#,
            account_id
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    fn assert_generic_registration_body(response: &super::RegistrationResponse, email: &str) {
        assert_eq!(response.status, "registration_pending");
        assert_eq!(
            response.message,
            "If the address is eligible, verification instructions will be sent."
        );
        assert!(response.verification_required);

        let body = serde_json::to_string(response).unwrap();
        for forbidden in ["exists", "conflict", "already", email] {
            assert!(
                !body.contains(forbidden),
                "registration body leaked forbidden text: {forbidden}"
            );
        }
    }

    fn sorted_editor_defaults() -> Vec<AuthCapability> {
        let mut capabilities = AuthCapability::EDITOR_DEFAULT_CAPABILITIES.to_vec();
        capabilities.sort_by_key(|capability| capability.as_str());
        capabilities
    }
}
