use std::time::Duration as StdDuration;

use salvo::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    auth,
    authorization::grant_local_operator,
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
    rate_limit::{AbuseBucket, AbuseLimit},
    state::AppState,
    tokens::generate_secret_token,
    validation::{
        fallback_display_name, validate_audience, validate_capabilities, validate_display_name,
        validate_email, validate_password,
    },
};

const REGISTER_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(5, StdDuration::from_secs(10 * 60));
const LOGIN_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(10, StdDuration::from_secs(5 * 60));
const VERIFY_EMAIL_LIMIT: AbuseLimit = AbuseLimit::new(8, StdDuration::from_secs(10 * 60));
const ACCOUNT_COARSE_LIMIT: AbuseLimit = AbuseLimit::new(300, StdDuration::from_secs(60));

#[derive(Deserialize)]
struct AccountRequest {
    email: String,
    password: String,
    display_name: Option<String>,
    audience: Option<String>,
    requested_capabilities: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct VerifyEmailRequest {
    token: String,
}

#[handler]
pub async fn register_account(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let payload = parse_account_request(req).await?;
        register_account_inner(state, payload).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn login_account(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let payload = parse_account_request(req).await?;
        login_account_inner(state, payload).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn verify_email(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let payload = req.parse_json::<VerifyEmailRequest>().await.map_err(|_| {
            BackendError::bad_request(
                "invalid_account_request",
                "Could not parse account request.",
            )
        })?;
        verify_email_inner(state, payload).await
    }
    .await;
    render_result(res, result);
}

async fn parse_account_request(req: &mut Request) -> Result<AccountRequest, BackendError> {
    req.parse_json::<AccountRequest>().await.map_err(|_| {
        BackendError::bad_request(
            "invalid_account_request",
            "Could not parse account request.",
        )
    })
}

async fn register_account_inner(
    state: &AppState,
    payload: AccountRequest,
) -> Result<AuthResponse, BackendError> {
    let email = validate_email(&payload.email)?;
    let password = validate_password(payload.password)?;
    let display_name = validate_display_name(payload.display_name, &fallback_display_name(&email))?;
    let email_lookup_hash = state
        .email_lookup_hasher
        .hash_bytes(email.canonical().as_bytes())?;
    state.rate_limiter.check_endpoint(
        AbuseBucket::RegisterEmail,
        &email_lookup_hash,
        REGISTER_EMAIL_LIMIT,
        ACCOUNT_COARSE_LIMIT,
    )?;
    let password_hash = state.password_service.hash(&password)?;
    let account_id = Uuid::new_v4();
    let subject_id = Uuid::new_v4();
    let encrypted_email = state
        .crypto
        .encrypt_bytes(email.canonical().as_bytes(), &account_email_aad(account_id))?;
    let verification_token = generate_secret_token();
    let verification_hash = state.token_hasher.hash_secret(&verification_token)?;
    let verification_expires = OffsetDateTime::now_utc() + Duration::minutes(30);
    let avatar_seed = crate::tokens::generate_public_seed();
    let mut tx = state.pool.begin().await?;

    let email_exists = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
          SELECT 1
          FROM accounts
          WHERE email_lookup_hash = $1 AND deleted_at IS NULL
        ) AS "exists!"
        "#,
        email_lookup_hash.as_slice()
    )
    .fetch_one(&mut *tx)
    .await?;
    if email_exists {
        return Err(BackendError::conflict(
            "account_exists",
            "An account already exists for this email.",
        ));
    }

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

    if state.config.dev_grant_local_operator_on_register {
        grant_local_operator(&mut tx, account_id).await?;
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

    let profile = load_profile_by_account_id(&state.pool, account_id).await?;
    Ok(AuthResponse {
        profile: profile.summary(false, Some(email.redacted())),
        session_token: None,
        ticket: None,
        expires_unix_ms: None,
        verification_required: true,
        dev_only_verification_token: state
            .config
            .dev_return_verification_token
            .then(|| verification_token.expose_secret().to_owned()),
    })
}

async fn login_account_inner(
    state: &AppState,
    payload: AccountRequest,
) -> Result<AuthResponse, BackendError> {
    let email = validate_email(&payload.email)?;
    let password = validate_password(payload.password)?;
    let audience = validate_audience(payload.audience)?;
    let requested_capabilities = validate_capabilities(payload.requested_capabilities)?;
    let email_lookup_hash = state
        .email_lookup_hasher
        .hash_bytes(email.canonical().as_bytes())?;
    state.rate_limiter.check_endpoint(
        AbuseBucket::LoginEmail,
        &email_lookup_hash,
        LOGIN_EMAIL_LIMIT,
        ACCOUNT_COARSE_LIMIT,
    )?;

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

    if !state.password_service.verify(&password, &row.password_hash) {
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
    if state
        .password_service
        .needs_rehash(&row.password_hash, row.password_needs_rehash)
    {
        let password_hash = state.password_service.hash(&password)?;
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

async fn verify_email_inner(
    state: &AppState,
    payload: VerifyEmailRequest,
) -> Result<VerificationResponse, BackendError> {
    let token = SecretString::from(payload.token);
    let token_hash = state.token_hasher.hash_secret(&token)?;
    state.rate_limiter.check_endpoint(
        AbuseBucket::VerifyEmailToken,
        &token_hash,
        VERIFY_EMAIL_LIMIT,
        ACCOUNT_COARSE_LIMIT,
    )?;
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
