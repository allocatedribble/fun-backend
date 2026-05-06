use std::{collections::BTreeMap, time::Duration as StdDuration};

use salvo::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    authorization::{
        BackendAuthKind, DISCOVERABLE_AUDIENCES, effective_capabilities_for_audience,
        load_account_capabilities, load_account_role_names, resolve_ticket_capabilities,
        role_display_label,
    },
    error::{BackendError, render_result},
    history::{SessionRevokedV1, TicketIssuedV1, TicketRevokedV1, append_account_history},
    http::state_from_depot,
    idempotency::{self, IdempotencyDecision},
    model::{
        AccountEventKind, AccountStatus, ActorRoleSummary, AuthAudience, AuthCapability,
        BackendAuthTicket, CapabilityDiscoveryResponse, CapabilityDisplaySummary,
        TicketVerificationResponse,
    },
    observability::observe_authenticated_actor,
    profile::{ProfileRecord, load_profile_by_account_id},
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, ClientIdentity, labeled_discriminator},
    request_body::{parse_json_limited, parse_optional_json_limited},
    state::AppState,
    tokens::{generate_secret_token, generate_ticket_token},
    validation::{validate_audience, validate_capabilities},
};

const REQUEST_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(60, StdDuration::from_secs(60));
const VERIFY_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(120, StdDuration::from_secs(60));
const REVOKE_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(20, StdDuration::from_secs(60));
const AUTH_ACCOUNT_LIMIT: AbuseLimit = AbuseLimit::new(120, StdDuration::from_secs(60));
const AUTH_CLIENT_LIMIT: AbuseLimit = AbuseLimit::new(600, StdDuration::from_secs(60));
const AUTH_GLOBAL_LIMIT: AbuseLimit = AbuseLimit::new(10_000, StdDuration::from_secs(60));

#[derive(Deserialize)]
struct TicketRequest {
    session_token: String,
    audience: Option<String>,
    requested_capabilities: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TicketVerifyRequest {
    ticket: Option<String>,
    expected_audience: String,
}

#[derive(Deserialize)]
struct TicketRevokeRequest {
    ticket: String,
}

#[derive(Deserialize)]
struct LogoutRequest {
    session_token: Option<String>,
}

struct ActiveSession {
    session_id: Uuid,
    account_id: Uuid,
    profile: ProfileRecord,
    status: AccountStatus,
}

struct ActiveTicket {
    ticket_id: Uuid,
    profile: ProfileRecord,
    expires_at: OffsetDateTime,
}

struct LogoutSession {
    session_id: Uuid,
    account_id: Uuid,
    profile: ProfileRecord,
    revoked: bool,
}

#[handler]
pub async fn request_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket request.",
        )
        .await?;
        let result = request_ticket_inner(state, &client, payload).await;
        state.metrics.record_ticket_issue_result(result.is_ok());
        result
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn verify_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketVerifyRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket verification request.",
        )
        .await?;
        let ticket = match payload.ticket {
            Some(ticket) => SecretString::from(ticket),
            None => bearer_token(req)?,
        };
        let audience = payload
            .expected_audience
            .parse::<AuthAudience>()
            .map_err(|_| {
                BackendError::bad_request("invalid_audience", "Audience is not supported.")
            })?;
        verify_ticket_inner(state, &client, &ticket, audience).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn revoke_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketRevokeRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket revoke request.",
        )
        .await?;
        revoke_ticket_inner(
            state,
            &client,
            SecretString::from(payload.ticket),
            Some(req),
        )
        .await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn logout(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let payload = parse_optional_json_limited::<LogoutRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
        )
        .await?;
        let token = match payload.and_then(|payload| payload.session_token) {
            Some(token) => SecretString::from(token),
            None => bearer_token(req)?,
        };
        logout_inner(state, &token, Some(req)).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn profile_me(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let token = bearer_token(req)?;
        authenticate_bearer(state, req, &token).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn profile_capabilities(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let token = bearer_token(req)?;
        profile_capabilities_inner(state, &token, Some(req)).await
    }
    .await;
    render_result(res, result);
}

pub async fn create_session_and_ticket(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    profile: &ProfileRecord,
    audience: AuthAudience,
    requested_capabilities: &[AuthCapability],
) -> Result<(Uuid, SecretString, BackendAuthTicket), BackendError> {
    let session_id = Uuid::new_v4();
    let session_token = generate_secret_token();
    let session_hash = state.token_hasher.hash_secret(&session_token)?;
    let session_expires = OffsetDateTime::now_utc() + Duration::hours(8);
    sqlx::query!(
        r#"
        INSERT INTO sessions (id, account_id, session_token_hash, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
        session_id,
        profile.account_id,
        session_hash.as_slice(),
        session_expires
    )
    .execute(&mut **tx)
    .await?;
    let ticket = create_ticket_tx(
        tx,
        state,
        profile,
        Some(session_id),
        audience,
        requested_capabilities,
    )
    .await?;
    Ok((session_id, session_token, ticket))
}

async fn request_ticket_inner(
    state: &AppState,
    client: &ClientIdentity,
    payload: TicketRequest,
) -> Result<BackendAuthTicket, BackendError> {
    let session_token = SecretString::from(payload.session_token);
    let session_hash = state.token_hasher.hash_secret(&session_token)?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::session(
                    AbuseBucket::RequestTicketSession,
                    session_hash,
                    REQUEST_TICKET_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::RequestTicketSession,
                    client_subnet_hash,
                    AUTH_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::RequestTicketSession, AUTH_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;
    let audience = validate_audience(payload.audience)?;
    let requested_capabilities = validate_capabilities(payload.requested_capabilities)?;
    let session = load_active_session(state, &session_token).await?;
    let account_discriminator = labeled_discriminator(
        &state.abuse_hasher,
        "account",
        session.account_id.as_bytes(),
    )?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[AbuseCheck::account(
                AbuseBucket::RequestTicketSession,
                account_discriminator,
                AUTH_ACCOUNT_LIMIT,
            )],
            Some(client),
        )
        .await?;
    if session.status != AccountStatus::Active {
        return Err(inactive_account_error(session.status));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query!(
        r#"
        UPDATE sessions
        SET last_used_at = now()
        WHERE id = $1
        "#,
        session.session_id
    )
    .execute(&mut *tx)
    .await?;
    let ticket = create_ticket_tx(
        &mut tx,
        state,
        &session.profile,
        Some(session.session_id),
        audience,
        &requested_capabilities,
    )
    .await?;
    tx.commit().await?;
    Ok(ticket)
}

async fn create_ticket_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    profile: &ProfileRecord,
    session_id: Option<Uuid>,
    audience: AuthAudience,
    requested_capabilities: &[AuthCapability],
) -> Result<BackendAuthTicket, BackendError> {
    let capabilities = resolve_ticket_capabilities(
        &state.pool,
        profile.account_id,
        audience,
        requested_capabilities,
    )
    .await?;
    let ticket_db_id = Uuid::new_v4();
    let ticket_token = generate_ticket_token();
    let ticket_hash = state.token_hasher.hash_secret(&ticket_token)?;
    let expires_at = OffsetDateTime::now_utc() + Duration::minutes(15);
    sqlx::query!(
        r#"
        INSERT INTO auth_tickets (
          id,
          account_id,
          session_id,
          ticket_hash,
          audience,
          expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        ticket_db_id,
        profile.account_id,
        session_id,
        ticket_hash.as_slice(),
        audience as AuthAudience,
        expires_at
    )
    .execute(&mut **tx)
    .await?;

    for capability in &capabilities {
        sqlx::query!(
            r#"
            INSERT INTO auth_ticket_capabilities (ticket_id, capability)
            VALUES ($1, $2)
            ON CONFLICT DO NOTHING
            "#,
            ticket_db_id,
            *capability as AuthCapability
        )
        .execute(&mut **tx)
        .await?;
    }

    append_account_history(
        tx,
        &state.crypto,
        profile.account_id,
        AccountEventKind::TicketIssued,
        &TicketIssuedV1 {
            schema_version: 1,
            ticket_id: ticket_db_id,
            audience: audience.as_str(),
            capability_count: capabilities.len(),
        },
        Some(profile.subject_id),
        None,
    )
    .await?;

    let profile_summary = profile.summary(true, None);
    Ok(BackendAuthTicket {
        ticket_token: ticket_token.expose_secret().to_owned(),
        audience: audience.as_str().to_owned(),
        backend_base_url: state.config.public_base_url.clone(),
        subject: profile.subject_id.to_string(),
        profile: profile_summary,
        capabilities,
        expires_unix_ms: unix_ms(expires_at),
    })
}

async fn load_active_session(
    state: &AppState,
    session_token: &SecretString,
) -> Result<ActiveSession, BackendError> {
    let session_hash = state.token_hasher.hash_secret(session_token)?;
    let row = sqlx::query!(
        r#"
        SELECT
          s.id AS "session_id!",
          a.id AS "account_id!",
          a.subject_id AS "subject_id!",
          a.status AS "status: AccountStatus",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM sessions s
        JOIN accounts a ON a.id = s.account_id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE s.session_token_hash = $1
          AND s.expires_at > now()
          AND s.revoked_at IS NULL
          AND a.deleted_at IS NULL
        "#,
        session_hash.as_slice()
    )
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Err(BackendError::unauthorized(
            "session_required",
            "A valid account session is required.",
        ));
    };
    Ok(ActiveSession {
        session_id: row.session_id,
        account_id: row.account_id,
        status: row.status,
        profile: ProfileRecord {
            account_id: row.account_id,
            subject_id: row.subject_id,
            display_name: row.display_name,
            handle: row.handle,
            avatar_seed: row.avatar_seed,
            email_verified: row.email_verified,
        },
    })
}

async fn verify_ticket_inner(
    state: &AppState,
    client: &ClientIdentity,
    ticket: &SecretString,
    expected_audience: AuthAudience,
) -> Result<TicketVerificationResponse, BackendError> {
    let ticket_hash = state.token_hasher.hash_secret(ticket)?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::ticket(
                    AbuseBucket::VerifyTicketToken,
                    ticket_hash,
                    VERIFY_TICKET_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::VerifyTicketToken,
                    client_subnet_hash,
                    AUTH_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::VerifyTicketToken, AUTH_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;
    let Some(active) = load_active_ticket(state, ticket, expected_audience).await? else {
        return Ok(TicketVerificationResponse {
            active: false,
            subject: None,
            capabilities: Vec::new(),
            expires_unix_ms: None,
        });
    };
    let capabilities = load_ticket_capabilities(state, active.ticket_id).await?;
    Ok(TicketVerificationResponse {
        active: true,
        subject: Some(active.profile.subject_id.to_string()),
        capabilities,
        expires_unix_ms: Some(unix_ms(active.expires_at)),
    })
}

async fn load_session_for_logout(
    state: &AppState,
    session_hash: &[u8; 32],
    allow_revoked: bool,
) -> Result<LogoutSession, BackendError> {
    let row = sqlx::query!(
        r#"
        SELECT
          s.id AS "session_id!",
          s.account_id AS "account_id!",
          s.revoked_at,
          a.subject_id AS "subject_id!",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM sessions s
        JOIN accounts a ON a.id = s.account_id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE s.session_token_hash = $1
          AND s.expires_at > now()
          AND a.deleted_at IS NULL
        "#,
        session_hash.as_slice()
    )
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Err(BackendError::unauthorized(
            "session_required",
            "A valid account session is required.",
        ));
    };
    let revoked = row.revoked_at.is_some();
    if revoked && !allow_revoked {
        return Err(BackendError::unauthorized(
            "session_required",
            "A valid account session is required.",
        ));
    }
    Ok(LogoutSession {
        session_id: row.session_id,
        account_id: row.account_id,
        revoked,
        profile: ProfileRecord {
            account_id: row.account_id,
            subject_id: row.subject_id,
            display_name: row.display_name,
            handle: row.handle,
            avatar_seed: row.avatar_seed,
            email_verified: row.email_verified,
        },
    })
}

async fn load_active_ticket(
    state: &AppState,
    ticket: &SecretString,
    expected_audience: AuthAudience,
) -> Result<Option<ActiveTicket>, BackendError> {
    let ticket_hash = state.token_hasher.hash_secret(ticket)?;
    let row = sqlx::query!(
        r#"
        SELECT
          t.id AS "ticket_id!",
          a.id AS "account_id!",
          a.subject_id AS "subject_id!",
          t.expires_at AS "expires_at!",
          p.display_name AS "display_name!",
          p.handle AS "handle!",
          p.avatar_seed AS "avatar_seed!",
          (a.email_verified_at IS NOT NULL) AS "email_verified!"
        FROM auth_tickets t
        JOIN accounts a ON a.id = t.account_id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE t.ticket_hash = $1
          AND t.audience = $2
          AND t.expires_at > now()
          AND t.revoked_at IS NULL
          AND a.status = 'active'
          AND a.deleted_at IS NULL
        "#,
        ticket_hash.as_slice(),
        expected_audience as AuthAudience
    )
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|row| ActiveTicket {
        ticket_id: row.ticket_id,
        expires_at: row.expires_at,
        profile: ProfileRecord {
            account_id: row.account_id,
            subject_id: row.subject_id,
            display_name: row.display_name,
            handle: row.handle,
            avatar_seed: row.avatar_seed,
            email_verified: row.email_verified,
        },
    }))
}

async fn load_ticket_capabilities(
    state: &AppState,
    ticket_id: Uuid,
) -> Result<Vec<AuthCapability>, BackendError> {
    let rows = sqlx::query!(
        r#"
        SELECT capability AS "capability: AuthCapability"
        FROM auth_ticket_capabilities
        WHERE ticket_id = $1
        ORDER BY capability::text
        "#,
        ticket_id
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(rows.into_iter().map(|row| row.capability).collect())
}

async fn revoke_ticket_inner(
    state: &AppState,
    client: &ClientIdentity,
    ticket: SecretString,
    req: Option<&Request>,
) -> Result<serde_json::Value, BackendError> {
    let ticket_hash = state.token_hasher.hash_secret(&ticket)?;
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::ticket(
                    AbuseBucket::RevokeTicketToken,
                    ticket_hash,
                    REVOKE_TICKET_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::RevokeTicketToken,
                    client_subnet_hash,
                    AUTH_CLIENT_LIMIT,
                ),
                AbuseCheck::global(AbuseBucket::RevokeTicketToken, AUTH_GLOBAL_LIMIT),
            ],
            Some(client),
        )
        .await?;
    let row = sqlx::query!(
        r#"
        SELECT
          t.id AS "ticket_id!",
          t.account_id AS "account_id!",
          a.subject_id AS "subject_id!",
          t.revoked_at
        FROM auth_tickets t
        JOIN accounts a ON a.id = t.account_id
        WHERE t.ticket_hash = $1
          AND a.deleted_at IS NULL
        "#,
        ticket_hash.as_slice()
    )
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Err(BackendError::unauthorized(
            "ticket_expired",
            "Ticket is not active.",
        ));
    };
    let idempotency = match req {
        Some(req) => Some(
            idempotency::reserve(
                state,
                req,
                row.account_id,
                format!("auth.revoke_ticket:{}", row.ticket_id),
            )
            .await?,
        ),
        None => None,
    };
    let reservation = match idempotency {
        Some(IdempotencyDecision::Replay(response)) => return Ok(response),
        Some(IdempotencyDecision::Reserved(reservation)) => reservation,
        None => None,
    };
    if row.revoked_at.is_some() {
        if let Some(reservation) = reservation.as_ref() {
            reservation.abandon(state).await?;
        }
        return Err(BackendError::unauthorized(
            "ticket_expired",
            "Ticket is not active.",
        ));
    }
    let mutation = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query!(
            r#"
            UPDATE auth_tickets
            SET revoked_at = now()
            WHERE id = $1 AND revoked_at IS NULL
            "#,
            row.ticket_id
        )
        .execute(&mut *tx)
        .await?;
        append_account_history(
            &mut tx,
            &state.crypto,
            row.account_id,
            AccountEventKind::TicketRevoked,
            &TicketRevokedV1 {
                schema_version: 1,
                ticket_id: row.ticket_id,
            },
            Some(row.subject_id),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(serde_json::json!({ "revoked": true }))
    }
    .await;
    idempotency::complete_or_abandon(state, reservation.as_ref(), mutation).await
}

async fn logout_inner(
    state: &AppState,
    session_token: &SecretString,
    req: Option<&Request>,
) -> Result<serde_json::Value, BackendError> {
    let session_hash = state.token_hasher.hash_secret(session_token)?;
    let session = load_session_for_logout(state, &session_hash, req.is_some()).await?;
    let idempotency = match req {
        Some(req) => Some(
            idempotency::reserve(
                state,
                req,
                session.account_id,
                format!("auth.logout:{}", session.session_id),
            )
            .await?,
        ),
        None => None,
    };
    let reservation = match idempotency {
        Some(IdempotencyDecision::Replay(response)) => return Ok(response),
        Some(IdempotencyDecision::Reserved(reservation)) => reservation,
        None => None,
    };
    if session.revoked {
        if let Some(reservation) = reservation.as_ref() {
            reservation.abandon(state).await?;
        }
        return Err(BackendError::unauthorized(
            "session_required",
            "A valid account session is required.",
        ));
    }
    let mutation = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query!(
            r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE id = $1 AND revoked_at IS NULL
        "#,
            session.session_id
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            r#"
        UPDATE auth_tickets
        SET revoked_at = now()
        WHERE session_id = $1 AND revoked_at IS NULL
        "#,
            session.session_id
        )
        .execute(&mut *tx)
        .await?;
        append_account_history(
            &mut tx,
            &state.crypto,
            session.account_id,
            AccountEventKind::SessionRevoked,
            &SessionRevokedV1 {
                schema_version: 1,
                session_id: session.session_id,
            },
            Some(session.profile.subject_id),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(serde_json::json!({ "revoked": true }))
    }
    .await;
    idempotency::complete_or_abandon(state, reservation.as_ref(), mutation).await
}

async fn authenticate_bearer(
    state: &AppState,
    req: &mut Request,
    token: &SecretString,
) -> Result<crate::model::AccountProfileSummary, BackendError> {
    if let Ok(session) = load_active_session(state, token).await {
        if session.status != AccountStatus::Active {
            return Err(inactive_account_error(session.status));
        }
        let profile = load_profile_by_account_id(&state.pool, session.account_id).await?;
        observe_authenticated_actor(
            req,
            &state.abuse_hasher,
            profile.account_id,
            profile.subject_id,
            BackendAuthKind::Session.as_str(),
        )?;
        return Ok(profile.summary(true, None));
    }
    if let Some(ticket) = load_active_ticket(state, token, AuthAudience::FunBackend).await? {
        observe_authenticated_actor(
            req,
            &state.abuse_hasher,
            ticket.profile.account_id,
            ticket.profile.subject_id,
            BackendAuthKind::FunBackendTicket.as_str(),
        )?;
        return Ok(ticket.profile.summary(true, None));
    }
    Err(BackendError::unauthorized(
        "session_required",
        "A valid bearer session or fun_backend ticket is required.",
    ))
}

async fn profile_capabilities_inner(
    state: &AppState,
    token: &SecretString,
    mut req: Option<&mut Request>,
) -> Result<CapabilityDiscoveryResponse, BackendError> {
    match load_active_session(state, token).await {
        Ok(session) => {
            if session.status != AccountStatus::Active {
                return Err(inactive_account_error(session.status));
            }
            if let Some(req) = req.as_mut() {
                observe_authenticated_actor(
                    req,
                    &state.abuse_hasher,
                    session.profile.account_id,
                    session.profile.subject_id,
                    BackendAuthKind::Session.as_str(),
                )?;
            }
            let roles = load_account_role_names(&state.pool, session.account_id).await?;
            let capabilities = load_account_capabilities(&state.pool, session.account_id).await?;
            return Ok(capability_discovery_response(
                session.profile.subject_id,
                roles,
                &capabilities,
            ));
        }
        Err(error) if error.code() == "session_required" => {}
        Err(error) => return Err(error),
    }

    if let Some(ticket) = load_active_ticket(state, token, AuthAudience::FunBackend).await? {
        if let Some(req) = req.as_mut() {
            observe_authenticated_actor(
                req,
                &state.abuse_hasher,
                ticket.profile.account_id,
                ticket.profile.subject_id,
                BackendAuthKind::FunBackendTicket.as_str(),
            )?;
        }
        let capabilities = load_ticket_capabilities(state, ticket.ticket_id).await?;
        return Ok(capability_discovery_response(
            ticket.profile.subject_id,
            Vec::new(),
            &capabilities,
        ));
    }

    Err(BackendError::unauthorized(
        "session_required",
        "A valid bearer session or fun_backend ticket is required.",
    ))
}

fn capability_discovery_response(
    subject_id: Uuid,
    role_names: Vec<String>,
    capabilities: &[AuthCapability],
) -> CapabilityDiscoveryResponse {
    let roles = role_names
        .into_iter()
        .map(|role| {
            let label = role_display_label(role.as_str());
            ActorRoleSummary { role, label }
        })
        .collect();
    let effective_capabilities_by_audience = DISCOVERABLE_AUDIENCES
        .into_iter()
        .map(|audience| {
            let capability_summaries = effective_capabilities_for_audience(capabilities, audience)
                .into_iter()
                .map(|capability| CapabilityDisplaySummary {
                    capability,
                    label: capability.display_label(),
                })
                .collect();
            (audience.as_str(), capability_summaries)
        })
        .collect::<BTreeMap<_, _>>();

    CapabilityDiscoveryResponse {
        actor_id: subject_id.to_string(),
        roles,
        effective_capabilities_by_audience,
    }
}

fn bearer_token(req: &Request) -> Result<SecretString, BackendError> {
    let value = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| BackendError::unauthorized("session_required", "Missing bearer token."))?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next();
    let token = parts.next();
    if scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
        && token.is_some_and(|token| !token.is_empty())
        && parts.next().is_none()
    {
        return Ok(SecretString::from(token.unwrap().to_owned()));
    }
    Err(BackendError::unauthorized(
        "session_required",
        "Authorization must use a single bearer token.",
    ))
}

fn unix_ms(value: OffsetDateTime) -> i128 {
    value.unix_timestamp_nanos() / 1_000_000
}

fn inactive_account_error(status: AccountStatus) -> BackendError {
    match status {
        AccountStatus::WardenBlocked => BackendError::forbidden(
            "warden_device_blocked",
            "This account cannot receive protected Fun tickets.",
        ),
        _ => BackendError::forbidden(
            "verification_required",
            "Email verification is required before ticket issuance.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret, SecretString};
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::{
        authorization::{ADMIN_ROLE, DEVELOPER_ROLE, grant_role},
        config::RegistrationDefaultRole,
        error::BackendError,
        model::{AccountStatus, AuthAudience, AuthCapability, BackendAuthTicket},
        profile::ProfileRecord,
        rate_limit::ClientIdentity,
        test_support,
        tokens::TICKET_TOKEN_PREFIX,
    };

    use super::{
        create_session_and_ticket, logout_inner, profile_capabilities_inner, verify_ticket_inner,
    };

    #[sqlx::test(migrations = "./migrations")]
    async fn issued_ticket_response_includes_prefixed_ticket_token(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let (_session_token, ticket, _profile) =
            issue_test_ticket(&state, "ticket_token_shape", AuthAudience::FunBackend).await?;
        let json = serde_json::to_value(&ticket).unwrap();

        assert!(ticket.ticket_token.starts_with(TICKET_TOKEN_PREFIX));
        assert_eq!(json["ticket_token"], ticket.ticket_token);
        assert_eq!(json["ticket_id"], ticket.ticket_token);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn ticket_cannot_access_audience_outside_issued_scope(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let (_session_token, ticket, _profile) =
            issue_test_ticket(&state, "ticket_wrong_audience", AuthAudience::FunBackend).await?;

        let same_audience = verify_ticket(&state, &ticket, AuthAudience::FunBackend).await?;
        let wrong_audience = verify_ticket(&state, &ticket, AuthAudience::FunEditor).await?;

        assert!(same_audience.active);
        assert!(!wrong_audience.active);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn ticket_cannot_be_used_after_expiration(pool: PgPool) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let (_session_token, ticket, profile) =
            issue_test_ticket(&state, "ticket_expired", AuthAudience::FunBackend).await?;

        sqlx::query!(
            r#"
            UPDATE auth_tickets
            SET created_at = now() - interval '2 minutes',
                expires_at = now() - interval '1 minute'
            WHERE account_id = $1
            "#,
            profile.account_id
        )
        .execute(&state.pool)
        .await?;

        let verification = verify_ticket(&state, &ticket, AuthAudience::FunBackend).await?;

        assert!(!verification.active);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn ticket_cannot_be_used_after_logout(pool: PgPool) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let (session_token, ticket, _profile) =
            issue_test_ticket(&state, "ticket_logout", AuthAudience::FunBackend).await?;

        assert!(
            verify_ticket(&state, &ticket, AuthAudience::FunBackend)
                .await?
                .active
        );

        logout_inner(&state, &session_token, None).await?;

        let verification = verify_ticket(&state, &ticket, AuthAudience::FunBackend).await?;

        assert!(!verification.active);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn capability_discovery_returns_session_effective_capabilities(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let profile = insert_active_profile(&state, "capability_discovery_session").await?;
        let mut tx = state.pool.begin().await?;
        grant_role(&mut tx, profile.account_id, DEVELOPER_ROLE).await?;
        let (_session_id, session_token, _ticket) =
            create_session_and_ticket(&mut tx, &state, &profile, AuthAudience::FunBackend, &[])
                .await?;
        tx.commit().await?;

        let discovery = profile_capabilities_inner(&state, &session_token, None).await?;
        let backend_capabilities = discovered_capabilities(&discovery, AuthAudience::FunBackend);
        let editor_capabilities = discovered_capabilities(&discovery, AuthAudience::FunEditor);

        assert_eq!(discovery.actor_id, profile.subject_id.to_string());
        assert!(
            discovery
                .roles
                .iter()
                .any(|role| role.role == DEVELOPER_ROLE)
        );
        assert_eq!(
            backend_capabilities,
            sorted_developer_backend_capabilities()
        );
        assert_eq!(editor_capabilities, sorted_developer_editor_capabilities());
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn capability_discovery_with_ticket_is_limited_to_ticket_scope(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let profile = insert_active_profile(&state, "capability_discovery_ticket").await?;
        let mut tx = state.pool.begin().await?;
        grant_role(&mut tx, profile.account_id, ADMIN_ROLE).await?;
        tx.commit().await?;

        let mut tx = state.pool.begin().await?;
        let (_session_id, _session_token, ticket) = create_session_and_ticket(
            &mut tx,
            &state,
            &profile,
            AuthAudience::FunBackend,
            &[AuthCapability::WardenRead],
        )
        .await?;
        tx.commit().await?;

        let discovery = profile_capabilities_inner(
            &state,
            &SecretString::from(ticket.ticket_token.clone()),
            None,
        )
        .await?;
        let backend_capabilities = discovered_capabilities(&discovery, AuthAudience::FunBackend);

        assert_eq!(discovery.actor_id, profile.subject_id.to_string());
        assert!(discovery.roles.is_empty());
        assert_eq!(backend_capabilities, vec![AuthCapability::WardenRead]);
        Ok(())
    }

    async fn verify_ticket(
        state: &crate::state::AppState,
        ticket: &BackendAuthTicket,
        audience: AuthAudience,
    ) -> Result<crate::model::TicketVerificationResponse, BackendError> {
        verify_ticket_inner(
            state,
            &ClientIdentity::loopback(),
            &SecretString::from(ticket.ticket_token.clone()),
            audience,
        )
        .await
    }

    async fn issue_test_ticket(
        state: &crate::state::AppState,
        handle: &str,
        audience: AuthAudience,
    ) -> Result<(SecretString, BackendAuthTicket, ProfileRecord), BackendError> {
        let profile = insert_active_profile(state, handle).await?;
        let mut tx = state.pool.begin().await?;
        let (_session_id, session_token, ticket) =
            create_session_and_ticket(&mut tx, state, &profile, audience, &[]).await?;
        tx.commit().await?;
        assert!(session_token.expose_secret().len() >= 43);
        Ok((session_token, ticket, profile))
    }

    async fn insert_active_profile(
        state: &crate::state::AppState,
        handle: &str,
    ) -> Result<ProfileRecord, BackendError> {
        let account_id = Uuid::new_v4();
        let subject_id = Uuid::new_v4();
        let email_lookup_hash = state.email_lookup_hasher.hash_bytes(handle.as_bytes())?;
        let email_nonce = [0_u8; 12];
        let email_ciphertext = b"encrypted-email";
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
            VALUES ($1, $2, $3, $4, $5, $6, 'v1', now())
            "#,
            account_id,
            subject_id,
            AccountStatus::Active as AccountStatus,
            email_lookup_hash.as_slice(),
            email_ciphertext.as_slice(),
            email_nonce.as_slice()
        )
        .execute(&state.pool)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO account_profiles (
              account_id,
              display_name,
              handle,
              avatar_seed
            )
            VALUES ($1, 'Test Operator', $2, 'TO')
            "#,
            account_id,
            handle
        )
        .execute(&state.pool)
        .await?;

        Ok(ProfileRecord {
            account_id,
            subject_id,
            display_name: "Test Operator".to_owned(),
            handle: handle.to_owned(),
            avatar_seed: "TO".to_owned(),
            email_verified: true,
        })
    }

    fn discovered_capabilities(
        discovery: &crate::model::CapabilityDiscoveryResponse,
        audience: AuthAudience,
    ) -> Vec<AuthCapability> {
        discovery
            .effective_capabilities_by_audience
            .get(audience.as_str())
            .unwrap()
            .iter()
            .map(|summary| summary.capability)
            .collect()
    }

    fn sorted_developer_editor_capabilities() -> Vec<AuthCapability> {
        let mut capabilities = AuthCapability::DEVELOPER_CAPABILITIES
            .iter()
            .copied()
            .filter(|capability| {
                crate::authorization::capability_allowed_for_audience(
                    AuthAudience::FunEditor,
                    *capability,
                )
            })
            .collect::<Vec<_>>();
        capabilities.sort_by_key(|capability| capability.as_str());
        capabilities
    }

    fn sorted_developer_backend_capabilities() -> Vec<AuthCapability> {
        let mut capabilities = AuthCapability::DEVELOPER_CAPABILITIES
            .iter()
            .copied()
            .filter(|capability| {
                crate::authorization::capability_allowed_for_audience(
                    AuthAudience::FunBackend,
                    *capability,
                )
            })
            .collect::<Vec<_>>();
        capabilities.sort_by_key(|capability| capability.as_str());
        capabilities
    }
}
