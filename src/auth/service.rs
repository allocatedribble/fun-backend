use std::{collections::BTreeMap, time::Duration as StdDuration};

use salvo::prelude::Request;
use secrecy::{ExposeSecret, SecretString};
use sqlx::{Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    authorization::{
        BackendAuthKind, DISCOVERABLE_AUDIENCES, effective_capabilities_for_audience,
        load_account_capabilities, load_account_role_names, resolve_ticket_capabilities,
        role_display_label,
    },
    error::BackendError,
    history::{SessionRevokedV1, TicketIssuedV1, TicketRevokedV1, append_account_history},
    idempotency::{self, IdempotencyDecision},
    model::{
        AccountEventKind, AccountStatus, ActorRoleSummary, AuthAudience, AuthCapability,
        BackendAuthTicket, CapabilityDiscoveryResponse, CapabilityDisplaySummary,
        TicketVerificationResponse,
    },
    observability::observe_authenticated_actor,
    profile::{ProfileRecord, load_profile_by_account_id},
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, ClientIdentity, labeled_discriminator},
    state::AppState,
    tokens::{generate_secret_token, generate_ticket_token},
    validation::{validate_audience, validate_capabilities},
};

use super::types::{ActiveSession, ActiveTicket, LogoutSession, TicketRequest};

const REQUEST_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(60, StdDuration::from_secs(60));
const VERIFY_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(120, StdDuration::from_secs(60));
const REVOKE_TICKET_LIMIT: AbuseLimit = AbuseLimit::new(20, StdDuration::from_secs(60));
const AUTH_ACCOUNT_LIMIT: AbuseLimit = AbuseLimit::new(120, StdDuration::from_secs(60));
const AUTH_CLIENT_LIMIT: AbuseLimit = AbuseLimit::new(600, StdDuration::from_secs(60));
const AUTH_GLOBAL_LIMIT: AbuseLimit = AbuseLimit::new(10_000, StdDuration::from_secs(60));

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

pub(crate) async fn request_ticket_inner(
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

pub(crate) async fn verify_ticket_inner(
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

pub(crate) async fn revoke_ticket_inner(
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

pub(crate) async fn logout_inner(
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

pub(crate) async fn authenticate_bearer(
    state: &AppState,
    mut req: Option<&mut Request>,
    token: &SecretString,
) -> Result<crate::model::AccountProfileSummary, BackendError> {
    if let Ok(session) = load_active_session(state, token).await {
        if session.status != AccountStatus::Active {
            return Err(inactive_account_error(session.status));
        }
        let profile = load_profile_by_account_id(&state.pool, session.account_id).await?;
        if let Some(req) = req.as_mut() {
            observe_authenticated_actor(
                req,
                &state.abuse_hasher,
                profile.account_id,
                profile.subject_id,
                BackendAuthKind::Session.as_str(),
            )?;
        }
        return Ok(profile.summary(true, None));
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
        return Ok(ticket.profile.summary(true, None));
    }
    Err(BackendError::unauthorized(
        "session_required",
        "A valid bearer session or fun_backend ticket is required.",
    ))
}

pub(crate) async fn profile_capabilities_inner(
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
