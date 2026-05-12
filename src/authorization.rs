use hashbrown::HashSet;

use salvo::Request;
use secrecy::SecretString;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    error::BackendError,
    model::{AccountStatus, AuthAudience, AuthCapability},
    observability::{observe_authenticated_actor, request_id, request_origin},
    state::AppState,
};

pub const USER_ROLE: &str = "user";
pub const LEGACY_VIEWER_ROLE: &str = "viewer";
pub const LOCAL_OPERATOR_ROLE: &str = "local_operator";
pub const LOCAL_OPERATOR_ELEVATED_ROLE: &str = "local_operator_elevated";
pub const MODERATOR_ROLE: &str = "moderator";
pub const ADMIN_ROLE: &str = "admin";
pub const DEVELOPER_ROLE: &str = "developer";

pub const DISCOVERABLE_AUDIENCES: [AuthAudience; 5] = [
    AuthAudience::FunBackend,
    AuthAudience::FunEditor,
    AuthAudience::GameLauncher,
    AuthAudience::GameServer,
    AuthAudience::Cdn,
];

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignableRole {
    User,
    Moderator,
    Admin,
    Developer,
}

impl AssignableRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => USER_ROLE,
            Self::Moderator => MODERATOR_ROLE,
            Self::Admin => ADMIN_ROLE,
            Self::Developer => DEVELOPER_ROLE,
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::User => 10,
            Self::Moderator => 20,
            Self::Admin => 30,
            Self::Developer => 40,
        }
    }

    pub fn parse_wire(value: &str) -> Result<Self, BackendError> {
        match value {
            USER_ROLE => Ok(Self::User),
            LEGACY_VIEWER_ROLE => Ok(Self::User),
            MODERATOR_ROLE => Ok(Self::Moderator),
            ADMIN_ROLE => Ok(Self::Admin),
            DEVELOPER_ROLE => Ok(Self::Developer),
            _ => Err(BackendError::bad_request(
                "invalid_role",
                "Role is not assignable.",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendAuthKind {
    Session,
    FunBackendTicket,
}

impl BackendAuthKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::FunBackendTicket => "fun_backend_ticket",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizedBackendActor {
    pub account_id: Uuid,
    pub subject_id: Uuid,
    pub display_name: String,
    pub handle: String,
    pub capabilities: Vec<AuthCapability>,
    pub auth_kind: BackendAuthKind,
    pub ticket_id: Option<Uuid>,
    pub ticket_issued_at: Option<OffsetDateTime>,
    pub token_binding_digest: [u8; 32],
    pub token_generation_epoch: u64,
}

const FRESH_DANGEROUS_TICKET_MAX_AGE: Duration = Duration::minutes(5);

pub async fn seed_default_roles(pool: &PgPool) -> Result<(), BackendError> {
    seed_role(pool, USER_ROLE, &AuthCapability::USER_CAPABILITIES).await?;
    seed_role(pool, LEGACY_VIEWER_ROLE, &[]).await?;
    seed_role(
        pool,
        LOCAL_OPERATOR_ROLE,
        &AuthCapability::EDITOR_DEFAULT_CAPABILITIES,
    )
    .await?;
    seed_role(
        pool,
        LOCAL_OPERATOR_ELEVATED_ROLE,
        &AuthCapability::EDITOR_ELEVATED_CAPABILITIES,
    )
    .await?;
    seed_role(
        pool,
        MODERATOR_ROLE,
        &AuthCapability::MODERATOR_CAPABILITIES,
    )
    .await?;
    seed_role(
        pool,
        DEVELOPER_ROLE,
        &AuthCapability::DEVELOPER_CAPABILITIES,
    )
    .await?;
    seed_role(pool, ADMIN_ROLE, &AuthCapability::ADMIN_CAPABILITIES).await?;
    Ok(())
}

async fn seed_role(
    pool: &PgPool,
    role_name: &str,
    capabilities: &[AuthCapability],
) -> Result<(), BackendError> {
    sqlx::query!(
        r#"
        INSERT INTO roles (name)
        VALUES ($1)
        ON CONFLICT (name) DO NOTHING
        "#,
        role_name
    )
    .execute(pool)
    .await?;

    sqlx::query!(
        r#"
        DELETE FROM role_capabilities
        WHERE role_id IN (
          SELECT id
          FROM roles
          WHERE name = $1
        )
        "#,
        role_name
    )
    .execute(pool)
    .await?;

    for capability in capabilities {
        sqlx::query!(
            r#"
            INSERT INTO role_capabilities (role_id, capability)
            SELECT id, $2
            FROM roles
            WHERE name = $1
            ON CONFLICT DO NOTHING
            "#,
            role_name,
            *capability as AuthCapability
        )
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn grant_role(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    role_name: &str,
) -> Result<(), BackendError> {
    sqlx::query!(
        r#"
        INSERT INTO account_roles (account_id, role_id)
        SELECT $1, id
        FROM roles
        WHERE name = $2
        ON CONFLICT DO NOTHING
        "#,
        account_id,
        role_name
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn grant_local_operator(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
) -> Result<(), BackendError> {
    grant_role(tx, account_id, LOCAL_OPERATOR_ROLE).await
}

pub async fn grant_user(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
) -> Result<(), BackendError> {
    grant_role(tx, account_id, USER_ROLE).await
}

pub async fn grant_assignable_role(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    role: AssignableRole,
) -> Result<bool, BackendError> {
    let role_id = load_role_id_for_update(tx, role).await?;
    let inserted = sqlx::query_scalar!(
        r#"
        INSERT INTO account_roles (account_id, role_id)
        VALUES ($1, $2)
        ON CONFLICT DO NOTHING
        RETURNING account_id
        "#,
        account_id,
        role_id
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(inserted.is_some())
}

pub async fn revoke_assignable_role(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    role: AssignableRole,
) -> Result<bool, BackendError> {
    let role_id = load_role_id_for_update(tx, role).await?;
    let deleted = sqlx::query_scalar!(
        r#"
        DELETE FROM account_roles
        WHERE account_id = $1 AND role_id = $2
        RETURNING account_id
        "#,
        account_id,
        role_id
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(deleted.is_some())
}

async fn load_role_id_for_update(
    tx: &mut Transaction<'_, Postgres>,
    role: AssignableRole,
) -> Result<Uuid, BackendError> {
    sqlx::query_scalar!(
        r#"
        SELECT id AS "id!"
        FROM roles
        WHERE name = $1
        FOR UPDATE
        "#,
        role.as_str()
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| BackendError::Config("seeded role is missing.".to_owned()))
}

pub async fn load_account_capabilities(
    pool: &PgPool,
    account_id: Uuid,
) -> Result<Vec<AuthCapability>, BackendError> {
    let rows = sqlx::query!(
        r#"
        SELECT rc.capability AS "capability: AuthCapability"
        FROM account_roles ar
        JOIN role_capabilities rc ON rc.role_id = ar.role_id
        WHERE ar.account_id = $1
        ORDER BY rc.capability::text
        "#,
        account_id
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|row| row.capability).collect())
}

pub async fn load_account_role_names(
    pool: &PgPool,
    account_id: Uuid,
) -> Result<Vec<String>, BackendError> {
    let rows = sqlx::query!(
        r#"
        SELECT r.name AS "name!"
        FROM account_roles ar
        JOIN roles r ON r.id = ar.role_id
        WHERE ar.account_id = $1
        ORDER BY CASE r.name
          WHEN 'developer' THEN 1
          WHEN 'admin' THEN 2
          WHEN 'moderator' THEN 3
          WHEN 'user' THEN 4
          ELSE 100
        END, r.name
        "#,
        account_id
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|row| row.name).collect())
}

#[must_use]
pub fn effective_capabilities_for_audience(
    grants: &[AuthCapability],
    audience: AuthAudience,
) -> Vec<AuthCapability> {
    let mut capabilities: Vec<AuthCapability> = grants
        .iter()
        .copied()
        .filter(|capability| capability_allowed_for_audience(audience, *capability))
        .collect();
    capabilities.sort_by_key(|capability| capability.as_str());
    capabilities.dedup();
    capabilities
}

#[must_use]
pub fn role_display_label(role_name: &str) -> &'static str {
    match role_name {
        USER_ROLE => "User",
        LEGACY_VIEWER_ROLE => "Legacy viewer",
        LOCAL_OPERATOR_ROLE => "Local operator",
        LOCAL_OPERATOR_ELEVATED_ROLE => "Elevated local operator",
        MODERATOR_ROLE => "Moderator",
        ADMIN_ROLE => "Admin",
        DEVELOPER_ROLE => "Developer",
        _ => "Custom role",
    }
}

#[must_use]
pub fn role_rank(role_name: &str) -> Option<u8> {
    match role_name {
        USER_ROLE | LEGACY_VIEWER_ROLE => Some(AssignableRole::User.rank()),
        MODERATOR_ROLE => Some(AssignableRole::Moderator.rank()),
        ADMIN_ROLE => Some(AssignableRole::Admin.rank()),
        DEVELOPER_ROLE => Some(AssignableRole::Developer.rank()),
        _ => None,
    }
}

#[must_use]
pub fn max_role_rank(role_names: &[String]) -> Option<u8> {
    role_names.iter().filter_map(|role| role_rank(role)).max()
}

pub async fn require_backend_role(
    state: &AppState,
    req: &mut Request,
    required: AssignableRole,
) -> Result<AuthorizedBackendActor, BackendError> {
    let actor = require_backend_actor(state, req).await?;
    let roles = load_account_role_names(&state.pool, actor.account_id).await?;
    if max_role_rank(&roles).is_some_and(|rank| rank >= required.rank()) {
        return Ok(actor);
    }
    Err(BackendError::forbidden(
        "role_required",
        "Required account role is not assigned.",
    ))
}

pub async fn resolve_ticket_capabilities(
    pool: &PgPool,
    account_id: Uuid,
    audience: AuthAudience,
    requested: &[AuthCapability],
) -> Result<Vec<AuthCapability>, BackendError> {
    let grants = load_account_capabilities(pool, account_id).await?;
    resolve_ticket_capabilities_from_grants(grants, audience, requested)
}

fn resolve_ticket_capabilities_from_grants(
    grants: Vec<AuthCapability>,
    audience: AuthAudience,
    requested: &[AuthCapability],
) -> Result<Vec<AuthCapability>, BackendError> {
    let granted: HashSet<AuthCapability> = grants.into_iter().collect();
    let policy_defaults = default_capabilities_for_audience(audience);
    let candidates: Vec<AuthCapability> = if requested.is_empty() {
        policy_defaults.to_vec()
    } else {
        requested.to_vec()
    };
    let mut denied_elevated = false;
    let mut denied_explicit = false;
    let mut resolved = Vec::new();
    for capability in candidates {
        if !capability_allowed_for_audience(audience, capability) {
            if capability.is_elevated() {
                denied_elevated = true;
            }
            continue;
        }
        if granted.contains(&capability) {
            resolved.push(capability);
        } else if capability.is_elevated() {
            denied_elevated = true;
        } else if !requested.is_empty() {
            denied_explicit = true;
        }
    }
    resolved.sort_by_key(|capability| capability.as_str());
    resolved.dedup();

    if denied_elevated || denied_explicit {
        return Err(BackendError::forbidden(
            "capability_denied",
            "Requested capability is not authorized.",
        ));
    }
    if resolved.is_empty() && !audience_allows_profile_only(audience) {
        return Err(BackendError::forbidden(
            "capability_denied",
            "No requested capabilities are authorized.",
        ));
    }
    Ok(resolved)
}

#[must_use]
pub const fn audience_allows_profile_only(audience: AuthAudience) -> bool {
    matches!(audience, AuthAudience::FunBackend)
}

#[must_use]
pub const fn default_capabilities_for_audience(
    audience: AuthAudience,
) -> &'static [AuthCapability] {
    match audience {
        AuthAudience::FunEditor => &AuthCapability::EDITOR_DEFAULT_CAPABILITIES,
        AuthAudience::FunBackend => &[],
        AuthAudience::GameLauncher | AuthAudience::GameServer | AuthAudience::Cdn => &[],
    }
}

#[must_use]
pub const fn capability_allowed_for_audience(
    audience: AuthAudience,
    capability: AuthCapability,
) -> bool {
    match audience {
        AuthAudience::FunEditor => matches!(
            capability,
            AuthCapability::ReadEntities
                | AuthCapability::ReadComponents
                | AuthCapability::ReadResources
                | AuthCapability::ReadDiagnostics
                | AuthCapability::ControlRuntime
                | AuthCapability::MutateEntities
                | AuthCapability::ApplyScenePatch
                | AuthCapability::ExecuteServerCode
                | AuthCapability::ExecuteClientCode
                | AuthCapability::PersistIteration
        ),
        AuthAudience::FunBackend => matches!(
            capability,
            AuthCapability::WardenRead
                | AuthCapability::WardenInvestigate
                | AuthCapability::WardenBlock
                | AuthCapability::WardenArtifactUpload
                | AuthCapability::AdminUsersRead
                | AuthCapability::AdminUsersWrite
                | AuthCapability::ObserverArtifactsRead
                | AuthCapability::ObserverArtifactsWrite
                | AuthCapability::ObserverArtifactsRawRead
                | AuthCapability::ObserverReportsRead
                | AuthCapability::ObserverReportsGenerate
                | AuthCapability::ObserverBenchmarksRead
                | AuthCapability::ObserverDx12Read
                | AuthCapability::ObserverDatasetsRead
                | AuthCapability::ObserverDatasetsWrite
                | AuthCapability::ObserverDiagnosticsLive
        ),
        AuthAudience::GameLauncher | AuthAudience::GameServer | AuthAudience::Cdn => false,
    }
}

pub async fn require_backend_actor(
    state: &AppState,
    req: &mut Request,
) -> Result<AuthorizedBackendActor, BackendError> {
    let token = bearer_token(req)?;
    let actor = authenticate_backend_bearer(state, &token).await?;
    observe_authenticated_actor(
        req,
        &state.abuse_hasher,
        actor.account_id,
        actor.subject_id,
        actor.auth_kind.as_str(),
    )?;
    Ok(actor)
}

pub async fn require_backend_capability(
    state: &AppState,
    req: &mut Request,
    capability: AuthCapability,
) -> Result<AuthorizedBackendActor, BackendError> {
    if !capability_allowed_for_audience(AuthAudience::FunBackend, capability) {
        return Err(BackendError::forbidden(
            "capability_denied",
            "Capability is not valid for backend administration.",
        ));
    }
    let actor = require_backend_actor(state, req).await?;
    if actor.capabilities.contains(&capability) {
        return Ok(actor);
    }
    audit_denied_backend_capability(state, req, &actor, capability).await?;
    Err(BackendError::forbidden(
        "capability_denied",
        "Requested capability is not authorized.",
    ))
}

pub async fn authenticate_backend_bearer(
    state: &AppState,
    token: &SecretString,
) -> Result<AuthorizedBackendActor, BackendError> {
    if let Some(actor) = load_backend_actor_from_session(state, token).await? {
        return Ok(actor);
    }
    if let Some(actor) = load_backend_actor_from_ticket(state, token).await? {
        return Ok(actor);
    }
    Err(BackendError::unauthorized(
        "session_required",
        "A valid bearer session or fun_backend ticket is required.",
    ))
}

pub async fn require_backend_capability_for_token(
    state: &AppState,
    token: &SecretString,
    capability: AuthCapability,
) -> Result<AuthorizedBackendActor, BackendError> {
    if !capability_allowed_for_audience(AuthAudience::FunBackend, capability) {
        return Err(BackendError::forbidden(
            "capability_denied",
            "Capability is not valid for backend administration.",
        ));
    }
    let actor = authenticate_backend_bearer(state, token).await?;
    if actor.capabilities.contains(&capability) {
        return Ok(actor);
    }
    Err(BackendError::forbidden(
        "capability_denied",
        "Requested capability is not authorized.",
    ))
}

pub async fn require_fresh_backend_ticket_capability(
    state: &AppState,
    req: &mut Request,
    capability: AuthCapability,
) -> Result<AuthorizedBackendActor, BackendError> {
    let actor = require_backend_capability(state, req, capability).await?;
    ensure_fresh_ticket_for_capability(&actor, capability, OffsetDateTime::now_utc())?;
    Ok(actor)
}

async fn load_backend_actor_from_session(
    state: &AppState,
    token: &SecretString,
) -> Result<Option<AuthorizedBackendActor>, BackendError> {
    #[derive(sqlx::FromRow)]
    struct BackendSessionActorRow {
        account_id: Uuid,
        session_id: Uuid,
        created_at: OffsetDateTime,
        subject_id: Uuid,
        status: AccountStatus,
        display_name: String,
        handle: String,
    }

    let token_hash = state.token_hasher.hash_secret(token)?;
    let Some(row) = sqlx::query_as::<_, BackendSessionActorRow>(
        r#"
        SELECT
          s.account_id,
          s.id AS session_id,
          s.created_at,
          a.subject_id,
          a.status,
          p.display_name,
          p.handle
        FROM sessions s
        JOIN accounts a ON a.id = s.account_id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE s.session_token_hash = $1
          AND s.expires_at > now()
          AND s.revoked_at IS NULL
          AND a.deleted_at IS NULL
        "#,
    )
    .bind(token_hash.as_slice())
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(None);
    };
    if row.status != AccountStatus::Active {
        return Err(BackendError::forbidden(
            "account_inactive",
            "Account is not active.",
        ));
    }
    let capabilities = load_account_capabilities(&state.pool, row.account_id).await?;
    let token_binding_digest = state.token_hasher.hash_bytes(row.session_id.as_bytes())?;
    Ok(Some(AuthorizedBackendActor {
        account_id: row.account_id,
        subject_id: row.subject_id,
        display_name: row.display_name,
        handle: row.handle,
        capabilities: backend_allowed_capabilities(capabilities),
        auth_kind: BackendAuthKind::Session,
        ticket_id: None,
        ticket_issued_at: None,
        token_binding_digest,
        token_generation_epoch: unix_epoch_seconds(row.created_at)?,
    }))
}

async fn load_backend_actor_from_ticket(
    state: &AppState,
    token: &SecretString,
) -> Result<Option<AuthorizedBackendActor>, BackendError> {
    #[derive(sqlx::FromRow)]
    struct BackendTicketActorRow {
        ticket_id: Uuid,
        account_id: Uuid,
        session_id: Option<Uuid>,
        created_at: OffsetDateTime,
        subject_id: Uuid,
        display_name: String,
        handle: String,
    }

    let token_hash = state.token_hasher.hash_secret(token)?;
    let Some(row) = sqlx::query_as::<_, BackendTicketActorRow>(
        r#"
        SELECT
          t.id AS ticket_id,
          t.account_id,
          t.session_id,
          t.created_at,
          a.subject_id,
          p.display_name,
          p.handle
        FROM auth_tickets t
        JOIN accounts a ON a.id = t.account_id
        JOIN account_profiles p ON p.account_id = a.id
        WHERE t.ticket_hash = $1
          AND t.audience = 'fun_backend'::auth_audience
          AND t.expires_at > now()
          AND t.revoked_at IS NULL
          AND a.status = 'active'::account_status
          AND a.deleted_at IS NULL
        "#,
    )
    .bind(token_hash.as_slice())
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(None);
    };
    let capabilities = load_ticket_capabilities(&state.pool, row.ticket_id).await?;
    let token_binding_digest = if let Some(session_id) = row.session_id {
        state.token_hasher.hash_bytes(session_id.as_bytes())?
    } else {
        token_hash
    };
    Ok(Some(AuthorizedBackendActor {
        account_id: row.account_id,
        subject_id: row.subject_id,
        display_name: row.display_name,
        handle: row.handle,
        capabilities: backend_allowed_capabilities(capabilities),
        auth_kind: BackendAuthKind::FunBackendTicket,
        ticket_id: Some(row.ticket_id),
        ticket_issued_at: Some(row.created_at),
        token_binding_digest,
        token_generation_epoch: unix_epoch_seconds(row.created_at)?,
    }))
}

async fn load_ticket_capabilities(
    pool: &PgPool,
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
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|row| row.capability).collect())
}

fn backend_allowed_capabilities(capabilities: Vec<AuthCapability>) -> Vec<AuthCapability> {
    effective_capabilities_for_audience(&capabilities, AuthAudience::FunBackend)
}

fn ensure_fresh_ticket_for_capability(
    actor: &AuthorizedBackendActor,
    capability: AuthCapability,
    now: OffsetDateTime,
) -> Result<(), BackendError> {
    if actor.auth_kind != BackendAuthKind::FunBackendTicket {
        return Err(BackendError::forbidden(
            "fresh_ticket_required",
            "This action requires a fresh scoped backend ticket.",
        ));
    }
    let Some(issued_at) = actor.ticket_issued_at else {
        return Err(BackendError::forbidden(
            "fresh_ticket_required",
            "This action requires a fresh scoped backend ticket.",
        ));
    };
    if issued_at < now - FRESH_DANGEROUS_TICKET_MAX_AGE {
        return Err(BackendError::forbidden(
            "fresh_ticket_required",
            "This action requires a fresh scoped backend ticket.",
        ));
    }
    if actor.capabilities.len() != 1 || actor.capabilities.first() != Some(&capability) {
        return Err(BackendError::forbidden(
            "narrow_ticket_required",
            "This action requires a narrow scoped backend ticket.",
        ));
    }
    Ok(())
}

fn unix_epoch_seconds(value: OffsetDateTime) -> Result<u64, BackendError> {
    u64::try_from(value.unix_timestamp()).map_err(|_| BackendError::Crypto)
}

async fn audit_denied_backend_capability(
    state: &AppState,
    req: &Request,
    actor: &AuthorizedBackendActor,
    capability: AuthCapability,
) -> Result<(), BackendError> {
    let route = req.uri().path();
    let request_id = request_id(req);
    let metadata = serde_json::json!({
        "schema_version": 1,
        "requested_audience": AuthAudience::FunBackend.as_str(),
        "requested_capability": capability.as_str(),
        "capability": capability.as_str(),
        "auth_kind": actor.auth_kind,
        "reason_code": "capability_missing",
        "route": route,
        "method": req.method().as_str(),
        "origin": request_origin(req, route),
        "request_id": request_id.map(|id| id.to_string()),
    });
    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_account_id,
          request_id,
          metadata
        )
        VALUES ($1, 'denied_backend_capability', $1, $2, $3)
        "#,
        actor.account_id,
        request_id.map(|id| id.as_uuid()),
        metadata
    )
    .execute(&state.pool)
    .await?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use salvo::test::TestClient;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use crate::{
        config::RegistrationDefaultRole,
        model::{AuthAudience, AuthCapability},
        observability::ensure_request_id,
        test_support,
    };

    use super::{
        AuthorizedBackendActor, BackendAuthKind, audience_allows_profile_only,
        audit_denied_backend_capability, capability_allowed_for_audience,
        ensure_fresh_ticket_for_capability, resolve_ticket_capabilities_from_grants,
    };

    fn actor_for_step_up(
        auth_kind: BackendAuthKind,
        capabilities: Vec<AuthCapability>,
        issued_at: Option<OffsetDateTime>,
    ) -> AuthorizedBackendActor {
        AuthorizedBackendActor {
            account_id: Uuid::new_v4(),
            subject_id: Uuid::new_v4(),
            display_name: "Step Up".to_owned(),
            handle: "step_up".to_owned(),
            capabilities,
            auth_kind,
            ticket_id: Some(Uuid::new_v4()),
            ticket_issued_at: issued_at,
            token_binding_digest: [8; 32],
            token_generation_epoch: 1,
        }
    }

    #[test]
    fn audience_policy_is_explicit() {
        assert!(capability_allowed_for_audience(
            AuthAudience::FunEditor,
            AuthCapability::ReadEntities
        ));
        assert!(capability_allowed_for_audience(
            AuthAudience::FunBackend,
            AuthCapability::WardenRead
        ));
        assert!(capability_allowed_for_audience(
            AuthAudience::FunBackend,
            AuthCapability::ObserverArtifactsRead
        ));
        assert!(!capability_allowed_for_audience(
            AuthAudience::FunEditor,
            AuthCapability::ObserverArtifactsRead
        ));
        assert!(!capability_allowed_for_audience(
            AuthAudience::GameServer,
            AuthCapability::WardenBlock
        ));
        assert!(!capability_allowed_for_audience(
            AuthAudience::Cdn,
            AuthCapability::MutateEntities
        ));
        assert!(audience_allows_profile_only(AuthAudience::FunBackend));
    }

    #[test]
    fn default_operator_grants_do_not_authorize_elevated_editor_caps() {
        let error = resolve_ticket_capabilities_from_grants(
            AuthCapability::EDITOR_DEFAULT_CAPABILITIES.to_vec(),
            AuthAudience::FunEditor,
            &[
                AuthCapability::ExecuteServerCode,
                AuthCapability::ExecuteClientCode,
                AuthCapability::PersistIteration,
            ],
        )
        .expect_err("default local operator must not receive elevated editor tickets");

        assert_eq!(error.code(), "capability_denied");
    }

    #[test]
    fn ungranted_account_cannot_receive_default_editor_ticket() {
        let error =
            resolve_ticket_capabilities_from_grants(Vec::new(), AuthAudience::FunEditor, &[])
                .expect_err("accounts without a role must not receive default editor tickets");

        assert_eq!(error.code(), "capability_denied");
    }

    #[test]
    fn elevated_operator_role_can_authorize_explicit_elevated_caps() {
        let resolved = resolve_ticket_capabilities_from_grants(
            AuthCapability::EDITOR_ELEVATED_CAPABILITIES.to_vec(),
            AuthAudience::FunEditor,
            &[AuthCapability::ExecuteServerCode],
        )
        .expect("separate elevated role should authorize explicit elevated ticket");

        assert_eq!(resolved, vec![AuthCapability::ExecuteServerCode]);
    }

    #[test]
    fn developer_caps_authorize_top_level_backend_warden_caps() {
        let resolved = resolve_ticket_capabilities_from_grants(
            AuthCapability::DEVELOPER_CAPABILITIES.to_vec(),
            AuthAudience::FunBackend,
            &[
                AuthCapability::WardenRead,
                AuthCapability::WardenBlock,
                AuthCapability::WardenArtifactUpload,
                AuthCapability::AdminUsersWrite,
                AuthCapability::ObserverArtifactsRead,
                AuthCapability::ObserverReportsGenerate,
                AuthCapability::ObserverDx12Read,
            ],
        )
        .expect("developer capabilities should resolve");

        assert_eq!(
            resolved,
            vec![
                AuthCapability::AdminUsersWrite,
                AuthCapability::ObserverArtifactsRead,
                AuthCapability::ObserverDx12Read,
                AuthCapability::ObserverReportsGenerate,
                AuthCapability::WardenArtifactUpload,
                AuthCapability::WardenBlock,
                AuthCapability::WardenRead
            ]
        );
    }

    #[test]
    fn moderator_caps_authorize_investigation_but_not_admin_tickets() {
        let resolved = resolve_ticket_capabilities_from_grants(
            AuthCapability::MODERATOR_CAPABILITIES.to_vec(),
            AuthAudience::FunBackend,
            &[
                AuthCapability::WardenRead,
                AuthCapability::WardenInvestigate,
            ],
        )
        .expect("moderator should receive read/investigate Warden caps");

        assert_eq!(
            resolved,
            vec![
                AuthCapability::WardenInvestigate,
                AuthCapability::WardenRead
            ]
        );

        let error = resolve_ticket_capabilities_from_grants(
            AuthCapability::MODERATOR_CAPABILITIES.to_vec(),
            AuthAudience::FunBackend,
            &[AuthCapability::WardenBlock],
        )
        .expect_err("moderator must not receive Warden block caps");

        assert_eq!(error.code(), "capability_denied");
    }

    #[test]
    fn dangerous_warden_action_requires_fresh_narrow_ticket() {
        let now = OffsetDateTime::now_utc();
        let fresh = actor_for_step_up(
            BackendAuthKind::FunBackendTicket,
            vec![AuthCapability::WardenBlock],
            Some(now),
        );
        let session = actor_for_step_up(
            BackendAuthKind::Session,
            vec![AuthCapability::WardenBlock],
            None,
        );
        let stale = actor_for_step_up(
            BackendAuthKind::FunBackendTicket,
            vec![AuthCapability::WardenBlock],
            Some(now - Duration::minutes(6)),
        );
        let broad = actor_for_step_up(
            BackendAuthKind::FunBackendTicket,
            vec![AuthCapability::AdminUsersWrite, AuthCapability::WardenBlock],
            Some(now),
        );
        let admin_only = actor_for_step_up(
            BackendAuthKind::FunBackendTicket,
            vec![AuthCapability::AdminUsersWrite],
            Some(now),
        );

        assert!(
            ensure_fresh_ticket_for_capability(&fresh, AuthCapability::WardenBlock, now).is_ok()
        );
        assert_eq!(
            ensure_fresh_ticket_for_capability(&session, AuthCapability::WardenBlock, now)
                .unwrap_err()
                .code(),
            "fresh_ticket_required"
        );
        assert_eq!(
            ensure_fresh_ticket_for_capability(&stale, AuthCapability::WardenBlock, now)
                .unwrap_err()
                .code(),
            "fresh_ticket_required"
        );
        assert_eq!(
            ensure_fresh_ticket_for_capability(&broad, AuthCapability::WardenBlock, now)
                .unwrap_err()
                .code(),
            "narrow_ticket_required"
        );
        assert_eq!(
            ensure_fresh_ticket_for_capability(&admin_only, AuthCapability::WardenBlock, now)
                .unwrap_err()
                .code(),
            "narrow_ticket_required"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn denied_capability_audit_includes_request_context(pool: sqlx::PgPool) {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false)
            .await
            .unwrap();
        let account_id = Uuid::new_v4();
        let subject_id = Uuid::new_v4();
        sqlx::query(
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
            VALUES ($1, $2, 'active', $3, $4, $5, 'v1', now())
            "#,
        )
        .bind(account_id)
        .bind(subject_id)
        .bind([7_u8; 32].as_slice())
        .bind([8_u8; 16].as_slice())
        .bind([9_u8; 12].as_slice())
        .execute(&state.pool)
        .await
        .unwrap();
        let actor = AuthorizedBackendActor {
            account_id,
            subject_id,
            display_name: "Denied Capability".to_owned(),
            handle: "denied_capability".to_owned(),
            auth_kind: BackendAuthKind::FunBackendTicket,
            capabilities: vec![AuthCapability::WardenRead],
            ticket_id: Some(Uuid::new_v4()),
            ticket_issued_at: Some(OffsetDateTime::now_utc()),
            token_binding_digest: [8; 32],
            token_generation_epoch: 1,
        };
        let expected_request_id = Uuid::new_v4();
        let mut req =
            TestClient::post("http://127.0.0.1/q5/a1/d6/aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa/x7")
                .add_header("x-request-id", expected_request_id.to_string(), true)
                .add_header("x-fun-request-origin", "frontend_probe", true)
                .build();
        let _ = ensure_request_id(&mut req);

        audit_denied_backend_capability(&state, &req, &actor, AuthCapability::WardenBlock)
            .await
            .unwrap();

        let row = sqlx::query!(
            r#"
            SELECT request_id, metadata
            FROM warden_admin_audit_events
            WHERE actor_account_id = $1
              AND action = 'denied_backend_capability'
            ORDER BY created_at DESC
            LIMIT 1
            "#,
            account_id
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();

        assert_eq!(row.request_id, Some(expected_request_id));
        assert_eq!(row.metadata["reason_code"], "capability_missing");
        assert_eq!(row.metadata["origin"], "frontend_probe");
        assert_eq!(row.metadata["request_id"], expected_request_id.to_string());
        assert_eq!(row.metadata["requested_audience"], "fun_backend");
        assert_eq!(row.metadata["requested_capability"], "warden_block");
        assert_eq!(
            row.metadata["route"],
            "/q5/a1/d6/aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa/x7"
        );
    }
}
