use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    authorization::{
        AssignableRole, AuthorizedBackendActor, grant_assignable_role, max_role_rank,
        require_backend_capability, revoke_assignable_role,
    },
    error::{BackendError, render_result},
    http::state_from_depot,
    idempotency::{self, IdempotencyDecision},
    model::AuthCapability,
    observability::request_id,
    request_body::parse_json_limited,
    state::AppState,
    warden::{
        audit::{AdminAuditEventInput, insert_admin_audit_event},
        path_uuid,
    },
};

#[derive(Debug, Deserialize)]
pub(crate) struct RoleGrantRequest {
    pub(crate) role: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct RoleMutationResponse {
    pub(crate) subject_id: Uuid,
    pub(crate) role: &'static str,
    pub(crate) changed: bool,
    pub(crate) tickets_revoked: u64,
}

struct RoleAuditInput {
    target_account_id: Uuid,
    role: AssignableRole,
    action: &'static str,
    changed: bool,
    tickets_revoked: u64,
    request_id: Option<Uuid>,
}

#[handler]
pub async fn grant_user_role(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_capability(state, req, AuthCapability::AdminUsersWrite).await?;
        let subject_id = path_uuid(req, "subject_id", "invalid_subject_id")?;
        let payload = parse_json_limited::<RoleGrantRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_role_request",
            "Could not parse role request.",
        )
        .await?;
        let role = AssignableRole::parse_wire(payload.role.as_str())?;
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            format!("admin.role_grant:{subject_id}:{}", role.as_str()),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let result = grant_user_role_inner(
            state,
            &actor,
            subject_id,
            role,
            request_id(req).map(|id| id.as_uuid()),
        )
        .await;
        idempotency::complete_or_abandon(state, reservation.as_ref(), result).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn revoke_user_role(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_capability(state, req, AuthCapability::AdminUsersWrite).await?;
        let subject_id = path_uuid(req, "subject_id", "invalid_subject_id")?;
        let role_name = req
            .param::<String>("role_name")
            .ok_or_else(|| BackendError::bad_request("invalid_role", "Missing role identifier."))?;
        let role = AssignableRole::parse_wire(role_name.as_str())?;
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            format!("admin.role_revoke:{subject_id}:{}", role.as_str()),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let result = revoke_user_role_inner(
            state,
            &actor,
            subject_id,
            role,
            request_id(req).map(|id| id.as_uuid()),
        )
        .await;
        idempotency::complete_or_abandon(state, reservation.as_ref(), result).await
    }
    .await;
    render_result(res, result);
}

pub(crate) async fn grant_user_role_inner(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    subject_id: Uuid,
    role: AssignableRole,
    request_id: Option<Uuid>,
) -> Result<RoleMutationResponse, BackendError> {
    ensure_role_admin(actor)?;
    ensure_actor_can_mutate_role(state, actor, role).await?;
    let account_id = load_account_id_by_subject(state, subject_id).await?;
    let mut tx = state.pool.begin().await?;
    let changed = grant_assignable_role(&mut tx, account_id, role).await?;
    let tickets_revoked =
        revoke_active_tickets_if_role_changed(&mut tx, account_id, changed).await?;
    tx.commit().await?;
    audit_role_mutation(
        state,
        actor,
        RoleAuditInput {
            target_account_id: account_id,
            role,
            action: "grant_account_role",
            changed,
            tickets_revoked,
            request_id,
        },
    )
    .await?;
    Ok(RoleMutationResponse {
        subject_id,
        role: role.as_str(),
        changed,
        tickets_revoked,
    })
}

pub(crate) async fn revoke_user_role_inner(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    subject_id: Uuid,
    role: AssignableRole,
    request_id: Option<Uuid>,
) -> Result<RoleMutationResponse, BackendError> {
    ensure_role_admin(actor)?;
    ensure_actor_can_mutate_role(state, actor, role).await?;
    let account_id = load_account_id_by_subject(state, subject_id).await?;
    let mut tx = state.pool.begin().await?;
    let changed = revoke_assignable_role(&mut tx, account_id, role).await?;
    let tickets_revoked =
        revoke_active_tickets_if_role_changed(&mut tx, account_id, changed).await?;
    tx.commit().await?;
    audit_role_mutation(
        state,
        actor,
        RoleAuditInput {
            target_account_id: account_id,
            role,
            action: "revoke_account_role",
            changed,
            tickets_revoked,
            request_id,
        },
    )
    .await?;
    Ok(RoleMutationResponse {
        subject_id,
        role: role.as_str(),
        changed,
        tickets_revoked,
    })
}

fn ensure_role_admin(actor: &AuthorizedBackendActor) -> Result<(), BackendError> {
    if actor
        .capabilities
        .contains(&AuthCapability::AdminUsersWrite)
    {
        return Ok(());
    }
    Err(BackendError::forbidden(
        "capability_denied",
        "Requested capability is not authorized.",
    ))
}

async fn ensure_actor_can_mutate_role(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    role: AssignableRole,
) -> Result<(), BackendError> {
    let role_names =
        crate::authorization::load_account_role_names(&state.pool, actor.account_id).await?;
    let Some(actor_rank) = max_role_rank(&role_names) else {
        return Err(BackendError::forbidden(
            "role_required",
            "Role mutation requires an account admin role.",
        ));
    };
    let can_mutate = match role {
        AssignableRole::Developer => actor_rank >= AssignableRole::Developer.rank(),
        _ => actor_rank > role.rank(),
    };
    if can_mutate {
        return Ok(());
    }
    Err(BackendError::forbidden(
        "role_hierarchy_denied",
        "Role mutation exceeds the actor's account role.",
    ))
}

async fn load_account_id_by_subject(
    state: &AppState,
    subject_id: Uuid,
) -> Result<Uuid, BackendError> {
    sqlx::query_scalar!(
        r#"
        SELECT id AS "id!"
        FROM accounts
        WHERE subject_id = $1
          AND deleted_at IS NULL
        "#,
        subject_id
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| BackendError::bad_request("unknown_account", "Account was not found."))
}

async fn revoke_active_tickets_if_role_changed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account_id: Uuid,
    changed: bool,
) -> Result<u64, BackendError> {
    if !changed {
        return Ok(0);
    }
    Ok(sqlx::query!(
        r#"
        UPDATE auth_tickets
        SET revoked_at = now()
        WHERE account_id = $1
          AND revoked_at IS NULL
        "#,
        account_id
    )
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

async fn audit_role_mutation(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    input: RoleAuditInput,
) -> Result<(), BackendError> {
    insert_admin_audit_event(
        state,
        AdminAuditEventInput {
            actor_account_id: actor.account_id,
            action: input.action,
            target_account_id: Some(input.target_account_id),
            target_device_subject_id: None,
            target_artifact_id: None,
            request_id: input.request_id,
            metadata: json!({
                "schema_version": 1,
                "role": input.role.as_str(),
                "changed": input.changed,
                "tickets_revoked": input.tickets_revoked,
            }),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use salvo::test::TestClient;
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::{
        authorization::{self, AuthorizedBackendActor, BackendAuthKind},
        config::RegistrationDefaultRole,
        idempotency::{self, IdempotencyDecision},
        model::{AuthAudience, AuthCapability},
        test_support,
    };

    use super::{AssignableRole, ensure_role_admin, grant_user_role_inner, revoke_user_role_inner};

    fn actor_with_capabilities(capabilities: Vec<AuthCapability>) -> AuthorizedBackendActor {
        AuthorizedBackendActor {
            account_id: Uuid::new_v4(),
            subject_id: Uuid::new_v4(),
            display_name: "Test Operator".to_owned(),
            handle: "test_operator".to_owned(),
            capabilities,
            auth_kind: BackendAuthKind::Session,
            ticket_id: None,
            ticket_issued_at: None,
            token_binding_digest: [9; 32],
            token_generation_epoch: 1,
        }
    }

    #[test]
    fn admin_users_write_authorizes_role_mutation() {
        let actor = actor_with_capabilities(vec![AuthCapability::AdminUsersWrite]);

        assert!(ensure_role_admin(&actor).is_ok());
    }

    #[test]
    fn non_admin_cannot_mutate_roles() {
        let actor = actor_with_capabilities(vec![AuthCapability::WardenRead]);
        let error = ensure_role_admin(&actor).expect_err("warden read is not role authority");

        assert_eq!(error.code(), "capability_denied");
    }

    #[test]
    fn assignable_roles_are_allowlisted() {
        assert_eq!(
            AssignableRole::parse_wire("user").unwrap(),
            AssignableRole::User
        );
        assert_eq!(
            AssignableRole::parse_wire("moderator").unwrap(),
            AssignableRole::Moderator
        );
        assert_eq!(
            AssignableRole::parse_wire("admin").unwrap(),
            AssignableRole::Admin
        );
        assert_eq!(
            AssignableRole::parse_wire("developer").unwrap(),
            AssignableRole::Developer
        );
        assert!(AssignableRole::parse_wire("owner").is_err());
        assert!(AssignableRole::parse_wire("local_operator").is_err());
        assert!(AssignableRole::parse_wire("local_operator;drop").is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn admin_can_assign_and_revoke_moderator(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_subject_id = Uuid::new_v4();
        let actor_account_id = insert_active_account(&state.pool, actor_subject_id, 31).await?;
        grant_role_for_test(&state.pool, actor_account_id, authorization::ADMIN_ROLE).await?;
        let target_subject_id = Uuid::new_v4();
        let target_account_id = insert_active_account(&state.pool, target_subject_id, 47).await?;
        let actor = actor_with_account(
            actor_account_id,
            actor_subject_id,
            vec![AuthCapability::AdminUsersWrite],
        );

        let grant_response = grant_user_role_inner(
            &state,
            &actor,
            target_subject_id,
            AssignableRole::Moderator,
            None,
        )
        .await?;

        assert!(grant_response.changed);
        assert_eq!(grant_response.role, "moderator");
        assert_eq!(
            authorization::resolve_ticket_capabilities(
                &state.pool,
                target_account_id,
                AuthAudience::FunBackend,
                &[
                    AuthCapability::WardenRead,
                    AuthCapability::WardenInvestigate
                ],
            )
            .await?,
            vec![
                AuthCapability::WardenInvestigate,
                AuthCapability::WardenRead
            ]
        );

        let revoke_response = revoke_user_role_inner(
            &state,
            &actor,
            target_subject_id,
            AssignableRole::Moderator,
            None,
        )
        .await?;

        assert!(revoke_response.changed);
        let error = authorization::resolve_ticket_capabilities(
            &state.pool,
            target_account_id,
            AuthAudience::FunEditor,
            &AuthCapability::EDITOR_DEFAULT_CAPABILITIES,
        )
        .await
        .expect_err("revoked moderator must remove ticket authority");
        assert_eq!(error.code(), "capability_denied");

        let audit_count = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM warden_admin_audit_events
            WHERE actor_account_id = $1
              AND target_account_id = $2
              AND action IN ('grant_account_role', 'revoke_account_role')
              AND metadata->>'role' = 'moderator'
            "#,
            actor_account_id,
            target_account_id
        )
        .fetch_one(&state.pool)
        .await?;
        assert_eq!(audit_count, 2);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn non_admin_cannot_assign_role_to_account(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let target_subject_id = Uuid::new_v4();
        let target_account_id = insert_active_account(&state.pool, target_subject_id, 61).await?;
        let actor = actor_with_capabilities(vec![AuthCapability::WardenRead]);

        let error = grant_user_role_inner(
            &state,
            &actor,
            target_subject_id,
            AssignableRole::User,
            None,
        )
        .await
        .expect_err("non-admin role mutation must fail");

        assert_eq!(error.code(), "capability_denied");
        let role_count = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM account_roles
            WHERE account_id = $1
            "#,
            target_account_id
        )
        .fetch_one(&state.pool)
        .await?;
        assert_eq!(role_count, 0);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn admin_cannot_grant_peer_or_developer_roles(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_subject_id = Uuid::new_v4();
        let actor_account_id = insert_active_account(&state.pool, actor_subject_id, 65).await?;
        grant_role_for_test(&state.pool, actor_account_id, authorization::ADMIN_ROLE).await?;
        let target_subject_id = Uuid::new_v4();
        let target_account_id = insert_active_account(&state.pool, target_subject_id, 66).await?;
        let actor = actor_with_account(
            actor_account_id,
            actor_subject_id,
            vec![AuthCapability::AdminUsersWrite],
        );

        for role in [AssignableRole::Admin, AssignableRole::Developer] {
            let error = grant_user_role_inner(&state, &actor, target_subject_id, role, None)
                .await
                .expect_err("admin must not grant peer or developer roles");

            assert_eq!(error.code(), "role_hierarchy_denied");
        }

        let role_count = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM account_roles
            WHERE account_id = $1
            "#,
            target_account_id
        )
        .fetch_one(&state.pool)
        .await?;
        assert_eq!(role_count, 0);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn duplicate_role_mutation_idempotency_key_replays_without_new_audit(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let actor_subject_id = Uuid::new_v4();
        let actor_account_id = insert_active_account(&state.pool, actor_subject_id, 71).await?;
        grant_role_for_test(&state.pool, actor_account_id, authorization::ADMIN_ROLE).await?;
        let target_subject_id = Uuid::new_v4();
        let target_account_id = insert_active_account(&state.pool, target_subject_id, 81).await?;
        let actor = actor_with_account(
            actor_account_id,
            actor_subject_id,
            vec![AuthCapability::AdminUsersWrite],
        );
        let req = TestClient::post("http://127.0.0.1/u4/subject/r7")
            .add_header("idempotency-key", "role-grant-1", true)
            .build();
        let action = format!(
            "admin.role_grant:{target_subject_id}:{}",
            AssignableRole::User.as_str()
        );
        let first = idempotency::reserve(&state, &req, actor.account_id, action.clone()).await?;
        let reservation = match first {
            IdempotencyDecision::Reserved(Some(reservation)) => reservation,
            _ => panic!("first idempotency key use should reserve"),
        };
        let response = grant_user_role_inner(
            &state,
            &actor,
            target_subject_id,
            AssignableRole::User,
            None,
        )
        .await?;
        reservation.complete(&state, &response).await?;

        let replay = idempotency::reserve(&state, &req, actor.account_id, action).await?;

        assert!(matches!(replay, IdempotencyDecision::Replay(_)));
        let audit_count = sqlx::query_scalar!(
            r#"
            SELECT count(*)::bigint AS "count!"
            FROM warden_admin_audit_events
            WHERE actor_account_id = $1
              AND target_account_id = $2
              AND action = 'grant_account_role'
            "#,
            actor_account_id,
            target_account_id
        )
        .fetch_one(&state.pool)
        .await?;
        assert_eq!(audit_count, 1);
        Ok(())
    }

    fn actor_with_account(
        account_id: Uuid,
        subject_id: Uuid,
        capabilities: Vec<AuthCapability>,
    ) -> AuthorizedBackendActor {
        AuthorizedBackendActor {
            account_id,
            subject_id,
            display_name: "Test Operator".to_owned(),
            handle: "test_operator".to_owned(),
            capabilities,
            auth_kind: BackendAuthKind::Session,
            ticket_id: None,
            ticket_issued_at: None,
            token_binding_digest: [9; 32],
            token_generation_epoch: 1,
        }
    }

    async fn insert_active_account(
        pool: &PgPool,
        subject_id: Uuid,
        seed: u8,
    ) -> Result<Uuid, crate::error::BackendError> {
        let email_lookup_hash = [seed; 32];
        let email_ciphertext = [seed.wrapping_add(1); 32];
        let email_nonce = [seed.wrapping_add(2); 12];
        let account_id = sqlx::query_scalar!(
            r#"
            INSERT INTO accounts (
              subject_id,
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id,
              email_verified_at
            )
            VALUES ($1, 'active'::account_status, $2, $3, $4, 'v1', now())
            RETURNING id
            "#,
            subject_id,
            email_lookup_hash.as_slice(),
            email_ciphertext.as_slice(),
            email_nonce.as_slice()
        )
        .fetch_one(pool)
        .await?;
        Ok(account_id)
    }

    async fn grant_role_for_test(
        pool: &PgPool,
        account_id: Uuid,
        role_name: &str,
    ) -> Result<(), crate::error::BackendError> {
        let mut tx = pool.begin().await?;
        authorization::grant_role(&mut tx, account_id, role_name).await?;
        tx.commit().await?;
        Ok(())
    }
}
