//! Auth domain module.
//!
//! Layout follows the project quality plan's Phase 3.2 split:
//!
//! - [`types`] — request/response and internal session/ticket structs.
//!   All types are `pub(super)` so both `handlers` and `service` can use
//!   them without leaking the wire shapes outside the auth module.
//! - [`handlers`] — Salvo `#[handler]` entry points for the auth/profile
//!   routes. Each handler parses the request body, looks up client
//!   identity, calls into [`service`], and renders the result. Handlers
//!   are re-exported at the auth-module root so `crate::auth::*` keeps
//!   working for `crate::routes::auth` and other call sites.
//! - [`service`] — orchestration + DB access (sessions, tickets,
//!   capability discovery, idempotent revoke/logout, observability).
//!   Inner `*_inner` functions are `pub(super)` so handlers can call
//!   them and the test module can exercise them; `create_session_and_ticket`
//!   is `pub` because `crate::accounts` uses it during registration.
//! - The DB-backed integration tests live below; they keep using
//!   `super::service::*` to reach the inner orchestration helpers.

mod handlers;
pub(crate) mod service;
pub(crate) mod types;

pub use handlers::{
    logout, profile_capabilities, profile_me, request_ticket, revoke_ticket, verify_ticket,
};
pub use service::create_session_and_ticket;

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

    use super::service::{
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
    async fn verify_ticket_with_unknown_token_reports_inactive_without_error(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        // Lock in: an unknown ticket token must surface as
        // `active=false` rather than as an error variant. That keeps the
        // verify endpoint a pure existence probe and prevents callers
        // from learning whether a token *was ever issued* vs revoked.
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let unknown_ticket = SecretString::from("fun_tkt_never_existed_token_value");
        let response = verify_ticket_inner(
            &state,
            &ClientIdentity::loopback(),
            &unknown_ticket,
            AuthAudience::FunBackend,
        )
        .await?;
        assert!(!response.active);
        assert!(response.subject.is_none());
        assert!(response.capabilities.is_empty());
        assert!(response.expires_unix_ms.is_none());
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn revoke_ticket_with_unknown_token_returns_generic_unauthorized(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        // Lock in: revoking a non-existent ticket must not distinguish
        // "never existed" from "already revoked" in the public error.
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let unknown_ticket = SecretString::from("fun_tkt_never_existed_revoke_target");
        let error = super::service::revoke_ticket_inner(
            &state,
            &ClientIdentity::loopback(),
            unknown_ticket,
            None,
        )
        .await
        .expect_err("unknown ticket should not be revocable");
        // Generic ticket_expired code, generic message — no internal
        // distinction leaked.
        assert_eq!(error.code(), "ticket_expired");
        assert_eq!(error.safe_message(), "Ticket is not active.");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn logout_with_unknown_session_token_returns_generic_unauthorized(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        // Lock in: logging out with a session token that never existed
        // must surface the same generic `session_required` rejection as
        // a missing/expired session, so callers cannot probe for valid
        // session-token shapes.
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let unknown_session = SecretString::from("fun_ses_never_existed_logout_target");
        let error = logout_inner(&state, &unknown_session, None)
            .await
            .expect_err("unknown session must reject logout");
        assert_eq!(error.code(), "session_required");
        assert_eq!(error.safe_message(), "A valid account session is required.");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn revoking_an_already_revoked_ticket_returns_generic_unauthorized(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        // Lock in: the second revoke against a previously-revoked
        // ticket emits the same generic ticket_expired error as the
        // unknown-token path. A divergence here would let callers
        // determine whether a ticket was *ever* issued.
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let (_session_token, ticket, _profile) =
            issue_test_ticket(&state, "ticket_double_revoke", AuthAudience::FunBackend).await?;

        // First revoke succeeds.
        super::service::revoke_ticket_inner(
            &state,
            &ClientIdentity::loopback(),
            SecretString::from(ticket.ticket_token.clone()),
            None,
        )
        .await?;

        // Second revoke must look identical to the unknown-token path.
        let error = super::service::revoke_ticket_inner(
            &state,
            &ClientIdentity::loopback(),
            SecretString::from(ticket.ticket_token.clone()),
            None,
        )
        .await
        .expect_err("already-revoked ticket must not double-revoke");
        assert_eq!(error.code(), "ticket_expired");
        assert_eq!(error.safe_message(), "Ticket is not active.");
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
