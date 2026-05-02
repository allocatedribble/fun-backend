use std::collections::HashSet;

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    error::BackendError,
    model::{AuthAudience, AuthCapability},
};

const LOCAL_OPERATOR_ROLE: &str = "local_operator";

pub async fn seed_default_roles(pool: &PgPool) -> Result<(), BackendError> {
    sqlx::query!(
        r#"
        INSERT INTO roles (name)
        VALUES ($1)
        ON CONFLICT (name) DO NOTHING
        "#,
        LOCAL_OPERATOR_ROLE
    )
    .execute(pool)
    .await?;

    for capability in AuthCapability::EDITOR_CAPABILITIES {
        sqlx::query!(
            r#"
            INSERT INTO role_capabilities (role_id, capability)
            SELECT id, $2
            FROM roles
            WHERE name = $1
            ON CONFLICT DO NOTHING
            "#,
            LOCAL_OPERATOR_ROLE,
            capability as AuthCapability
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

pub async fn resolve_ticket_capabilities(
    pool: &PgPool,
    account_id: Uuid,
    audience: AuthAudience,
    requested: &[AuthCapability],
) -> Result<Vec<AuthCapability>, BackendError> {
    let grants = load_account_capabilities(pool, account_id).await?;
    let granted: HashSet<AuthCapability> = grants.into_iter().collect();
    let policy_defaults = default_capabilities_for_audience(audience);
    let candidates: Vec<AuthCapability> = if requested.is_empty() {
        policy_defaults.to_vec()
    } else {
        requested.to_vec()
    };
    let mut denied_elevated = false;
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
        }
    }
    resolved.sort_by_key(|capability| capability.as_str());
    resolved.dedup();

    if denied_elevated {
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
        AuthAudience::FunBackend => false,
        AuthAudience::GameLauncher | AuthAudience::GameServer | AuthAudience::Cdn => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{AuthAudience, AuthCapability};

    use super::{audience_allows_profile_only, capability_allowed_for_audience};

    #[test]
    fn audience_policy_is_explicit() {
        assert!(capability_allowed_for_audience(
            AuthAudience::FunEditor,
            AuthCapability::ReadEntities
        ));
        assert!(!capability_allowed_for_audience(
            AuthAudience::Cdn,
            AuthCapability::MutateEntities
        ));
        assert!(audience_allows_profile_only(AuthAudience::FunBackend));
    }
}
