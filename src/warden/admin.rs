use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    model::AuthCapability,
    warden::{
        audit::{AdminAuditEventInput, insert_admin_audit_event},
        clamp_limit, parse_uuid, path_uuid,
        policy::require_backend_capability,
        repository::{
            WardenBlockReasonClass, block_warden_device_subject, unblock_warden_device_subject,
        },
    },
};

#[derive(Debug, Deserialize)]
struct WardenUsersQuery {
    q: Option<String>,
    status: Option<String>,
    flag: Option<String>,
    device_status: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct WardenUserListItem {
    subject_id: Uuid,
    display_name: String,
    handle: String,
    status: String,
    email_redacted: Option<String>,
    open_flag_count: i64,
    linked_device_count: i64,
    last_warden_decision: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize)]
struct WardenUsersResponse {
    users: Vec<WardenUserListItem>,
    next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct WardenUserFlag {
    id: Uuid,
    severity: String,
    status: String,
    reason_class: String,
    summary: String,
    created_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct WardenUserDevice {
    id: Uuid,
    digest_prefix: String,
    status: String,
    confidence_score: i32,
    last_seen_at: OffsetDateTime,
    last_decision: Option<String>,
}

#[derive(Debug, Serialize)]
struct WardenUserAttestation {
    id: Uuid,
    device_subject_id: Option<Uuid>,
    decision: String,
    reason_class: String,
    device_confidence_score: i32,
    created_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct WardenAuditItem {
    id: Uuid,
    action: String,
    request_id: Option<Uuid>,
    created_at: OffsetDateTime,
    metadata: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct WardenUserDetail {
    subject_id: Uuid,
    display_name: String,
    handle: String,
    status: String,
    email_redacted: Option<String>,
    flags: Vec<WardenUserFlag>,
    linked_devices: Vec<WardenUserDevice>,
    recent_attestations: Vec<WardenUserAttestation>,
    audit_trail: Vec<WardenAuditItem>,
}

#[derive(Debug, Deserialize)]
struct BlockAccountBody {
    reason_class: String,
    confirmation: String,
}

#[derive(Debug, Deserialize)]
struct ResolveFlagBody {
    status: String,
    summary: Option<String>,
}

#[derive(Debug, Serialize)]
struct AccountBlockResponse {
    block_id: Uuid,
    sessions_revoked: u64,
    tickets_revoked: u64,
}

#[handler]
pub async fn list_users(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let query = req.parse_queries::<WardenUsersQuery>().unwrap_or(WardenUsersQuery {
            q: None,
            status: None,
            flag: None,
            device_status: None,
            limit: None,
            cursor: None,
        });
        let limit = clamp_limit(query.limit);
        let q_like = query
            .q
            .as_ref()
            .filter(|q| !q.trim().is_empty())
            .map(|q| format!("%{}%", q.trim()));
        let cursor = query
            .cursor
            .as_deref()
            .map(|cursor| parse_uuid(cursor, "invalid_cursor"))
            .transpose()?;
        let rows = sqlx::query!(
            r#"
            SELECT
              a.subject_id AS "subject_id!",
              a.status::text AS "status!",
              p.display_name AS "display_name!",
              p.handle AS "handle!",
              (
                SELECT count(*)::bigint
                FROM warden_flags wf
                WHERE wf.account_id = a.id
                  AND wf.status = 'open'::warden_flag_status
              ) AS "open_flag_count!",
              (
                SELECT count(*)::bigint
                FROM warden_account_device_links wadl
                WHERE wadl.account_id = a.id
                  AND wadl.unlinked_at IS NULL
              ) AS "linked_device_count!",
              (
                SELECT wadl.last_decision
                FROM warden_account_device_links wadl
                WHERE wadl.account_id = a.id
                  AND wadl.unlinked_at IS NULL
                ORDER BY wadl.last_seen_at DESC
                LIMIT 1
              ) AS last_warden_decision,
              (
                SELECT max(wadl.last_seen_at)
                FROM warden_account_device_links wadl
                WHERE wadl.account_id = a.id
                  AND wadl.unlinked_at IS NULL
              ) AS last_seen_at
            FROM accounts a
            JOIN account_profiles p ON p.account_id = a.id
            WHERE a.deleted_at IS NULL
              AND ($1::text IS NULL OR p.display_name ILIKE $1 OR p.handle ILIKE $1 OR a.subject_id::text = $2)
              AND ($3::text IS NULL OR a.status::text = $3)
              AND ($4::text IS NULL OR EXISTS (
                SELECT 1 FROM warden_flags wf
                WHERE wf.account_id = a.id
                  AND wf.status = 'open'::warden_flag_status
                  AND wf.reason_class = $4
              ))
              AND ($5::text IS NULL OR EXISTS (
                SELECT 1
                FROM warden_account_device_links wadl
                JOIN warden_device_subjects wds ON wds.id = wadl.device_subject_id
                WHERE wadl.account_id = a.id
                  AND wadl.unlinked_at IS NULL
                  AND wds.status::text = $5
              ))
              AND ($6::uuid IS NULL OR a.subject_id > $6)
            ORDER BY a.subject_id
            LIMIT $7
            "#,
            q_like.as_deref(),
            query.q.as_deref().unwrap_or_default(),
            query.status.as_deref(),
            query.flag.as_deref(),
            query.device_status.as_deref(),
            cursor,
            limit
        )
        .fetch_all(&state.pool)
        .await?;
        let users: Vec<WardenUserListItem> = rows
            .into_iter()
            .map(|row| WardenUserListItem {
                subject_id: row.subject_id,
                display_name: row.display_name,
                handle: row.handle,
                status: row.status,
                email_redacted: None,
                open_flag_count: row.open_flag_count,
                linked_device_count: row.linked_device_count,
                last_warden_decision: row.last_warden_decision,
                last_seen_at: row.last_seen_at,
            })
            .collect();
        let next_cursor = users.last().map(|user| user.subject_id.to_string());
        Ok(WardenUsersResponse { users, next_cursor })
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_user(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let subject_id = path_uuid(req, "subject_id", "invalid_subject_id")?;
        let profile = sqlx::query!(
            r#"
            SELECT
              a.id AS "account_id!",
              a.subject_id AS "subject_id!",
              a.status::text AS "status!",
              p.display_name AS "display_name!",
              p.handle AS "handle!"
            FROM accounts a
            JOIN account_profiles p ON p.account_id = a.id
            WHERE a.subject_id = $1
              AND a.deleted_at IS NULL
            "#,
            subject_id
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| BackendError::bad_request("unknown_account", "Account was not found."))?;

        let flags = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              severity::text AS "severity!",
              status::text AS "status!",
              reason_class AS "reason_class!",
              summary AS "summary!",
              created_at AS "created_at!"
            FROM warden_flags
            WHERE account_id = $1
            ORDER BY created_at DESC
            LIMIT 25
            "#,
            profile.account_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| WardenUserFlag {
            id: row.id,
            severity: row.severity,
            status: row.status,
            reason_class: row.reason_class,
            summary: row.summary,
            created_at: row.created_at,
        })
        .collect();

        let linked_devices = sqlx::query!(
            r#"
            SELECT
              wds.id AS "id!",
              left(encode(wds.subject_digest, 'hex'), 12) AS "digest_prefix!",
              wds.status::text AS "status!",
              wds.confidence_score AS "confidence_score!",
              wadl.last_seen_at AS "last_seen_at!",
              wadl.last_decision
            FROM warden_account_device_links wadl
            JOIN warden_device_subjects wds ON wds.id = wadl.device_subject_id
            WHERE wadl.account_id = $1
              AND wadl.unlinked_at IS NULL
            ORDER BY wadl.last_seen_at DESC
            LIMIT 25
            "#,
            profile.account_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| WardenUserDevice {
            id: row.id,
            digest_prefix: row.digest_prefix,
            status: row.status,
            confidence_score: row.confidence_score,
            last_seen_at: row.last_seen_at,
            last_decision: row.last_decision,
        })
        .collect();

        let recent_attestations = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              device_subject_id,
              decision AS "decision!",
              reason_class AS "reason_class!",
              device_confidence_score AS "device_confidence_score!",
              created_at AS "created_at!"
            FROM warden_attestations
            WHERE account_id = $1
            ORDER BY created_at DESC
            LIMIT 25
            "#,
            profile.account_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| WardenUserAttestation {
            id: row.id,
            device_subject_id: row.device_subject_id,
            decision: row.decision,
            reason_class: row.reason_class,
            device_confidence_score: row.device_confidence_score,
            created_at: row.created_at,
        })
        .collect();

        let audit_trail = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              action AS "action!",
              request_id,
              metadata AS "metadata!",
              created_at AS "created_at!"
            FROM warden_admin_audit_events
            WHERE target_account_id = $1
            ORDER BY created_at DESC
            LIMIT 25
            "#,
            profile.account_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| WardenAuditItem {
            id: row.id,
            action: row.action,
            request_id: row.request_id,
            created_at: row.created_at,
            metadata: row.metadata,
        })
        .collect();

        Ok(WardenUserDetail {
            subject_id: profile.subject_id,
            display_name: profile.display_name,
            handle: profile.handle,
            status: profile.status,
            email_redacted: None,
            flags,
            linked_devices,
            recent_attestations,
            audit_trail,
        })
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn block_account(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_capability(state, req, AuthCapability::AdminUsersWrite).await?;
        let subject_id = path_uuid(req, "subject_id", "invalid_subject_id")?;
        let body = req.parse_json::<BlockAccountBody>().await.map_err(|_| {
            BackendError::bad_request("invalid_block_request", "Could not parse block request.")
        })?;
        if body.confirmation != "block_account" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Account block requires confirmation.",
            ));
        }
        let reason_class = WardenBlockReasonClass::parse_wire(&body.reason_class)?;
        let account = sqlx::query!(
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
        .ok_or_else(|| BackendError::bad_request("unknown_account", "Account was not found."))?;

        let mut tx = state.pool.begin().await?;
        sqlx::query!(
            r#"
            UPDATE accounts
            SET status = 'warden_blocked'::account_status,
                updated_at = now()
            WHERE id = $1
              AND deleted_at IS NULL
            "#,
            account.id
        )
        .execute(&mut *tx)
        .await?;
        let block_id = sqlx::query_scalar!(
            r#"
            INSERT INTO warden_blocks (
              scope,
              account_id,
              reason_class,
              created_by_account_id
            )
            VALUES ('account'::warden_block_scope, $1, $2, $3)
            RETURNING id
            "#,
            account.id,
            reason_class.as_str(),
            actor.account_id
        )
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query!(
            r#"
            INSERT INTO warden_flags (
              account_id,
              severity,
              reason_class,
              source,
              summary,
              created_by_account_id
            )
            VALUES (
              $1,
              'policy_blocking'::warden_flag_severity,
              $2,
              'admin_account_block',
              'Account block applied by backend administrator.',
              $3
            )
            "#,
            account.id,
            reason_class.as_str(),
            actor.account_id
        )
        .execute(&mut *tx)
        .await?;
        let sessions_revoked = sqlx::query!(
            r#"
            UPDATE sessions
            SET revoked_at = now()
            WHERE account_id = $1
              AND revoked_at IS NULL
            "#,
            account.id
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
            account.id
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query!(
            r#"
            INSERT INTO warden_admin_audit_events (
              actor_account_id,
              action,
              target_account_id,
              request_id,
              metadata
            )
            VALUES ($1, 'block_account', $2, $3, $4)
            "#,
            actor.account_id,
            account.id,
            block_id,
            json!({
                "schema_version": 1,
                "reason_class": reason_class.as_str(),
                "sessions_revoked": sessions_revoked,
                "tickets_revoked": tickets_revoked,
            })
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(AccountBlockResponse {
            block_id,
            sessions_revoked,
            tickets_revoked,
        })
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn resolve_flag(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor =
            require_backend_capability(state, req, AuthCapability::WardenInvestigate).await?;
        let flag_id = path_uuid(req, "flag_id", "invalid_flag_id")?;
        let body = req.parse_json::<ResolveFlagBody>().await.map_err(|_| {
            BackendError::bad_request(
                "invalid_flag_resolution",
                "Could not parse flag resolution.",
            )
        })?;
        let status = match body.status.as_str() {
            "confirmed" | "cleared" | "expired" => body.status.as_str(),
            _ => {
                return Err(BackendError::bad_request(
                    "invalid_flag_status",
                    "Flag status must be confirmed, cleared, or expired.",
                ));
            }
        };
        let flag = sqlx::query!(
            r#"
            UPDATE warden_flags
            SET status = ($2::text)::warden_flag_status,
                cleared_by_account_id = CASE
                  WHEN $2 = 'cleared' THEN $3
                  ELSE cleared_by_account_id
                END,
                cleared_at = CASE
                  WHEN $2 = 'cleared' THEN now()
                  ELSE cleared_at
                END,
                summary = COALESCE($4, summary)
            WHERE id = $1
            RETURNING account_id, device_subject_id
            "#,
            flag_id,
            status,
            actor.account_id,
            body.summary
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| BackendError::bad_request("unknown_warden_flag", "Flag was not found."))?;
        insert_admin_audit_event(
            state,
            AdminAuditEventInput {
                actor_account_id: actor.account_id,
                action: "resolve_warden_flag",
                target_account_id: flag.account_id,
                target_device_subject_id: flag.device_subject_id,
                target_artifact_id: None,
                request_id: Some(flag_id),
                metadata: json!({ "schema_version": 1, "status": status }),
            },
        )
        .await?;
        Ok(json!({ "resolved": true, "flag_id": flag_id, "status": status }))
    }
    .await;
    render_result(res, result);
}

#[derive(Debug, Deserialize)]
pub struct BlockDeviceBody {
    pub reason_class: String,
    pub confirmation: String,
}

#[derive(Debug, Deserialize)]
pub struct UnblockDeviceBody {
    pub reason_class: String,
    pub confirmation: String,
    pub clear_account_flags: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UnblockRequestBody {
    pub reason_class: String,
    pub notes: Option<String>,
}

#[handler]
pub async fn block_device(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_capability(state, req, AuthCapability::WardenBlock).await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let body = req.parse_json::<BlockDeviceBody>().await.map_err(|_| {
            BackendError::bad_request("invalid_block_request", "Could not parse block request.")
        })?;
        if body.confirmation != "block_device_subject" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Device-subject block requires confirmation.",
            ));
        }
        let reason_class = WardenBlockReasonClass::parse_wire(&body.reason_class)?;
        let result = block_warden_device_subject(
            state,
            device_subject_id,
            reason_class,
            Some(actor.account_id),
            &crate::warden::repository::WardenDeviceBlockEvidenceSummary {
                schema_version: 1,
                reason_class,
                confidence_score: 1000,
                high_confidence_tamper_sessions: 0,
                signal_count: 0,
            },
        )
        .await?;
        Ok(result)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn unblock_device(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_capability(state, req, AuthCapability::AdminUsersWrite).await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let body = req.parse_json::<UnblockDeviceBody>().await.map_err(|_| {
            BackendError::bad_request(
                "invalid_unblock_request",
                "Could not parse unblock request.",
            )
        })?;
        if body.confirmation != "unblock_device_subject" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Device-subject unblock requires confirmation.",
            ));
        }
        validate_admin_reason(&body.reason_class)?;
        let result = unblock_warden_device_subject(
            state,
            actor.account_id,
            device_subject_id,
            &body.reason_class,
            body.clear_account_flags.unwrap_or(false),
        )
        .await?;
        Ok(result)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn request_device_unblock(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor =
            require_backend_capability(state, req, AuthCapability::WardenInvestigate).await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let body = req.parse_json::<UnblockRequestBody>().await.map_err(|_| {
            BackendError::bad_request(
                "invalid_unblock_request",
                "Could not parse unblock request.",
            )
        })?;
        validate_admin_reason(&body.reason_class)?;
        if let Some(notes) = body.notes.as_deref() {
            validate_optional_notes(notes)?;
        }
        insert_admin_audit_event(
            state,
            AdminAuditEventInput {
                actor_account_id: actor.account_id,
                action: "request_device_subject_unblock",
                target_account_id: None,
                target_device_subject_id: Some(device_subject_id),
                target_artifact_id: None,
                request_id: None,
                metadata: json!({
                    "schema_version": 1,
                    "reason_class": body.reason_class,
                    "notes_present": body.notes.as_ref().is_some_and(|notes| !notes.trim().is_empty()),
                    "executed": false,
                }),
            },
        )
        .await?;
        Ok(json!({
            "requested": true,
            "device_subject_id": device_subject_id,
        }))
    }
    .await;
    render_result(res, result);
}

fn validate_admin_reason(value: &str) -> Result<(), BackendError> {
    if !value.trim().is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_reason_class",
        "Reason class must be bounded ASCII.",
    ))
}

fn validate_optional_notes(value: &str) -> Result<(), BackendError> {
    if value.len() <= 512 && !value.chars().any(char::is_control) {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_unblock_request",
        "Notes must be bounded display text.",
    ))
}
