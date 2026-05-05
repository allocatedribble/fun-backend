use std::time::Instant;

use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    idempotency::{self, IdempotencyDecision},
    model::AuthCapability,
    observability::request_id,
    request_body::parse_json_limited,
    state::AppState,
    validation::validate_email,
    warden::{
        audit::{AdminAuditEventInput, insert_admin_audit_event},
        clamp_limit, parse_uuid, path_uuid,
        policy::{require_backend_capability, require_fresh_backend_ticket_capability},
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

#[derive(Debug)]
struct WardenUsersListInput {
    q: Option<String>,
    status: Option<String>,
    flag: Option<String>,
    device_status: Option<String>,
    limit: i64,
    cursor: Option<String>,
}

impl WardenUsersListInput {
    fn from_query(query: WardenUsersQuery) -> Result<Self, BackendError> {
        if let Some(status) = query.status.as_deref() {
            validate_account_status_filter(status)?;
        }
        if let Some(device_status) = query.device_status.as_deref() {
            validate_device_status_filter(device_status)?;
        }
        Ok(Self {
            q: query.q,
            status: query.status,
            flag: query.flag,
            device_status: query.device_status,
            limit: clamp_limit(query.limit),
            cursor: query.cursor,
        })
    }
}

#[derive(Debug)]
struct AdminUserSearch {
    display_pattern: Option<String>,
    subject_id: Option<Uuid>,
    email_lookup_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy)]
struct AdminUsersCursor {
    last_seen_at: Option<OffsetDateTime>,
    subject_id: Uuid,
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
    reason_code: Option<String>,
    reason_class: Option<String>,
    note: Option<String>,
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
        let query = req
            .parse_queries::<WardenUsersQuery>()
            .unwrap_or(WardenUsersQuery {
                q: None,
                status: None,
                flag: None,
                device_status: None,
                limit: None,
                cursor: None,
            });
        list_users_inner(state, WardenUsersListInput::from_query(query)?).await
    }
    .await;
    render_result(res, result);
}

async fn list_users_inner(
    state: &AppState,
    input: WardenUsersListInput,
) -> Result<WardenUsersResponse, BackendError> {
    let started = Instant::now();
    let search = AdminUserSearch::from_raw(state, input.q.as_deref())?;
    let email_lookup_hash = search.email_lookup_hash;
    let cursor = input
        .cursor
        .as_deref()
        .map(AdminUsersCursor::parse)
        .transpose()?;
    let cursor_subject_id = cursor.map(|cursor| cursor.subject_id);
    let cursor_last_seen_at = cursor.and_then(|cursor| cursor.last_seen_at);

    let rows = sqlx::query!(
        r#"
        WITH flagged_filter_accounts AS MATERIALIZED (
          SELECT DISTINCT wf.account_id
          FROM warden_flags wf
          WHERE $5::text IS NOT NULL
            AND wf.status = 'open'::warden_flag_status
            AND wf.reason_class = $5
        ),
        device_status_filter_accounts AS MATERIALIZED (
          SELECT DISTINCT wadl.account_id
          FROM warden_account_device_links wadl
          JOIN warden_device_subjects wds ON wds.id = wadl.device_subject_id
          WHERE $6::text IS NOT NULL
            AND wadl.unlinked_at IS NULL
            AND wds.status = ($6::text)::warden_device_subject_status
        ),
        matching_accounts AS MATERIALIZED (
          SELECT
            a.id,
            a.subject_id,
            a.status::text AS status,
            p.display_name,
            p.handle
          FROM accounts a
          JOIN account_profiles p ON p.account_id = a.id
          LEFT JOIN flagged_filter_accounts ffa ON ffa.account_id = a.id
          LEFT JOIN device_status_filter_accounts dsfa ON dsfa.account_id = a.id
          WHERE a.deleted_at IS NULL
            AND (
              $1::text IS NULL
              OR p.display_name ILIKE $1 ESCAPE '\'
              OR p.handle ILIKE $1 ESCAPE '\'
              OR a.subject_id = $2
              OR ($3::bytea IS NOT NULL AND a.email_lookup_hash = $3)
            )
            AND ($4::text IS NULL OR a.status = ($4::text)::account_status)
            AND ($5::text IS NULL OR ffa.account_id IS NOT NULL)
            AND ($6::text IS NULL OR dsfa.account_id IS NOT NULL)
        ),
        open_flag_counts AS (
          SELECT wf.account_id, count(*)::bigint AS open_flag_count
          FROM warden_flags wf
          JOIN matching_accounts ma ON ma.id = wf.account_id
          WHERE wf.status = 'open'::warden_flag_status
          GROUP BY wf.account_id
        ),
        active_link_counts AS (
          SELECT
            wadl.account_id,
            count(*)::bigint AS linked_device_count,
            max(wadl.last_seen_at) AS last_seen_at
          FROM warden_account_device_links wadl
          JOIN matching_accounts ma ON ma.id = wadl.account_id
          WHERE wadl.unlinked_at IS NULL
          GROUP BY wadl.account_id
        ),
        latest_link_decisions AS (
          SELECT DISTINCT ON (wadl.account_id)
            wadl.account_id,
            wadl.last_decision
          FROM warden_account_device_links wadl
          JOIN matching_accounts ma ON ma.id = wadl.account_id
          WHERE wadl.unlinked_at IS NULL
          ORDER BY wadl.account_id, wadl.last_seen_at DESC, wadl.device_subject_id
        )
        SELECT
          ma.subject_id AS "subject_id!",
          ma.status AS "status!",
          ma.display_name AS "display_name!",
          ma.handle AS "handle!",
          COALESCE(ofc.open_flag_count, 0)::bigint AS "open_flag_count!",
          COALESCE(alc.linked_device_count, 0)::bigint AS "linked_device_count!",
          lld.last_decision AS last_warden_decision,
          alc.last_seen_at
        FROM matching_accounts ma
        LEFT JOIN open_flag_counts ofc ON ofc.account_id = ma.id
        LEFT JOIN active_link_counts alc ON alc.account_id = ma.id
        LEFT JOIN latest_link_decisions lld ON lld.account_id = ma.id
        WHERE (
          $7::uuid IS NULL
          OR (
            $8::timestamptz IS NOT NULL
            AND (
              alc.last_seen_at < $8
              OR (alc.last_seen_at = $8 AND ma.subject_id > $7)
              OR alc.last_seen_at IS NULL
            )
          )
          OR (
            $8::timestamptz IS NULL
            AND alc.last_seen_at IS NULL
            AND ma.subject_id > $7
          )
        )
        ORDER BY alc.last_seen_at DESC NULLS LAST, ma.subject_id
        LIMIT $9
        "#,
        search.display_pattern.as_deref(),
        search.subject_id,
        email_lookup_hash.as_ref().map(<[u8; 32]>::as_slice),
        input.status.as_deref(),
        input.flag.as_deref(),
        input.device_status.as_deref(),
        cursor_subject_id,
        cursor_last_seen_at,
        input.limit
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
    let next_cursor = users.last().map(|user| {
        AdminUsersCursor {
            last_seen_at: user.last_seen_at,
            subject_id: user.subject_id,
        }
        .encode()
    });
    let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    state
        .metrics
        .record_admin_user_search(latency_ms, users.len());
    Ok(WardenUsersResponse { users, next_cursor })
}

impl AdminUserSearch {
    fn from_raw(state: &AppState, q: Option<&str>) -> Result<Self, BackendError> {
        let Some(term) = q.map(str::trim).filter(|term| !term.is_empty()) else {
            return Ok(Self {
                display_pattern: None,
                subject_id: None,
                email_lookup_hash: None,
            });
        };
        let display_pattern = Some(display_search_pattern(term));
        let subject_id = term.parse::<Uuid>().ok();
        let email_lookup_hash = validate_email(term)
            .ok()
            .map(|email| {
                state
                    .email_lookup_hasher
                    .hash_bytes(email.canonical().as_bytes())
            })
            .transpose()?;
        Ok(Self {
            display_pattern,
            subject_id,
            email_lookup_hash,
        })
    }
}

impl AdminUsersCursor {
    fn parse(cursor: &str) -> Result<Self, BackendError> {
        let (last_seen_at, subject_id) = cursor
            .split_once(':')
            .ok_or_else(|| BackendError::bad_request("invalid_cursor", "Cursor is invalid."))?;
        let last_seen_at = if last_seen_at == "none" {
            None
        } else {
            let nanos = last_seen_at
                .parse::<i128>()
                .map_err(|_| BackendError::bad_request("invalid_cursor", "Cursor is invalid."))?;
            Some(
                OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| {
                    BackendError::bad_request("invalid_cursor", "Cursor is invalid.")
                })?,
            )
        };
        let subject_id = parse_uuid(subject_id, "invalid_cursor")?;
        Ok(Self {
            last_seen_at,
            subject_id,
        })
    }

    fn encode(self) -> String {
        let timestamp = self
            .last_seen_at
            .map(|value| value.unix_timestamp_nanos().to_string())
            .unwrap_or_else(|| "none".to_owned());
        format!("{timestamp}:{}", self.subject_id)
    }
}

fn display_search_pattern(term: &str) -> String {
    let escaped = escape_like(term);
    if term.chars().count() >= 3 {
        format!("%{escaped}%")
    } else {
        format!("{escaped}%")
    }
}

fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn validate_account_status_filter(value: &str) -> Result<(), BackendError> {
    match value {
        "pending_verification" | "active" | "disabled" | "deleted" | "warden_blocked" => Ok(()),
        _ => Err(BackendError::bad_request(
            "invalid_account_status",
            "Account status filter is invalid.",
        )),
    }
}

fn validate_device_status_filter(value: &str) -> Result<(), BackendError> {
    match value {
        "active" | "watch" | "quarantined" | "blocked" | "revoked" => Ok(()),
        _ => Err(BackendError::bad_request(
            "invalid_device_status",
            "Device status filter is invalid.",
        )),
    }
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
        let actor =
            require_fresh_backend_ticket_capability(state, req, AuthCapability::WardenBlock)
                .await?;
        let subject_id = path_uuid(req, "subject_id", "invalid_subject_id")?;
        let body = parse_json_limited::<BlockAccountBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_block_request",
            "Could not parse block request.",
        )
        .await?;
        if body.confirmation != "block_account" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Account block requires confirmation.",
            ));
        }
        let reason =
            parse_admin_block_reason(body.reason_code.as_deref(), body.reason_class.as_deref())?;
        if let Some(note) = body.note.as_deref() {
            validate_optional_notes(note)?;
        }
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            format!("warden.block_account:{subject_id}"),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let audit_request_id = request_id(req).map(|id| id.as_uuid());
        let mutation = async {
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
            .ok_or_else(|| {
                BackendError::bad_request("unknown_account", "Account was not found.")
            })?;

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
                reason.class.as_str(),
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
                reason.class.as_str(),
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
                audit_request_id,
                json!({
                    "schema_version": 2,
                    "reason_code": reason.code.as_str(),
                    "reason_class": reason.class.as_str(),
                    "note_present": body.note.as_ref().is_some_and(|note| !note.trim().is_empty()),
                    "block_id": block_id,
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
        idempotency::complete_or_abandon(state, reservation.as_ref(), mutation).await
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
        let body = parse_json_limited::<ResolveFlagBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_flag_resolution",
            "Could not parse flag resolution.",
        )
        .await?;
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
    pub reason_code: Option<String>,
    pub reason_class: Option<String>,
    pub note: Option<String>,
    pub confirmation: String,
}

#[derive(Debug, Deserialize)]
pub struct UnblockDeviceBody {
    pub reason_code: Option<String>,
    pub reason_class: Option<String>,
    pub note: Option<String>,
    pub confirmation: String,
    pub clear_account_flags: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UnblockRequestBody {
    pub reason_code: Option<String>,
    pub reason_class: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AdminReasonCode {
    CompromisedDevice,
    SuspiciousAttestation,
    ManualReview,
    PolicyViolation,
    FalsePositiveReversal,
}

#[derive(Debug, Clone, Copy)]
struct AdminReason {
    code: AdminReasonCode,
    class: WardenBlockReasonClass,
}

impl AdminReasonCode {
    fn parse(value: &str) -> Result<Self, BackendError> {
        match value {
            "compromised_device" => Ok(Self::CompromisedDevice),
            "suspicious_attestation" => Ok(Self::SuspiciousAttestation),
            "manual_review" => Ok(Self::ManualReview),
            "policy_violation" => Ok(Self::PolicyViolation),
            "false_positive_reversal" => Ok(Self::FalsePositiveReversal),
            _ => Err(BackendError::bad_request(
                "invalid_reason_code",
                "Reason code is not supported.",
            )),
        }
    }

    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::CompromisedDevice => "compromised_device",
            Self::SuspiciousAttestation => "suspicious_attestation",
            Self::ManualReview => "manual_review",
            Self::PolicyViolation => "policy_violation",
            Self::FalsePositiveReversal => "false_positive_reversal",
        }
    }

    #[must_use]
    const fn default_block_class(self) -> WardenBlockReasonClass {
        match self {
            Self::CompromisedDevice => WardenBlockReasonClass::DeveloperAdminManualAction,
            Self::SuspiciousAttestation => WardenBlockReasonClass::RepeatedHighConfidenceTamper,
            Self::ManualReview => WardenBlockReasonClass::DeveloperAdminManualAction,
            Self::PolicyViolation => WardenBlockReasonClass::DeveloperAdminManualAction,
            Self::FalsePositiveReversal => WardenBlockReasonClass::DeveloperAdminManualAction,
        }
    }
}

#[handler]
pub async fn block_device(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor =
            require_fresh_backend_ticket_capability(state, req, AuthCapability::WardenBlock)
                .await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let body = parse_json_limited::<BlockDeviceBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_block_request",
            "Could not parse block request.",
        )
        .await?;
        if body.confirmation != "block_device_subject" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Device-subject block requires confirmation.",
            ));
        }
        let reason =
            parse_admin_block_reason(body.reason_code.as_deref(), body.reason_class.as_deref())?;
        if let Some(note) = body.note.as_deref() {
            validate_optional_notes(note)?;
        }
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            format!("warden.block_device:{device_subject_id}"),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let audit_request_id = request_id(req).map(|id| id.as_uuid());
        let mutation = async {
            let result = block_warden_device_subject(
                state,
                device_subject_id,
                reason.class,
                Some(actor.account_id),
                &crate::warden::repository::WardenDeviceBlockEvidenceSummary {
                    schema_version: 1,
                    reason_class: reason.class,
                    confidence_score: 1000,
                    high_confidence_tamper_sessions: 0,
                    signal_count: 0,
                },
            )
            .await?;
            insert_admin_audit_event(
                state,
                AdminAuditEventInput {
                    actor_account_id: actor.account_id,
                    action: "admin_block_device_subject",
                    target_account_id: None,
                    target_device_subject_id: Some(device_subject_id),
                    target_artifact_id: None,
                    request_id: audit_request_id,
                    metadata: json!({
                        "schema_version": 2,
                        "reason_code": reason.code.as_str(),
                        "reason_class": reason.class.as_str(),
                        "note_present": body.note.as_ref().is_some_and(|note| !note.trim().is_empty()),
                        "block_id": result.block_id,
                        "linked_account_count": result.linked_account_count,
                        "sessions_revoked": result.sessions_revoked,
                        "tickets_revoked": result.tickets_revoked,
                        "flags_created": result.flags_created,
                    }),
                },
            )
            .await?;
            Ok(result)
        }
        .await;
        idempotency::complete_or_abandon(state, reservation.as_ref(), mutation).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn unblock_device(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor =
            require_fresh_backend_ticket_capability(state, req, AuthCapability::WardenBlock)
                .await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let body = parse_json_limited::<UnblockDeviceBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_unblock_request",
            "Could not parse unblock request.",
        )
        .await?;
        if body.confirmation != "unblock_device_subject" {
            return Err(BackendError::bad_request(
                "confirmation_required",
                "Device-subject unblock requires confirmation.",
            ));
        }
        let reason =
            parse_admin_reversal_reason(body.reason_code.as_deref(), body.reason_class.as_deref())?;
        if let Some(note) = body.note.as_deref() {
            validate_optional_notes(note)?;
        }
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            format!("warden.unblock_device:{device_subject_id}"),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let audit_request_id = request_id(req).map(|id| id.as_uuid());
        let mutation = async {
            let result = unblock_warden_device_subject(
                state,
                actor.account_id,
                device_subject_id,
                reason.as_str(),
                body.clear_account_flags.unwrap_or(false),
            )
            .await?;
            insert_admin_audit_event(
                state,
                AdminAuditEventInput {
                    actor_account_id: actor.account_id,
                    action: "admin_unblock_device_subject",
                    target_account_id: None,
                    target_device_subject_id: Some(device_subject_id),
                    target_artifact_id: None,
                    request_id: audit_request_id,
                    metadata: json!({
                        "schema_version": 2,
                        "reason_code": reason.as_str(),
                        "note_present": body.note.as_ref().is_some_and(|note| !note.trim().is_empty()),
                        "clear_account_flags": body.clear_account_flags.unwrap_or(false),
                        "blocks_lifted": result.blocks_lifted,
                        "account_blocks_lifted": result.account_blocks_lifted,
                        "linked_account_count": result.linked_account_count,
                        "account_statuses_restored": result.account_statuses_restored,
                        "flags_cleared": result.flags_cleared,
                    }),
                },
            )
            .await?;
            Ok(result)
        }
        .await;
        idempotency::complete_or_abandon(state, reservation.as_ref(), mutation).await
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
        let body = parse_json_limited::<UnblockRequestBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_unblock_request",
            "Could not parse unblock request.",
        )
        .await?;
        let reason =
            parse_admin_reversal_reason(body.reason_code.as_deref(), body.reason_class.as_deref())?;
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
                request_id: request_id(req).map(|id| id.as_uuid()),
                metadata: json!({
                    "schema_version": 2,
                    "reason_code": reason.as_str(),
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

fn parse_admin_block_reason(
    reason_code: Option<&str>,
    legacy_reason_class: Option<&str>,
) -> Result<AdminReason, BackendError> {
    if let Some(reason_code) = reason_code {
        let code = AdminReasonCode::parse(reason_code)?;
        let class = match legacy_reason_class {
            Some(reason_class) => WardenBlockReasonClass::parse_wire(reason_class)?,
            None => code.default_block_class(),
        };
        return Ok(AdminReason { code, class });
    }
    let Some(reason_class) = legacy_reason_class else {
        return Err(BackendError::bad_request(
            "invalid_reason_code",
            "A structured reason code is required.",
        ));
    };
    Ok(AdminReason {
        code: AdminReasonCode::ManualReview,
        class: WardenBlockReasonClass::parse_wire(reason_class)?,
    })
}

fn parse_admin_reversal_reason(
    reason_code: Option<&str>,
    legacy_reason_class: Option<&str>,
) -> Result<AdminReasonCode, BackendError> {
    let reason = match reason_code {
        Some(reason_code) => AdminReasonCode::parse(reason_code)?,
        None if legacy_reason_class.is_some() => AdminReasonCode::FalsePositiveReversal,
        None => {
            return Err(BackendError::bad_request(
                "invalid_reason_code",
                "A structured reason code is required.",
            ));
        }
    };
    if reason != AdminReasonCode::FalsePositiveReversal && reason != AdminReasonCode::ManualReview {
        return Err(BackendError::bad_request(
            "invalid_reason_code",
            "Reversal actions require a reversal reason code.",
        ));
    }
    Ok(reason)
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use sqlx::PgPool;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use crate::{
        config::RegistrationDefaultRole,
        error::BackendError,
        test_support,
        validation::validate_email,
        warden::repository::{WARDEN_DEVICE_LOOKUP_KEY_ID, WardenBlockReasonClass},
    };

    use super::{
        AdminReasonCode, WardenUsersListInput, WardenUsersQuery, list_users_inner,
        parse_admin_block_reason, parse_admin_reversal_reason,
    };

    #[test]
    fn admin_reason_codes_are_allowlisted_and_mapped() {
        let compromised = parse_admin_block_reason(Some("compromised_device"), None).unwrap();
        let suspicious = parse_admin_block_reason(Some("suspicious_attestation"), None).unwrap();

        assert_eq!(compromised.code, AdminReasonCode::CompromisedDevice);
        assert_eq!(
            compromised.class,
            WardenBlockReasonClass::DeveloperAdminManualAction
        );
        assert_eq!(
            suspicious.class,
            WardenBlockReasonClass::RepeatedHighConfidenceTamper
        );
        assert!(parse_admin_block_reason(Some("raw_attacker_text"), None).is_err());
    }

    #[test]
    fn reversal_reason_codes_are_narrow() {
        assert_eq!(
            parse_admin_reversal_reason(Some("false_positive_reversal"), None).unwrap(),
            AdminReasonCode::FalsePositiveReversal
        );
        assert!(parse_admin_reversal_reason(Some("compromised_device"), None).is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn admin_list_aggregates_without_duplicate_users(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let base = fixed_time();
        let alpha = insert_account(
            &state,
            "alpha-admin-list@fun.local",
            "Alpha Operator",
            "alpha_operator",
        )
        .await?;
        let beta = insert_account(
            &state,
            "beta-admin-list@fun.local",
            "Beta Operator",
            "beta_operator",
        )
        .await?;
        insert_device_link(
            &state,
            alpha.account_id,
            "active",
            base + Duration::seconds(30),
            "observe",
        )
        .await?;
        insert_device_link(
            &state,
            alpha.account_id,
            "active",
            base + Duration::seconds(20),
            "challenge_passed",
        )
        .await?;
        insert_flag(&state, alpha.account_id, "open", "tamper").await?;
        insert_flag(&state, alpha.account_id, "open", "tamper").await?;
        insert_flag(&state, alpha.account_id, "cleared", "old_tamper").await?;
        insert_device_link(
            &state,
            beta.account_id,
            "watch",
            base + Duration::seconds(10),
            "watch",
        )
        .await?;

        let response = list_users_inner(
            &state,
            WardenUsersListInput {
                q: None,
                status: None,
                flag: Some("tamper".to_owned()),
                device_status: Some("active".to_owned()),
                limit: 25,
                cursor: None,
            },
        )
        .await?;

        assert_eq!(response.users.len(), 1);
        let user = &response.users[0];
        assert_eq!(user.subject_id, alpha.subject_id);
        assert_eq!(user.open_flag_count, 2);
        assert_eq!(user.linked_device_count, 2);
        assert_eq!(user.last_warden_decision.as_deref(), Some("observe"));
        assert_eq!(user.last_seen_at, Some(base + Duration::seconds(30)));
        assert_eq!(
            response
                .users
                .iter()
                .map(|user| user.subject_id)
                .collect::<HashSet<_>>()
                .len(),
            response.users.len()
        );
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn admin_list_searches_display_and_exact_email_without_email_leak(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let target_email = "needle-admin-list@fun.local";
        let target =
            insert_account(&state, target_email, "Needle Operator", "needle_operator").await?;
        insert_account(
            &state,
            "haystack-admin-list@fun.local",
            "Haystack Operator",
            "haystack_operator",
        )
        .await?;

        let display_response = list_users_inner(
            &state,
            WardenUsersListInput {
                q: Some("Needle".to_owned()),
                status: None,
                flag: None,
                device_status: None,
                limit: 25,
                cursor: None,
            },
        )
        .await?;
        assert_eq!(display_response.users.len(), 1);
        assert_eq!(display_response.users[0].subject_id, target.subject_id);

        let email_response = list_users_inner(
            &state,
            WardenUsersListInput {
                q: Some(target_email.to_owned()),
                status: None,
                flag: None,
                device_status: None,
                limit: 25,
                cursor: None,
            },
        )
        .await?;
        assert_eq!(email_response.users.len(), 1);
        assert_eq!(email_response.users[0].subject_id, target.subject_id);
        assert!(email_response.users[0].email_redacted.is_none());
        assert!(
            !serde_json::to_string(&email_response)
                .unwrap()
                .contains(target_email)
        );
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn admin_list_cursor_is_stable_across_newer_inserts(
        pool: PgPool,
    ) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let base = fixed_time();
        let first = insert_account(
            &state,
            "first-cursor@fun.local",
            "First Cursor",
            "first_cursor",
        )
        .await?;
        let second = insert_account(
            &state,
            "second-cursor@fun.local",
            "Second Cursor",
            "second_cursor",
        )
        .await?;
        insert_device_link(
            &state,
            first.account_id,
            "active",
            base + Duration::seconds(20),
            "first",
        )
        .await?;
        insert_device_link(
            &state,
            second.account_id,
            "active",
            base + Duration::seconds(10),
            "second",
        )
        .await?;

        let first_page = list_users_inner(
            &state,
            WardenUsersListInput {
                q: Some("Cursor".to_owned()),
                status: None,
                flag: None,
                device_status: None,
                limit: 1,
                cursor: None,
            },
        )
        .await?;
        assert_eq!(first_page.users.len(), 1);
        assert_eq!(first_page.users[0].subject_id, first.subject_id);

        let inserted = insert_account(
            &state,
            "newer-cursor@fun.local",
            "Newer Cursor",
            "newer_cursor",
        )
        .await?;
        insert_device_link(
            &state,
            inserted.account_id,
            "active",
            base + Duration::seconds(30),
            "newer",
        )
        .await?;

        let second_page = list_users_inner(
            &state,
            WardenUsersListInput {
                q: Some("Cursor".to_owned()),
                status: None,
                flag: None,
                device_status: None,
                limit: 2,
                cursor: first_page.next_cursor,
            },
        )
        .await?;

        assert_eq!(second_page.users.len(), 1);
        assert_eq!(second_page.users[0].subject_id, second.subject_id);
        assert_ne!(second_page.users[0].subject_id, inserted.subject_id);
        Ok(())
    }

    #[test]
    fn admin_list_rejects_invalid_enum_filters_before_sql() {
        let account_status = WardenUsersListInput::from_query(WardenUsersQuery {
            q: None,
            status: Some("not_a_status".to_owned()),
            flag: None,
            device_status: None,
            limit: None,
            cursor: None,
        });
        assert!(account_status.is_err());

        let device_status = WardenUsersListInput::from_query(WardenUsersQuery {
            q: None,
            status: None,
            flag: None,
            device_status: Some("not_a_device_status".to_owned()),
            limit: None,
            cursor: None,
        });
        assert!(device_status.is_err());
    }

    #[derive(Debug, Clone, Copy)]
    struct TestAccount {
        account_id: Uuid,
        subject_id: Uuid,
    }

    async fn insert_account(
        state: &crate::state::AppState,
        email: &str,
        display_name: &str,
        handle: &str,
    ) -> Result<TestAccount, BackendError> {
        let account_id = Uuid::new_v4();
        let subject_id = Uuid::new_v4();
        let email = validate_email(email)?;
        let email_lookup_hash = state
            .email_lookup_hasher
            .hash_bytes(email.canonical().as_bytes())?;
        let email_nonce = [0_u8; 12];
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
            VALUES ($1, $2, 'active'::account_status, $3, $4, $5, 'v1', now())
            "#,
            account_id,
            subject_id,
            email_lookup_hash.as_slice(),
            b"encrypted-email".as_slice(),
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
            VALUES ($1, $2, $3, 'TO')
            "#,
            account_id,
            display_name,
            handle
        )
        .execute(&state.pool)
        .await?;
        Ok(TestAccount {
            account_id,
            subject_id,
        })
    }

    async fn insert_device_link(
        state: &crate::state::AppState,
        account_id: Uuid,
        status: &str,
        last_seen_at: OffsetDateTime,
        last_decision: &str,
    ) -> Result<Uuid, BackendError> {
        let device_subject_id = Uuid::new_v4();
        let subject_digest = state
            .abuse_hasher
            .hash_bytes(device_subject_id.as_bytes())?;
        sqlx::query!(
            r#"
            INSERT INTO warden_device_subjects (
              id,
              subject_digest,
              subject_digest_key_id,
              device_key_attestation_kind,
              device_key_attestation_status,
              confidence_score,
              status,
              last_seen_at
            )
            VALUES (
              $1,
              $2,
              $3,
              'unavailable'::warden_device_attestation_kind,
              'unavailable'::warden_device_attestation_status,
              100,
              ($4::text)::warden_device_subject_status,
              $5
            )
            "#,
            device_subject_id,
            subject_digest.as_slice(),
            WARDEN_DEVICE_LOOKUP_KEY_ID,
            status,
            last_seen_at
        )
        .execute(&state.pool)
        .await?;
        sqlx::query!(
            r#"
            INSERT INTO warden_account_device_links (
              account_id,
              device_subject_id,
              status,
              confidence_score,
              last_seen_at,
              last_decision
            )
            VALUES (
              $1,
              $2,
              'active'::warden_account_device_link_status,
              100,
              $3,
              $4
            )
            "#,
            account_id,
            device_subject_id,
            last_seen_at,
            last_decision
        )
        .execute(&state.pool)
        .await?;
        Ok(device_subject_id)
    }

    async fn insert_flag(
        state: &crate::state::AppState,
        account_id: Uuid,
        status: &str,
        reason_class: &str,
    ) -> Result<(), BackendError> {
        sqlx::query!(
            r#"
            INSERT INTO warden_flags (
              account_id,
              severity,
              status,
              reason_class,
              source,
              summary
            )
            VALUES (
              $1,
              'suspicious'::warden_flag_severity,
              ($2::text)::warden_flag_status,
              $3,
              'test',
              'redacted test flag'
            )
            "#,
            account_id,
            status,
            reason_class
        )
        .execute(&state.pool)
        .await?;
        Ok(())
    }

    fn fixed_time() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }
}
