use salvo::prelude::*;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    model::AuthCapability,
    warden::{path_uuid, policy::require_backend_capability},
};

#[derive(Debug, Serialize)]
struct DeviceSignalSummary {
    kind: String,
    stability: String,
    confidence: String,
    digest_prefix: String,
    source_version: String,
    seen_count: i64,
    last_seen_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct DeviceLinkedAccount {
    subject_id: Uuid,
    display_name: String,
    handle: String,
    account_status: String,
    first_seen_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    seen_count: i64,
    last_decision: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeviceRecentDecision {
    attestation_id: Uuid,
    account_subject_id: Option<Uuid>,
    decision: String,
    reason_class: String,
    created_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct DeviceFlagSummary {
    id: Uuid,
    account_subject_id: Option<Uuid>,
    severity: String,
    status: String,
    reason_class: String,
    summary: String,
    created_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct WardenDeviceDetail {
    id: Uuid,
    digest_prefix: String,
    status: String,
    confidence_score: i32,
    strong_signal_count: i32,
    medium_signal_count: i32,
    weak_signal_count: i32,
    first_seen_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    signals: Vec<DeviceSignalSummary>,
    linked_accounts: Vec<DeviceLinkedAccount>,
    recent_decisions: Vec<DeviceRecentDecision>,
    flags: Vec<DeviceFlagSummary>,
}

#[handler]
pub async fn get_device(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let device_subject_id = path_uuid(req, "device_subject_id", "invalid_device_subject_id")?;
        let device = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              left(encode(subject_digest, 'hex'), 12) AS "digest_prefix!",
              status::text AS "status!",
              confidence_score AS "confidence_score!",
              strong_signal_count AS "strong_signal_count!",
              medium_signal_count AS "medium_signal_count!",
              weak_signal_count AS "weak_signal_count!",
              first_seen_at AS "first_seen_at!",
              last_seen_at AS "last_seen_at!"
            FROM warden_device_subjects
            WHERE id = $1
            "#,
            device_subject_id
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| {
            BackendError::bad_request(
                "unknown_warden_device_subject",
                "Device subject was not found.",
            )
        })?;

        let signals = sqlx::query!(
            r#"
            SELECT
              signal_kind::text AS "kind!",
              stability::text AS "stability!",
              confidence::text AS "confidence!",
              left(encode(digest, 'hex'), 12) AS "digest_prefix!",
              source_version AS "source_version!",
              seen_count AS "seen_count!",
              last_seen_at AS "last_seen_at!"
            FROM warden_device_signal_digests
            WHERE device_subject_id = $1
            ORDER BY signal_kind::text, last_seen_at DESC
            LIMIT 64
            "#,
            device_subject_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| DeviceSignalSummary {
            kind: row.kind,
            stability: row.stability,
            confidence: row.confidence,
            digest_prefix: row.digest_prefix,
            source_version: row.source_version,
            seen_count: row.seen_count,
            last_seen_at: row.last_seen_at,
        })
        .collect();

        let linked_accounts = sqlx::query!(
            r#"
            SELECT
              a.subject_id AS "subject_id!",
              p.display_name AS "display_name!",
              p.handle AS "handle!",
              a.status::text AS "account_status!",
              wadl.first_seen_at AS "first_seen_at!",
              wadl.last_seen_at AS "last_seen_at!",
              wadl.seen_count AS "seen_count!",
              wadl.last_decision
            FROM warden_account_device_links wadl
            JOIN accounts a ON a.id = wadl.account_id
            JOIN account_profiles p ON p.account_id = a.id
            WHERE wadl.device_subject_id = $1
              AND wadl.unlinked_at IS NULL
              AND a.deleted_at IS NULL
            ORDER BY wadl.last_seen_at DESC
            LIMIT 50
            "#,
            device_subject_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| DeviceLinkedAccount {
            subject_id: row.subject_id,
            display_name: row.display_name,
            handle: row.handle,
            account_status: row.account_status,
            first_seen_at: row.first_seen_at,
            last_seen_at: row.last_seen_at,
            seen_count: row.seen_count,
            last_decision: row.last_decision,
        })
        .collect();

        let recent_decisions = sqlx::query!(
            r#"
            SELECT
              wa.id AS "attestation_id!",
              a.subject_id AS "account_subject_id?",
              wa.decision AS "decision!",
              wa.reason_class AS "reason_class!",
              wa.created_at AS "created_at!"
            FROM warden_attestations wa
            LEFT JOIN accounts a ON a.id = wa.account_id
            WHERE wa.device_subject_id = $1
            ORDER BY wa.created_at DESC
            LIMIT 25
            "#,
            device_subject_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| DeviceRecentDecision {
            attestation_id: row.attestation_id,
            account_subject_id: row.account_subject_id,
            decision: row.decision,
            reason_class: row.reason_class,
            created_at: row.created_at,
        })
        .collect();

        let flags = sqlx::query!(
            r#"
            SELECT
              wf.id AS "id!",
              a.subject_id AS "account_subject_id?",
              wf.severity::text AS "severity!",
              wf.status::text AS "status!",
              wf.reason_class AS "reason_class!",
              wf.summary AS "summary!",
              wf.created_at AS "created_at!"
            FROM warden_flags wf
            LEFT JOIN accounts a ON a.id = wf.account_id
            WHERE wf.device_subject_id = $1
            ORDER BY wf.created_at DESC
            LIMIT 25
            "#,
            device_subject_id
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|row| DeviceFlagSummary {
            id: row.id,
            account_subject_id: row.account_subject_id,
            severity: row.severity,
            status: row.status,
            reason_class: row.reason_class,
            summary: row.summary,
            created_at: row.created_at,
        })
        .collect();

        Ok(WardenDeviceDetail {
            id: device.id,
            digest_prefix: device.digest_prefix,
            status: device.status,
            confidence_score: device.confidence_score,
            strong_signal_count: device.strong_signal_count,
            medium_signal_count: device.medium_signal_count,
            weak_signal_count: device.weak_signal_count,
            first_seen_at: device.first_seen_at,
            last_seen_at: device.last_seen_at,
            signals,
            linked_accounts,
            recent_decisions,
            flags,
        })
    }
    .await;
    render_result(res, result);
}
