use base64::{Engine as _, engine::general_purpose::STANDARD};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    warden::{
        decode_digest_hex, digest_prefix, encode_hex,
        policy::require_backend_actor,
        repository::{
            WARDEN_LOOKUP_DIGEST_KEY_ID, WardenDeviceAttestationKind,
            WardenDeviceAttestationStatus, WardenDeviceEvidenceInput, WardenDeviceSignalConfidence,
            WardenDeviceSignalInput, WardenDeviceSignalKind, WardenDeviceSignalStability,
        },
    },
};

const MAX_ATTESTATION_SIGNALS: usize = 64;
const MAX_RAW_SIGNAL_B64_BYTES: usize = 8192;

#[derive(Debug, Deserialize)]
struct WardenAttestationBody {
    challenge_id: String,
    challenge_nonce: String,
    package_digest: String,
    executable_digest: String,
    process_creation_time_ms: u64,
    protected_pid: u32,
    policy_mode: String,
    service_health: Option<String>,
    driver_health: Option<String>,
    process_protection: Option<String>,
    event_counters: Option<serde_json::Value>,
    compact_evidence: Option<serde_json::Value>,
    device: Option<DeviceEvidenceBody>,
}

#[derive(Debug, Deserialize)]
struct DeviceEvidenceBody {
    subject_material_base64: String,
    device_key_public_material_base64: Option<String>,
    install_secret_material_base64: Option<String>,
    device_key_attestation_kind: String,
    device_key_attestation_status: String,
    confidence_score: u16,
    signals: Vec<DeviceSignalBody>,
}

#[derive(Debug, Deserialize)]
struct DeviceSignalBody {
    kind: String,
    stability: String,
    confidence: String,
    source_version: String,
    raw_value_base64: String,
}

struct DeviceSignalOwned {
    kind: WardenDeviceSignalKind,
    stability: WardenDeviceSignalStability,
    confidence: WardenDeviceSignalConfidence,
    source_version: String,
    raw_value: Vec<u8>,
}

struct DeviceEvidenceOwned {
    subject_material: Vec<u8>,
    device_key_public_material: Option<Vec<u8>>,
    install_secret_material: Option<Vec<u8>>,
    device_key_attestation_kind: WardenDeviceAttestationKind,
    device_key_attestation_status: WardenDeviceAttestationStatus,
    confidence_score: u16,
    signals: Vec<DeviceSignalOwned>,
}

#[derive(Debug, Serialize)]
struct AdmissionTicketResponse {
    schema_version: u8,
    decision: String,
    reason_class: String,
    allowed_until_unix_ms: i128,
    signature_key_id: &'static str,
    signature: String,
}

#[derive(Debug, Serialize)]
struct WardenAttestationResponseBody {
    attestation_id: String,
    device_subject_id: Option<String>,
    device_confidence_score: u16,
    decision: String,
    reason_class: String,
    admission_ticket: AdmissionTicketResponse,
}

#[handler]
pub async fn submit_attestation(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_actor(state, req).await?;
        let body = req
            .parse_json::<WardenAttestationBody>()
            .await
            .map_err(|_| {
                BackendError::bad_request(
                    "invalid_warden_attestation",
                    "Could not parse Warden attestation request.",
                )
            })?;
        if body.process_creation_time_ms == 0 || body.protected_pid == 0 {
            return Err(BackendError::bad_request(
                "invalid_process_binding",
                "Warden attestation must bind to a protected process.",
            ));
        }
        let challenge_id = decode_digest_hex(&body.challenge_id)?;
        let challenge_nonce = decode_digest_hex(&body.challenge_nonce)?;
        let package_digest = decode_digest_hex(&body.package_digest)?;
        let executable_digest = decode_digest_hex(&body.executable_digest)?;
        let challenge_id_hash = state.warden_lookup_hasher.hash_bytes(&challenge_id)?;
        let challenge_nonce_hash = state.warden_lookup_hasher.hash_bytes(&challenge_nonce)?;

        let challenge = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              package_digest AS "package_digest!",
              executable_digest AS "executable_digest!",
              requested_policy_mode AS "requested_policy_mode!",
              expires_at AS "expires_at!",
              consumed_at
            FROM warden_challenges
            WHERE challenge_id_hash = $1
              AND challenge_nonce_hash = $2
              AND account_id = $3
            "#,
            challenge_id_hash.as_slice(),
            challenge_nonce_hash.as_slice(),
            actor.account_id
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| {
            BackendError::unauthorized(
                "warden_challenge_unknown",
                "Warden challenge was not found.",
            )
        })?;
        if challenge.consumed_at.is_some() {
            return Err(BackendError::unauthorized(
                "warden_challenge_replayed",
                "Warden challenge has already been consumed.",
            ));
        }
        if challenge.expires_at <= OffsetDateTime::now_utc() {
            return Err(BackendError::unauthorized(
                "warden_challenge_expired",
                "Warden challenge has expired.",
            ));
        }
        if challenge.package_digest.as_slice() != package_digest
            || challenge.executable_digest.as_slice() != executable_digest
        {
            return Err(BackendError::bad_request(
                "warden_challenge_digest_mismatch",
                "Warden attestation digests do not match the issued challenge.",
            ));
        }
        if body.policy_mode != challenge.requested_policy_mode {
            return Err(BackendError::bad_request(
                "warden_challenge_policy_mismatch",
                "Warden attestation policy mode does not match the issued challenge.",
            ));
        }

        let device = body
            .device
            .as_ref()
            .map(parse_device_evidence)
            .transpose()?;
        let device_confidence_score = device.as_ref().map_or(0, |device| device.confidence_score);
        let requires_device = ranked_mode_requires_device(&challenge.requested_policy_mode)
            || ranked_mode_requires_device(&body.policy_mode);
        let device_missing = requires_device && device.is_none();
        let device_subject_id = if let Some(device) = device.as_ref() {
            let signal_inputs: Vec<WardenDeviceSignalInput<'_>> = device
                .signals
                .iter()
                .map(|signal| WardenDeviceSignalInput {
                    kind: signal.kind,
                    stability: signal.stability,
                    confidence: signal.confidence,
                    source_version: &signal.source_version,
                    raw_signal_value: &signal.raw_value,
                })
                .collect();
            Some(
                crate::warden::repository::upsert_warden_device_subject(
                    state,
                    actor.account_id,
                    WardenDeviceEvidenceInput {
                        subject_material: &device.subject_material,
                        subject_digest_key_id: WARDEN_LOOKUP_DIGEST_KEY_ID,
                        device_key_public_material: device.device_key_public_material.as_deref(),
                        install_secret_material: device.install_secret_material.as_deref(),
                        device_key_attestation_kind: device.device_key_attestation_kind,
                        device_key_attestation_status: device.device_key_attestation_status,
                        confidence_score: device.confidence_score,
                        signals: &signal_inputs,
                        last_decision: Some("attestation_submitted"),
                    },
                )
                .await?,
            )
        } else {
            None
        };

        let (decision, reason_class) = if device_missing {
            ("deny_matchmaking", "missing_device_attestation")
        } else {
            ("allow", "clean")
        };
        let attestation_id = uuid::Uuid::new_v4();
        let compact_evidence = body.compact_evidence.unwrap_or_else(|| {
            json!({
                "schema_version": 1,
                "package_digest_prefix": digest_prefix(&package_digest),
                "executable_digest_prefix": digest_prefix(&executable_digest),
                "raw_evidence": "not_stored"
            })
        });
        let mut tx = state.pool.begin().await?;
        sqlx::query!(
            r#"
            INSERT INTO warden_attestations (
              id,
              account_id,
              device_subject_id,
              challenge_id_hash,
              challenge_hash_key_id,
              package_digest,
              executable_digest,
              policy_mode,
              decision,
              reason_class,
              device_confidence_score,
              service_health,
              driver_health,
              process_protection,
              event_counters,
              compact_evidence
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            "#,
            attestation_id,
            actor.account_id,
            device_subject_id,
            challenge_id_hash.as_slice(),
            WARDEN_LOOKUP_DIGEST_KEY_ID,
            package_digest.as_slice(),
            executable_digest.as_slice(),
            body.policy_mode,
            decision,
            reason_class,
            i32::from(device_confidence_score),
            body.service_health.as_deref().unwrap_or("unknown"),
            body.driver_health.as_deref().unwrap_or("unknown"),
            body.process_protection.as_deref().unwrap_or("unknown"),
            body.event_counters.unwrap_or_else(|| json!({})),
            compact_evidence
        )
        .execute(&mut *tx)
        .await?;

        let consumed = sqlx::query!(
            r#"
            UPDATE warden_challenges
            SET consumed_at = now(),
                consumed_by_attestation_id = $2
            WHERE id = $1
              AND consumed_at IS NULL
            "#,
            challenge.id,
            attestation_id
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if consumed != 1 {
            return Err(BackendError::unauthorized(
                "warden_challenge_replayed",
                "Warden challenge has already been consumed.",
            ));
        }

        if reason_class != "clean" {
            sqlx::query!(
                r#"
                INSERT INTO warden_flags (
                  account_id,
                  device_subject_id,
                  attestation_id,
                  severity,
                  reason_class,
                  source,
                  summary
                )
                VALUES (
                  $1,
                  $2,
                  $3,
                  'suspicious'::warden_flag_severity,
                  $4,
                  'warden_attestation',
                  'Warden attestation requires policy review.'
                )
                "#,
                actor.account_id,
                device_subject_id,
                attestation_id,
                reason_class
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        let allowed_until = OffsetDateTime::now_utc() + Duration::minutes(5);
        let signature_payload = format!(
            "{attestation_id}:{decision}:{reason_class}:{}",
            allowed_until.unix_timestamp_nanos()
        );
        let signature = state
            .warden_lookup_hasher
            .hash_bytes(signature_payload.as_bytes())?;
        Ok(WardenAttestationResponseBody {
            attestation_id: attestation_id.to_string(),
            device_subject_id: device_subject_id.map(|id| id.to_string()),
            device_confidence_score,
            decision: decision.to_owned(),
            reason_class: reason_class.to_owned(),
            admission_ticket: AdmissionTicketResponse {
                schema_version: 1,
                decision: decision.to_owned(),
                reason_class: reason_class.to_owned(),
                allowed_until_unix_ms: unix_ms(allowed_until),
                signature_key_id: WARDEN_LOOKUP_DIGEST_KEY_ID,
                signature: encode_hex(&signature),
            },
        })
    }
    .await;
    render_result(res, result);
}

fn parse_device_evidence(body: &DeviceEvidenceBody) -> Result<DeviceEvidenceOwned, BackendError> {
    if body.signals.len() > MAX_ATTESTATION_SIGNALS {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Too many Warden device signals were provided.",
        ));
    }
    let signals = body
        .signals
        .iter()
        .map(|signal| {
            Ok(DeviceSignalOwned {
                kind: WardenDeviceSignalKind::parse_wire(&signal.kind)?,
                stability: WardenDeviceSignalStability::parse_wire(&signal.stability)?,
                confidence: WardenDeviceSignalConfidence::parse_wire(&signal.confidence)?,
                source_version: signal.source_version.clone(),
                raw_value: decode_signal_bytes(&signal.raw_value_base64)?,
            })
        })
        .collect::<Result<Vec<_>, BackendError>>()?;
    Ok(DeviceEvidenceOwned {
        subject_material: decode_signal_bytes(&body.subject_material_base64)?,
        device_key_public_material: body
            .device_key_public_material_base64
            .as_deref()
            .map(decode_signal_bytes)
            .transpose()?,
        install_secret_material: body
            .install_secret_material_base64
            .as_deref()
            .map(decode_signal_bytes)
            .transpose()?,
        device_key_attestation_kind: WardenDeviceAttestationKind::parse_wire(
            &body.device_key_attestation_kind,
        )?,
        device_key_attestation_status: WardenDeviceAttestationStatus::parse_wire(
            &body.device_key_attestation_status,
        )?,
        confidence_score: body.confidence_score,
        signals,
    })
}

fn decode_signal_bytes(value: &str) -> Result<Vec<u8>, BackendError> {
    if value.is_empty() || value.len() > MAX_RAW_SIGNAL_B64_BYTES {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Warden signal material must be bounded.",
        ));
    }
    STANDARD.decode(value).map_err(|_| {
        BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Warden signal material must be base64.",
        )
    })
}

fn ranked_mode_requires_device(value: &str) -> bool {
    matches!(
        value,
        "ranked_protect" | "ranked_enforce" | "protect" | "enforce_candidate" | "enforce"
    )
}

fn unix_ms(value: OffsetDateTime) -> i128 {
    value.unix_timestamp_nanos() / 1_000_000
}
