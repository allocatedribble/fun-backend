use std::time::Duration as StdDuration;

use hashbrown::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, labeled_discriminator},
    request_body::parse_json_limited,
    tokens::WardenHmacDomain,
    warden::{
        decode_digest_hex, digest_prefix, encode_hex,
        policy::require_backend_actor,
        repository::{
            WARDEN_DEVICE_LOOKUP_KEY_ID, WardenBlockReasonClass, WardenDeviceAttestationKind,
            WardenDeviceAttestationStatus, WardenDeviceEvidenceInput, WardenDeviceSignalConfidence,
            WardenDeviceSignalInput, WardenDeviceSignalKind, WardenDeviceSignalStability,
            block_device_subject_and_linked_accounts, flag_attestation_review_required,
            quarantine_device_subject_for_policy, record_high_confidence_tamper_flag,
            refresh_blocked_device_subject_flag, revoke_account_protected_warden_access,
        },
    },
};

const MAX_ATTESTATION_SIGNALS: usize = 64;
const MAX_RAW_SIGNAL_B64_BYTES: usize = 8192;
const HIGH_CONFIDENCE_TAMPER_SCORE: u16 = 850;
const AUTOMATIC_BLOCK_CONFIDENCE_SCORE: u16 = 950;
const WARDEN_ADMISSION_TICKET_SIGNATURE_VERSION: &str = "warden_admission_ticket:v1";
const WARDEN_ATTESTATION_CHALLENGE_LIMIT: AbuseLimit =
    AbuseLimit::new(3, StdDuration::from_secs(60));
const WARDEN_ATTESTATION_CLIENT_LIMIT: AbuseLimit =
    AbuseLimit::new(600, StdDuration::from_secs(60));
const WARDEN_ATTESTATION_ACCOUNT_LIMIT: AbuseLimit =
    AbuseLimit::new(120, StdDuration::from_secs(60));
const WARDEN_ATTESTATION_GLOBAL_LIMIT: AbuseLimit =
    AbuseLimit::new(10_000, StdDuration::from_secs(60));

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
    high_confidence_tamper: Option<bool>,
    tamper_reason_class: Option<String>,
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
    signature_version: &'static str,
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
    admission_ticket: Option<AdmissionTicketResponse>,
    propagation: Option<serde_json::Value>,
}

#[derive(Clone, Copy)]
struct DeviceSubjectPolicyState {
    status_blocked: bool,
    strong_signal_count: u16,
    medium_signal_count: u16,
}

#[derive(Debug, Clone, Copy, Default)]
struct BlockPolicyState {
    account_blocked: bool,
    device_subject_blocked: bool,
    linked_device_blocked: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum TamperPolicyAction {
    FlagOnly,
    Quarantine,
    Block,
}

#[handler]
pub async fn submit_attestation(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let actor = require_backend_actor(state, req).await?;
        let body = parse_json_limited::<WardenAttestationBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_attestation",
            "Could not parse Warden attestation request.",
        )
        .await?;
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
        let challenge_id_hash = state
            .warden_hmac
            .hash_bytes(WardenHmacDomain::ChallengeId, &challenge_id)?;
        let challenge_nonce_hash = state
            .warden_hmac
            .hash_bytes(WardenHmacDomain::ChallengeNonce, &challenge_nonce)?;
        let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
        let account_hash =
            labeled_discriminator(&state.abuse_hasher, "account", actor.account_id.as_bytes())?;
        state
            .rate_limiter
            .check_many(
                &state.pool,
                &[
                    AbuseCheck::challenge(
                        AbuseBucket::WardenAttestation,
                        challenge_id_hash,
                        WARDEN_ATTESTATION_CHALLENGE_LIMIT,
                    ),
                    AbuseCheck::client_subnet(
                        AbuseBucket::WardenAttestation,
                        client_subnet_hash,
                        WARDEN_ATTESTATION_CLIENT_LIMIT,
                    ),
                    AbuseCheck::account(
                        AbuseBucket::WardenAttestation,
                        account_hash,
                        WARDEN_ATTESTATION_ACCOUNT_LIMIT,
                    ),
                    AbuseCheck::global(
                        AbuseBucket::WardenAttestation,
                        WARDEN_ATTESTATION_GLOBAL_LIMIT,
                    ),
                ],
                Some(&client),
            )
            .await?;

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
              AND challenge_hash_key_id = $4
              AND challenge_nonce_hash_key_id = $5
            "#,
            challenge_id_hash.as_slice(),
            challenge_nonce_hash.as_slice(),
            actor.account_id,
            WardenHmacDomain::ChallengeId.key_id(),
            WardenHmacDomain::ChallengeNonce.key_id()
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
        validate_driver_and_service_evidence(&body)?;

        let device = body
            .device
            .as_ref()
            .map(parse_device_evidence)
            .transpose()?;
        let device_confidence_score = device.as_ref().map_or(0, |device| device.confidence_score);
        let high_confidence_tamper =
            high_confidence_tamper_reported(&body, device_confidence_score);
        let tamper_reason_class = tamper_reason_class(&body);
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
                        subject_digest_key_id: WARDEN_DEVICE_LOOKUP_KEY_ID,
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

        let device_policy = match device_subject_id {
            Some(device_subject_id) => {
                Some(load_device_subject_policy_state(state, device_subject_id).await?)
            }
            None => None,
        };
        let block_policy =
            load_block_policy_state(state, actor.account_id, device_subject_id).await?;
        let device_blocked = device_policy.is_some_and(|policy| policy.status_blocked)
            || block_policy.device_subject_blocked;
        let account_blocked = block_policy.account_blocked;
        let linked_device_blocked = block_policy.linked_device_blocked;
        let protected_evidence_reason = protected_evidence_decision_reason(&body);
        let (decision, reason_class) = if device_blocked || linked_device_blocked {
            ("deny_admission", "blocked_device_subject")
        } else if account_blocked {
            ("deny_admission", "blocked_account")
        } else if device_missing {
            ("deny_matchmaking", "missing_device_attestation")
        } else if let Some(reason) = protected_evidence_reason {
            ("deny_admission", reason)
        } else if high_confidence_tamper && ranked_mode_requires_device(&body.policy_mode) {
            ("deny_admission", tamper_reason_class.as_str())
        } else if high_confidence_tamper {
            ("allow", tamper_reason_class.as_str())
        } else {
            ("allow", "clean")
        };
        let reviewable_security_evidence =
            high_confidence_tamper || reason_class == "protected_integrity_failed";
        let tamper_action = tamper_policy_action(
            &body.policy_mode,
            decision,
            reason_class,
            device_confidence_score,
            reviewable_security_evidence,
            device.as_ref(),
            device_policy.as_ref(),
        );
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
            WardenHmacDomain::ChallengeId.key_id(),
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

        let mut propagation = None;
        if device_blocked || linked_device_blocked || account_blocked {
            if let Some(device_subject_id) = device_subject_id {
                if device_blocked || linked_device_blocked {
                    refresh_blocked_device_subject_flag(
                        &mut tx,
                        actor.account_id,
                        device_subject_id,
                        attestation_id,
                    )
                    .await?;
                } else {
                    flag_attestation_review_required(
                        &mut tx,
                        actor.account_id,
                        Some(device_subject_id),
                        attestation_id,
                        reason_class,
                    )
                    .await?;
                }
            } else {
                flag_attestation_review_required(
                    &mut tx,
                    actor.account_id,
                    None,
                    attestation_id,
                    reason_class,
                )
                .await?;
            }
            if hard_block_policy(&body.policy_mode) {
                let revoked =
                    revoke_account_protected_warden_access(&mut tx, actor.account_id).await?;
                propagation = Some(json!({
                    "schema_version": 1,
                    "kind": reason_class,
                    "account_status_blocked": revoked.account_status_blocked,
                    "sessions_revoked": revoked.sessions_revoked,
                    "tickets_revoked": revoked.tickets_revoked,
                }));
            }
        } else if reviewable_security_evidence {
            let evidence_flag_id = record_high_confidence_tamper_flag(
                &mut tx,
                actor.account_id,
                device_subject_id,
                attestation_id,
                reason_class,
            )
            .await?;
            if let Some(device_subject_id) = device_subject_id {
                match tamper_action {
                    TamperPolicyAction::Block => {
                        let result = block_device_subject_and_linked_accounts(
                            &mut tx,
                            actor.account_id,
                            device_subject_id,
                            WardenBlockReasonClass::CompositeScoreThreshold,
                            Some(evidence_flag_id),
                        )
                        .await?;
                        propagation = Some(json!({
                            "schema_version": 1,
                            "kind": "device_subject_block",
                            "result": result,
                        }));
                    }
                    TamperPolicyAction::Quarantine => {
                        let result = quarantine_device_subject_for_policy(
                            &mut tx,
                            actor.account_id,
                            device_subject_id,
                            reason_class,
                            attestation_id,
                            device_confidence_score,
                        )
                        .await?;
                        propagation = Some(json!({
                            "schema_version": 1,
                            "kind": "device_subject_quarantine",
                            "result": result,
                        }));
                    }
                    TamperPolicyAction::FlagOnly => {}
                }
            }
        } else if reason_class != "clean" {
            flag_attestation_review_required(
                &mut tx,
                actor.account_id,
                device_subject_id,
                attestation_id,
                reason_class,
            )
            .await?;
        }
        tx.commit().await?;
        state.metrics.record_warden_attestation_decision(decision);

        let allowed_until = OffsetDateTime::now_utc() + Duration::minutes(5);
        let admission_ticket = if decision == "allow" {
            let signature_payload = admission_ticket_signature_payload(
                attestation_id,
                decision,
                reason_class,
                allowed_until,
            );
            let signature = state.warden_hmac.hash_bytes(
                WardenHmacDomain::AdmissionTicket,
                signature_payload.as_bytes(),
            )?;
            Some(AdmissionTicketResponse {
                schema_version: 1,
                signature_version: WARDEN_ADMISSION_TICKET_SIGNATURE_VERSION,
                decision: decision.to_owned(),
                reason_class: reason_class.to_owned(),
                allowed_until_unix_ms: unix_ms(allowed_until),
                signature_key_id: WardenHmacDomain::AdmissionTicket.key_id(),
                signature: encode_hex(&signature),
            })
        } else {
            None
        };
        Ok(WardenAttestationResponseBody {
            attestation_id: attestation_id.to_string(),
            device_subject_id: device_subject_id.map(|id| id.to_string()),
            device_confidence_score,
            decision: decision.to_owned(),
            reason_class: reason_class.to_owned(),
            admission_ticket,
            propagation,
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
    validate_device_signal_set(&signals)?;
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

fn hard_block_policy(value: &str) -> bool {
    matches!(value, "ranked_enforce" | "enforce")
}

fn tamper_policy_action(
    policy_mode: &str,
    decision: &str,
    reason_class: &str,
    device_confidence_score: u16,
    reviewable_security_evidence: bool,
    device: Option<&DeviceEvidenceOwned>,
    device_policy: Option<&DeviceSubjectPolicyState>,
) -> TamperPolicyAction {
    if !reviewable_security_evidence {
        return TamperPolicyAction::FlagOnly;
    }
    if should_auto_block_device(
        policy_mode,
        decision,
        reason_class,
        device_confidence_score,
        device,
        device_policy,
    ) {
        return TamperPolicyAction::Block;
    }
    if ranked_mode_requires_device(policy_mode) {
        return TamperPolicyAction::Quarantine;
    }
    TamperPolicyAction::FlagOnly
}

fn should_auto_block_device(
    policy_mode: &str,
    decision: &str,
    reason_class: &str,
    device_confidence_score: u16,
    device: Option<&DeviceEvidenceOwned>,
    device_policy: Option<&DeviceSubjectPolicyState>,
) -> bool {
    hard_block_policy(policy_mode)
        && decision_denies_session(decision)
        && auto_block_reason_class(reason_class)
        && device_confidence_score >= AUTOMATIC_BLOCK_CONFIDENCE_SCORE
        && device_has_auto_block_anchor(device, device_policy)
}

fn decision_denies_session(value: &str) -> bool {
    matches!(value, "deny_admission" | "deny_session")
}

fn auto_block_reason_class(value: &str) -> bool {
    matches!(
        value,
        "tpm_continuity_high_confidence_tamper"
            | "repeated_high_confidence_tamper"
            | "composite_score_threshold"
            | "high_confidence_tamper"
            | "protected_integrity_failed"
    )
}

fn device_has_auto_block_anchor(
    device: Option<&DeviceEvidenceOwned>,
    device_policy: Option<&DeviceSubjectPolicyState>,
) -> bool {
    if device_policy.is_some_and(|policy| policy.strong_signal_count > 0) {
        return true;
    }
    if device.is_some_and(|device| device.signals.iter().any(is_strong_device_anchor)) {
        return true;
    }
    if device_policy.is_some_and(|policy| policy.medium_signal_count >= 2) {
        return true;
    }
    device.is_some_and(|device| {
        let independent_stable = device
            .signals
            .iter()
            .filter(|signal| {
                signal.stability == WardenDeviceSignalStability::HardwareLikelyStable
                    && matches!(
                        signal.confidence,
                        WardenDeviceSignalConfidence::Strong | WardenDeviceSignalConfidence::Medium
                    )
            })
            .map(|signal| signal.kind)
            .collect::<HashSet<_>>()
            .len();
        independent_stable >= 2
    })
}

fn is_strong_device_anchor(signal: &DeviceSignalOwned) -> bool {
    signal.confidence == WardenDeviceSignalConfidence::Strong
        && matches!(
            signal.kind,
            WardenDeviceSignalKind::TpmDeviceKey
                | WardenDeviceSignalKind::TpmAttestationPublic
                | WardenDeviceSignalKind::WardenInstallSecret
        )
        && matches!(
            signal.stability,
            WardenDeviceSignalStability::HardwareAnchored
                | WardenDeviceSignalStability::InstallStable
        )
}

fn validate_device_signal_set(signals: &[DeviceSignalOwned]) -> Result<(), BackendError> {
    if !signals.is_empty()
        && signals.iter().all(|signal| {
            matches!(
                signal.confidence,
                WardenDeviceSignalConfidence::Weak | WardenDeviceSignalConfidence::ContextOnly
            )
        })
    {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Warden device signal sets cannot be weak-only.",
        ));
    }
    let mut seen = HashSet::new();
    for signal in signals {
        if signal.raw_value.iter().all(|byte| *byte == 0) {
            return Err(BackendError::bad_request(
                "invalid_warden_device_evidence",
                "Warden device signal material cannot be all-zero.",
            ));
        }
        if !seen.insert((
            signal.kind,
            signal.source_version.as_str(),
            signal.raw_value.as_slice(),
        )) {
            return Err(BackendError::bad_request(
                "invalid_warden_device_evidence",
                "Duplicate Warden device signal evidence was provided.",
            ));
        }
    }
    Ok(())
}

fn high_confidence_tamper_reported(body: &WardenAttestationBody, confidence_score: u16) -> bool {
    if body.high_confidence_tamper.unwrap_or(false)
        && confidence_score >= HIGH_CONFIDENCE_TAMPER_SCORE
    {
        return true;
    }
    body.compact_evidence.as_ref().is_some_and(|evidence| {
        evidence
            .get("high_confidence_tamper")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
            && confidence_score >= HIGH_CONFIDENCE_TAMPER_SCORE
    })
}

fn tamper_reason_class(body: &WardenAttestationBody) -> String {
    body.tamper_reason_class
        .as_deref()
        .filter(|value| {
            matches!(
                *value,
                "tpm_continuity_high_confidence_tamper"
                    | "repeated_high_confidence_tamper"
                    | "composite_score_threshold"
                    | "high_confidence_tamper"
                    | "protected_integrity_failed"
            )
        })
        .or_else(|| {
            body.compact_evidence
                .as_ref()
                .and_then(|evidence| evidence.get("reason_class"))
                .and_then(serde_json::Value::as_str)
                .filter(|value| {
                    matches!(
                        *value,
                        "tpm_continuity_high_confidence_tamper"
                            | "repeated_high_confidence_tamper"
                            | "composite_score_threshold"
                            | "high_confidence_tamper"
                            | "protected_integrity_failed"
                    )
                })
        })
        .unwrap_or("high_confidence_tamper")
        .to_owned()
}

async fn load_device_subject_policy_state(
    state: &crate::state::AppState,
    device_subject_id: uuid::Uuid,
) -> Result<DeviceSubjectPolicyState, BackendError> {
    let row = sqlx::query!(
        r#"
        SELECT
          status::text AS "status!",
          strong_signal_count AS "strong_signal_count!",
          medium_signal_count AS "medium_signal_count!"
        FROM warden_device_subjects
        WHERE id = $1
        "#,
        device_subject_id
    )
    .fetch_one(&state.pool)
    .await?;
    Ok(DeviceSubjectPolicyState {
        status_blocked: row.status == "blocked",
        strong_signal_count: u16::try_from(row.strong_signal_count).unwrap_or(u16::MAX),
        medium_signal_count: u16::try_from(row.medium_signal_count).unwrap_or(u16::MAX),
    })
}

async fn load_block_policy_state(
    state: &crate::state::AppState,
    account_id: uuid::Uuid,
    device_subject_id: Option<uuid::Uuid>,
) -> Result<BlockPolicyState, BackendError> {
    let account_blocked = sqlx::query_scalar!(
        r#"
        SELECT EXISTS (
          SELECT 1
          FROM accounts
          WHERE id = $1
            AND status = 'warden_blocked'::account_status
        ) OR EXISTS (
          SELECT 1
          FROM warden_blocks
          WHERE account_id = $1
            AND active = true
            AND (expires_at IS NULL OR expires_at > now())
        ) AS "blocked!"
        "#,
        account_id
    )
    .fetch_one(&state.pool)
    .await?;

    let linked_device_blocked = sqlx::query_scalar!(
        r#"
        SELECT EXISTS (
          SELECT 1
          FROM warden_account_blocks
          WHERE account_id = $1
            AND active = true
            AND device_subject_id IS NOT NULL
        ) AS "blocked!"
        "#,
        account_id
    )
    .fetch_one(&state.pool)
    .await?;

    let device_subject_blocked = if let Some(device_subject_id) = device_subject_id {
        sqlx::query_scalar!(
            r#"
            SELECT EXISTS (
              SELECT 1
              FROM warden_device_subjects
              WHERE id = $1
                AND status = 'blocked'::warden_device_subject_status
            ) OR EXISTS (
              SELECT 1
              FROM warden_blocks
              WHERE device_subject_id = $1
                AND active = true
                AND (expires_at IS NULL OR expires_at > now())
            ) AS "blocked!"
            "#,
            device_subject_id
        )
        .fetch_one(&state.pool)
        .await?
    } else {
        false
    };

    Ok(BlockPolicyState {
        account_blocked,
        device_subject_blocked,
        linked_device_blocked,
    })
}

fn validate_driver_and_service_evidence(body: &WardenAttestationBody) -> Result<(), BackendError> {
    validate_optional_policy_text(body.service_health.as_deref())?;
    validate_optional_policy_text(body.driver_health.as_deref())?;
    validate_optional_policy_text(body.process_protection.as_deref())?;
    if ranked_mode_requires_device(&body.policy_mode)
        && (body.service_health.is_none()
            || body.driver_health.is_none()
            || body.process_protection.is_none())
    {
        return Err(BackendError::bad_request(
            "invalid_warden_protected_evidence",
            "Ranked Warden attestation requires service, driver, and process protection evidence.",
        ));
    }
    Ok(())
}

fn validate_optional_policy_text(value: Option<&str>) -> Result<(), BackendError> {
    if let Some(value) = value
        && (value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || matches!(byte, b'0'..=b'9' | b'_')))
    {
        return Err(BackendError::bad_request(
            "invalid_warden_protected_evidence",
            "Warden protected evidence fields must be bounded snake-case ASCII.",
        ));
    }
    Ok(())
}

fn protected_evidence_decision_reason(body: &WardenAttestationBody) -> Option<&'static str> {
    if !ranked_mode_requires_device(&body.policy_mode) {
        return None;
    }
    if !matches!(body.service_health.as_deref(), Some("healthy" | "ready")) {
        return Some("service_unavailable");
    }
    match body.driver_health.as_deref() {
        Some("healthy") => {}
        Some("degraded") => return Some("driver_unhealthy"),
        Some("unavailable" | "missing") => return Some("driver_unavailable"),
        _ => return Some("driver_unhealthy"),
    }
    if !matches!(
        body.process_protection.as_deref(),
        Some("protected" | "enabled" | "ready")
    ) {
        return Some("process_protection_unavailable");
    }
    if protected_integrity_failed_reported(body) {
        return Some("protected_integrity_failed");
    }
    None
}

fn protected_integrity_failed_reported(body: &WardenAttestationBody) -> bool {
    body.compact_evidence.as_ref().is_some_and(|evidence| {
        evidence
            .get("protected_integrity_failed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
            || evidence
                .get("protected_integrity_status")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| value == "failed")
    })
}

fn admission_ticket_signature_payload(
    attestation_id: uuid::Uuid,
    decision: &str,
    reason_class: &str,
    allowed_until: OffsetDateTime,
) -> String {
    format!(
        "{WARDEN_ADMISSION_TICKET_SIGNATURE_VERSION}:{attestation_id}:{decision}:{reason_class}:{}",
        allowed_until.unix_timestamp_nanos()
    )
}

fn unix_ms(value: OffsetDateTime) -> i128 {
    value.unix_timestamp_nanos() / 1_000_000
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        DeviceSubjectPolicyState, TamperPolicyAction, WardenAttestationBody,
        admission_ticket_signature_payload, high_confidence_tamper_reported,
        protected_evidence_decision_reason, tamper_policy_action, tamper_reason_class,
        validate_driver_and_service_evidence,
    };

    fn body(compact_evidence: Option<serde_json::Value>) -> WardenAttestationBody {
        WardenAttestationBody {
            challenge_id: "00".repeat(32),
            challenge_nonce: "00".repeat(32),
            package_digest: "00".repeat(32),
            executable_digest: "00".repeat(32),
            process_creation_time_ms: 1,
            protected_pid: 1,
            policy_mode: "ranked_enforce".to_owned(),
            service_health: None,
            driver_health: None,
            process_protection: None,
            event_counters: None,
            compact_evidence,
            high_confidence_tamper: None,
            tamper_reason_class: None,
            device: None,
        }
    }

    #[test]
    fn high_confidence_tamper_requires_score_threshold() {
        let body = body(Some(json!({ "high_confidence_tamper": true })));

        assert!(!high_confidence_tamper_reported(&body, 849));
        assert!(high_confidence_tamper_reported(&body, 850));
    }

    #[test]
    fn ranked_enforce_blocks_only_at_auto_block_threshold() {
        let strong_anchor_policy = DeviceSubjectPolicyState {
            status_blocked: false,
            strong_signal_count: 1,
            medium_signal_count: 0,
        };
        let weak_policy = DeviceSubjectPolicyState {
            status_blocked: false,
            strong_signal_count: 0,
            medium_signal_count: 0,
        };
        assert_eq!(
            tamper_policy_action(
                "ranked_enforce",
                "deny_admission",
                "high_confidence_tamper",
                949,
                true,
                None,
                Some(&strong_anchor_policy),
            ),
            TamperPolicyAction::Quarantine
        );
        assert_eq!(
            tamper_policy_action(
                "ranked_enforce",
                "deny_admission",
                "high_confidence_tamper",
                950,
                true,
                None,
                Some(&strong_anchor_policy),
            ),
            TamperPolicyAction::Block
        );
        assert_eq!(
            tamper_policy_action(
                "ranked_enforce",
                "deny_admission",
                "high_confidence_tamper",
                950,
                true,
                None,
                Some(&weak_policy),
            ),
            TamperPolicyAction::Quarantine
        );
        assert_eq!(
            tamper_policy_action(
                "public_observe",
                "allow",
                "high_confidence_tamper",
                1000,
                true,
                None,
                Some(&strong_anchor_policy),
            ),
            TamperPolicyAction::FlagOnly
        );
    }

    #[test]
    fn ranked_policy_requires_protected_evidence_and_maps_failures() {
        let missing = body(None);
        assert!(validate_driver_and_service_evidence(&missing).is_err());

        let mut healthy = body(None);
        healthy.service_health = Some("healthy".to_owned());
        healthy.driver_health = Some("healthy".to_owned());
        healthy.process_protection = Some("protected".to_owned());
        assert!(validate_driver_and_service_evidence(&healthy).is_ok());
        assert_eq!(protected_evidence_decision_reason(&healthy), None);

        healthy.driver_health = Some("unavailable".to_owned());
        assert_eq!(
            protected_evidence_decision_reason(&healthy),
            Some("driver_unavailable")
        );

        healthy.driver_health = Some("healthy".to_owned());
        healthy.compact_evidence = Some(json!({ "protected_integrity_failed": true }));
        assert_eq!(
            protected_evidence_decision_reason(&healthy),
            Some("protected_integrity_failed")
        );
    }

    #[test]
    fn tamper_reason_class_rejects_unbounded_wire_text() {
        let mut body = body(Some(json!({ "reason_class": "raw attacker text" })));
        assert_eq!(tamper_reason_class(&body), "high_confidence_tamper");
        body.tamper_reason_class = Some("composite_score_threshold".to_owned());
        assert_eq!(tamper_reason_class(&body), "composite_score_threshold");
    }

    #[test]
    fn admission_ticket_signature_payload_is_versioned() {
        let payload = admission_ticket_signature_payload(
            uuid::Uuid::nil(),
            "allow",
            "clean",
            time::OffsetDateTime::UNIX_EPOCH,
        );

        assert_eq!(
            payload,
            "warden_admission_ticket:v1:00000000-0000-0000-0000-000000000000:allow:clean:0"
        );
    }
}
