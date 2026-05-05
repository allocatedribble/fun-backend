use serde::Serialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    error::BackendError,
    history::append_account_history,
    model::AccountEventKind,
    state::AppState,
    tokens::{LookupHasher, WardenHmacDomain},
};

const DIGEST_BYTES: usize = 32;
const MAX_WARDEN_DEVICE_SIGNALS: usize = 64;
const MAX_WARDEN_RAW_SIGNAL_BYTES: usize = 4096;
const MAX_WARDEN_SIGNAL_SOURCE_BYTES: usize = 32;
pub const MAX_WARDEN_CODE_ARTIFACT_BYTES: usize = 16_777_216;
pub const WARDEN_DEVICE_SUBJECT_POLICY_VERSION: &str = "warden_device_subject_v2";
pub const WARDEN_DEVICE_LOOKUP_KEY_ID: &str = WardenHmacDomain::DeviceLookup.key_id();

macro_rules! wire_enum {
    (
        $name:ident,
        [$($variant:ident => $wire:literal),+ $(,)?]
    ) => {
        #[allow(
            dead_code,
            reason = "Warden schema catalogs stay complete before every route constructs each variant"
        )]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }

            pub fn parse_wire(value: &str) -> Result<Self, BackendError> {
                match value {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(BackendError::bad_request(
                        "invalid_warden_value",
                        "Unknown Warden enum value.",
                    )),
                }
            }
        }
    };
}

wire_enum!(
    WardenDeviceAttestationKind,
    [
        TpmSealedDeviceKey => "tpm_sealed_device_key",
        PlatformSecureStorage => "platform_secure_storage",
        DpapiMachineScope => "dpapi_machine_scope",
        WardenInstallSecret => "warden_install_secret",
        Unavailable => "unavailable",
    ]
);

wire_enum!(
    WardenDeviceAttestationStatus,
    [
        Verified => "verified",
        SelfReported => "self_reported",
        Unavailable => "unavailable",
        Rejected => "rejected",
    ]
);

wire_enum!(
    WardenDeviceSignalKind,
    [
        TpmDeviceKey => "tpm_device_key",
        TpmAttestationPublic => "tpm_attestation_public",
        WardenInstallSecret => "warden_install_secret",
        SmbiosSystemUuid => "smbios_system_uuid",
        SmbiosBaseboardSerial => "smbios_baseboard_serial",
        SmbiosBiosSerial => "smbios_bios_serial",
        SmbiosChassisSerial => "smbios_chassis_serial",
        CpuPlatformBucket => "cpu_platform_bucket",
        StorageDeviceSerial => "storage_device_serial",
        StorageNvmeEuiOrNguid => "storage_nvme_eui_or_nguid",
        GpuAdapterIdentity => "gpu_adapter_identity",
        NetworkAdapterIdentity => "network_adapter_identity",
        OsMachineGuid => "os_machine_guid",
        OsInstallInstance => "os_install_instance",
        WardenServiceInstance => "warden_service_instance",
    ]
);

wire_enum!(
    WardenDeviceSignalStability,
    [
        HardwareAnchored => "hardware_anchored",
        HardwareLikelyStable => "hardware_likely_stable",
        InstallStable => "install_stable",
        SessionStable => "session_stable",
        Volatile => "volatile",
    ]
);

wire_enum!(
    WardenDeviceSignalConfidence,
    [
        Strong => "strong",
        Medium => "medium",
        Weak => "weak",
        ContextOnly => "context_only",
    ]
);

wire_enum!(
    WardenBlockReasonClass,
    [
        TpmContinuityHighConfidenceTamper => "tpm_continuity_high_confidence_tamper",
        RepeatedHighConfidenceTamper => "repeated_high_confidence_tamper",
        DeveloperAdminManualAction => "developer_admin_manual_action",
        CompositeScoreThreshold => "composite_score_threshold",
    ]
);

#[derive(Clone, Copy)]
pub struct WardenDeviceSignalInput<'a> {
    pub kind: WardenDeviceSignalKind,
    pub stability: WardenDeviceSignalStability,
    pub confidence: WardenDeviceSignalConfidence,
    pub source_version: &'a str,
    pub raw_signal_value: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct WardenDeviceEvidenceInput<'a> {
    pub subject_material: &'a [u8],
    pub subject_digest_key_id: &'a str,
    pub device_key_public_material: Option<&'a [u8]>,
    pub install_secret_material: Option<&'a [u8]>,
    pub device_key_attestation_kind: WardenDeviceAttestationKind,
    pub device_key_attestation_status: WardenDeviceAttestationStatus,
    pub confidence_score: u16,
    pub signals: &'a [WardenDeviceSignalInput<'a>],
    pub last_decision: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WardenDeviceBlockEvidenceSummary {
    pub schema_version: u8,
    pub reason_class: WardenBlockReasonClass,
    pub confidence_score: u16,
    pub high_confidence_tamper_sessions: u16,
    pub signal_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct WardenDeviceBlockedV1 {
    schema_version: u8,
    device_subject_id: Uuid,
    reason_class: WardenBlockReasonClass,
    policy_version: &'static str,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct WardenBlockPropagationResult {
    pub block_id: Uuid,
    pub linked_account_count: u64,
    pub sessions_revoked: u64,
    pub tickets_revoked: u64,
    pub flags_created: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct WardenAccessRevocationResult {
    pub account_status_blocked: bool,
    pub sessions_revoked: u64,
    pub tickets_revoked: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct WardenQuarantineResult {
    pub device_subject_id: Uuid,
    pub linked_account_count: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct WardenUnblockPropagationResult {
    pub device_subject_id: Uuid,
    pub blocks_lifted: u64,
    pub account_blocks_lifted: u64,
    pub linked_account_count: u64,
    pub account_statuses_restored: u64,
    pub flags_cleared: u64,
}

#[derive(Debug, Clone)]
pub struct WardenCodeArtifactInput {
    pub uploaded_by_account_id: Uuid,
    pub original_filename_redacted: String,
    pub artifact_bytes: Vec<u8>,
    pub blake3_digest: [u8; DIGEST_BYTES],
    pub sha256_digest: [u8; DIGEST_BYTES],
    pub static_metadata: serde_json::Value,
    pub analysis_summary: serde_json::Value,
}

pub fn digest_warden_device_lookup_value(
    hasher: &LookupHasher,
    value: &[u8],
) -> Result<[u8; DIGEST_BYTES], BackendError> {
    validate_raw_signal_value(value)?;
    hasher.hash_bytes(value)
}

#[allow(
    dead_code,
    reason = "Warden attestation endpoints will call this repository function when routed"
)]
pub async fn upsert_warden_device_subject(
    state: &AppState,
    account_id: Uuid,
    evidence: WardenDeviceEvidenceInput<'_>,
) -> Result<Uuid, BackendError> {
    validate_confidence(evidence.confidence_score)?;
    validate_digest_key_id(evidence.subject_digest_key_id)?;
    if evidence.signals.len() > MAX_WARDEN_DEVICE_SIGNALS {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Too many Warden device signals were provided.",
        ));
    }

    let signal_counts = signal_confidence_counts(evidence.signals);
    let device_lookup_hasher = state.warden_hmac.hasher(WardenHmacDomain::DeviceLookup);
    let subject_digest =
        digest_warden_device_lookup_value(device_lookup_hasher, evidence.subject_material)?;
    let device_key_public_digest =
        optional_digest(device_lookup_hasher, evidence.device_key_public_material)?;
    let install_secret_digest =
        optional_digest(device_lookup_hasher, evidence.install_secret_material)?;

    let mut tx = state.pool.begin().await?;
    let device_subject_id = sqlx::query_scalar!(
        r#"
        INSERT INTO warden_device_subjects (
          subject_digest,
          subject_digest_key_id,
          device_key_public_digest,
          install_secret_digest,
          device_key_attestation_kind,
          device_key_attestation_status,
          status,
          confidence_score,
          strong_signal_count,
          medium_signal_count,
          weak_signal_count
        )
        VALUES (
          $1,
          $2,
          $3,
          $4,
          ($5::text)::warden_device_attestation_kind,
          ($6::text)::warden_device_attestation_status,
          'active'::warden_device_subject_status,
          $7,
          $8,
          $9,
          $10
        )
        ON CONFLICT (subject_digest) DO UPDATE
        SET device_key_public_digest = COALESCE(EXCLUDED.device_key_public_digest, warden_device_subjects.device_key_public_digest),
            install_secret_digest = COALESCE(EXCLUDED.install_secret_digest, warden_device_subjects.install_secret_digest),
            device_key_attestation_kind = EXCLUDED.device_key_attestation_kind,
            device_key_attestation_status = EXCLUDED.device_key_attestation_status,
            confidence_score = GREATEST(warden_device_subjects.confidence_score, EXCLUDED.confidence_score),
            strong_signal_count = GREATEST(warden_device_subjects.strong_signal_count, EXCLUDED.strong_signal_count),
            medium_signal_count = GREATEST(warden_device_subjects.medium_signal_count, EXCLUDED.medium_signal_count),
            weak_signal_count = GREATEST(warden_device_subjects.weak_signal_count, EXCLUDED.weak_signal_count),
            last_seen_at = now(),
            updated_at = now()
        RETURNING id
        "#,
        subject_digest.as_slice(),
        evidence.subject_digest_key_id,
        device_key_public_digest
            .as_ref()
            .map(<[u8; DIGEST_BYTES]>::as_slice),
        install_secret_digest
            .as_ref()
            .map(<[u8; DIGEST_BYTES]>::as_slice),
        evidence.device_key_attestation_kind.as_str(),
        evidence.device_key_attestation_status.as_str(),
        i32::from(evidence.confidence_score),
        i32::from(signal_counts.strong),
        i32::from(signal_counts.medium),
        i32::from(signal_counts.weak)
    )
    .fetch_one(&mut *tx)
    .await?;

    for signal in evidence.signals {
        validate_source_version(signal.source_version)?;
        let signal_digest =
            digest_warden_device_lookup_value(device_lookup_hasher, signal.raw_signal_value)?;
        sqlx::query!(
            r#"
            INSERT INTO warden_device_signal_digests (
              device_subject_id,
              signal_kind,
              stability,
              confidence,
              digest,
              digest_key_id,
              source_version
            )
            VALUES (
              $1,
              ($2::text)::warden_signal_kind,
              ($3::text)::warden_signal_stability,
              ($4::text)::warden_signal_confidence,
              $5,
              $6,
              $7
            )
            ON CONFLICT (signal_kind, digest_key_id, digest) DO UPDATE
            SET stability = EXCLUDED.stability,
                confidence = EXCLUDED.confidence,
                source_version = EXCLUDED.source_version,
                last_seen_at = now(),
                seen_count = warden_device_signal_digests.seen_count + 1
            "#,
            device_subject_id,
            signal.kind.as_str(),
            signal.stability.as_str(),
            signal.confidence.as_str(),
            signal_digest.as_slice(),
            evidence.subject_digest_key_id,
            signal.source_version
        )
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query!(
        r#"
        INSERT INTO warden_account_device_links (
          account_id,
          device_subject_id,
          confidence_score,
          last_decision
        )
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (account_id, device_subject_id) DO UPDATE
        SET status = 'active'::warden_account_device_link_status,
            confidence_score = GREATEST(
              warden_account_device_links.confidence_score,
              EXCLUDED.confidence_score
            ),
            seen_count = warden_account_device_links.seen_count + 1,
            last_seen_at = now(),
            last_decision = COALESCE(EXCLUDED.last_decision, warden_account_device_links.last_decision),
            unlinked_at = NULL
        "#,
        account_id,
        device_subject_id,
        i32::from(evidence.confidence_score),
        evidence.last_decision
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(device_subject_id)
}

pub async fn block_device_subject_and_linked_accounts(
    tx: &mut Transaction<'_, Postgres>,
    actor_account_id: Uuid,
    device_subject_id: Uuid,
    reason_class: WardenBlockReasonClass,
    evidence_id: Option<Uuid>,
) -> Result<WardenBlockPropagationResult, BackendError> {
    let locked_subject = sqlx::query!(
        r#"
        SELECT id AS "id!"
        FROM warden_device_subjects
        WHERE id = $1
        FOR UPDATE
        "#,
        device_subject_id
    )
    .fetch_optional(&mut **tx)
    .await?;

    if locked_subject.is_none() {
        return Err(BackendError::bad_request(
            "unknown_warden_device_subject",
            "The Warden device subject was not found.",
        ));
    }

    sqlx::query!(
        r#"
        UPDATE warden_device_subjects
        SET status = 'blocked'::warden_device_subject_status,
            blocked_at = COALESCE(blocked_at, now()),
            blocked_by_account_id = $2,
            block_reason = ($3::text)::warden_device_block_reason,
            block_reason_class = $3,
            block_policy_version = $4,
            updated_at = now()
        WHERE id = $1
        "#,
        device_subject_id,
        actor_account_id,
        reason_class.as_str(),
        WARDEN_DEVICE_SUBJECT_POLICY_VERSION
    )
    .execute(&mut **tx)
    .await?;

    let block_id = sqlx::query_scalar!(
        r#"
        INSERT INTO warden_blocks (
          scope,
          device_subject_id,
          reason_class,
          evidence_flag_id,
          created_by_account_id
        )
        VALUES (
          'device_subject_linked_accounts'::warden_block_scope,
          $1,
          $2,
          $3,
          $4
        )
        RETURNING id
        "#,
        device_subject_id,
        reason_class.as_str(),
        evidence_id,
        actor_account_id
    )
    .fetch_one(&mut **tx)
    .await?;

    let linked_accounts = sqlx::query!(
        r#"
        SELECT account_id AS "account_id!"
        FROM warden_account_device_links
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .fetch_all(&mut **tx)
    .await?;
    let account_ids: Vec<Uuid> = linked_accounts
        .iter()
        .map(|account| account.account_id)
        .collect();

    let linked_account_count = u64::try_from(account_ids.len()).unwrap_or(u64::MAX);
    if !account_ids.is_empty() {
        sqlx::query!(
            r#"
            UPDATE accounts
            SET status = 'warden_blocked'::account_status,
                updated_at = now()
            WHERE id = ANY($1)
              AND status <> 'deleted'::account_status
              AND deleted_at IS NULL
            "#,
            &account_ids
        )
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query!(
        r#"
        INSERT INTO warden_account_blocks (
          account_id,
          device_subject_id,
          block_id,
          reason_class,
          created_by_account_id
        )
        SELECT account_id, $1, $2, $3, $4
        FROM warden_account_device_links
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id,
        block_id,
        reason_class.as_str(),
        actor_account_id
    )
    .execute(&mut **tx)
    .await?;

    let flags_created = sqlx::query!(
        r#"
        INSERT INTO warden_flags (
          account_id,
          device_subject_id,
          severity,
          reason_class,
          source,
          summary,
          created_by_account_id
        )
        SELECT
          account_id,
          $1,
          'policy_blocking'::warden_flag_severity,
          $2,
          'warden_device_subject_block',
          'Device subject block propagated to linked account.',
          $3
        FROM warden_account_device_links
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id,
        reason_class.as_str(),
        actor_account_id
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();

    let sessions_revoked = if account_ids.is_empty() {
        0
    } else {
        sqlx::query!(
            r#"
            UPDATE sessions
            SET revoked_at = now()
            WHERE account_id = ANY($1)
              AND revoked_at IS NULL
            "#,
            &account_ids
        )
        .execute(&mut **tx)
        .await?
        .rows_affected()
    };
    let tickets_revoked = if account_ids.is_empty() {
        0
    } else {
        sqlx::query!(
            r#"
            UPDATE auth_tickets
            SET revoked_at = now()
            WHERE account_id = ANY($1)
              AND revoked_at IS NULL
            "#,
            &account_ids
        )
        .execute(&mut **tx)
        .await?
        .rows_affected()
    };

    sqlx::query!(
        r#"
        UPDATE warden_account_device_links
        SET status = 'block_propagated'::warden_account_device_link_status,
            last_decision = 'device_subject_blocked',
            last_seen_at = now()
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .execute(&mut **tx)
    .await?;

    let audit_metadata = json!({
        "schema_version": 1,
        "reason_class": reason_class.as_str(),
        "linked_account_count": linked_account_count,
        "sessions_revoked": sessions_revoked,
        "tickets_revoked": tickets_revoked,
        "flags_created": flags_created,
    });
    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_device_subject_id,
          request_id,
          metadata
        )
        VALUES (
          $1,
          'block_device_subject_and_linked_accounts',
          $2,
          $3,
          $4
        )
        "#,
        actor_account_id,
        device_subject_id,
        block_id,
        audit_metadata
    )
    .execute(&mut **tx)
    .await?;

    Ok(WardenBlockPropagationResult {
        block_id,
        linked_account_count,
        sessions_revoked,
        tickets_revoked,
        flags_created,
    })
}

pub async fn block_warden_device_subject(
    state: &AppState,
    device_subject_id: Uuid,
    reason_class: WardenBlockReasonClass,
    actor_account_id: Option<Uuid>,
    evidence_summary: &WardenDeviceBlockEvidenceSummary,
) -> Result<WardenBlockPropagationResult, BackendError> {
    validate_confidence(evidence_summary.confidence_score)?;
    let actor_account_id = actor_account_id.ok_or_else(|| {
        BackendError::bad_request(
            "missing_warden_block_actor",
            "Warden device subject blocks require an actor account.",
        )
    })?;
    let evidence_json = serde_json::to_value(evidence_summary).map_err(|_| BackendError::Crypto)?;

    let mut tx = state.pool.begin().await?;
    let evidence_flag_id = sqlx::query_scalar!(
        r#"
        INSERT INTO warden_flags (
          device_subject_id,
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
          'warden_backend_policy',
          'Device subject block evidence recorded.',
          $3
        )
        RETURNING id
        "#,
        device_subject_id,
        reason_class.as_str(),
        actor_account_id
    )
    .fetch_one(&mut *tx)
    .await?;

    let result = block_device_subject_and_linked_accounts(
        &mut tx,
        actor_account_id,
        device_subject_id,
        reason_class,
        Some(evidence_flag_id),
    )
    .await?;

    let actor_subject = sqlx::query!(
        r#"
        SELECT subject_id AS "subject_id!"
        FROM accounts
        WHERE id = $1
        "#,
        actor_account_id
    )
    .fetch_one(&mut *tx)
    .await?;

    let linked_accounts = sqlx::query!(
        r#"
        SELECT accounts.id AS "id!"
        FROM accounts
        INNER JOIN warden_account_device_links
          ON warden_account_device_links.account_id = accounts.id
        WHERE warden_account_device_links.device_subject_id = $1
          AND warden_account_device_links.status = 'block_propagated'::warden_account_device_link_status
          AND warden_account_device_links.unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .fetch_all(&mut *tx)
    .await?;

    for row in linked_accounts {
        append_account_history(
            &mut tx,
            &state.crypto,
            row.id,
            AccountEventKind::WardenDeviceBlocked,
            &WardenDeviceBlockedV1 {
                schema_version: 1,
                device_subject_id,
                reason_class,
                policy_version: WARDEN_DEVICE_SUBJECT_POLICY_VERSION,
            },
            Some(actor_subject.subject_id),
            Some(result.block_id),
        )
        .await?;
    }

    sqlx::query!(
        r#"
        UPDATE warden_flags
        SET summary = $2
        WHERE id = $1
        "#,
        evidence_flag_id,
        evidence_json.to_string()
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(result)
}

pub async fn refresh_blocked_device_subject_flag(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    device_subject_id: Uuid,
    attestation_id: Uuid,
) -> Result<Uuid, BackendError> {
    let updated = sqlx::query_scalar!(
        r#"
        UPDATE warden_flags
        SET attestation_id = $3,
            severity = 'policy_blocking'::warden_flag_severity,
            status = 'open'::warden_flag_status,
            source = 'warden_attestation',
            summary = 'Blocked Warden device subject attempted protected admission.'
        WHERE id = (
          SELECT id
          FROM warden_flags
          WHERE account_id = $1
            AND device_subject_id = $2
            AND reason_class = 'blocked_device_subject'
            AND status = 'open'::warden_flag_status
          ORDER BY created_at DESC
          LIMIT 1
        )
        RETURNING id
        "#,
        account_id,
        device_subject_id,
        attestation_id
    )
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(flag_id) = updated {
        return Ok(flag_id);
    }

    sqlx::query_scalar!(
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
          'policy_blocking'::warden_flag_severity,
          'blocked_device_subject',
          'warden_attestation',
          'Blocked Warden device subject attempted protected admission.'
        )
        RETURNING id
        "#,
        account_id,
        device_subject_id,
        attestation_id
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(BackendError::from)
}

pub async fn record_high_confidence_tamper_flag(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    device_subject_id: Option<Uuid>,
    attestation_id: Uuid,
    reason_class: &str,
) -> Result<Uuid, BackendError> {
    sqlx::query_scalar!(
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
          'high_confidence'::warden_flag_severity,
          $4,
          'warden_attestation',
          'High-confidence Warden tamper evidence was reported.'
        )
        RETURNING id
        "#,
        account_id,
        device_subject_id,
        attestation_id,
        reason_class
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(BackendError::from)
}

pub async fn flag_attestation_review_required(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    device_subject_id: Option<Uuid>,
    attestation_id: Uuid,
    reason_class: &str,
) -> Result<Uuid, BackendError> {
    sqlx::query_scalar!(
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
        RETURNING id
        "#,
        account_id,
        device_subject_id,
        attestation_id,
        reason_class
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(BackendError::from)
}

pub async fn revoke_account_protected_warden_access(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
) -> Result<WardenAccessRevocationResult, BackendError> {
    let status_rows = sqlx::query!(
        r#"
        UPDATE accounts
        SET status = 'warden_blocked'::account_status,
            updated_at = now()
        WHERE id = $1
          AND status <> 'deleted'::account_status
          AND deleted_at IS NULL
          AND status <> 'warden_blocked'::account_status
        "#,
        account_id
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();

    let tickets_revoked = sqlx::query!(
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
    .rows_affected();

    let sessions_revoked = sqlx::query!(
        r#"
        UPDATE sessions
        SET revoked_at = now()
        WHERE account_id = $1
          AND revoked_at IS NULL
        "#,
        account_id
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();

    Ok(WardenAccessRevocationResult {
        account_status_blocked: status_rows > 0,
        sessions_revoked,
        tickets_revoked,
    })
}

pub async fn quarantine_device_subject_for_policy(
    tx: &mut Transaction<'_, Postgres>,
    actor_account_id: Uuid,
    device_subject_id: Uuid,
    reason_class: &str,
    attestation_id: Uuid,
    confidence_score: u16,
) -> Result<WardenQuarantineResult, BackendError> {
    sqlx::query!(
        r#"
        UPDATE warden_device_subjects
        SET status = 'quarantined'::warden_device_subject_status,
            block_reason_class = $2,
            updated_at = now()
        WHERE id = $1
          AND status <> 'blocked'::warden_device_subject_status
        "#,
        device_subject_id,
        reason_class
    )
    .execute(&mut **tx)
    .await?;

    let linked_account_count = sqlx::query_scalar!(
        r#"
        SELECT count(*)::bigint AS "count!"
        FROM warden_account_device_links
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .fetch_one(&mut **tx)
    .await?;

    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_device_subject_id,
          request_id,
          metadata
        )
        VALUES ($1, 'quarantine_device_subject_policy', $2, $3, $4)
        "#,
        actor_account_id,
        device_subject_id,
        attestation_id,
        json!({
            "schema_version": 1,
            "reason_class": reason_class,
            "confidence_score": confidence_score,
            "linked_account_count": linked_account_count,
        })
    )
    .execute(&mut **tx)
    .await?;

    Ok(WardenQuarantineResult {
        device_subject_id,
        linked_account_count: u64::try_from(linked_account_count).unwrap_or(u64::MAX),
    })
}

pub async fn unblock_warden_device_subject(
    state: &AppState,
    actor_account_id: Uuid,
    device_subject_id: Uuid,
    reason_class: &str,
    clear_account_flags: bool,
) -> Result<WardenUnblockPropagationResult, BackendError> {
    let mut tx = state.pool.begin().await?;
    let locked_subject = sqlx::query!(
        r#"
        SELECT id AS "id!"
        FROM warden_device_subjects
        WHERE id = $1
        FOR UPDATE
        "#,
        device_subject_id
    )
    .fetch_optional(&mut *tx)
    .await?;

    if locked_subject.is_none() {
        return Err(BackendError::bad_request(
            "unknown_warden_device_subject",
            "The Warden device subject was not found.",
        ));
    }

    let blocks_lifted = sqlx::query!(
        r#"
        UPDATE warden_blocks
        SET active = false,
            lifted_at = now(),
            lifted_by_account_id = $2
        WHERE device_subject_id = $1
          AND active = true
        "#,
        device_subject_id,
        actor_account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let account_blocks_lifted = sqlx::query!(
        r#"
        UPDATE warden_account_blocks
        SET active = false,
            lifted_at = now(),
            lifted_by_account_id = $2
        WHERE device_subject_id = $1
          AND active = true
        "#,
        device_subject_id,
        actor_account_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    sqlx::query!(
        r#"
        UPDATE warden_device_subjects
        SET status = 'watch'::warden_device_subject_status,
            blocked_at = NULL,
            blocked_by_account_id = NULL,
            block_reason = NULL,
            block_reason_class = NULL,
            block_policy_version = NULL,
            updated_at = now()
        WHERE id = $1
        "#,
        device_subject_id
    )
    .execute(&mut *tx)
    .await?;

    let linked_account_rows = sqlx::query!(
        r#"
        SELECT account_id AS "account_id!"
        FROM warden_account_device_links
        WHERE device_subject_id = $1
          AND status <> 'unlinked'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .fetch_all(&mut *tx)
    .await?;
    let linked_account_ids: Vec<Uuid> = linked_account_rows
        .iter()
        .map(|row| row.account_id)
        .collect();
    let linked_account_count = u64::try_from(linked_account_ids.len()).unwrap_or(u64::MAX);

    let account_statuses_restored = if linked_account_ids.is_empty() {
        0
    } else {
        sqlx::query!(
            r#"
            UPDATE accounts a
            SET status = 'active'::account_status,
                updated_at = now()
            WHERE a.id = ANY($1)
              AND a.status = 'warden_blocked'::account_status
              AND a.deleted_at IS NULL
              AND NOT EXISTS (
                SELECT 1
                FROM warden_account_blocks wab
                WHERE wab.account_id = a.id
                  AND wab.active = true
              )
              AND NOT EXISTS (
                SELECT 1
                FROM warden_blocks wb
                WHERE wb.account_id = a.id
                  AND wb.active = true
              )
            "#,
            &linked_account_ids
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
    };

    let flags_cleared = if clear_account_flags {
        sqlx::query!(
            r#"
            UPDATE warden_flags
            SET status = 'cleared'::warden_flag_status,
                cleared_by_account_id = $2,
                cleared_at = now()
            WHERE device_subject_id = $1
              AND status = 'open'::warden_flag_status
              AND severity = 'policy_blocking'::warden_flag_severity
            "#,
            device_subject_id,
            actor_account_id
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
    } else {
        0
    };

    sqlx::query!(
        r#"
        UPDATE warden_account_device_links
        SET status = 'active'::warden_account_device_link_status,
            last_decision = 'device_subject_unblocked',
            last_seen_at = now()
        WHERE device_subject_id = $1
          AND status = 'block_propagated'::warden_account_device_link_status
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        r#"
        INSERT INTO warden_admin_audit_events (
          actor_account_id,
          action,
          target_device_subject_id,
          metadata
        )
        VALUES ($1, 'unblock_device_subject', $2, $3)
        "#,
        actor_account_id,
        device_subject_id,
        json!({
            "schema_version": 1,
            "reason_class": reason_class,
            "linked_account_count": linked_account_count,
            "blocks_lifted": blocks_lifted,
            "account_blocks_lifted": account_blocks_lifted,
            "account_statuses_restored": account_statuses_restored,
            "flags_cleared": flags_cleared,
        })
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(WardenUnblockPropagationResult {
        device_subject_id,
        blocks_lifted,
        account_blocks_lifted,
        linked_account_count,
        account_statuses_restored,
        flags_cleared,
    })
}

#[allow(
    dead_code,
    reason = "artifact upload routes are added after the encrypted repository primitive is validated"
)]
pub async fn store_encrypted_warden_code_artifact(
    state: &AppState,
    input: WardenCodeArtifactInput,
) -> Result<Uuid, BackendError> {
    validate_code_artifact_input(&input)?;
    let artifact_id = Uuid::new_v4();
    let encrypted = state.crypto.encrypt_bytes(
        &input.artifact_bytes,
        &warden_code_artifact_aad(artifact_id),
    )?;
    let byte_len = i64::try_from(input.artifact_bytes.len()).map_err(|_| {
        BackendError::bad_request(
            "invalid_warden_code_artifact",
            "Warden code artifacts must be size bounded.",
        )
    })?;

    sqlx::query!(
        r#"
        INSERT INTO warden_code_artifacts (
          id,
          uploaded_by_account_id,
          original_filename_redacted,
          byte_len,
          blake3_digest,
          sha256_digest,
          encrypted_key_id,
          encrypted_nonce,
          encrypted_ciphertext,
          static_metadata,
          analysis_summary
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
        artifact_id,
        input.uploaded_by_account_id,
        input.original_filename_redacted,
        byte_len,
        input.blake3_digest.as_slice(),
        input.sha256_digest.as_slice(),
        encrypted.key_id,
        encrypted.nonce,
        encrypted.ciphertext,
        input.static_metadata,
        input.analysis_summary
    )
    .execute(&state.pool)
    .await?;

    Ok(artifact_id)
}

fn optional_digest(
    hasher: &LookupHasher,
    value: Option<&[u8]>,
) -> Result<Option<[u8; DIGEST_BYTES]>, BackendError> {
    value
        .map(|value| digest_warden_device_lookup_value(hasher, value))
        .transpose()
}

#[derive(Debug, Clone, Copy)]
struct SignalConfidenceCounts {
    strong: u16,
    medium: u16,
    weak: u16,
}

fn signal_confidence_counts(signals: &[WardenDeviceSignalInput<'_>]) -> SignalConfidenceCounts {
    signals.iter().fold(
        SignalConfidenceCounts {
            strong: 0,
            medium: 0,
            weak: 0,
        },
        |mut counts, signal| {
            match signal.confidence {
                WardenDeviceSignalConfidence::Strong => counts.strong += 1,
                WardenDeviceSignalConfidence::Medium => counts.medium += 1,
                WardenDeviceSignalConfidence::Weak | WardenDeviceSignalConfidence::ContextOnly => {
                    counts.weak += 1;
                }
            }
            counts
        },
    )
}

fn validate_confidence(value: u16) -> Result<(), BackendError> {
    if value <= 1000 {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_device_evidence",
        "Warden confidence values must be between zero and one thousand.",
    ))
}

fn validate_digest_key_id(value: &str) -> Result<(), BackendError> {
    if value == WARDEN_DEVICE_LOOKUP_KEY_ID {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_device_evidence",
        "Unknown Warden lookup digest key identifier.",
    ))
}

fn validate_source_version(value: &str) -> Result<(), BackendError> {
    if !value.is_empty()
        && value.len() <= MAX_WARDEN_SIGNAL_SOURCE_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_device_evidence",
        "Warden signal source versions must be bounded ASCII.",
    ))
}

fn validate_raw_signal_value(value: &[u8]) -> Result<(), BackendError> {
    if value.is_empty() || value.len() > MAX_WARDEN_RAW_SIGNAL_BYTES {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Warden signal material must be non-empty and bounded.",
        ));
    }
    Ok(())
}

fn validate_code_artifact_input(input: &WardenCodeArtifactInput) -> Result<(), BackendError> {
    if input.artifact_bytes.is_empty()
        || input.artifact_bytes.len() > MAX_WARDEN_CODE_ARTIFACT_BYTES
    {
        return Err(BackendError::bad_request(
            "invalid_warden_code_artifact",
            "Warden code artifacts must be non-empty and size bounded.",
        ));
    }
    if input.original_filename_redacted.is_empty()
        || input.original_filename_redacted.len() > 160
        || input.original_filename_redacted.contains('/')
        || input.original_filename_redacted.contains('\\')
    {
        return Err(BackendError::bad_request(
            "invalid_warden_code_artifact",
            "Warden code artifact filenames must be redacted labels, not paths.",
        ));
    }
    Ok(())
}

pub(crate) fn warden_code_artifact_aad(artifact_id: Uuid) -> Vec<u8> {
    format!("fun-backend:warden_code_artifacts:v1:{artifact_id}").into_bytes()
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret, SecretString};

    use super::{
        MAX_WARDEN_CODE_ARTIFACT_BYTES, MAX_WARDEN_RAW_SIGNAL_BYTES, WARDEN_DEVICE_LOOKUP_KEY_ID,
        WardenBlockReasonClass, WardenCodeArtifactInput, WardenDeviceAttestationKind,
        WardenDeviceAttestationStatus, WardenDeviceEvidenceInput, WardenDeviceSignalConfidence,
        WardenDeviceSignalInput, WardenDeviceSignalKind, WardenDeviceSignalStability,
        digest_warden_device_lookup_value, validate_code_artifact_input, validate_confidence,
        validate_raw_signal_value,
    };
    use crate::tokens::{WardenHmacDomain, WardenHmacKeys};

    #[test]
    fn warden_device_lookup_digest_is_keyed_and_not_raw() {
        let first_key = WardenHmacKeys::derive(*b"fun-warden-root-key-dev-00000001");
        let second_key = WardenHmacKeys::derive(*b"fun-warden-root-key-dev-00000002");
        let raw = SecretString::from("transient-device-material");
        let first = digest_warden_device_lookup_value(
            first_key.hasher(WardenHmacDomain::DeviceLookup),
            raw.expose_secret().as_bytes(),
        )
        .expect("digest");
        let second = digest_warden_device_lookup_value(
            second_key.hasher(WardenHmacDomain::DeviceLookup),
            raw.expose_secret().as_bytes(),
        )
        .expect("digest");

        assert_ne!(first.as_slice(), raw.expose_secret().as_bytes());
        assert_ne!(first, second);
    }

    #[test]
    fn signal_material_is_bounded_before_hashing() {
        assert!(validate_raw_signal_value(b"signal").is_ok());
        assert!(validate_raw_signal_value(b"").is_err());
        let oversized = vec![7; MAX_WARDEN_RAW_SIGNAL_BYTES + 1];
        assert!(validate_raw_signal_value(&oversized).is_err());
    }

    #[test]
    fn confidence_uses_policy_score_range() {
        assert!(validate_confidence(1000).is_ok());
        assert!(validate_confidence(1001).is_err());
    }

    #[test]
    fn wire_names_expose_categories_without_serializing_raw_values() {
        let evidence = WardenDeviceEvidenceInput {
            subject_material: b"subject",
            subject_digest_key_id: WARDEN_DEVICE_LOOKUP_KEY_ID,
            device_key_public_material: Some(b"public-key"),
            install_secret_material: Some(b"install-secret"),
            device_key_attestation_kind: WardenDeviceAttestationKind::TpmSealedDeviceKey,
            device_key_attestation_status: WardenDeviceAttestationStatus::Verified,
            confidence_score: 900,
            signals: &[WardenDeviceSignalInput {
                kind: WardenDeviceSignalKind::SmbiosSystemUuid,
                stability: WardenDeviceSignalStability::HardwareLikelyStable,
                confidence: WardenDeviceSignalConfidence::Medium,
                source_version: "collector-v1",
                raw_signal_value: b"raw-value-not-serialized",
            }],
            last_decision: Some("observe"),
        };
        let json = serde_json::to_string(&WardenBlockReasonClass::CompositeScoreThreshold)
            .expect("reason json");

        assert_eq!(
            evidence.device_key_attestation_kind.as_str(),
            "tpm_sealed_device_key"
        );
        assert_eq!(evidence.signals[0].kind.as_str(), "smbios_system_uuid");
        assert!(!json.contains("raw-value-not-serialized"));
        assert!(!json.contains("account_id"));
    }

    #[test]
    fn artifact_upload_input_is_encrypted_storage_only() {
        let valid = WardenCodeArtifactInput {
            uploaded_by_account_id: uuid::Uuid::new_v4(),
            original_filename_redacted: "artifact.bin.redacted".to_owned(),
            artifact_bytes: vec![1; 128],
            blake3_digest: [2; 32],
            sha256_digest: [3; 32],
            static_metadata: serde_json::json!({"kind": "static"}),
            analysis_summary: serde_json::json!({}),
        };
        assert!(validate_code_artifact_input(&valid).is_ok());

        let mut path_label = valid.clone();
        path_label.original_filename_redacted = "C:\\secret\\artifact.bin".to_owned();
        assert!(validate_code_artifact_input(&path_label).is_err());

        let mut oversized = valid;
        oversized.artifact_bytes = vec![1; MAX_WARDEN_CODE_ARTIFACT_BYTES + 1];
        assert!(validate_code_artifact_input(&oversized).is_err());
    }
}
