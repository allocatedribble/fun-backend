use serde::Serialize;
use uuid::Uuid;

use crate::{
    error::BackendError, history::append_account_history, model::AccountEventKind, state::AppState,
    tokens::LookupHasher,
};

const DIGEST_BYTES: usize = 32;
const MAX_WARDEN_DEVICE_SIGNALS: usize = 24;
const MAX_WARDEN_RAW_SIGNAL_BYTES: usize = 4096;
pub const WARDEN_DEVICE_SUBJECT_POLICY_VERSION: &str = "warden_device_subject_v1";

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
        DeviceKeyPublic => "device_key_public",
        TpmAttestedPublicMaterial => "tpm_attested_public_material",
        WardenInstallContinuity => "warden_install_continuity",
        FirmwareDmiBundle => "firmware_dmi_bundle",
        CpuPlatformBucket => "cpu_platform_bucket",
        StorageDeviceBundle => "storage_device_bundle",
        StorageBootVolume => "storage_boot_volume",
        GpuAdapterBundle => "gpu_adapter_bundle",
        NetworkAdapterBundle => "network_adapter_bundle",
        OsInstallInstance => "os_install_instance",
        WardenServiceInstance => "warden_service_instance",
        SecureBootState => "secure_boot_state",
        PackageDigestMismatch => "package_digest_mismatch",
        ExecutableDigestMismatch => "executable_digest_mismatch",
        ProtectedBundleDigestMismatch => "protected_bundle_digest_mismatch",
        IntegrityMeshFailure => "integrity_mesh_failure",
        StaleOrReplayedChallenge => "stale_or_replayed_challenge",
        DriverUnavailable => "driver_unavailable",
        DriverUnhealthy => "driver_unhealthy",
        ProcessProtectionUnavailable => "process_protection_unavailable",
        SuspiciousRuntimeCounter => "suspicious_runtime_counter",
        ServiceRestartDuringProtectedSession => "service_restart_during_protected_session",
        ImpossibleLoaderState => "impossible_loader_state",
        ProtectedRegionFailureCount => "protected_region_failure_count",
    ]
);

wire_enum!(
    WardenDeviceBlockReason,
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
    pub raw_signal_value: &'a [u8],
    pub quality_weight: u8,
}

#[derive(Clone, Copy)]
pub struct WardenDeviceEvidenceInput<'a> {
    pub subject_material: &'a [u8],
    pub device_key_public_material: Option<&'a [u8]>,
    pub install_secret_material: Option<&'a [u8]>,
    pub device_key_attestation_kind: WardenDeviceAttestationKind,
    pub device_key_attestation_status: WardenDeviceAttestationStatus,
    pub confidence_score: u8,
    pub signals: &'a [WardenDeviceSignalInput<'a>],
}

#[derive(Debug, Clone, Serialize)]
pub struct WardenDeviceBlockEvidenceSummary {
    pub schema_version: u8,
    pub reason: WardenDeviceBlockReason,
    pub confidence_score: u8,
    pub high_confidence_tamper_sessions: u16,
    pub signal_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct WardenDeviceBlockedV1 {
    schema_version: u8,
    device_subject_id: Uuid,
    reason: WardenDeviceBlockReason,
    policy_version: &'static str,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct WardenDeviceBlockOutcome {
    pub block_id: Uuid,
    pub linked_account_count: u64,
    pub revoked_session_count: u64,
    pub revoked_ticket_count: u64,
}

pub fn digest_warden_lookup_value(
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
    if evidence.signals.len() > MAX_WARDEN_DEVICE_SIGNALS {
        return Err(BackendError::bad_request(
            "invalid_warden_device_evidence",
            "Too many Warden device signals were provided.",
        ));
    }

    let subject_digest =
        digest_warden_lookup_value(&state.warden_lookup_hasher, evidence.subject_material)?;
    let device_key_public_digest = optional_digest(
        &state.warden_lookup_hasher,
        evidence.device_key_public_material,
    )?;
    let install_secret_digest = optional_digest(
        &state.warden_lookup_hasher,
        evidence.install_secret_material,
    )?;

    let mut tx = state.pool.begin().await?;
    let device_subject_id = sqlx::query_scalar!(
        r#"
        INSERT INTO warden_device_subjects (
          subject_digest,
          device_key_public_digest,
          install_secret_digest,
          device_key_attestation_kind,
          device_key_attestation_status,
          confidence_score
        )
        VALUES (
          $1,
          $2,
          $3,
          ($4::text)::warden_device_attestation_kind,
          ($5::text)::warden_device_attestation_status,
          $6
        )
        ON CONFLICT (subject_digest) DO UPDATE
        SET device_key_public_digest = COALESCE(EXCLUDED.device_key_public_digest, warden_device_subjects.device_key_public_digest),
            install_secret_digest = COALESCE(EXCLUDED.install_secret_digest, warden_device_subjects.install_secret_digest),
            device_key_attestation_kind = EXCLUDED.device_key_attestation_kind,
            device_key_attestation_status = EXCLUDED.device_key_attestation_status,
            confidence_score = GREATEST(warden_device_subjects.confidence_score, EXCLUDED.confidence_score),
            last_seen_at = now()
        RETURNING id
        "#,
        subject_digest.as_slice(),
        device_key_public_digest
            .as_ref()
            .map(<[u8; DIGEST_BYTES]>::as_slice),
        install_secret_digest
            .as_ref()
            .map(<[u8; DIGEST_BYTES]>::as_slice),
        evidence.device_key_attestation_kind.as_str(),
        evidence.device_key_attestation_status.as_str(),
        i16::from(evidence.confidence_score)
    )
    .fetch_one(&mut *tx)
    .await?;

    for signal in evidence.signals {
        validate_confidence(signal.quality_weight)?;
        let signal_digest =
            digest_warden_lookup_value(&state.warden_lookup_hasher, signal.raw_signal_value)?;
        sqlx::query!(
            r#"
            INSERT INTO warden_device_signal_digests (
              device_subject_id,
              signal_kind,
              signal_digest,
              quality_weight
            )
            VALUES ($1, ($2::text)::warden_device_signal_kind, $3, $4)
            ON CONFLICT (device_subject_id, signal_kind, signal_digest) DO UPDATE
            SET quality_weight = GREATEST(
                  warden_device_signal_digests.quality_weight,
                  EXCLUDED.quality_weight
                ),
                last_seen_at = now()
            "#,
            device_subject_id,
            signal.kind.as_str(),
            signal_digest.as_slice(),
            i16::from(signal.quality_weight)
        )
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query!(
        r#"
        INSERT INTO warden_account_device_links (
          account_id,
          device_subject_id,
          confidence_score
        )
        VALUES ($1, $2, $3)
        ON CONFLICT (account_id, device_subject_id) DO UPDATE
        SET status = 'active'::warden_account_device_link_status,
            confidence_score = GREATEST(
              warden_account_device_links.confidence_score,
              EXCLUDED.confidence_score
            ),
            last_seen_at = now(),
            unlinked_at = NULL
        "#,
        account_id,
        device_subject_id,
        i16::from(evidence.confidence_score)
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(device_subject_id)
}

#[allow(
    dead_code,
    reason = "Warden block propagation is called by policy routes once admin/service endpoints land"
)]
pub async fn block_warden_device_subject(
    state: &AppState,
    device_subject_id: Uuid,
    reason: WardenDeviceBlockReason,
    actor_account_id: Option<Uuid>,
    evidence_summary: &WardenDeviceBlockEvidenceSummary,
) -> Result<WardenDeviceBlockOutcome, BackendError> {
    validate_confidence(evidence_summary.confidence_score)?;
    let evidence_json = serde_json::to_value(evidence_summary).map_err(|_| BackendError::Crypto)?;
    let mut tx = state.pool.begin().await?;
    let block_id = sqlx::query_scalar!(
        r#"
        INSERT INTO warden_device_blocks (
          device_subject_id,
          reason,
          actor_account_id,
          policy_version,
          evidence_summary
        )
        VALUES ($1, ($2::text)::warden_device_block_reason, $3, $4, $5)
        RETURNING id
        "#,
        device_subject_id,
        reason.as_str(),
        actor_account_id,
        WARDEN_DEVICE_SUBJECT_POLICY_VERSION,
        evidence_json
    )
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query!(
        r#"
        UPDATE warden_device_subjects
        SET blocked_at = COALESCE(blocked_at, now()),
            block_reason = ($2::text)::warden_device_block_reason,
            block_policy_version = $3
        WHERE id = $1
        "#,
        device_subject_id,
        reason.as_str(),
        WARDEN_DEVICE_SUBJECT_POLICY_VERSION
    )
    .execute(&mut *tx)
    .await?;

    let linked_accounts = sqlx::query!(
        r#"
        UPDATE accounts
        SET status = 'warden_blocked'::account_status,
            updated_at = now()
        WHERE id IN (
          SELECT account_id
          FROM warden_account_device_links
          WHERE device_subject_id = $1
            AND status <> 'unlinked'
            AND unlinked_at IS NULL
        )
          AND status <> 'deleted'
          AND deleted_at IS NULL
        RETURNING id AS "id!", subject_id AS "subject_id!"
        "#,
        device_subject_id
    )
    .fetch_all(&mut *tx)
    .await?;

    let account_ids: Vec<Uuid> = linked_accounts.iter().map(|row| row.id).collect();
    let revoked_session_count = if account_ids.is_empty() {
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
        .execute(&mut *tx)
        .await?
        .rows_affected()
    };
    let revoked_ticket_count = if account_ids.is_empty() {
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
        .execute(&mut *tx)
        .await?
        .rows_affected()
    };

    sqlx::query!(
        r#"
        UPDATE warden_account_device_links
        SET status = 'block_propagated'::warden_account_device_link_status,
            last_seen_at = now()
        WHERE device_subject_id = $1
          AND status <> 'unlinked'
          AND unlinked_at IS NULL
        "#,
        device_subject_id
    )
    .execute(&mut *tx)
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
                reason,
                policy_version: WARDEN_DEVICE_SUBJECT_POLICY_VERSION,
            },
            Some(row.subject_id),
            Some(block_id),
        )
        .await?;
    }

    let linked_account_count = account_ids.len() as u64;
    sqlx::query!(
        r#"
        UPDATE warden_device_blocks
        SET linked_account_count = $2,
            revoked_session_count = $3,
            revoked_ticket_count = $4
        WHERE id = $1
        "#,
        block_id,
        i32::try_from(linked_account_count).unwrap_or(i32::MAX),
        i32::try_from(revoked_session_count).unwrap_or(i32::MAX),
        i32::try_from(revoked_ticket_count).unwrap_or(i32::MAX)
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(WardenDeviceBlockOutcome {
        block_id,
        linked_account_count,
        revoked_session_count,
        revoked_ticket_count,
    })
}

fn optional_digest(
    hasher: &LookupHasher,
    value: Option<&[u8]>,
) -> Result<Option<[u8; DIGEST_BYTES]>, BackendError> {
    value
        .map(|value| digest_warden_lookup_value(hasher, value))
        .transpose()
}

fn validate_confidence(value: u8) -> Result<(), BackendError> {
    if value <= 100 {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_device_evidence",
        "Warden confidence values must be between zero and one hundred.",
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

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret, SecretString};

    use super::{
        MAX_WARDEN_RAW_SIGNAL_BYTES, WardenDeviceAttestationKind, WardenDeviceAttestationStatus,
        WardenDeviceBlockReason, WardenDeviceEvidenceInput, WardenDeviceSignalInput,
        WardenDeviceSignalKind, digest_warden_lookup_value, validate_raw_signal_value,
    };
    use crate::tokens::LookupHasher;

    #[test]
    fn warden_lookup_digest_is_keyed_and_not_raw() {
        let first_key = LookupHasher::new(*b"fun-warden-dev-lookup-key-000001");
        let second_key = LookupHasher::new(*b"fun-warden-dev-lookup-key-000002");
        let raw = SecretString::from("transient-device-material");
        let first =
            digest_warden_lookup_value(&first_key, raw.expose_secret().as_bytes()).expect("digest");
        let second = digest_warden_lookup_value(&second_key, raw.expose_secret().as_bytes())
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
    fn wire_names_expose_categories_without_raw_identity_labels() {
        let evidence = WardenDeviceEvidenceInput {
            subject_material: b"subject",
            device_key_public_material: Some(b"public-key"),
            install_secret_material: Some(b"install-secret"),
            device_key_attestation_kind: WardenDeviceAttestationKind::TpmSealedDeviceKey,
            device_key_attestation_status: WardenDeviceAttestationStatus::Verified,
            confidence_score: 90,
            signals: &[WardenDeviceSignalInput {
                kind: WardenDeviceSignalKind::FirmwareDmiBundle,
                raw_signal_value: b"raw-value-not-serialized",
                quality_weight: 70,
            }],
        };
        let json = serde_json::to_string(&WardenDeviceBlockReason::CompositeScoreThreshold)
            .expect("reason json");

        assert_eq!(
            evidence.device_key_attestation_kind.as_str(),
            "tpm_sealed_device_key"
        );
        assert_eq!(evidence.signals[0].kind.as_str(), "firmware_dmi_bundle");
        assert!(!json.contains("serial"));
        assert!(!json.contains("mac"));
        assert!(!json.contains("\"ip\""));
        assert!(!json.contains("username"));
        assert!(!json.contains("account_id"));
    }
}
