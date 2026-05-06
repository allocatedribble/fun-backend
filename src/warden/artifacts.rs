use std::time::Duration as StdDuration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    authorization::AuthorizedBackendActor,
    config::artifact_base64_wire_bytes,
    error::{BackendError, render_result},
    http::state_from_depot,
    idempotency::{self, IdempotencyDecision},
    model::AuthCapability,
    observability::request_id,
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, ClientIdentity, labeled_discriminator},
    request_body::parse_json_limited,
    state::AppState,
    warden::{
        audit::{AdminAuditEventInput, insert_admin_audit_event},
        clamp_limit, digest_prefix, path_uuid,
        policy::require_backend_capability,
        repository::{
            MAX_WARDEN_CODE_ARTIFACT_BYTES, WardenCodeArtifactInput,
            store_encrypted_warden_code_artifact,
        },
    },
};

const ARTIFACT_UPLOAD_ACCOUNT_LIMIT: AbuseLimit = AbuseLimit::new(20, StdDuration::from_secs(60));
const ARTIFACT_UPLOAD_CLIENT_LIMIT: AbuseLimit = AbuseLimit::new(100, StdDuration::from_secs(60));
const ARTIFACT_UPLOAD_BYTE_LIMIT: AbuseLimit = AbuseLimit::new(
    (MAX_WARDEN_CODE_ARTIFACT_BYTES as u64) * 10,
    StdDuration::from_secs(60),
);

#[derive(Debug, Deserialize)]
struct ArtifactUploadBody {
    artifact_type: String,
    bytes_base64: String,
    original_filename_redacted: Option<String>,
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ArtifactListQuery {
    limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ArtifactUploadResponse {
    artifact_id: Uuid,
    byte_len: usize,
    blake3_digest_prefix: String,
    sha256_digest_prefix: String,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct ArtifactListItem {
    id: Uuid,
    uploaded_by_account_id: Uuid,
    status: String,
    original_filename_redacted: String,
    byte_len: i64,
    blake3_digest_prefix: String,
    sha256_digest_prefix: String,
    static_metadata: serde_json::Value,
    analysis_summary: serde_json::Value,
    created_at: OffsetDateTime,
    deleted_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize)]
struct ArtifactListResponse {
    artifacts: Vec<ArtifactListItem>,
}

#[handler]
pub async fn upload_artifact(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let actor =
            require_backend_capability(state, req, AuthCapability::WardenArtifactUpload).await?;
        let idempotency = idempotency::reserve(
            state,
            req,
            actor.account_id,
            "warden.upload_artifact".to_owned(),
        )
        .await?;
        let reservation = match idempotency {
            IdempotencyDecision::Replay(response) => return Ok(response),
            IdempotencyDecision::Reserved(reservation) => reservation,
        };
        let audit_request_id = request_id(req).map(|id| id.as_uuid());
        let body = parse_json_limited::<ArtifactUploadBody>(
            req,
            state
                .config
                .request_body_limits
                .max_artifact_json_body_bytes(),
            "invalid_warden_artifact",
            "Could not parse Warden artifact upload.",
        )
        .await?;
        let result = upload_artifact_inner(state, &client, &actor, body, audit_request_id).await;
        idempotency::complete_or_abandon(state, reservation.as_ref(), result).await
    }
    .await;
    render_result(res, result);
}

async fn upload_artifact_inner(
    state: &AppState,
    client: &ClientIdentity,
    actor: &AuthorizedBackendActor,
    body: ArtifactUploadBody,
    request_id: Option<Uuid>,
) -> Result<ArtifactUploadResponse, BackendError> {
    validate_artifact_type(&body.artifact_type)?;
    let bytes =
        decode_artifact_bytes(&body, state.config.request_body_limits.max_artifact_bytes())?;
    let byte_len = bytes.len();
    let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
    let account_hash =
        labeled_discriminator(&state.abuse_hasher, "account", actor.account_id.as_bytes())?;
    state
        .rate_limiter
        .check_many(
            &state.pool,
            &[
                AbuseCheck::account(
                    AbuseBucket::WardenArtifactUpload,
                    account_hash,
                    ARTIFACT_UPLOAD_ACCOUNT_LIMIT,
                ),
                AbuseCheck::client_subnet(
                    AbuseBucket::WardenArtifactUpload,
                    client_subnet_hash,
                    ARTIFACT_UPLOAD_CLIENT_LIMIT,
                ),
                AbuseCheck::byte_budget(
                    AbuseBucket::WardenArtifactUpload,
                    account_hash,
                    ARTIFACT_UPLOAD_BYTE_LIMIT,
                    byte_len as u64,
                ),
            ],
            Some(client),
        )
        .await?;
    let blake3_digest: [u8; 32] = *blake3::hash(&bytes).as_bytes();
    let sha256_digest: [u8; 32] = Sha256::digest(&bytes).into();
    let static_metadata = static_metadata(&body, &bytes);
    let analysis_summary = json!({
        "schema_version": 1,
        "stage": "static_metadata_only",
        "execution": "never_executed",
        "dynamic_loading": "disabled",
        "external_disassemblers": "disabled"
    });
    let artifact_id = store_encrypted_warden_code_artifact(
        state,
        WardenCodeArtifactInput {
            uploaded_by_account_id: actor.account_id,
            original_filename_redacted: body
                .original_filename_redacted
                .unwrap_or_else(|| "artifact.redacted".to_owned()),
            artifact_bytes: bytes,
            blake3_digest,
            sha256_digest,
            static_metadata,
            analysis_summary,
        },
    )
    .await?;
    insert_admin_audit_event(
        state,
        AdminAuditEventInput {
            actor_account_id: actor.account_id,
            action: "upload_warden_artifact",
            target_account_id: None,
            target_device_subject_id: None,
            target_artifact_id: Some(artifact_id),
            request_id,
            metadata: json!({
                "schema_version": 1,
                "artifact_type": body.artifact_type,
                "byte_len": byte_len,
                "raw_download_enabled": false
            }),
        },
    )
    .await?;
    state.metrics.record_artifact_upload(byte_len);
    Ok(ArtifactUploadResponse {
        artifact_id,
        byte_len,
        blake3_digest_prefix: digest_prefix(&blake3_digest),
        sha256_digest_prefix: digest_prefix(&sha256_digest),
        status: "uploaded",
    })
}

#[handler]
pub async fn list_artifacts(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        require_backend_capability(state, req, AuthCapability::WardenArtifactUpload).await?;
        let query = req
            .parse_queries::<ArtifactListQuery>()
            .unwrap_or(ArtifactListQuery { limit: None });
        let limit = clamp_limit(query.limit);
        let rows = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              uploaded_by_account_id AS "uploaded_by_account_id!",
              status::text AS "status!",
              original_filename_redacted AS "original_filename_redacted!",
              byte_len AS "byte_len!",
              blake3_digest AS "blake3_digest!",
              sha256_digest AS "sha256_digest!",
              static_metadata AS "static_metadata!",
              analysis_summary AS "analysis_summary!",
              created_at AS "created_at!",
              deleted_at
            FROM warden_code_artifacts
            ORDER BY created_at DESC
            LIMIT $1
            "#,
            limit
        )
        .fetch_all(&state.pool)
        .await?;
        let artifacts = rows
            .into_iter()
            .map(|row| ArtifactListItem {
                id: row.id,
                uploaded_by_account_id: row.uploaded_by_account_id,
                status: row.status,
                original_filename_redacted: row.original_filename_redacted,
                byte_len: row.byte_len,
                blake3_digest_prefix: digest_prefix(&row.blake3_digest),
                sha256_digest_prefix: digest_prefix(&row.sha256_digest),
                static_metadata: row.static_metadata,
                analysis_summary: row.analysis_summary,
                created_at: row.created_at,
                deleted_at: row.deleted_at,
            })
            .collect();
        Ok(ArtifactListResponse { artifacts })
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_artifact(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        require_backend_capability(state, req, AuthCapability::WardenArtifactUpload).await?;
        let artifact_id = path_uuid(req, "artifact_id", "invalid_artifact_id")?;
        let row = sqlx::query!(
            r#"
            SELECT
              id AS "id!",
              uploaded_by_account_id AS "uploaded_by_account_id!",
              status::text AS "status!",
              original_filename_redacted AS "original_filename_redacted!",
              byte_len AS "byte_len!",
              blake3_digest AS "blake3_digest!",
              sha256_digest AS "sha256_digest!",
              static_metadata AS "static_metadata!",
              analysis_summary AS "analysis_summary!",
              created_at AS "created_at!",
              deleted_at
            FROM warden_code_artifacts
            WHERE id = $1
            "#,
            artifact_id
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| BackendError::bad_request("unknown_artifact", "Artifact was not found."))?;
        Ok(ArtifactListItem {
            id: row.id,
            uploaded_by_account_id: row.uploaded_by_account_id,
            status: row.status,
            original_filename_redacted: row.original_filename_redacted,
            byte_len: row.byte_len,
            blake3_digest_prefix: digest_prefix(&row.blake3_digest),
            sha256_digest_prefix: digest_prefix(&row.sha256_digest),
            static_metadata: row.static_metadata,
            analysis_summary: row.analysis_summary,
            created_at: row.created_at,
            deleted_at: row.deleted_at,
        })
    }
    .await;
    render_result(res, result);
}

fn validate_artifact_type(value: &str) -> Result<(), BackendError> {
    if matches!(value, "pe" | "elf" | "mach_o" | "raw_binary" | "unknown") {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_artifact",
        "Unsupported Warden artifact type.",
    ))
}

fn decode_artifact_bytes(
    body: &ArtifactUploadBody,
    max_artifact_bytes: usize,
) -> Result<Vec<u8>, BackendError> {
    if body.bytes_base64.len() > artifact_base64_wire_bytes(max_artifact_bytes) {
        return Err(BackendError::payload_too_large());
    }
    let bytes = STANDARD.decode(&body.bytes_base64).map_err(|_| {
        BackendError::bad_request("invalid_warden_artifact", "Artifact bytes must be base64.")
    })?;
    if bytes.len() > max_artifact_bytes {
        return Err(BackendError::payload_too_large());
    }
    Ok(bytes)
}

fn static_metadata(body: &ArtifactUploadBody, bytes: &[u8]) -> serde_json::Value {
    json!({
        "schema_version": 1,
        "declared_artifact_type": body.artifact_type,
        "file_kind": file_kind(bytes),
        "byte_len": bytes.len(),
        "entropy_bucket": entropy_bucket(bytes),
        "section_count": null,
        "import_count": null,
        "signer_present": null,
        "warden_known_digest_match": false,
        "notes_present": body.notes.as_ref().is_some_and(|notes| !notes.trim().is_empty())
    })
}

fn file_kind(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"MZ") {
        "pe"
    } else if bytes.starts_with(b"\x7fELF") {
        "elf"
    } else if matches!(
        bytes.get(0..4),
        Some(b"\xfe\xed\xfa\xce")
            | Some(b"\xfe\xed\xfa\xcf")
            | Some(b"\xca\xfe\xba\xbe")
            | Some(b"\xcf\xfa\xed\xfe")
    ) {
        "mach_o"
    } else {
        "unknown"
    }
}

fn entropy_bucket(bytes: &[u8]) -> &'static str {
    if bytes.is_empty() {
        return "empty";
    }
    let mut seen = [false; 256];
    for byte in bytes {
        seen[*byte as usize] = true;
    }
    let unique = seen.into_iter().filter(|present| *present).count();
    match unique {
        0..=32 => "low",
        33..=128 => "medium",
        _ => "high",
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use salvo::http::StatusCode;
    use sqlx::{PgPool, Row};
    use uuid::Uuid;

    use crate::{
        authorization::{AuthorizedBackendActor, BackendAuthKind},
        config::{RegistrationDefaultRole, artifact_base64_wire_bytes},
        error::BackendError,
        model::AuthCapability,
        rate_limit::ClientIdentity,
        test_support,
    };

    use super::{ArtifactUploadBody, STANDARD, decode_artifact_bytes, upload_artifact_inner};

    fn artifact_body(bytes: &[u8]) -> ArtifactUploadBody {
        ArtifactUploadBody {
            artifact_type: "raw_binary".to_owned(),
            bytes_base64: STANDARD.encode(bytes),
            original_filename_redacted: Some("artifact.redacted".to_owned()),
            notes: Some("local test artifact".to_owned()),
        }
    }

    #[test]
    fn artifact_decode_respects_configured_decoded_limit() {
        let body = artifact_body(&[1, 2, 3, 4, 5]);

        let error = decode_artifact_bytes(&body, 4).expect_err("decoded bytes should be capped");

        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), "payload_too_large");
    }

    #[test]
    fn artifact_decode_rejects_oversized_base64_before_decode() {
        let marker = "not_base64_payload_marker";
        let body = ArtifactUploadBody {
            artifact_type: "raw_binary".to_owned(),
            bytes_base64: marker.repeat(artifact_base64_wire_bytes(4) + 1),
            original_filename_redacted: None,
            notes: None,
        };

        let error =
            decode_artifact_bytes(&body, 4).expect_err("wire body should be capped before decode");

        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), "payload_too_large");
        assert!(!error.safe_message().contains(marker));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn normal_artifact_upload_succeeds(pool: PgPool) -> Result<(), BackendError> {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false).await?;
        let email_lookup_hash = vec![1_u8; 32];
        let email_ciphertext = vec![2_u8; 16];
        let email_nonce = vec![3_u8; 12];
        let account = sqlx::query(
            r#"
            INSERT INTO accounts (
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id,
              email_verified_at
            )
            VALUES (
              'active'::account_status,
              $1,
              $2,
              $3,
              'v1',
              now()
            )
            RETURNING id, subject_id
            "#,
        )
        .bind(&email_lookup_hash)
        .bind(&email_ciphertext)
        .bind(&email_nonce)
        .fetch_one(&state.pool)
        .await?;
        let account_id: Uuid = account.get("id");
        let subject_id: Uuid = account.get("subject_id");
        let actor = AuthorizedBackendActor {
            account_id,
            subject_id,
            display_name: "Artifact Admin".to_owned(),
            handle: "artifact_admin".to_owned(),
            capabilities: vec![AuthCapability::WardenArtifactUpload],
            auth_kind: BackendAuthKind::Session,
            ticket_id: None,
            ticket_issued_at: None,
            token_binding_digest: [6; 32],
            token_generation_epoch: 1,
        };
        let body = artifact_body(b"MZlocal");

        let response =
            upload_artifact_inner(&state, &ClientIdentity::loopback(), &actor, body, None).await?;

        assert_eq!(response.byte_len, 7);
        assert_eq!(response.status, "uploaded");
        assert_ne!(response.artifact_id, Uuid::nil());
        let row = sqlx::query(
            r#"
            SELECT byte_len
            FROM warden_code_artifacts
            WHERE id = $1
            "#,
        )
        .bind(response.artifact_id)
        .fetch_one(&state.pool)
        .await?;
        let byte_len: i64 = row.get("byte_len");
        assert_eq!(byte_len, 7);
        Ok(())
    }
}
