use std::time::Duration as StdDuration;

use rand_core::{OsRng, RngCore};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    rate_limit::{AbuseBucket, AbuseCheck, AbuseLimit, labeled_discriminator},
    request_body::parse_json_limited,
    tokens::WardenHmacDomain,
    warden::{decode_digest_hex, encode_hex, policy::require_backend_actor},
};

const WARDEN_CHALLENGE_TTL_SECONDS: i64 = 60;
const MAX_DEPLOYMENT_ID_BYTES: usize = 64;
const WARDEN_CHALLENGE_DEPLOYMENT_LIMIT: AbuseLimit =
    AbuseLimit::new(120, StdDuration::from_secs(60));
const WARDEN_CHALLENGE_CLIENT_LIMIT: AbuseLimit = AbuseLimit::new(600, StdDuration::from_secs(60));
const WARDEN_CHALLENGE_GLOBAL_LIMIT: AbuseLimit =
    AbuseLimit::new(10_000, StdDuration::from_secs(60));

#[derive(Debug, Deserialize)]
struct WardenChallengeBody {
    package_digest: String,
    executable_digest: String,
    requested_policy_mode: String,
    deployment_id: String,
}

#[derive(Debug, Serialize)]
struct DeviceIngestPolicy {
    schema_version: u8,
    mode: &'static str,
    device_ingest_key_id: Option<&'static str>,
    device_ingest_nonce: Option<String>,
    required_device_signal_policy: &'static str,
}

#[derive(Debug, Serialize)]
struct WardenChallengeResponseBody {
    schema_version: u8,
    challenge_id: String,
    nonce: String,
    issued_unix_ms: i128,
    expires_unix_ms: i128,
    policy_mode: String,
    deployment_id: String,
    device_ingest: DeviceIngestPolicy,
}

#[handler]
pub async fn issue_challenge(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let actor = require_backend_actor(state, req).await?;
        let body = parse_json_limited::<WardenChallengeBody>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_challenge_request",
            "Could not parse Warden challenge request.",
        )
        .await?;
        validate_policy_mode(&body.requested_policy_mode)?;
        validate_deployment_id(&body.deployment_id)?;
        let package_digest = decode_digest_hex(&body.package_digest)?;
        let executable_digest = decode_digest_hex(&body.executable_digest)?;
        let client_subnet_hash = client.source_subnet_hash(&state.abuse_hasher)?;
        let deployment_hash = labeled_discriminator(
            &state.abuse_hasher,
            "deployment",
            body.deployment_id.as_bytes(),
        )?;
        state
            .rate_limiter
            .check_many(
                &state.pool,
                &[
                    AbuseCheck::deployment(
                        AbuseBucket::WardenChallenge,
                        deployment_hash,
                        WARDEN_CHALLENGE_DEPLOYMENT_LIMIT,
                    ),
                    AbuseCheck::client_subnet(
                        AbuseBucket::WardenChallenge,
                        client_subnet_hash,
                        WARDEN_CHALLENGE_CLIENT_LIMIT,
                    ),
                    AbuseCheck::global(AbuseBucket::WardenChallenge, WARDEN_CHALLENGE_GLOBAL_LIMIT),
                ],
                Some(&client),
            )
            .await?;
        let mut challenge_id = [0_u8; 32];
        let mut nonce = [0_u8; 32];
        OsRng.fill_bytes(&mut challenge_id);
        OsRng.fill_bytes(&mut nonce);
        let challenge_id_hash = state
            .warden_hmac
            .hash_bytes(WardenHmacDomain::ChallengeId, &challenge_id)?;
        let challenge_nonce_hash = state
            .warden_hmac
            .hash_bytes(WardenHmacDomain::ChallengeNonce, &nonce)?;
        let issued_at = OffsetDateTime::now_utc();
        let expires_at = issued_at + Duration::seconds(WARDEN_CHALLENGE_TTL_SECONDS);

        sqlx::query!(
            r#"
            INSERT INTO warden_challenges (
              account_id,
              challenge_id_hash,
              challenge_nonce_hash,
              challenge_hash_key_id,
              challenge_nonce_hash_key_id,
              package_digest,
              executable_digest,
              requested_policy_mode,
              deployment_id,
              expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            "#,
            actor.account_id,
            challenge_id_hash.as_slice(),
            challenge_nonce_hash.as_slice(),
            WardenHmacDomain::ChallengeId.key_id(),
            WardenHmacDomain::ChallengeNonce.key_id(),
            package_digest.as_slice(),
            executable_digest.as_slice(),
            body.requested_policy_mode,
            body.deployment_id,
            expires_at
        )
        .execute(&state.pool)
        .await?;
        state.metrics.record_warden_challenge_issued();

        Ok(WardenChallengeResponseBody {
            schema_version: 1,
            challenge_id: encode_hex(&challenge_id),
            nonce: encode_hex(&nonce),
            issued_unix_ms: unix_ms(issued_at),
            expires_unix_ms: unix_ms(expires_at),
            policy_mode: body.requested_policy_mode,
            deployment_id: body.deployment_id,
            device_ingest: DeviceIngestPolicy {
                schema_version: 1,
                mode: "backend_keyed_digest",
                device_ingest_key_id: None,
                device_ingest_nonce: None,
                required_device_signal_policy: "ranked_modes_require_device_envelope",
            },
        })
    }
    .await;
    render_result(res, result);
}

fn validate_policy_mode(value: &str) -> Result<(), BackendError> {
    if matches!(
        value,
        "local_dev"
            | "internal_playtest"
            | "public_observe"
            | "ranked_protect"
            | "ranked_enforce"
            | "observe"
            | "protect"
            | "enforce_candidate"
            | "enforce"
    ) {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_policy_mode",
        "Unsupported Warden policy mode.",
    ))
}

fn validate_deployment_id(value: &str) -> Result<(), BackendError> {
    if !value.is_empty()
        && value.len() <= MAX_DEPLOYMENT_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_deployment_id",
        "Deployment ID must be bounded ASCII.",
    ))
}

fn unix_ms(value: OffsetDateTime) -> i128 {
    value.unix_timestamp_nanos() / 1_000_000
}
