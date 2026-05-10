use std::{collections::BTreeMap, env, fmt, net::SocketAddr, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use url::{Host, Url};

use crate::{
    db::DbPoolConfig,
    error::BackendError,
    passwords::{Argon2PasswordConfig, PasswordWorkConfig},
    rate_limit::{
        AbuseRateLimiterConfig, ClientIdentityConfig, RateLimiterBackend, parse_trusted_proxies,
    },
    warden::repository::MAX_WARDEN_CODE_ARTIFACT_BYTES,
};

const KEY_BYTES: usize = 32;
const DEFAULT_MAX_JSON_BODY_BYTES: usize = 1_048_576;
const MAX_JSON_BODY_BYTES_HARD_LIMIT: usize = 16_777_216;
const ARTIFACT_JSON_ENVELOPE_OVERHEAD_BYTES: usize = 16 * 1024;
const REGISTRATION_DEFAULT_ROLE_ENV: &str = "FUN_BACKEND_REGISTRATION_DEFAULT_ROLE";
const DEV_MODE_ENV: &str = "FUN_BACKEND_DEV_MODE";
const AUTO_GRANT_LOCAL_OPERATOR_ENV: &str = "FUN_BACKEND_AUTO_GRANT_LOCAL_OPERATOR";
const PASSWORD_WORKERS_ENV: &str = "FUN_BACKEND_PASSWORD_WORKERS";
const PASSWORD_QUEUE_TIMEOUT_MS_ENV: &str = "FUN_BACKEND_PASSWORD_QUEUE_TIMEOUT_MS";
const ARGON2_MEMORY_KIB_ENV: &str = "FUN_BACKEND_ARGON2_MEMORY_KIB";
const ARGON2_TIME_COST_ENV: &str = "FUN_BACKEND_ARGON2_TIME_COST";
const ARGON2_PARALLELISM_ENV: &str = "FUN_BACKEND_ARGON2_PARALLELISM";
const RATE_LIMITER_BACKEND_ENV: &str = "FUN_BACKEND_RATE_LIMITER_BACKEND";
const ALLOW_IN_MEMORY_RATE_LIMITER_ENV: &str = "FUN_BACKEND_ALLOW_IN_MEMORY_RATE_LIMITER";
const TRUSTED_PROXIES_ENV: &str = "FUN_BACKEND_TRUSTED_PROXIES";
const CLIENT_IP_HEADER_ENV: &str = "FUN_BACKEND_CLIENT_IP_HEADER";
const DB_MAX_CONNECTIONS_ENV: &str = "FUN_BACKEND_DB_MAX_CONNECTIONS";
const DB_MIN_CONNECTIONS_ENV: &str = "FUN_BACKEND_DB_MIN_CONNECTIONS";
const DB_CONNECT_TIMEOUT_SECONDS_ENV: &str = "FUN_BACKEND_DB_CONNECT_TIMEOUT_SECONDS";
const DB_ACQUIRE_TIMEOUT_SECONDS_ENV: &str = "FUN_BACKEND_DB_ACQUIRE_TIMEOUT_SECONDS";
const DB_IDLE_TIMEOUT_SECONDS_ENV: &str = "FUN_BACKEND_DB_IDLE_TIMEOUT_SECONDS";
const DB_MAX_LIFETIME_SECONDS_ENV: &str = "FUN_BACKEND_DB_MAX_LIFETIME_SECONDS";
const MAX_JSON_BODY_BYTES_ENV: &str = "FUN_BACKEND_MAX_JSON_BODY_BYTES";
const MAX_ARTIFACT_BYTES_ENV: &str = "FUN_BACKEND_MAX_ARTIFACT_BYTES";
const OBSERVER_STORAGE_ROOT_ENV: &str = "FUN_BACKEND_OBSERVER_STORAGE_ROOT";
const ENABLE_READABLE_API_ROUTES_ENV: &str = "FUN_BACKEND_ENABLE_READABLE_API_ROUTES";
const WARDEN_VARIANT_SEED_ENV: &str = "FUN_BACKEND_WARDEN_VARIANT_SEED_BASE64";
const WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ENV: &str =
    "FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_BASE64";
const WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID_ENV: &str =
    "FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID";
const WARDEN_VARIANT_SEED_ID_ENV: &str = "FUN_BACKEND_WARDEN_VARIANT_SEED_ID";
const WARDEN_VARIANT_SEED_VERSION_ENV: &str = "FUN_BACKEND_WARDEN_VARIANT_SEED_VERSION";
const WARDEN_ROUTE_RELEASE_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_ROUTE_RELEASE_EPOCH";
const WARDEN_ROUTE_RELEASE_SALT_ENV: &str = "FUN_BACKEND_WARDEN_ROUTE_RELEASE_SALT_BASE64";
const WARDEN_CLIENT_BUILD_ID_ENV: &str = "FUN_BACKEND_WARDEN_CLIENT_BUILD_ID";
const WARDEN_CODEC_SET_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_CODEC_SET_EPOCH";
const WARDEN_BODY_SHAPE_SET_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_BODY_SHAPE_SET_EPOCH";
const WARDEN_BACKEND_ROUTE_POLICY_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_BACKEND_ROUTE_POLICY_EPOCH";
const WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK_ENV: &str =
    "FUN_BACKEND_WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK";
const WARDEN_MIN_SEED_VERSION_ENV: &str = "FUN_BACKEND_WARDEN_MIN_SEED_VERSION";
const WARDEN_MIN_RELEASE_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_MIN_RELEASE_EPOCH";
const WARDEN_MIN_TOKEN_GENERATION_EPOCH_ENV: &str = "FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH";
const WARDEN_MIN_HARDWARE_REVOCATION_EPOCH_ENV: &str =
    "FUN_BACKEND_WARDEN_MIN_HARDWARE_REVOCATION_EPOCH";
const WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_ENV: &str =
    "FUN_BACKEND_WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_BASE64";
const WARDEN_ROUTE_PACKAGE_DIGEST_ENV: &str = "FUN_BACKEND_WARDEN_ROUTE_PACKAGE_DIGEST_BASE64";
const WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_ENV: &str =
    "FUN_BACKEND_WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_BASE64";
const SESSION_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_SESSION_RETENTION_DAYS";
const TICKET_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_TICKET_RETENTION_DAYS";
const VERIFICATION_TOKEN_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_VERIFICATION_TOKEN_RETENTION_DAYS";
const WARDEN_CHALLENGE_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_WARDEN_CHALLENGE_RETENTION_DAYS";
const AUDIT_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_AUDIT_RETENTION_DAYS";
const ARTIFACT_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_ARTIFACT_RETENTION_DAYS";
const IDEMPOTENCY_RETENTION_DAYS_ENV: &str = "FUN_BACKEND_IDEMPOTENCY_RETENTION_DAYS";
const ACTIVE_DATA_KEY_ID_ENV: &str = "FUN_BACKEND_ACTIVE_DATA_KEY_ID";
const DATA_KEY_ENV_PREFIX: &str = "FUN_BACKEND_DATA_KEY_";
const DATA_KEY_ENV_SUFFIX: &str = "_BASE64";
const MAX_RETENTION_DAYS: u32 = 10 * 365;

#[derive(Clone, PartialEq, Eq)]
pub struct WardenRouteEmergencyRevocations {
    pub min_seed_version: u64,
    pub min_release_epoch: u64,
    pub min_token_generation_epoch: u64,
    pub min_hardware_revocation_epoch: u64,
    pub revoked_route_family_digests: Vec<[u8; KEY_BYTES]>,
}

impl fmt::Debug for WardenRouteEmergencyRevocations {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenRouteEmergencyRevocations")
            .field("min_seed_version", &self.min_seed_version)
            .field("min_release_epoch", &self.min_release_epoch)
            .field(
                "min_token_generation_epoch",
                &self.min_token_generation_epoch,
            )
            .field(
                "min_hardware_revocation_epoch",
                &self.min_hardware_revocation_epoch,
            )
            .field(
                "revoked_route_family_digest_count",
                &self.revoked_route_family_digests.len(),
            )
            .finish()
    }
}

impl WardenRouteEmergencyRevocations {
    pub fn new(
        min_seed_version: u64,
        min_release_epoch: u64,
        min_token_generation_epoch: u64,
        min_hardware_revocation_epoch: u64,
        revoked_route_family_digests: Vec<[u8; KEY_BYTES]>,
    ) -> Result<Self, BackendError> {
        for digest in &revoked_route_family_digests {
            validate_nonzero_bytes(WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_ENV, digest)?;
        }
        Ok(Self {
            min_seed_version,
            min_release_epoch,
            min_token_generation_epoch,
            min_hardware_revocation_epoch,
            revoked_route_family_digests,
        })
    }

    pub fn none() -> Self {
        Self::new(0, 0, 0, 0, Vec::new()).expect("empty route revocation policy is valid")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WardenRouteVariantConfig {
    pub global_seed: [u8; KEY_BYTES],
    pub manifest_signing_key: [u8; KEY_BYTES],
    pub manifest_signing_key_id: u64,
    pub seed_id: u64,
    pub seed_version: u64,
    pub release_epoch: u64,
    pub release_salt_digest: [u8; KEY_BYTES],
    pub min_client_build_id: String,
    pub codec_set_epoch: u64,
    pub body_shape_set_epoch: u64,
    pub backend_route_policy_epoch: u64,
    pub package_digest: [u8; KEY_BYTES],
    pub runtime_binary_digest: [u8; KEY_BYTES],
    pub allow_previous_code_variants_for_rollback: bool,
    pub emergency_revocations: WardenRouteEmergencyRevocations,
}

impl fmt::Debug for WardenRouteVariantConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenRouteVariantConfig")
            .field("global_seed", &"<redacted:32>")
            .field("manifest_signing_key", &"<redacted:32>")
            .field("manifest_signing_key_id", &self.manifest_signing_key_id)
            .field("seed_id", &self.seed_id)
            .field("seed_version", &self.seed_version)
            .field("release_epoch", &self.release_epoch)
            .field(
                "release_salt_digest_prefix",
                &&self.release_salt_digest[..4],
            )
            .field("min_client_build_id", &self.min_client_build_id)
            .field("codec_set_epoch", &self.codec_set_epoch)
            .field("body_shape_set_epoch", &self.body_shape_set_epoch)
            .field(
                "backend_route_policy_epoch",
                &self.backend_route_policy_epoch,
            )
            .field("package_digest_prefix", &&self.package_digest[..4])
            .field(
                "runtime_binary_digest_prefix",
                &&self.runtime_binary_digest[..4],
            )
            .field(
                "allow_previous_code_variants_for_rollback",
                &self.allow_previous_code_variants_for_rollback,
            )
            .field("emergency_revocations", &self.emergency_revocations)
            .finish()
    }
}

impl WardenRouteVariantConfig {
    #[allow(
        clippy::too_many_arguments,
        reason = "validated route-release config intentionally mirrors deployment secret fields"
    )]
    pub fn new(
        global_seed: [u8; KEY_BYTES],
        manifest_signing_key: [u8; KEY_BYTES],
        manifest_signing_key_id: u64,
        seed_id: u64,
        seed_version: u64,
        release_epoch: u64,
        release_salt_digest: [u8; KEY_BYTES],
        min_client_build_id: String,
        codec_set_epoch: u64,
        body_shape_set_epoch: u64,
        backend_route_policy_epoch: u64,
        package_digest: [u8; KEY_BYTES],
        runtime_binary_digest: [u8; KEY_BYTES],
        allow_previous_code_variants_for_rollback: bool,
        emergency_revocations: WardenRouteEmergencyRevocations,
    ) -> Result<Self, BackendError> {
        validate_nonzero_u64(WARDEN_VARIANT_SEED_ID_ENV, seed_id)?;
        validate_nonzero_u64(
            WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID_ENV,
            manifest_signing_key_id,
        )?;
        validate_nonzero_u64(WARDEN_VARIANT_SEED_VERSION_ENV, seed_version)?;
        validate_nonzero_u64(WARDEN_ROUTE_RELEASE_EPOCH_ENV, release_epoch)?;
        validate_nonzero_u64(WARDEN_CODEC_SET_EPOCH_ENV, codec_set_epoch)?;
        validate_nonzero_u64(WARDEN_BODY_SHAPE_SET_EPOCH_ENV, body_shape_set_epoch)?;
        validate_nonzero_u64(
            WARDEN_BACKEND_ROUTE_POLICY_EPOCH_ENV,
            backend_route_policy_epoch,
        )?;
        validate_client_build_id(&min_client_build_id)?;
        validate_nonzero_bytes(WARDEN_VARIANT_SEED_ENV, &global_seed)?;
        validate_nonzero_bytes(WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ENV, &manifest_signing_key)?;
        validate_nonzero_bytes(WARDEN_ROUTE_RELEASE_SALT_ENV, &release_salt_digest)?;
        validate_nonzero_bytes(WARDEN_ROUTE_PACKAGE_DIGEST_ENV, &package_digest)?;
        validate_nonzero_bytes(
            WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_ENV,
            &runtime_binary_digest,
        )?;
        if emergency_revocations.min_seed_version > seed_version {
            return Err(BackendError::Config(format!(
                "{WARDEN_MIN_SEED_VERSION_ENV} must be less than or equal to {WARDEN_VARIANT_SEED_VERSION_ENV}."
            )));
        }
        if emergency_revocations.min_release_epoch > release_epoch {
            return Err(BackendError::Config(format!(
                "{WARDEN_MIN_RELEASE_EPOCH_ENV} must be less than or equal to {WARDEN_ROUTE_RELEASE_EPOCH_ENV}."
            )));
        }
        Ok(Self {
            global_seed,
            manifest_signing_key,
            manifest_signing_key_id,
            seed_id,
            seed_version,
            release_epoch,
            release_salt_digest,
            min_client_build_id,
            codec_set_epoch,
            body_shape_set_epoch,
            backend_route_policy_epoch,
            package_digest,
            runtime_binary_digest,
            allow_previous_code_variants_for_rollback,
            emergency_revocations,
        })
    }

    pub fn test_default() -> Self {
        Self::new(
            *b"fun-warden-route-seed-dev-000001",
            *b"fun-warden-route-sign-dev-000001",
            1,
            1,
            1,
            2_026_050_501,
            default_release_salt_digest(2_026_050_501),
            "developer-current".to_owned(),
            1,
            1,
            1,
            *b"fun-warden-package-digest-000001",
            *b"fun-warden-runtime-digest-000001",
            false,
            WardenRouteEmergencyRevocations::none(),
        )
        .expect("test route variant config must be valid")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationDefaultRole {
    None,
    User,
    LocalOperatorDevOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestBodyLimits {
    max_json_body_bytes: usize,
    max_artifact_bytes: usize,
}

impl RequestBodyLimits {
    pub fn production_default() -> Result<Self, BackendError> {
        Self::new(DEFAULT_MAX_JSON_BODY_BYTES, MAX_WARDEN_CODE_ARTIFACT_BYTES)
    }

    pub fn new(
        max_json_body_bytes: usize,
        max_artifact_bytes: usize,
    ) -> Result<Self, BackendError> {
        if max_json_body_bytes == 0 || max_json_body_bytes > MAX_JSON_BODY_BYTES_HARD_LIMIT {
            return Err(BackendError::Config(format!(
                "{MAX_JSON_BODY_BYTES_ENV} must be between 1 and {MAX_JSON_BODY_BYTES_HARD_LIMIT} bytes."
            )));
        }
        if max_artifact_bytes == 0 || max_artifact_bytes > MAX_WARDEN_CODE_ARTIFACT_BYTES {
            return Err(BackendError::Config(format!(
                "{MAX_ARTIFACT_BYTES_ENV} must be between 1 and {MAX_WARDEN_CODE_ARTIFACT_BYTES} bytes."
            )));
        }
        Ok(Self {
            max_json_body_bytes,
            max_artifact_bytes,
        })
    }

    #[must_use]
    pub const fn max_json_body_bytes(self) -> usize {
        self.max_json_body_bytes
    }

    #[must_use]
    pub const fn max_artifact_bytes(self) -> usize {
        self.max_artifact_bytes
    }

    #[must_use]
    pub fn max_artifact_json_body_bytes(self) -> usize {
        artifact_base64_wire_bytes(self.max_artifact_bytes)
            .saturating_add(ARTIFACT_JSON_ENVELOPE_OVERHEAD_BYTES)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRetentionPolicy {
    session_retention_days: u32,
    ticket_retention_days: u32,
    verification_token_retention_days: u32,
    warden_challenge_retention_days: u32,
    audit_retention_days: u32,
    artifact_retention_days: u32,
    idempotency_retention_days: u32,
}

impl DataRetentionPolicy {
    pub fn production_default() -> Result<Self, BackendError> {
        Self::new(30, 7, 7, 7, 365, 30, 7)
    }

    pub fn new(
        session_retention_days: u32,
        ticket_retention_days: u32,
        verification_token_retention_days: u32,
        warden_challenge_retention_days: u32,
        audit_retention_days: u32,
        artifact_retention_days: u32,
        idempotency_retention_days: u32,
    ) -> Result<Self, BackendError> {
        validate_retention_days(SESSION_RETENTION_DAYS_ENV, session_retention_days)?;
        validate_retention_days(TICKET_RETENTION_DAYS_ENV, ticket_retention_days)?;
        validate_retention_days(
            VERIFICATION_TOKEN_RETENTION_DAYS_ENV,
            verification_token_retention_days,
        )?;
        validate_retention_days(
            WARDEN_CHALLENGE_RETENTION_DAYS_ENV,
            warden_challenge_retention_days,
        )?;
        validate_retention_days(AUDIT_RETENTION_DAYS_ENV, audit_retention_days)?;
        validate_retention_days(ARTIFACT_RETENTION_DAYS_ENV, artifact_retention_days)?;
        validate_retention_days(IDEMPOTENCY_RETENTION_DAYS_ENV, idempotency_retention_days)?;
        Ok(Self {
            session_retention_days,
            ticket_retention_days,
            verification_token_retention_days,
            warden_challenge_retention_days,
            audit_retention_days,
            artifact_retention_days,
            idempotency_retention_days,
        })
    }

    #[must_use]
    pub const fn session_retention_days(self) -> u32 {
        self.session_retention_days
    }

    #[must_use]
    pub const fn ticket_retention_days(self) -> u32 {
        self.ticket_retention_days
    }

    #[must_use]
    pub const fn verification_token_retention_days(self) -> u32 {
        self.verification_token_retention_days
    }

    #[must_use]
    pub const fn warden_challenge_retention_days(self) -> u32 {
        self.warden_challenge_retention_days
    }

    #[must_use]
    pub const fn audit_retention_days(self) -> u32 {
        self.audit_retention_days
    }

    #[must_use]
    pub const fn artifact_retention_days(self) -> u32 {
        self.artifact_retention_days
    }

    #[must_use]
    pub const fn idempotency_retention_days(self) -> u32 {
        self.idempotency_retention_days
    }
}

#[must_use]
pub const fn artifact_base64_wire_bytes(decoded_bytes: usize) -> usize {
    decoded_bytes.div_ceil(3) * 4
}

#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    pub database_url: String,
    pub token_hash_key: [u8; KEY_BYTES],
    pub email_lookup_key: [u8; KEY_BYTES],
    pub warden_root_key: [u8; KEY_BYTES],
    pub data_keys: BTreeMap<String, [u8; KEY_BYTES]>,
    pub active_data_key_id: String,
    pub dev_mode: bool,
    pub dev_return_verification_token: bool,
    pub registration_default_role: RegistrationDefaultRole,
    pub db_pool: DbPoolConfig,
    pub password_work: PasswordWorkConfig,
    pub rate_limiter: AbuseRateLimiterConfig,
    pub request_body_limits: RequestBodyLimits,
    pub observer_storage_root: String,
    pub warden_route_variants: WardenRouteVariantConfig,
    pub retention_policy: DataRetentionPolicy,
    pub enable_readable_api_routes: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("public_base_url", &self.public_base_url)
            .field("database_url", &"<redacted>")
            .field("token_hash_key", &"<redacted:32>")
            .field("email_lookup_key", &"<redacted:32>")
            .field("warden_root_key", &"<redacted:32>")
            .field("data_key_ids", &self.data_keys.keys().collect::<Vec<_>>())
            .field("active_data_key_id", &self.active_data_key_id)
            .field("dev_mode", &self.dev_mode)
            .field(
                "dev_return_verification_token",
                &self.dev_return_verification_token,
            )
            .field("registration_default_role", &self.registration_default_role)
            .field("db_pool", &self.db_pool)
            .field("password_work", &self.password_work)
            .field("rate_limiter", &self.rate_limiter)
            .field("request_body_limits", &self.request_body_limits)
            .field("observer_storage_root_configured", &true)
            .field("warden_route_variants", &self.warden_route_variants)
            .field("retention_policy", &self.retention_policy)
            .field(
                "enable_readable_api_routes",
                &self.enable_readable_api_routes,
            )
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, BackendError> {
        let bind_addr = env::var("FUN_BACKEND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8787".to_owned())
            .parse()
            .map_err(|_| BackendError::Config("FUN_BACKEND_ADDR must be host:port.".to_owned()))?;
        let public_base_url = env::var("FUN_BACKEND_PUBLIC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8787".to_owned());
        let database_url = required_env("DATABASE_URL")?;
        let token_hash_key = decode_key("FUN_BACKEND_TOKEN_HASH_KEY_BASE64")?;
        let email_lookup_key = decode_key("FUN_BACKEND_EMAIL_LOOKUP_KEY_BASE64")?;
        let warden_root_key = decode_key("FUN_BACKEND_WARDEN_ROOT_KEY_BASE64")?;
        let active_data_key_id = normalize_data_key_id(
            &env::var(ACTIVE_DATA_KEY_ID_ENV).unwrap_or_else(|_| "v1".to_owned()),
        )?;
        let data_keys = load_data_keys_from_env_iter(env::vars())?;
        validate_data_keys(&active_data_key_id, &data_keys)?;
        let dev_return_verification_token = env_bool("FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN")?;
        let dev_mode = env_bool(DEV_MODE_ENV)?;
        let auto_grant_local_operator = env_bool(AUTO_GRANT_LOCAL_OPERATOR_ENV)?;
        let registration_default_role = registration_default_role_from_env(
            env::var(REGISTRATION_DEFAULT_ROLE_ENV).ok().as_deref(),
            auto_grant_local_operator,
        )?;
        let db_pool = db_pool_config_from_env_iter(env::vars())?;
        let password_work = password_work_config_from_env()?;
        let rate_limiter = rate_limiter_config_from_env()?;
        rate_limiter.validate()?;
        let request_body_limits = request_body_limits_from_env_iter(env::vars())?;
        let observer_storage_root = observer_storage_root_from_env_iter(env::vars())?;
        let warden_route_variants = warden_route_variant_config_from_env()?;
        let retention_policy = data_retention_policy_from_env_iter(env::vars())?;
        let enable_readable_api_routes = env_bool(ENABLE_READABLE_API_ROUTES_ENV)?;

        validate_production_guards(
            bind_addr,
            &public_base_url,
            dev_return_verification_token,
            dev_mode,
            registration_default_role,
            enable_readable_api_routes,
        )?;

        Ok(Self {
            bind_addr,
            public_base_url,
            database_url,
            token_hash_key,
            email_lookup_key,
            warden_root_key,
            data_keys,
            active_data_key_id,
            dev_mode,
            dev_return_verification_token,
            registration_default_role,
            db_pool,
            password_work,
            rate_limiter,
            request_body_limits,
            observer_storage_root,
            warden_route_variants,
            retention_policy,
            enable_readable_api_routes,
        })
    }
}

fn env_bool(name: &str) -> Result<bool, BackendError> {
    match env::var(name) {
        Ok(value) => match value.as_str() {
            "1" | "true" | "TRUE" | "True" => Ok(true),
            "0" | "false" | "FALSE" | "False" => Ok(false),
            _ => Err(BackendError::Config(format!(
                "{name} must be true/false or 1/0."
            ))),
        },
        Err(env::VarError::NotPresent) => Ok(false),
        Err(env::VarError::NotUnicode(_)) => Err(BackendError::Config(format!(
            "{name} must be valid Unicode."
        ))),
    }
}

fn warden_route_variant_config_from_env() -> Result<WardenRouteVariantConfig, BackendError> {
    let release_epoch = env_u64(WARDEN_ROUTE_RELEASE_EPOCH_ENV, 1)?;
    WardenRouteVariantConfig::new(
        decode_key(WARDEN_VARIANT_SEED_ENV)?,
        decode_key(WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ENV)?,
        env_u64(WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID_ENV, 1)?,
        env_u64(WARDEN_VARIANT_SEED_ID_ENV, 1)?,
        env_u64(WARDEN_VARIANT_SEED_VERSION_ENV, 1)?,
        release_epoch,
        warden_release_salt_digest_from_env(release_epoch)?,
        env::var(WARDEN_CLIENT_BUILD_ID_ENV).unwrap_or_else(|_| "developer-current".to_owned()),
        env_u64(WARDEN_CODEC_SET_EPOCH_ENV, 1)?,
        env_u64(WARDEN_BODY_SHAPE_SET_EPOCH_ENV, 1)?,
        env_u64(WARDEN_BACKEND_ROUTE_POLICY_EPOCH_ENV, 1)?,
        decode_key(WARDEN_ROUTE_PACKAGE_DIGEST_ENV)?,
        decode_key(WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_ENV)?,
        env_bool(WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK_ENV)?,
        WardenRouteEmergencyRevocations::new(
            env_u64(WARDEN_MIN_SEED_VERSION_ENV, 0)?,
            env_u64(WARDEN_MIN_RELEASE_EPOCH_ENV, 0)?,
            env_u64(WARDEN_MIN_TOKEN_GENERATION_EPOCH_ENV, 0)?,
            env_u64(WARDEN_MIN_HARDWARE_REVOCATION_EPOCH_ENV, 0)?,
            revoked_route_family_digests_from_env()?,
        )?,
    )
}

fn warden_release_salt_digest_from_env(
    release_epoch: u64,
) -> Result<[u8; KEY_BYTES], BackendError> {
    match optional_decode_key(WARDEN_ROUTE_RELEASE_SALT_ENV)? {
        Some(salt) => {
            validate_nonzero_bytes(WARDEN_ROUTE_RELEASE_SALT_ENV, &salt)?;
            Ok(*blake3::hash(&salt).as_bytes())
        }
        None => Ok(default_release_salt_digest(release_epoch)),
    }
}

fn default_release_salt_digest(release_epoch: u64) -> [u8; KEY_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fun-backend:warden:default-route-release-salt:v1");
    hasher.update(&release_epoch.to_le_bytes());
    *hasher.finalize().as_bytes()
}

fn revoked_route_family_digests_from_env() -> Result<Vec<[u8; KEY_BYTES]>, BackendError> {
    match env::var(WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_ENV) {
        Ok(value) => decode_key_list(WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_ENV, &value),
        Err(env::VarError::NotPresent) => Ok(Vec::new()),
        Err(env::VarError::NotUnicode(_)) => Err(BackendError::Config(format!(
            "{WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_ENV} must be valid Unicode."
        ))),
    }
}

fn password_work_config_from_env() -> Result<PasswordWorkConfig, BackendError> {
    let default = PasswordWorkConfig::production_default()?;
    let default_argon2 = default.argon2();
    let workers = env_usize(PASSWORD_WORKERS_ENV, default.workers())?;
    let queue_timeout = Duration::from_millis(env_u64(
        PASSWORD_QUEUE_TIMEOUT_MS_ENV,
        duration_millis(default.queue_timeout()),
    )?);
    let argon2 = Argon2PasswordConfig::new(
        env_u32(ARGON2_MEMORY_KIB_ENV, default_argon2.memory_kib())?,
        env_u32(ARGON2_TIME_COST_ENV, default_argon2.time_cost())?,
        env_u32(ARGON2_PARALLELISM_ENV, default_argon2.parallelism())?,
    )?;
    PasswordWorkConfig::new(workers, queue_timeout, argon2)
}

fn rate_limiter_config_from_env() -> Result<AbuseRateLimiterConfig, BackendError> {
    let default = AbuseRateLimiterConfig::default();
    let backend = match env::var(RATE_LIMITER_BACKEND_ENV) {
        Ok(value) => RateLimiterBackend::parse(&value)?,
        Err(env::VarError::NotPresent) => default.backend(),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(BackendError::Config(format!(
                "{RATE_LIMITER_BACKEND_ENV} must be valid Unicode."
            )));
        }
    };
    let allow_in_memory = env_bool(ALLOW_IN_MEMORY_RATE_LIMITER_ENV)?;
    let trusted_proxies = match env::var(TRUSTED_PROXIES_ENV) {
        Ok(value) => parse_trusted_proxies(Some(&value))?,
        Err(env::VarError::NotPresent) => default.client_identity().trusted_proxies().to_vec(),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(BackendError::Config(format!(
                "{TRUSTED_PROXIES_ENV} must be valid Unicode."
            )));
        }
    };
    let client_ip_header = match env::var(CLIENT_IP_HEADER_ENV) {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        }
        Err(env::VarError::NotPresent) => default
            .client_identity()
            .client_ip_header()
            .map(ToOwned::to_owned),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(BackendError::Config(format!(
                "{CLIENT_IP_HEADER_ENV} must be valid Unicode."
            )));
        }
    };
    Ok(AbuseRateLimiterConfig::new(
        backend,
        allow_in_memory,
        ClientIdentityConfig::new(trusted_proxies, client_ip_header),
        default.max_keys_per_bucket(),
        default.idle_eviction(),
    ))
}

fn db_pool_config_from_env_iter<I>(vars: I) -> Result<DbPoolConfig, BackendError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let values: BTreeMap<String, String> = vars.into_iter().collect();
    let default = DbPoolConfig::production_default()?;
    DbPoolConfig::new(
        env_u32_from_map(&values, DB_MAX_CONNECTIONS_ENV, default.max_connections())?,
        env_u32_from_map(&values, DB_MIN_CONNECTIONS_ENV, default.min_connections())?,
        Duration::from_secs(env_u64_from_map(
            &values,
            DB_CONNECT_TIMEOUT_SECONDS_ENV,
            default.connect_timeout().as_secs(),
        )?),
        Duration::from_secs(env_u64_from_map(
            &values,
            DB_ACQUIRE_TIMEOUT_SECONDS_ENV,
            default.acquire_timeout().as_secs(),
        )?),
        Duration::from_secs(env_u64_from_map(
            &values,
            DB_IDLE_TIMEOUT_SECONDS_ENV,
            default.idle_timeout().as_secs(),
        )?),
        Duration::from_secs(env_u64_from_map(
            &values,
            DB_MAX_LIFETIME_SECONDS_ENV,
            default.max_lifetime().as_secs(),
        )?),
    )
}

fn request_body_limits_from_env_iter<I>(vars: I) -> Result<RequestBodyLimits, BackendError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let values: BTreeMap<String, String> = vars.into_iter().collect();
    let default = RequestBodyLimits::production_default()?;
    RequestBodyLimits::new(
        env_usize_from_map(
            &values,
            MAX_JSON_BODY_BYTES_ENV,
            default.max_json_body_bytes(),
        )?,
        env_usize_from_map(
            &values,
            MAX_ARTIFACT_BYTES_ENV,
            default.max_artifact_bytes(),
        )?,
    )
}

fn observer_storage_root_from_env_iter<I>(vars: I) -> Result<String, BackendError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let values: BTreeMap<String, String> = vars.into_iter().collect();
    let value = values
        .get(OBSERVER_STORAGE_ROOT_ENV)
        .map_or("target/fun-backend-observer", String::as_str)
        .trim();
    if value.is_empty() || value.contains('\0') {
        return Err(BackendError::Config(format!(
            "{OBSERVER_STORAGE_ROOT_ENV} must be a non-empty UTF-8 path without NUL bytes."
        )));
    }
    Ok(value.to_owned())
}

fn data_retention_policy_from_env_iter<I>(vars: I) -> Result<DataRetentionPolicy, BackendError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let values: BTreeMap<String, String> = vars.into_iter().collect();
    let default = DataRetentionPolicy::production_default()?;
    DataRetentionPolicy::new(
        env_u32_from_map(
            &values,
            SESSION_RETENTION_DAYS_ENV,
            default.session_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            TICKET_RETENTION_DAYS_ENV,
            default.ticket_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            VERIFICATION_TOKEN_RETENTION_DAYS_ENV,
            default.verification_token_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            WARDEN_CHALLENGE_RETENTION_DAYS_ENV,
            default.warden_challenge_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            AUDIT_RETENTION_DAYS_ENV,
            default.audit_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            ARTIFACT_RETENTION_DAYS_ENV,
            default.artifact_retention_days(),
        )?,
        env_u32_from_map(
            &values,
            IDEMPOTENCY_RETENTION_DAYS_ENV,
            default.idempotency_retention_days(),
        )?,
    )
}

fn env_u32_from_map(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: u32,
) -> Result<u32, BackendError> {
    env_parse_from_map(values, name, default)
}

fn env_usize_from_map(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: usize,
) -> Result<usize, BackendError> {
    env_parse_from_map(values, name, default)
}

fn env_u64_from_map(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: u64,
) -> Result<u64, BackendError> {
    env_parse_from_map(values, name, default)
}

fn env_parse_from_map<T>(
    values: &BTreeMap<String, String>,
    name: &'static str,
    default: T,
) -> Result<T, BackendError>
where
    T: std::str::FromStr,
{
    values.get(name).map_or(Ok(default), |value| {
        value
            .parse::<T>()
            .map_err(|_| BackendError::Config(format!("{name} must be a positive integer.")))
    })
}

fn registration_default_role_from_env(
    value: Option<&str>,
    auto_grant_local_operator: bool,
) -> Result<RegistrationDefaultRole, BackendError> {
    let parsed = match value.map(str::trim) {
        None | Some("") => RegistrationDefaultRole::None,
        Some("none") => RegistrationDefaultRole::None,
        Some("user") | Some("viewer") => RegistrationDefaultRole::User,
        Some("local_operator_dev_only") => RegistrationDefaultRole::LocalOperatorDevOnly,
        Some(_) => {
            return Err(BackendError::Config(format!(
                "{REGISTRATION_DEFAULT_ROLE_ENV} must be none, user, or local_operator_dev_only."
            )));
        }
    };
    if auto_grant_local_operator {
        if !matches!(
            parsed,
            RegistrationDefaultRole::None | RegistrationDefaultRole::LocalOperatorDevOnly
        ) {
            return Err(BackendError::Config(format!(
                "{AUTO_GRANT_LOCAL_OPERATOR_ENV} conflicts with {REGISTRATION_DEFAULT_ROLE_ENV}."
            )));
        }
        return Ok(RegistrationDefaultRole::LocalOperatorDevOnly);
    }
    Ok(parsed)
}

fn validate_production_guards(
    bind_addr: SocketAddr,
    public_base_url: &str,
    dev_return_verification_token: bool,
    dev_mode: bool,
    registration_default_role: RegistrationDefaultRole,
    enable_readable_api_routes: bool,
) -> Result<(), BackendError> {
    let loopback_bind = bind_addr.ip().is_loopback();
    let loopback_public_url = public_url_is_loopback(public_base_url);
    if dev_return_verification_token && (!loopback_bind || !loopback_public_url) {
        return Err(BackendError::Config(
            "FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN requires loopback bind and loopback public base URL."
                .to_owned(),
        ));
    }
    if matches!(
        registration_default_role,
        RegistrationDefaultRole::LocalOperatorDevOnly
    ) {
        if !dev_mode {
            return Err(BackendError::Config(
                "local_operator_dev_only registration role requires FUN_BACKEND_DEV_MODE=true."
                    .to_owned(),
            ));
        }
        if !loopback_bind || !loopback_public_url {
            return Err(BackendError::Config(
                "local_operator_dev_only registration role requires loopback bind and loopback public base URL."
                    .to_owned(),
            ));
        }
    }
    if enable_readable_api_routes {
        if !dev_mode {
            return Err(BackendError::Config(format!(
                "{ENABLE_READABLE_API_ROUTES_ENV} requires {DEV_MODE_ENV}=true."
            )));
        }
        if !loopback_bind || !loopback_public_url {
            return Err(BackendError::Config(format!(
                "{ENABLE_READABLE_API_ROUTES_ENV} requires loopback bind and loopback public base URL."
            )));
        }
    }
    if !loopback_bind && !public_base_url.trim_start().starts_with("https://") {
        return Err(BackendError::Config(
            "FUN_BACKEND_PUBLIC_BASE_URL must be HTTPS when FUN_BACKEND_ADDR binds a non-loopback address."
                .to_owned(),
        ));
    }
    Ok(())
}

fn public_url_is_loopback(public_base_url: &str) -> bool {
    let Ok(url) = Url::parse(public_base_url.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.host() {
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn required_env(name: &str) -> Result<String, BackendError> {
    env::var(name).map_err(|_| BackendError::Config(format!("{name} is required.")))
}

fn env_usize(name: &str, default: usize) -> Result<usize, BackendError> {
    env_parse(name, default)
}

fn env_u64(name: &str, default: u64) -> Result<u64, BackendError> {
    env_parse(name, default)
}

fn env_u32(name: &str, default: u32) -> Result<u32, BackendError> {
    env_parse(name, default)
}

fn env_parse<T>(name: &str, default: T) -> Result<T, BackendError>
where
    T: std::str::FromStr,
{
    match env::var(name) {
        Ok(value) => value
            .parse::<T>()
            .map_err(|_| BackendError::Config(format!("{name} must be a positive integer."))),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(BackendError::Config(format!(
            "{name} must be valid Unicode."
        ))),
    }
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn load_data_keys_from_env_iter<I>(
    vars: I,
) -> Result<BTreeMap<String, [u8; KEY_BYTES]>, BackendError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut data_keys = BTreeMap::new();
    for (name, value) in vars {
        let Some(raw_suffix) = name.strip_prefix(DATA_KEY_ENV_PREFIX) else {
            continue;
        };
        let Some(raw_id) = raw_suffix.strip_suffix(DATA_KEY_ENV_SUFFIX) else {
            return Err(BackendError::Config(format!(
                "{name} must use {DATA_KEY_ENV_PREFIX}<KEY_ID>{DATA_KEY_ENV_SUFFIX}."
            )));
        };
        let key_id = normalize_data_key_id(raw_id)?;
        if data_keys
            .insert(key_id.clone(), decode_key_value(&name, &value)?)
            .is_some()
        {
            return Err(BackendError::Config(format!(
                "duplicate normalized data key id {key_id}."
            )));
        }
    }
    Ok(data_keys)
}

fn validate_data_keys(
    active_data_key_id: &str,
    data_keys: &BTreeMap<String, [u8; KEY_BYTES]>,
) -> Result<(), BackendError> {
    if data_keys.is_empty() {
        return Err(BackendError::Config(
            "at least one FUN_BACKEND_DATA_KEY_<KEY_ID>_BASE64 value is required.".to_owned(),
        ));
    }
    if !data_keys.contains_key(active_data_key_id) {
        return Err(BackendError::Config(format!(
            "{ACTIVE_DATA_KEY_ID_ENV}={active_data_key_id} does not match any loaded data key."
        )));
    }
    Ok(())
}

pub(crate) fn normalize_data_key_id(value: &str) -> Result<String, BackendError> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 32
        || !normalized
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'_' => index > 0,
                _ => false,
            })
    {
        return Err(BackendError::Config(
            "data key IDs must be 1-32 bytes of lowercase ASCII, start with a letter, and contain only letters, digits, or underscore."
                .to_owned(),
        ));
    }
    Ok(normalized)
}

fn validate_retention_days(name: &'static str, value: u32) -> Result<(), BackendError> {
    if value == 0 || value > MAX_RETENTION_DAYS {
        return Err(BackendError::Config(format!(
            "{name} must be between 1 and {MAX_RETENTION_DAYS} days."
        )));
    }
    Ok(())
}

fn validate_nonzero_u64(name: &'static str, value: u64) -> Result<(), BackendError> {
    if value == 0 {
        return Err(BackendError::Config(format!(
            "{name} must be greater than zero."
        )));
    }
    Ok(())
}

fn validate_nonzero_bytes(name: &'static str, value: &[u8; KEY_BYTES]) -> Result<(), BackendError> {
    if value.iter().all(|byte| *byte == 0) {
        return Err(BackendError::Config(format!(
            "{name} must not be all zero."
        )));
    }
    Ok(())
}

fn validate_client_build_id(value: &str) -> Result<(), BackendError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(BackendError::Config(format!(
            "{WARDEN_CLIENT_BUILD_ID_ENV} must be 1-96 ASCII letters, digits, dot, underscore, or hyphen."
        )));
    }
    if trimmed != value {
        return Err(BackendError::Config(format!(
            "{WARDEN_CLIENT_BUILD_ID_ENV} must not contain leading or trailing whitespace."
        )));
    }
    Ok(())
}

fn optional_decode_key(name: &str) -> Result<Option<[u8; KEY_BYTES]>, BackendError> {
    match env::var(name) {
        Ok(encoded) => decode_key_value(name, &encoded).map(Some),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(BackendError::Config(format!(
            "{name} must be valid Unicode."
        ))),
    }
}

fn decode_key(name: &str) -> Result<[u8; KEY_BYTES], BackendError> {
    let encoded = required_env(name)?;
    decode_key_value(name, &encoded)
}

fn decode_key_list(
    name: &'static str,
    encoded_list: &str,
) -> Result<Vec<[u8; KEY_BYTES]>, BackendError> {
    let mut keys = Vec::new();
    for encoded in encoded_list
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let key = decode_key_value(name, encoded)?;
        validate_nonzero_bytes(name, &key)?;
        if keys.contains(&key) {
            return Err(BackendError::Config(format!(
                "{name} must not contain duplicate digests."
            )));
        }
        keys.push(key);
    }
    Ok(keys)
}

fn decode_key_value(name: &str, encoded: &str) -> Result<[u8; KEY_BYTES], BackendError> {
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| BackendError::Config(format!("{name} must be base64.")))?;
    decoded
        .try_into()
        .map_err(|_| BackendError::Config(format!("{name} must decode to 32 bytes.")))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use base64::{Engine, engine::general_purpose::STANDARD};

    use crate::passwords::{Argon2PasswordConfig, PasswordWorkConfig};

    use super::{
        AbuseRateLimiterConfig, ClientIdentityConfig, DataRetentionPolicy, DbPoolConfig,
        RateLimiterBackend, RegistrationDefaultRole, RequestBodyLimits,
        WardenRouteEmergencyRevocations, WardenRouteVariantConfig, artifact_base64_wire_bytes,
        data_retention_policy_from_env_iter, db_pool_config_from_env_iter, duration_millis,
        load_data_keys_from_env_iter, normalize_data_key_id, observer_storage_root_from_env_iter,
        public_url_is_loopback, registration_default_role_from_env,
        request_body_limits_from_env_iter, validate_data_keys, validate_production_guards,
    };

    #[test]
    fn fake_dev_keys_are_32_bytes() {
        for encoded in [
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
            "ZnVuLXdhcmRlbi1yb290LWtleS1kZXYtMDAwMDAwMDE=",
            "ZnVuLXdhcmRlbi1yb3V0ZS1zZWVkLWRldi0wMDAwMDE=",
            "ZnVuLXdhcmRlbi1yb3V0ZS1zaWduLWRldi0wMDAwMDE=",
            "ZnVuLXdhcmRlbi1wYWNrYWdlLWRpZ2VzdC0wMDAwMDE=",
            "ZnVuLXdhcmRlbi1ydW50aW1lLWRpZ2VzdC0wMDAwMDE=",
            "ZnVuLWJhY2tlbmQtZGV2LWRhdGEta2V5LTAwMDAwMDE=",
            "ZnVuLWJhY2tlbmQtZGV2LWRhdGEta2V5LTAwMDAwMDI=",
        ] {
            assert_eq!(STANDARD.decode(encoded).unwrap().len(), 32);
        }
    }

    #[test]
    fn route_variant_config_tracks_release_invalidation_epochs() {
        let release_salt = [9; 32];
        let release_salt_digest = *blake3::hash(&release_salt).as_bytes();
        let revoked_family = [8; 32];
        let emergency =
            WardenRouteEmergencyRevocations::new(4, 7, 1_714_000_000, 3, vec![revoked_family])
                .unwrap();

        let config = WardenRouteVariantConfig::new(
            [1; 32],
            [2; 32],
            5,
            2,
            4,
            7,
            release_salt_digest,
            "release-7".to_owned(),
            11,
            13,
            17,
            [3; 32],
            [4; 32],
            false,
            emergency,
        )
        .unwrap();

        assert_eq!(config.release_salt_digest, release_salt_digest);
        assert_eq!(config.min_client_build_id, "release-7");
        assert_eq!(config.codec_set_epoch, 11);
        assert_eq!(config.body_shape_set_epoch, 13);
        assert_eq!(config.backend_route_policy_epoch, 17);
        assert_eq!(
            config.emergency_revocations.revoked_route_family_digests,
            vec![revoked_family]
        );
    }

    #[test]
    fn route_variant_config_rejects_unsafe_invalidation_values() {
        let emergency_seed_too_new =
            WardenRouteEmergencyRevocations::new(5, 0, 0, 0, Vec::new()).unwrap();
        assert!(
            WardenRouteVariantConfig::new(
                [1; 32],
                [2; 32],
                5,
                2,
                4,
                7,
                [2; 32],
                "release-7".to_owned(),
                1,
                1,
                1,
                [3; 32],
                [4; 32],
                false,
                emergency_seed_too_new,
            )
            .is_err()
        );

        let bad_client_build = WardenRouteVariantConfig::new(
            [1; 32],
            [2; 32],
            5,
            2,
            4,
            7,
            [2; 32],
            " release 7 ".to_owned(),
            1,
            1,
            1,
            [3; 32],
            [4; 32],
            false,
            WardenRouteEmergencyRevocations::none(),
        );
        assert!(bad_client_build.is_err());
    }

    #[test]
    fn release_salt_digest_and_revoked_family_lists_are_validated() {
        assert_ne!(
            super::default_release_salt_digest(10),
            super::default_release_salt_digest(11)
        );

        let encoded = STANDARD.encode([7; 32]);
        let decoded = super::decode_key_list("TEST_KEY_LIST", &encoded).unwrap();
        assert_eq!(decoded, vec![[7; 32]]);

        let duplicate = format!("{encoded},{encoded}");
        assert!(super::decode_key_list("TEST_KEY_LIST", &duplicate).is_err());
        assert!(super::validate_client_build_id("client_2026.05-7").is_ok());
        assert!(super::validate_client_build_id("client 2026").is_err());
    }

    #[test]
    fn config_debug_redacts_secret_material() {
        let mut data_keys = std::collections::BTreeMap::new();
        data_keys.insert("v1".to_owned(), *b"fun-backend-dev-data-key-0000001");
        let config = super::Config {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            database_url: "postgres://user:password@example.test/db".to_owned(),
            token_hash_key: *b"0123456789abcdef0123456789abcdef",
            email_lookup_key: *b"fedcba9876543210fedcba9876543210",
            warden_root_key: *b"fun-warden-root-key-dev-00000001",
            data_keys,
            active_data_key_id: "v1".to_owned(),
            dev_mode: false,
            dev_return_verification_token: false,
            registration_default_role: RegistrationDefaultRole::None,
            db_pool: DbPoolConfig::test_fast(),
            password_work: PasswordWorkConfig::test_fast(),
            rate_limiter: AbuseRateLimiterConfig::test_in_memory(),
            request_body_limits: RequestBodyLimits::production_default().unwrap(),
            observer_storage_root: "target/fun-backend-test-observer".to_owned(),
            warden_route_variants: WardenRouteVariantConfig::test_default(),
            retention_policy: DataRetentionPolicy::production_default().unwrap(),
            enable_readable_api_routes: false,
        };

        let debug = format!("{config:?}");

        assert!(!debug.contains("password@example"));
        assert!(!debug.contains("0123456789abcdef"));
        assert!(!debug.contains("fun-warden-root-key-dev"));
        assert!(!debug.contains("fun-backend-dev-data-key"));
        assert!(debug.contains("data_key_ids"));
        assert!(debug.contains("observer_storage_root_configured"));
        assert!(!debug.contains("fun-backend-test-observer"));
    }

    #[test]
    fn production_guards_reject_dev_token_on_public_url() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        assert!(
            validate_production_guards(
                bind_addr,
                "https://backend.example.test",
                true,
                false,
                RegistrationDefaultRole::None,
                false,
            )
            .is_err()
        );
        assert!(
            validate_production_guards(
                bind_addr,
                "http://127.0.0.1:8787",
                true,
                false,
                RegistrationDefaultRole::None,
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn production_guards_reject_dev_local_operator_registration_grant_on_public_url() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);

        assert!(
            validate_production_guards(
                bind_addr,
                "https://backend.example.test",
                false,
                true,
                RegistrationDefaultRole::LocalOperatorDevOnly,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn loopback_allows_dev_local_operator_registration_grant() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        assert!(
            validate_production_guards(
                bind_addr,
                "http://127.0.0.1:8787",
                false,
                true,
                RegistrationDefaultRole::LocalOperatorDevOnly,
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn local_operator_registration_grant_requires_dev_mode() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        assert!(
            validate_production_guards(
                bind_addr,
                "http://127.0.0.1:8787",
                false,
                false,
                RegistrationDefaultRole::LocalOperatorDevOnly,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn registration_default_role_parses_explicit_values() {
        assert_eq!(
            registration_default_role_from_env(None, false).unwrap(),
            RegistrationDefaultRole::None
        );
        assert_eq!(
            registration_default_role_from_env(Some("user"), false).unwrap(),
            RegistrationDefaultRole::User
        );
        assert_eq!(
            registration_default_role_from_env(Some("viewer"), false).unwrap(),
            RegistrationDefaultRole::User
        );
        assert_eq!(
            registration_default_role_from_env(Some("local_operator_dev_only"), false).unwrap(),
            RegistrationDefaultRole::LocalOperatorDevOnly
        );
        assert_eq!(
            registration_default_role_from_env(Some("none"), true).unwrap(),
            RegistrationDefaultRole::LocalOperatorDevOnly
        );
        assert!(registration_default_role_from_env(Some("user"), true).is_err());
        assert!(registration_default_role_from_env(Some("local_operator"), false).is_err());
    }

    #[test]
    fn loopback_public_url_detection_parses_exact_hosts() {
        for value in [
            "http://127.0.0.1:8787",
            "https://127.0.0.1",
            "http://[::1]:8787",
            "https://localhost",
        ] {
            assert!(public_url_is_loopback(value), "{value} should be loopback");
        }

        for value in [
            "http://127.0.0.1.evil.test",
            "http://localhost.evil.test",
            "http://localhost@evil.test",
            "file://localhost/tmp",
            "not a url",
        ] {
            assert!(
                !public_url_is_loopback(value),
                "{value} should not be loopback"
            );
        }
    }

    #[test]
    fn production_guards_require_https_for_public_bind() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);

        assert!(
            validate_production_guards(
                bind_addr,
                "http://backend.example.test",
                false,
                false,
                RegistrationDefaultRole::None,
                false,
            )
            .is_err()
        );
        assert!(
            validate_production_guards(
                bind_addr,
                "https://backend.example.test",
                false,
                false,
                RegistrationDefaultRole::None,
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn readable_api_aliases_are_dev_loopback_only() {
        let loopback_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
        let public_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);

        assert!(
            validate_production_guards(
                loopback_bind,
                "http://127.0.0.1:8787",
                false,
                true,
                RegistrationDefaultRole::None,
                true,
            )
            .is_ok()
        );
        assert!(
            validate_production_guards(
                loopback_bind,
                "http://127.0.0.1:8787",
                false,
                false,
                RegistrationDefaultRole::None,
                true,
            )
            .is_err()
        );
        assert!(
            validate_production_guards(
                public_bind,
                "https://backend.example.test",
                false,
                true,
                RegistrationDefaultRole::None,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn default_password_work_config_uses_explicit_argon2id_parameters() {
        let config = PasswordWorkConfig::production_default().unwrap();
        let argon2 = config.argon2();

        assert_eq!(config.workers(), 4);
        assert_eq!(duration_millis(config.queue_timeout()), 2_000);
        assert_eq!(argon2.memory_kib(), 19 * 1024);
        assert_eq!(argon2.time_cost(), 2);
        assert_eq!(argon2.parallelism(), 1);
    }

    #[test]
    fn database_pool_config_parses_env_values() {
        let config = db_pool_config_from_env_iter([
            (super::DB_MAX_CONNECTIONS_ENV.to_owned(), "16".to_owned()),
            (super::DB_MIN_CONNECTIONS_ENV.to_owned(), "4".to_owned()),
            (
                super::DB_CONNECT_TIMEOUT_SECONDS_ENV.to_owned(),
                "11".to_owned(),
            ),
            (
                super::DB_ACQUIRE_TIMEOUT_SECONDS_ENV.to_owned(),
                "7".to_owned(),
            ),
            (
                super::DB_IDLE_TIMEOUT_SECONDS_ENV.to_owned(),
                "120".to_owned(),
            ),
            (
                super::DB_MAX_LIFETIME_SECONDS_ENV.to_owned(),
                "600".to_owned(),
            ),
        ])
        .unwrap();

        assert_eq!(config.max_connections(), 16);
        assert_eq!(config.min_connections(), 4);
        assert_eq!(config.connect_timeout().as_secs(), 11);
        assert_eq!(config.acquire_timeout().as_secs(), 7);
        assert_eq!(config.idle_timeout().as_secs(), 120);
        assert_eq!(config.max_lifetime().as_secs(), 600);
    }

    #[test]
    fn invalid_database_pool_config_fails_startup() {
        assert!(
            db_pool_config_from_env_iter([
                (super::DB_MAX_CONNECTIONS_ENV.to_owned(), "2".to_owned()),
                (super::DB_MIN_CONNECTIONS_ENV.to_owned(), "3".to_owned()),
            ])
            .is_err()
        );
        assert!(
            db_pool_config_from_env_iter([(
                super::DB_ACQUIRE_TIMEOUT_SECONDS_ENV.to_owned(),
                "0".to_owned(),
            )])
            .is_err()
        );
        assert!(
            db_pool_config_from_env_iter([(
                super::DB_MAX_CONNECTIONS_ENV.to_owned(),
                "10000".to_owned(),
            )])
            .is_err()
        );
    }

    #[test]
    fn request_body_limits_parse_env_values() {
        let limits = request_body_limits_from_env_iter([
            (
                super::MAX_JSON_BODY_BYTES_ENV.to_owned(),
                "65536".to_owned(),
            ),
            (
                super::MAX_ARTIFACT_BYTES_ENV.to_owned(),
                "1048576".to_owned(),
            ),
        ])
        .unwrap();

        assert_eq!(limits.max_json_body_bytes(), 65_536);
        assert_eq!(limits.max_artifact_bytes(), 1_048_576);
        assert_eq!(
            limits.max_artifact_json_body_bytes(),
            artifact_base64_wire_bytes(1_048_576) + super::ARTIFACT_JSON_ENVELOPE_OVERHEAD_BYTES
        );
    }

    #[test]
    fn invalid_request_body_limits_fail_startup() {
        assert!(
            request_body_limits_from_env_iter([(
                super::MAX_JSON_BODY_BYTES_ENV.to_owned(),
                "0".to_owned()
            )])
            .is_err()
        );
        assert!(
            request_body_limits_from_env_iter([(
                super::MAX_JSON_BODY_BYTES_ENV.to_owned(),
                (super::MAX_JSON_BODY_BYTES_HARD_LIMIT + 1).to_string(),
            )])
            .is_err()
        );
        assert!(
            request_body_limits_from_env_iter([(
                super::MAX_ARTIFACT_BYTES_ENV.to_owned(),
                "0".to_owned()
            )])
            .is_err()
        );
        assert!(
            request_body_limits_from_env_iter([(
                super::MAX_ARTIFACT_BYTES_ENV.to_owned(),
                (crate::warden::repository::MAX_WARDEN_CODE_ARTIFACT_BYTES + 1).to_string(),
            )])
            .is_err()
        );
    }

    #[test]
    fn observer_storage_root_parses_env_value() {
        let configured = observer_storage_root_from_env_iter([(
            super::OBSERVER_STORAGE_ROOT_ENV.to_owned(),
            "target/custom-observer".to_owned(),
        )])
        .unwrap();
        assert_eq!(configured, "target/custom-observer");

        let default = observer_storage_root_from_env_iter(std::iter::empty()).unwrap();
        assert_eq!(default, "target/fun-backend-observer");

        assert!(
            observer_storage_root_from_env_iter([(
                super::OBSERVER_STORAGE_ROOT_ENV.to_owned(),
                " ".to_owned()
            )])
            .is_err()
        );
    }

    #[test]
    fn retention_policy_parses_env_values() {
        let policy = data_retention_policy_from_env_iter([
            (
                super::SESSION_RETENTION_DAYS_ENV.to_owned(),
                "31".to_owned(),
            ),
            (super::TICKET_RETENTION_DAYS_ENV.to_owned(), "9".to_owned()),
            (
                super::VERIFICATION_TOKEN_RETENTION_DAYS_ENV.to_owned(),
                "8".to_owned(),
            ),
            (
                super::WARDEN_CHALLENGE_RETENTION_DAYS_ENV.to_owned(),
                "6".to_owned(),
            ),
            (super::AUDIT_RETENTION_DAYS_ENV.to_owned(), "730".to_owned()),
            (
                super::ARTIFACT_RETENTION_DAYS_ENV.to_owned(),
                "45".to_owned(),
            ),
            (
                super::IDEMPOTENCY_RETENTION_DAYS_ENV.to_owned(),
                "10".to_owned(),
            ),
        ])
        .unwrap();

        assert_eq!(policy.session_retention_days(), 31);
        assert_eq!(policy.ticket_retention_days(), 9);
        assert_eq!(policy.verification_token_retention_days(), 8);
        assert_eq!(policy.warden_challenge_retention_days(), 6);
        assert_eq!(policy.audit_retention_days(), 730);
        assert_eq!(policy.artifact_retention_days(), 45);
        assert_eq!(policy.idempotency_retention_days(), 10);
    }

    #[test]
    fn invalid_retention_policy_fails_startup() {
        assert!(
            data_retention_policy_from_env_iter([(
                super::SESSION_RETENTION_DAYS_ENV.to_owned(),
                "0".to_owned()
            )])
            .is_err()
        );
        assert!(
            data_retention_policy_from_env_iter([(
                super::AUDIT_RETENTION_DAYS_ENV.to_owned(),
                (super::MAX_RETENTION_DAYS + 1).to_string()
            )])
            .is_err()
        );
    }

    #[test]
    fn startup_rejects_nonsensical_argon2_config() {
        assert!(Argon2PasswordConfig::new(7, 1, 1).is_err());
        assert!(Argon2PasswordConfig::new(8, 0, 1).is_err());
        assert!(Argon2PasswordConfig::new(8, 1, 0).is_err());
        assert!(Argon2PasswordConfig::new(8, 1, 9).is_err());
    }

    #[test]
    fn production_rate_limiter_rejects_in_memory_without_explicit_allow() {
        assert!(
            AbuseRateLimiterConfig::new(
                RateLimiterBackend::InMemory,
                false,
                ClientIdentityConfig::default(),
                128,
                std::time::Duration::from_secs(60),
            )
            .validate()
            .is_err()
        );
        assert!(
            AbuseRateLimiterConfig::new(
                RateLimiterBackend::InMemory,
                true,
                ClientIdentityConfig::default(),
                128,
                std::time::Duration::from_secs(60),
            )
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn data_key_ids_normalize_and_validate_strictly() {
        assert_eq!(normalize_data_key_id("V2").unwrap(), "v2");
        assert_eq!(normalize_data_key_id("active_2026").unwrap(), "active_2026");
        assert!(normalize_data_key_id("2bad").is_err());
        assert!(normalize_data_key_id("bad-key").is_err());
        assert!(normalize_data_key_id("").is_err());
    }

    #[test]
    fn data_key_loader_accepts_multiple_keys_and_rejects_duplicates() {
        let keys = load_data_keys_from_env_iter([
            (
                "FUN_BACKEND_DATA_KEY_V1_BASE64".to_owned(),
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_owned(),
            ),
            (
                "FUN_BACKEND_DATA_KEY_V2_BASE64".to_owned(),
                "ZnVuLWJhY2tlbmQtZGV2LWRhdGEta2V5LTAwMDAwMDI=".to_owned(),
            ),
        ])
        .unwrap();

        assert_eq!(keys.len(), 2);
        assert!(keys.contains_key("v1"));
        assert!(keys.contains_key("v2"));
        assert!(validate_data_keys("v2", &keys).is_ok());
        assert!(validate_data_keys("v3", &keys).is_err());

        assert!(
            load_data_keys_from_env_iter([
                (
                    "FUN_BACKEND_DATA_KEY_V1_BASE64".to_owned(),
                    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_owned(),
                ),
                (
                    "FUN_BACKEND_DATA_KEY_v1_BASE64".to_owned(),
                    "ZnVuLWJhY2tlbmQtZGV2LWRhdGEta2V5LTAwMDAwMDE=".to_owned(),
                ),
            ])
            .is_err()
        );
    }

    #[test]
    fn malformed_data_key_env_names_fail_startup() {
        assert!(
            load_data_keys_from_env_iter([(
                "FUN_BACKEND_DATA_KEY_V1".to_owned(),
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_owned(),
            )])
            .is_err()
        );
        assert!(
            load_data_keys_from_env_iter([(
                "FUN_BACKEND_DATA_KEY__BASE64".to_owned(),
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_owned(),
            )])
            .is_err()
        );
    }
}
