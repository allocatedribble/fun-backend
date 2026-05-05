use std::{
    collections::BTreeMap,
    fmt,
    sync::Arc,
    time::{Duration as StdDuration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use fun_warden_core::{
    AccountPolicyScopeDigest, ChallengeIdDigest, ChallengeNonceDigest,
    DeviceVariantAotArtifactDigests, DeviceVariantExecutionModes, DeviceVariantFallbackPolicy,
    DeviceVariantPolicyMode, DeviceVariantStrategyBinding,
    DeviceVariantSuperinstructionStrategyDigest, ExecutionMode, PackageValidationStatus,
    PolicyDecision, ProtectedFunctionId, ProtectedPackageId, SignedVariantSelectionReceipt,
    ValidatedDeviceSubject, WardenRuntimeBinaryDigest, WardenVmProgramUnlockCachePolicy,
    WardenVmProgramUnlockClass,
};
use fun_warden_protocol::Digest32;
use fun_warden_variant_authority::{
    AuthorizedVmProgramUnlock, DEFAULT_VM_PROGRAM_UNLOCK_MATERIAL_TTL_MS,
    WardenDeviceVariantTicketTrustRoot, WardenIssuedSignedVariantCatalog,
    WardenIssuedVmProgramUnlockMaterial, WardenRedactedVmProgramUnlockAuthorization,
    WardenVariantAuthorityError, WardenVariantAuthorityIssueRequest, WardenVariantAuthoritySecret,
    WardenVariantAuthoritySigningKeys, WardenVariantEpochState, WardenVariantSignalQuality,
    WardenVmProgramUnlockMaterialRequest, WardenVmRunGateInput, issue_device_variant_ticket,
    issue_signed_variant_catalog, issue_vm_program_unlock_material,
};
use fun_warden_variant_runtime::{
    SignedWardenVariantCatalog, WardenRoutineFamily, WardenVariantCatalogTrustRoot,
    WardenVariantProfile,
};
use fun_warden_vm::{ProtectedExecutionPlane, WardenHardwareRunProof};
use rand_core::{OsRng, RngCore};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::{
    authorization::require_backend_capability,
    error::{BackendError, render_result},
    http::state_from_depot,
    model::AuthCapability,
    state::AppState,
    warden::{decode_digest_hex, digest_prefix, encode_hex},
};

const WARDEN_HARDWARE_PROOF_MAX_AGE_MS: u64 = 30_000;
const WARDEN_VARIANT_CATALOG_SIGNING_KEY_ID: u64 = 0x7761_7264_656e_0101;
const WARDEN_VARIANT_TICKET_SIGNING_KEY_ID: u64 = 0x7761_7264_656e_0102;
const FORBIDDEN_PUBLIC_DIAGNOSTIC_FIELDS: &[&str] = &[
    "plaintext_bytecode",
    "raw_bytecode",
    "raw_program_key",
    "program_key",
    "raw_key_share",
    "server_run_secret_share",
    "raw_hardware_proof",
    "raw_hardware_signature",
    "raw_selected_variant_seed",
    "variant_seed",
    "raw_memory",
    "raw_inputs",
    "hardware_serial",
    "mac_address",
    "machine_guid",
    "username",
    "ip_address",
];

#[derive(Debug, Default)]
pub struct WardenVariantServiceState {
    equivalence: RwLock<BTreeMap<EquivalenceKey, StoredEquivalenceCertification>>,
    catalogs: RwLock<BTreeMap<[u8; 32], StoredVariantCatalog>>,
    bundles: RwLock<BTreeMap<BundleKey, StoredVmProgramBundle>>,
    unlock_material: RwLock<BTreeMap<String, WardenIssuedVmProgramUnlockMaterial>>,
    runtime_evidence_count: RwLock<u64>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct EquivalenceKey {
    package_digest: [u8; 32],
    function_id: u128,
    function_descriptor_digest: [u8; 32],
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct BundleKey {
    package_digest: [u8; 32],
    strategy_digest: [u8; 32],
}

#[derive(Debug, Clone)]
struct StoredEquivalenceCertification {
    function_contract_digest: [u8; 32],
    equivalence_digest: [u8; 32],
    fuzz_seed_summary_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct StoredVariantCatalog {
    package_digest: [u8; 32],
    runtime_binary_digest: [u8; 32],
    vm_abi_version: u32,
    catalog_digest: [u8; 32],
    ticket_signature_domain_digest: Option<[u8; 32]>,
    handler_island_plan_digest_prefix: String,
}

#[derive(Debug, Clone)]
struct StoredVmProgramBundle {
    signed_package_metadata: Value,
    sealed_vm_program_bundle: Value,
    diagnostics: WardenBundleDiagnostics,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenVariantAuthorityIssueRequestOwned {
    pub subject: ValidatedDeviceSubject,
    pub signal_quality: WardenVariantSignalQuality,
    pub account_policy_decision: PolicyDecision,
    pub package_status: PackageValidationStatus,
    pub package_digest: ProtectedPackageId,
    pub runtime_binary_digest: WardenRuntimeBinaryDigest,
    pub vm_abi_version: u32,
    pub account_policy_scope_digest: AccountPolicyScopeDigest,
    pub policy_mode: DeviceVariantPolicyMode,
    pub allowed_execution_modes: DeviceVariantExecutionModes,
    pub preferred_execution_mode: ExecutionMode,
    pub jit_policy_epoch: u64,
    pub adaptive_hardening_strategy_epoch: u64,
    pub signed_aot_artifact_digests: DeviceVariantAotArtifactDigests,
    pub handler_island_plan: DeviceVariantStrategyBinding,
    pub selected_superinstruction_strategy_digest: DeviceVariantSuperinstructionStrategyDigest,
    pub fallback_policy: DeviceVariantFallbackPolicy,
    pub requested_execution_mode: ExecutionMode,
    pub epochs: WardenVariantEpochState,
    pub challenge_id_digest: ChallengeIdDigest,
    pub challenge_nonce_digest: ChallengeNonceDigest,
    pub variant_selection_nonce: Digest32,
    pub release_channel: fun_warden_core::ReleaseChannel,
    pub profile: WardenVariantProfile,
    pub build_id: String,
    pub variant_count: usize,
    pub families: Vec<WardenRoutineFamily>,
    pub required_families: Vec<WardenRoutineFamily>,
    pub max_selected_variants: usize,
    pub max_runtime_budget_us: u64,
    pub issued_at_epoch_ms: u64,
    pub ticket_ttl_ms: u64,
}

impl WardenVariantAuthorityIssueRequestOwned {
    fn as_authority_request(&self) -> WardenVariantAuthorityIssueRequest<'_> {
        WardenVariantAuthorityIssueRequest {
            subject: self.subject,
            signal_quality: self.signal_quality,
            account_policy_decision: self.account_policy_decision,
            package_status: self.package_status,
            package_digest: self.package_digest,
            runtime_binary_digest: self.runtime_binary_digest,
            vm_abi_version: self.vm_abi_version,
            account_policy_scope_digest: self.account_policy_scope_digest,
            policy_mode: self.policy_mode,
            allowed_execution_modes: self.allowed_execution_modes,
            preferred_execution_mode: self.preferred_execution_mode,
            jit_policy_epoch: self.jit_policy_epoch,
            adaptive_hardening_strategy_epoch: self.adaptive_hardening_strategy_epoch,
            signed_aot_artifact_digests: self.signed_aot_artifact_digests.clone(),
            handler_island_plan: self.handler_island_plan,
            selected_superinstruction_strategy_digest: self
                .selected_superinstruction_strategy_digest,
            fallback_policy: self.fallback_policy,
            requested_execution_mode: self.requested_execution_mode,
            epochs: self.epochs,
            challenge_id_digest: self.challenge_id_digest,
            challenge_nonce_digest: self.challenge_nonce_digest,
            variant_selection_nonce: self.variant_selection_nonce,
            release_channel: self.release_channel,
            profile: self.profile,
            build_id: &self.build_id,
            variant_count: self.variant_count,
            families: &self.families,
            required_families: &self.required_families,
            max_selected_variants: self.max_selected_variants,
            max_runtime_budget_us: self.max_runtime_budget_us,
            issued_at_epoch_ms: self.issued_at_epoch_ms,
            ticket_ttl_ms: self.ticket_ttl_ms,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenVariantCatalogRequest {
    authority: WardenVariantAuthorityIssueRequestOwned,
    signed_package_metadata: Option<Value>,
    sealed_vm_program_bundle: Option<Value>,
}

#[derive(Debug, Serialize)]
struct WardenVariantCatalogResponse {
    schema_version: u32,
    signed_variant_catalog: SignedWardenVariantCatalog,
    strategy_digest_prefix: String,
    handler_island_plan_digest_prefix: String,
    redacted_diagnostics: WardenVariantServiceDiagnostic,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenVariantTicketRequest {
    authority: WardenVariantAuthorityIssueRequestOwned,
    signed_catalog: SignedWardenVariantCatalog,
}

#[derive(Debug, Serialize)]
struct WardenVariantTicketResponse {
    schema_version: u32,
    run_ticket: fun_warden_core::DeviceVariantRunTicket,
    selection_receipt: SignedVariantSelectionReceipt,
    expires_at_epoch_ms: u64,
    revocation_epoch: u64,
    redacted_diagnostics: WardenVariantServiceDiagnostic,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenVmProgramUnlockRequest {
    run_gate: WardenVmRunGateOwned,
    hardware_run_proof: WardenHardwareRunProof,
    sealed_vm_program_digest: String,
    program_key_commitment_digest: String,
    function_id: ProtectedFunctionId,
    unlock_class: WardenVmProgramUnlockClass,
    cache_policy: WardenVmProgramUnlockCachePolicy,
    function_descriptor_digest: String,
    policy_epoch: u64,
    unlock_ttl_ms: Option<u64>,
    public_digest_prefix_allowed: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenVmRunGateOwned {
    signed_catalog: SignedWardenVariantCatalog,
    catalog_trust_roots: Vec<WardenVariantCatalogTrustRoot>,
    ticket: fun_warden_core::DeviceVariantRunTicket,
    selection_receipt: SignedVariantSelectionReceipt,
    ticket_trust_roots: Vec<WardenDeviceVariantTicketTrustRoot>,
    subject: ValidatedDeviceSubject,
    account_policy_decision: PolicyDecision,
    package_status: PackageValidationStatus,
    runtime_binary_digest: WardenRuntimeBinaryDigest,
    vm_abi_version: u32,
    requested_execution_mode: ExecutionMode,
    preferred_execution_mode: ExecutionMode,
    jit_policy_epoch: u64,
    adaptive_hardening_strategy_epoch: u64,
    signed_aot_artifact_digests: DeviceVariantAotArtifactDigests,
    variant_strategy_digest: fun_warden_core::DeviceVariantStrategyDigest,
    selected_superinstruction_strategy_digest: DeviceVariantSuperinstructionStrategyDigest,
    fallback_policy: DeviceVariantFallbackPolicy,
    variant_selection_nonce: Digest32,
    required_families: Vec<WardenRoutineFamily>,
    max_selected_variants: usize,
    current_signing_key_epoch: u64,
    protected_plane: ProtectedExecutionPlane,
    now_epoch_ms: u64,
}

impl WardenVmRunGateOwned {
    fn as_input(&self) -> WardenVmRunGateInput<'_> {
        WardenVmRunGateInput {
            signed_catalog: &self.signed_catalog,
            catalog_trust_roots: &self.catalog_trust_roots,
            ticket: &self.ticket,
            selection_receipt: &self.selection_receipt,
            ticket_trust_roots: &self.ticket_trust_roots,
            subject: self.subject,
            account_policy_decision: self.account_policy_decision,
            package_status: self.package_status,
            runtime_binary_digest: self.runtime_binary_digest,
            vm_abi_version: self.vm_abi_version,
            requested_execution_mode: self.requested_execution_mode,
            preferred_execution_mode: self.preferred_execution_mode,
            jit_policy_epoch: self.jit_policy_epoch,
            adaptive_hardening_strategy_epoch: self.adaptive_hardening_strategy_epoch,
            signed_aot_artifact_digests: self.signed_aot_artifact_digests.clone(),
            variant_strategy_digest: self.variant_strategy_digest,
            selected_superinstruction_strategy_digest: self
                .selected_superinstruction_strategy_digest,
            fallback_policy: self.fallback_policy,
            variant_selection_nonce: self.variant_selection_nonce,
            required_families: &self.required_families,
            max_selected_variants: self.max_selected_variants,
            current_signing_key_epoch: self.current_signing_key_epoch,
            protected_plane: self.protected_plane,
            now_epoch_ms: self.now_epoch_ms,
        }
    }
}

#[derive(Clone, Serialize)]
struct WardenVmProgramUnlockResponse {
    schema_version: u32,
    server_run_secret_share: WardenServerRunSecretShareHandle,
    unlock_authorization: AuthorizedVmProgramUnlock,
    redacted_unlock_authorization: WardenRedactedVmProgramUnlockAuthorization,
    expires_at_epoch_ms: u64,
    cache_expires_at_epoch_ms: u64,
    revocation_epoch: u64,
    revocation_binding_digest_prefix: Option<String>,
    redacted_diagnostics: WardenVariantServiceDiagnostic,
}

impl fmt::Debug for WardenVmProgramUnlockResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenVmProgramUnlockResponse")
            .field("schema_version", &self.schema_version)
            .field("server_run_secret_share", &self.server_run_secret_share)
            .field("unlock_authorization", &self.unlock_authorization)
            .field(
                "redacted_unlock_authorization",
                &self.redacted_unlock_authorization,
            )
            .field("expires_at_epoch_ms", &self.expires_at_epoch_ms)
            .field("cache_expires_at_epoch_ms", &self.cache_expires_at_epoch_ms)
            .field("revocation_epoch", &self.revocation_epoch)
            .field(
                "revocation_binding_digest_prefix",
                &self.revocation_binding_digest_prefix,
            )
            .field("redacted_diagnostics", &self.redacted_diagnostics)
            .finish()
    }
}

#[derive(Clone, Serialize)]
struct WardenServerRunSecretShareHandle {
    transport: &'static str,
    handle: String,
    expires_at_epoch_ms: u64,
}

impl fmt::Debug for WardenServerRunSecretShareHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenServerRunSecretShareHandle")
            .field("transport", &self.transport)
            .field("handle", &"<redacted>")
            .field("expires_at_epoch_ms", &self.expires_at_epoch_ms)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenEquivalenceReportRequest {
    package_digest: String,
    function_id: ProtectedFunctionId,
    function_descriptor_digest: String,
    function_contract_digest: String,
    equivalence_digest: String,
    native_vs_reference_vm_passed: bool,
    native_vs_inflated_vm_passed: bool,
    abi_round_trip_passed: bool,
    trap_mapping_passed: bool,
    fuzz_cases: u64,
    fuzz_seed_summary_digest: Option<String>,
    failure_class: Option<String>,
}

#[derive(Debug, Serialize)]
struct WardenEquivalenceReportResponse {
    schema_version: u32,
    certified: bool,
    package_digest_prefix: String,
    function_id: ProtectedFunctionId,
    equivalence_digest_prefix: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenRuntimeEvidenceRequest {
    package_digest: String,
    runtime_binary_digest: String,
    evidence: Value,
}

#[derive(Debug, Serialize)]
struct WardenRuntimeEvidenceResponse {
    schema_version: u32,
    accepted: bool,
    stored_event_count: u64,
    redacted_diagnostics: WardenVariantServiceDiagnostic,
}

#[derive(Debug, Clone, Serialize)]
struct WardenBundleResponse {
    schema_version: u32,
    sealed_vm_program_bundle: Value,
    signed_package_metadata: Value,
    redacted_bundle_diagnostics: WardenBundleDiagnostics,
}

#[derive(Debug, Clone, Serialize)]
struct WardenBundleDiagnostics {
    package_digest_prefix: String,
    strategy_digest_prefix: String,
    sealed_bundle_present: bool,
    plaintext_bytecode_present: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WardenVariantServiceDiagnostic {
    schema_version: u32,
    status: &'static str,
    reason_class: &'static str,
    package_digest_prefix: Option<String>,
    strategy_digest_prefix: Option<String>,
}

#[handler]
pub async fn issue_variant_catalog(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let body = parse_json::<WardenVariantCatalogRequest>(
            req,
            "invalid_warden_variant_catalog_request",
        )
        .await?;
        let response = issue_variant_catalog_inner(state, body).await?;
        Ok(response)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn issue_variant_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let body =
            parse_json::<WardenVariantTicketRequest>(req, "invalid_warden_variant_ticket_request")
                .await?;
        let response = issue_variant_ticket_inner(state, body).await?;
        Ok(response)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn issue_vm_program_unlock(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let body =
            parse_json::<WardenVmProgramUnlockRequest>(req, "invalid_vm_program_unlock_request")
                .await?;
        let response =
            issue_vm_program_unlock_inner(Arc::clone(&state.warden_variants), state, body).await?;
        Ok(response)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_vm_program_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let package = path_digest(req, "package")?;
        let strategy = path_digest(req, "strategy")?;
        state.warden_variants.load_bundle(package, strategy).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn submit_equivalence_report(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor =
            require_backend_capability(state, req, AuthCapability::WardenArtifactUpload).await?;
        let body =
            parse_json::<WardenEquivalenceReportRequest>(req, "invalid_warden_equivalence_report")
                .await?;
        state.warden_variants.store_equivalence_report(body).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn submit_runtime_evidence(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let body =
            parse_json::<WardenRuntimeEvidenceRequest>(req, "invalid_warden_runtime_evidence")
                .await?;
        state.warden_variants.store_runtime_evidence(body).await
    }
    .await;
    render_result(res, result);
}

async fn issue_variant_catalog_inner(
    state: &AppState,
    body: WardenVariantCatalogRequest,
) -> Result<WardenVariantCatalogResponse, BackendError> {
    validate_public_payload(
        "signed_package_metadata",
        body.signed_package_metadata.as_ref(),
    )?;
    validate_public_payload(
        "sealed_vm_program_bundle",
        body.sealed_vm_program_bundle.as_ref(),
    )?;
    let secret = variant_authority_secret(state)?;
    let catalog_key = authority_signing_key(state, b"fun.backend.warden.catalog_signing_key.v1");
    let ticket_key = authority_signing_key(state, b"fun.backend.warden.ticket_signing_key.v1");
    let request = body.authority.as_authority_request();
    let signed =
        issue_signed_variant_catalog(&secret, signing_keys(&catalog_key, &ticket_key), &request)
            .map_err(map_authority_error)?;
    let strategy_digest = request
        .handler_island_plan
        .digest()
        .map_err(|_| BackendError::forbidden("warden_strategy_denied", "Variant strategy denied."))?
        .as_bytes();
    let handler_digest = request.handler_island_plan.handler_island_digest.as_bytes();
    state
        .warden_variants
        .store_catalog(
            strategy_digest,
            StoredVariantCatalog {
                package_digest: request.package_digest.as_bytes(),
                runtime_binary_digest: request.runtime_binary_digest.as_bytes(),
                vm_abi_version: request.vm_abi_version,
                catalog_digest: signed.signed_catalog.catalog.manifest_digest.0,
                ticket_signature_domain_digest: None,
                handler_island_plan_digest_prefix: digest_prefix(&handler_digest),
            },
        )
        .await;
    if let (Some(bundle), Some(metadata)) =
        (body.sealed_vm_program_bundle, body.signed_package_metadata)
    {
        state
            .warden_variants
            .store_bundle(
                request.package_digest.as_bytes(),
                strategy_digest,
                metadata,
                bundle,
            )
            .await?;
    }
    Ok(WardenVariantCatalogResponse {
        schema_version: 1,
        signed_variant_catalog: signed.signed_catalog,
        strategy_digest_prefix: digest_prefix(&strategy_digest),
        handler_island_plan_digest_prefix: digest_prefix(&handler_digest),
        redacted_diagnostics: WardenVariantServiceDiagnostic {
            schema_version: 1,
            status: "issued",
            reason_class: "catalog_signed",
            package_digest_prefix: Some(digest_prefix(&request.package_digest.as_bytes())),
            strategy_digest_prefix: Some(digest_prefix(&strategy_digest)),
        },
    })
}

async fn issue_variant_ticket_inner(
    state: &AppState,
    body: WardenVariantTicketRequest,
) -> Result<WardenVariantTicketResponse, BackendError> {
    let ticket_key = authority_signing_key(state, b"fun.backend.warden.ticket_signing_key.v1");
    let catalog_key = authority_signing_key(state, b"fun.backend.warden.catalog_signing_key.v1");
    let request = body.authority.as_authority_request();
    let strategy_digest = request
        .handler_island_plan
        .digest()
        .map_err(|_| BackendError::forbidden("warden_strategy_denied", "Variant strategy denied."))?
        .as_bytes();
    state
        .warden_variants
        .ensure_catalog_known(
            strategy_digest,
            request.package_digest.as_bytes(),
            request.runtime_binary_digest.as_bytes(),
            request.vm_abi_version,
        )
        .await?;
    let issued_catalog = WardenIssuedSignedVariantCatalog {
        signed_catalog: body.signed_catalog,
    };
    let ticket = issue_device_variant_ticket(
        signing_keys(&catalog_key, &ticket_key),
        &request,
        &issued_catalog,
    )
    .map_err(map_authority_error)?;
    state
        .warden_variants
        .store_ticket(strategy_digest, &ticket.run_ticket)
        .await;
    Ok(WardenVariantTicketResponse {
        schema_version: 1,
        expires_at_epoch_ms: ticket.run_ticket.expires_at_epoch_ms,
        revocation_epoch: ticket.run_ticket.revocation_epoch,
        selection_receipt: ticket.selection_receipt,
        run_ticket: ticket.run_ticket,
        redacted_diagnostics: WardenVariantServiceDiagnostic {
            schema_version: 1,
            status: "issued",
            reason_class: "ticket_signed",
            package_digest_prefix: Some(digest_prefix(&request.package_digest.as_bytes())),
            strategy_digest_prefix: Some(digest_prefix(&strategy_digest)),
        },
    })
}

async fn issue_vm_program_unlock_inner(
    service: Arc<WardenVariantServiceState>,
    state: &AppState,
    body: WardenVmProgramUnlockRequest,
) -> Result<WardenVmProgramUnlockResponse, BackendError> {
    let sealed_vm_program_digest = decode_digest_hex(&body.sealed_vm_program_digest)?;
    let program_key_commitment_digest = decode_digest_hex(&body.program_key_commitment_digest)?;
    let function_descriptor_digest = decode_digest_hex(&body.function_descriptor_digest)?;
    let package_digest = body.run_gate.package_status.package_id.as_bytes();
    let strategy_digest = body.run_gate.variant_strategy_digest.as_bytes();
    service
        .ensure_equivalence_certified(package_digest, body.function_id, function_descriptor_digest)
        .await?;
    service
        .ensure_catalog_known(
            strategy_digest,
            package_digest,
            body.run_gate.runtime_binary_digest.as_bytes(),
            body.run_gate.vm_abi_version,
        )
        .await?;
    ensure_hardware_proof_fresh(&body.hardware_run_proof, body.run_gate.now_epoch_ms)?;
    let unlock_ttl_ms = body
        .unlock_ttl_ms
        .unwrap_or(DEFAULT_VM_PROGRAM_UNLOCK_MATERIAL_TTL_MS);
    ensure_unlock_material_ttl_fits_ticket(
        body.run_gate.now_epoch_ms,
        body.run_gate.ticket.expires_at_epoch_ms,
        unlock_ttl_ms,
    )?;
    let secret = variant_authority_secret(state)?;
    let material = issue_vm_program_unlock_material(
        &secret,
        WardenVmProgramUnlockMaterialRequest {
            run_gate: body.run_gate.as_input(),
            hardware_run_proof: &body.hardware_run_proof,
            sealed_vm_program_digest,
            program_key_commitment_digest,
            function_id: body.function_id,
            unlock_class: body.unlock_class,
            cache_policy: body.cache_policy,
            function_descriptor_digest,
            policy_epoch: body.policy_epoch,
            unlock_ttl_ms,
            public_digest_prefix_allowed: body.public_digest_prefix_allowed.unwrap_or(false),
        },
    )
    .map_err(map_authority_error)?;
    let handle = random_handle();
    let response = WardenVmProgramUnlockResponse {
        schema_version: 1,
        server_run_secret_share: WardenServerRunSecretShareHandle {
            transport: "backend_held_short_lived",
            handle: handle.clone(),
            expires_at_epoch_ms: material.expires_at_epoch_ms,
        },
        unlock_authorization: material.unlock_authorization.clone(),
        redacted_unlock_authorization: material.redacted_authorization,
        expires_at_epoch_ms: material.expires_at_epoch_ms,
        cache_expires_at_epoch_ms: material.cache_expires_at_epoch_ms,
        revocation_epoch: material.revocation_epoch,
        revocation_binding_digest_prefix: body
            .public_digest_prefix_allowed
            .unwrap_or(false)
            .then(|| digest_prefix(&material.revocation_binding_digest)),
        redacted_diagnostics: WardenVariantServiceDiagnostic {
            schema_version: 1,
            status: "issued",
            reason_class: "unlock_authorized",
            package_digest_prefix: Some(digest_prefix(&package_digest)),
            strategy_digest_prefix: Some(digest_prefix(&strategy_digest)),
        },
    };
    service.store_unlock_material(handle, material).await;
    Ok(response)
}

impl WardenVariantServiceState {
    async fn store_catalog(&self, strategy_digest: [u8; 32], catalog: StoredVariantCatalog) {
        self.catalogs.write().await.insert(strategy_digest, catalog);
    }

    async fn ensure_catalog_known(
        &self,
        strategy_digest: [u8; 32],
        package_digest: [u8; 32],
        runtime_binary_digest: [u8; 32],
        vm_abi_version: u32,
    ) -> Result<(), BackendError> {
        let catalogs = self.catalogs.read().await;
        let Some(catalog) = catalogs.get(&strategy_digest) else {
            return Err(BackendError::forbidden(
                "warden_variant_strategy_unknown",
                "Variant strategy is not in a signed backend catalog.",
            ));
        };
        if catalog.package_digest != package_digest
            || catalog.runtime_binary_digest != runtime_binary_digest
            || catalog.vm_abi_version != vm_abi_version
            || catalog.catalog_digest.iter().all(|byte| *byte == 0)
            || catalog.handler_island_plan_digest_prefix.is_empty()
        {
            return Err(BackendError::forbidden(
                "warden_variant_strategy_mismatch",
                "Variant strategy binding does not match this package.",
            ));
        }
        Ok(())
    }

    async fn store_ticket(
        &self,
        strategy_digest: [u8; 32],
        ticket: &fun_warden_core::DeviceVariantRunTicket,
    ) {
        if let Some(catalog) = self.catalogs.write().await.get_mut(&strategy_digest) {
            catalog.ticket_signature_domain_digest =
                Some(ticket.ticket_signature_domain_digest.as_bytes());
        }
    }

    async fn store_bundle(
        &self,
        package_digest: [u8; 32],
        strategy_digest: [u8; 32],
        signed_package_metadata: Value,
        sealed_vm_program_bundle: Value,
    ) -> Result<(), BackendError> {
        if json_contains_forbidden_field(&signed_package_metadata)
            || json_contains_forbidden_field(&sealed_vm_program_bundle)
        {
            return Err(BackendError::bad_request(
                "warden_bundle_redaction_violation",
                "Warden bundle metadata contains forbidden raw fields.",
            ));
        }
        let diagnostics = WardenBundleDiagnostics {
            package_digest_prefix: digest_prefix(&package_digest),
            strategy_digest_prefix: digest_prefix(&strategy_digest),
            sealed_bundle_present: true,
            plaintext_bytecode_present: json_contains_key(
                &sealed_vm_program_bundle,
                "plaintext_bytecode",
            ),
        };
        if diagnostics.plaintext_bytecode_present {
            return Err(BackendError::bad_request(
                "warden_plaintext_bytecode_forbidden",
                "Sealed VM bundle response cannot include plaintext bytecode.",
            ));
        }
        self.bundles.write().await.insert(
            BundleKey {
                package_digest,
                strategy_digest,
            },
            StoredVmProgramBundle {
                signed_package_metadata,
                sealed_vm_program_bundle,
                diagnostics,
            },
        );
        Ok(())
    }

    async fn load_bundle(
        &self,
        package_digest: [u8; 32],
        strategy_digest: [u8; 32],
    ) -> Result<WardenBundleResponse, BackendError> {
        let bundles = self.bundles.read().await;
        let Some(bundle) = bundles.get(&BundleKey {
            package_digest,
            strategy_digest,
        }) else {
            return Err(BackendError::bad_request(
                "warden_bundle_not_found",
                "Sealed VM program bundle was not found.",
            ));
        };
        Ok(WardenBundleResponse {
            schema_version: 1,
            sealed_vm_program_bundle: bundle.sealed_vm_program_bundle.clone(),
            signed_package_metadata: bundle.signed_package_metadata.clone(),
            redacted_bundle_diagnostics: bundle.diagnostics.clone(),
        })
    }

    async fn store_unlock_material(
        &self,
        handle: String,
        material: WardenIssuedVmProgramUnlockMaterial,
    ) {
        self.unlock_material.write().await.insert(handle, material);
    }

    async fn store_equivalence_report(
        &self,
        report: WardenEquivalenceReportRequest,
    ) -> Result<WardenEquivalenceReportResponse, BackendError> {
        let package_digest = decode_digest_hex(&report.package_digest)?;
        let function_descriptor_digest = decode_digest_hex(&report.function_descriptor_digest)?;
        let function_contract_digest = decode_digest_hex(&report.function_contract_digest)?;
        let equivalence_digest = decode_digest_hex(&report.equivalence_digest)?;
        let fuzz_seed_summary_digest = report
            .fuzz_seed_summary_digest
            .as_deref()
            .map(decode_digest_hex)
            .transpose()?;
        if let Some(failure_class) = report.failure_class.as_deref() {
            validate_reason_label(failure_class)?;
        }
        let certified = report.native_vs_reference_vm_passed
            && report.native_vs_inflated_vm_passed
            && report.abi_round_trip_passed
            && report.trap_mapping_passed
            && report.fuzz_cases > 0
            && report.failure_class.is_none();
        if certified {
            self.equivalence.write().await.insert(
                EquivalenceKey {
                    package_digest,
                    function_id: report.function_id.get(),
                    function_descriptor_digest,
                },
                StoredEquivalenceCertification {
                    function_contract_digest,
                    equivalence_digest,
                    fuzz_seed_summary_digest,
                },
            );
        }
        Ok(WardenEquivalenceReportResponse {
            schema_version: 1,
            certified,
            package_digest_prefix: digest_prefix(&package_digest),
            function_id: report.function_id,
            equivalence_digest_prefix: certified.then(|| digest_prefix(&equivalence_digest)),
        })
    }

    async fn ensure_equivalence_certified(
        &self,
        package_digest: [u8; 32],
        function_id: ProtectedFunctionId,
        function_descriptor_digest: [u8; 32],
    ) -> Result<(), BackendError> {
        let equivalence = self.equivalence.read().await;
        let Some(certification) = equivalence.get(&EquivalenceKey {
            package_digest,
            function_id: function_id.get(),
            function_descriptor_digest,
        }) else {
            return Err(BackendError::forbidden(
                "warden_equivalence_missing",
                "Protected function equivalence certification is required.",
            ));
        };
        if certification
            .function_contract_digest
            .iter()
            .all(|byte| *byte == 0)
            || certification
                .equivalence_digest
                .iter()
                .all(|byte| *byte == 0)
            || certification
                .fuzz_seed_summary_digest
                .is_some_and(|digest| digest.iter().all(|byte| *byte == 0))
        {
            return Err(BackendError::forbidden(
                "warden_equivalence_invalid",
                "Protected function equivalence certification is invalid.",
            ));
        }
        Ok(())
    }

    async fn store_runtime_evidence(
        &self,
        body: WardenRuntimeEvidenceRequest,
    ) -> Result<WardenRuntimeEvidenceResponse, BackendError> {
        let package_digest = decode_digest_hex(&body.package_digest)?;
        let runtime_binary_digest = decode_digest_hex(&body.runtime_binary_digest)?;
        if json_contains_forbidden_field(&body.evidence) {
            return Err(BackendError::bad_request(
                "warden_evidence_redaction_violation",
                "Runtime evidence contains forbidden raw fields.",
            ));
        }
        let mut count = self.runtime_evidence_count.write().await;
        *count = count.saturating_add(1);
        Ok(WardenRuntimeEvidenceResponse {
            schema_version: 1,
            accepted: true,
            stored_event_count: *count,
            redacted_diagnostics: WardenVariantServiceDiagnostic {
                schema_version: 1,
                status: "accepted",
                reason_class: "runtime_evidence_compact",
                package_digest_prefix: Some(digest_prefix(&package_digest)),
                strategy_digest_prefix: Some(digest_prefix(&runtime_binary_digest)),
            },
        })
    }
}

fn signing_keys<'a>(
    catalog_key: &'a SigningKey,
    ticket_key: &'a SigningKey,
) -> WardenVariantAuthoritySigningKeys<'a> {
    WardenVariantAuthoritySigningKeys {
        catalog_signing_key_id: WARDEN_VARIANT_CATALOG_SIGNING_KEY_ID,
        catalog_signing_key: catalog_key,
        ticket_signing_key_id: WARDEN_VARIANT_TICKET_SIGNING_KEY_ID,
        ticket_signing_key: ticket_key,
    }
}

fn variant_authority_secret(
    state: &AppState,
) -> Result<WardenVariantAuthoritySecret, BackendError> {
    WardenVariantAuthoritySecret::new(derive_authority_key(
        &state.config.warden_root_key,
        b"fun.backend.warden.variant_authority_secret.v1",
    ))
    .map_err(|_| BackendError::Crypto)
}

fn authority_signing_key(state: &AppState, label: &[u8]) -> SigningKey {
    SigningKey::from_bytes(&derive_authority_key(&state.config.warden_root_key, label))
}

fn derive_authority_key(root_key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(root_key);
    hasher.update(label);
    *hasher.finalize().as_bytes()
}

fn ensure_hardware_proof_fresh(
    proof: &WardenHardwareRunProof,
    now_epoch_ms: u64,
) -> Result<(), BackendError> {
    let Some(min_epoch) = now_epoch_ms.checked_sub(WARDEN_HARDWARE_PROOF_MAX_AGE_MS) else {
        return Err(BackendError::unauthorized(
            "warden_hardware_proof_stale",
            "Hardware proof is outside the allowed freshness window.",
        ));
    };
    if proof.proof_epoch_ms < min_epoch || proof.proof_epoch_ms > now_epoch_ms {
        return Err(BackendError::unauthorized(
            "warden_hardware_proof_stale",
            "Hardware proof is outside the allowed freshness window.",
        ));
    }
    Ok(())
}

fn ensure_unlock_material_ttl_fits_ticket(
    now_epoch_ms: u64,
    ticket_expires_at_epoch_ms: u64,
    unlock_ttl_ms: u64,
) -> Result<(), BackendError> {
    let Some(unlock_expires_at_epoch_ms) = now_epoch_ms.checked_add(unlock_ttl_ms) else {
        return Err(BackendError::unauthorized(
            "warden_unlock_ttl_invalid",
            "Unlock material must expire before the Warden ticket.",
        ));
    };
    if unlock_ttl_ms == 0 || unlock_expires_at_epoch_ms >= ticket_expires_at_epoch_ms {
        return Err(BackendError::unauthorized(
            "warden_unlock_ttl_invalid",
            "Unlock material must expire before the Warden ticket.",
        ));
    }
    Ok(())
}

async fn parse_json<T>(req: &mut Request, code: &'static str) -> Result<T, BackendError>
where
    T: for<'de> Deserialize<'de>,
{
    req.parse_json::<T>().await.map_err(|_| {
        BackendError::bad_request(code, "Could not parse Warden variant service request.")
    })
}

fn path_digest(req: &Request, name: &'static str) -> Result<[u8; 32], BackendError> {
    let value = req
        .param::<String>(name)
        .ok_or_else(|| BackendError::bad_request("missing_digest", "Missing path digest."))?;
    decode_digest_hex(&value)
}

fn validate_public_payload(name: &'static str, value: Option<&Value>) -> Result<(), BackendError> {
    if value.is_some_and(json_contains_forbidden_field) {
        return Err(BackendError::bad_request(
            "warden_payload_redaction_violation",
            match name {
                "sealed_vm_program_bundle" => {
                    "Sealed VM program bundle contains forbidden public fields."
                }
                _ => "Warden payload contains forbidden public fields.",
            },
        ));
    }
    Ok(())
}

fn validate_reason_label(value: &str) -> Result<(), BackendError> {
    if !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_reason_class",
        "Warden reason class must be a bounded lowercase label.",
    ))
}

fn json_contains_forbidden_field(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(field, nested)| {
            FORBIDDEN_PUBLIC_DIAGNOSTIC_FIELDS
                .iter()
                .any(|forbidden| field.eq_ignore_ascii_case(forbidden))
                || json_contains_forbidden_field(nested)
        }),
        Value::Array(values) => values.iter().any(json_contains_forbidden_field),
        Value::String(value) => FORBIDDEN_PUBLIC_DIAGNOSTIC_FIELDS
            .iter()
            .any(|forbidden| value.to_ascii_lowercase().contains(forbidden)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn json_contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(field, nested)| {
            field.eq_ignore_ascii_case(key) || json_contains_key(nested, key)
        }),
        Value::Array(values) => values.iter().any(|nested| json_contains_key(nested, key)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

fn map_authority_error(error: WardenVariantAuthorityError) -> BackendError {
    match error {
        WardenVariantAuthorityError::DeviceDenied
        | WardenVariantAuthorityError::HardwareRunProofDenied => BackendError::unauthorized(
            "warden_device_proof_denied",
            "Warden device proof is not authorized.",
        ),
        WardenVariantAuthorityError::TicketDenied
        | WardenVariantAuthorityError::BackendTicketIssue => {
            BackendError::unauthorized("warden_ticket_denied", "Warden ticket is not authorized.")
        }
        WardenVariantAuthorityError::AccountPolicyDenied => BackendError::forbidden(
            "warden_policy_denied",
            "Account policy does not allow protected execution.",
        ),
        WardenVariantAuthorityError::PackageDenied => {
            BackendError::forbidden("warden_package_denied", "Warden package is not authorized.")
        }
        WardenVariantAuthorityError::CatalogDenied
        | WardenVariantAuthorityError::VariantRuntime => BackendError::forbidden(
            "warden_catalog_denied",
            "Warden variant catalog is not authorized.",
        ),
        WardenVariantAuthorityError::VmExecutionDenied => BackendError::forbidden(
            "warden_vm_execution_denied",
            "Warden VM execution plane is not authorized.",
        ),
        WardenVariantAuthorityError::InvalidServerSecret
        | WardenVariantAuthorityError::InvalidEpoch
        | WardenVariantAuthorityError::InvalidSignalQuality => BackendError::bad_request(
            "warden_variant_invalid_request",
            "Warden variant request is invalid.",
        ),
    }
}

fn random_handle() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    encode_hex(&bytes)
}

#[allow(
    dead_code,
    reason = "useful for future persistent unlock material pruning"
)]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| StdDuration::from_millis(0))
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        WARDEN_HARDWARE_PROOF_MAX_AGE_MS, WardenServerRunSecretShareHandle,
        WardenVariantServiceState, ensure_hardware_proof_fresh,
        ensure_unlock_material_ttl_fits_ticket, json_contains_forbidden_field,
    };
    use fun_warden_core::{
        ChallengeNonceDigest, DeviceVariantStrategyDigest, PairwiseDeviceSubjectDigest,
        ProtectedPackageId, WardenRuntimeBinaryDigest,
    };
    use fun_warden_vm::{WARDEN_VM_PROGRAM_GATE_SCHEMA_VERSION, WardenHardwareRunProof};

    #[test]
    fn warden_runtime_evidence_rejects_raw_unlock_and_code_fields() {
        let evidence = json!({
            "schema_version": 1,
            "unlock_failure": {
                "raw_hardware_signature": "signature",
                "plaintext_bytecode": "00"
            }
        });

        assert!(json_contains_forbidden_field(&evidence));
    }

    #[test]
    fn server_share_handle_debug_redacts_handle_material() {
        let handle = WardenServerRunSecretShareHandle {
            transport: "backend_held_short_lived",
            handle: "unlock-share-secret-handle".to_owned(),
            expires_at_epoch_ms: 42,
        };

        let debug = format!("{handle:?}");

        assert!(debug.contains("backend_held_short_lived"));
        assert!(!debug.contains("unlock-share-secret-handle"));
    }

    #[tokio::test]
    async fn backend_refuses_unlock_without_equivalence_certification() {
        let service = WardenVariantServiceState::default();
        let error = service
            .ensure_equivalence_certified(
                [7; 32],
                fun_warden_core::ProtectedFunctionId::new(17).expect("function"),
                [9; 32],
            )
            .await
            .expect_err("equivalence certification is required");

        assert_eq!(error.code(), "warden_equivalence_missing");
    }

    #[tokio::test]
    async fn backend_refuses_strategy_not_in_signed_catalog() {
        let service = WardenVariantServiceState::default();
        let error = service
            .ensure_catalog_known([5; 32], [7; 32], [8; 32], 1)
            .await
            .expect_err("strategy must be issued by backend catalog endpoint");

        assert_eq!(error.code(), "warden_variant_strategy_unknown");
    }

    #[test]
    fn backend_refuses_stale_hardware_proof() {
        let now = 120_000;
        let proof = WardenHardwareRunProof {
            schema_version: WARDEN_VM_PROGRAM_GATE_SCHEMA_VERSION,
            pairwise_subject_digest: PairwiseDeviceSubjectDigest::new([1; 32]).expect("subject"),
            challenge_nonce_digest: ChallengeNonceDigest::new([2; 32]).expect("nonce"),
            runtime_binary_digest: WardenRuntimeBinaryDigest::new([3; 32]).expect("runtime"),
            package_digest: ProtectedPackageId::new([4; 32]).expect("package"),
            variant_strategy_digest: DeviceVariantStrategyDigest::new([5; 32]).expect("strategy"),
            hardware_signature_digest: [6; 32],
            proof_epoch_ms: now - WARDEN_HARDWARE_PROOF_MAX_AGE_MS - 1,
        };

        let error = ensure_hardware_proof_fresh(&proof, now).expect_err("stale proof rejects");

        assert_eq!(error.code(), "warden_hardware_proof_stale");
    }

    #[test]
    fn backend_refuses_unlock_material_expiring_at_or_after_ticket() {
        let error = ensure_unlock_material_ttl_fits_ticket(10_000, 15_000, 5_000)
            .expect_err("unlock material must expire before ticket");

        assert_eq!(error.code(), "warden_unlock_ttl_invalid");

        ensure_unlock_material_ttl_fits_ticket(10_000, 15_000, 4_999)
            .expect("strictly earlier unlock expiry is accepted");
    }
}
