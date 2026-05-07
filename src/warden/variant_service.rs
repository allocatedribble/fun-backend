use std::{
    collections::BTreeMap,
    fmt,
    sync::Arc,
    time::{Duration as StdDuration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use fun_warden_core::{
    AccountPolicyScopeDigest, ChallengeIdDigest, ChallengeNonceDigest,
    DeviceSubjectConfidenceClass, DeviceVariantAotArtifactDigests, DeviceVariantExecutionModes,
    DeviceVariantFallbackPolicy, DeviceVariantPolicyMode, DeviceVariantStrategyBinding,
    DeviceVariantSuperinstructionStrategyDigest, ExecutionMode, PackageValidationStatus,
    PolicyDecision, ProtectedFunctionId, ProtectedPackageId, SignedVariantSelectionReceipt,
    ValidatedDeviceSubject, WARDEN_VM_PROGRAM_RUNTIME_BINDING_SCHEMA_VERSION,
    WardenAccountCodegenVariantPlan, WardenClientHighAssurancePolicy,
    WardenClientHighAssuranceReport, WardenProtectionCoverage, WardenProtectionCoverageRequirement,
    WardenRuntimeBinaryDigest, WardenRuntimeGenerationId, WardenVmProgramRuntimeBinding,
    WardenVmProgramUnlockCachePolicy, WardenVmProgramUnlockClass,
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
    WardenVariantGenerationProfile, WardenVariantGraphPolicy,
};
use fun_warden_vm::{ProtectedExecutionPlane, WardenHardwareRunProof};
use rand_core::{OsRng, RngCore};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    authorization::require_backend_capability,
    error::{BackendError, render_result},
    http::state_from_depot,
    model::AuthCapability,
    request_body::parse_json_limited,
    state::AppState,
    warden::{decode_digest_hex, digest_prefix, encode_hex},
};

use super::stores::{
    BundleKey, CodeVariantKey, EquivalenceKey, InMemoryWardenVariantStores, StoredCodeVariantEntry,
    StoredEquivalenceCertification, StoredVariantCatalog, StoredVmProgramBundle,
    WardenBundleDiagnostics, WardenVariantStoreDurability, WardenVariantStores,
};

const WARDEN_HARDWARE_PROOF_MAX_AGE_MS: u64 = 30_000;
const MAX_WARDEN_CODE_VARIANT_CATALOG_ENTRIES: usize = 128;
const MAX_WARDEN_CODE_VARIANT_LABEL_BYTES: usize = 64;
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

pub struct WardenVariantServiceState {
    stores: Arc<dyn WardenVariantStores>,
}

impl Default for WardenVariantServiceState {
    fn default() -> Self {
        Self::ephemeral_dev()
    }
}

impl WardenVariantServiceState {
    #[must_use]
    pub fn ephemeral_dev() -> Self {
        Self {
            stores: Arc::new(InMemoryWardenVariantStores::default()),
        }
    }

    #[must_use]
    #[allow(
        dead_code,
        reason = "test and future persistent-store wiring injects explicit store backends"
    )]
    pub(crate) fn with_stores(stores: Arc<dyn WardenVariantStores>) -> Self {
        Self { stores }
    }

    #[must_use]
    #[allow(
        dead_code,
        reason = "startup production guards inspect store durability when durable backends land"
    )]
    pub(crate) fn store_durability(&self) -> WardenVariantStoreDurability {
        self.stores.durability()
    }
}

impl fmt::Debug for WardenVariantServiceState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snapshot = self.stores.snapshot();
        formatter
            .debug_struct("WardenVariantServiceState")
            .field("store_durability", &self.stores.durability())
            .field("equivalence_count", &snapshot.equivalence_count)
            .field("catalog_count", &snapshot.catalog_count)
            .field("bundle_count", &snapshot.bundle_count)
            .field("bundle_reference_count", &snapshot.bundle_reference_count)
            .field("unlock_material_count", &snapshot.unlock_material_count)
            .field("runtime_evidence_count", &snapshot.runtime_evidence_count)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenCodeVariantProfile {
    Hidden,
    Protected,
    Ranked,
    Playtest,
    Canary,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenServerSelectedVariantFamily {
    InterpreterPortable,
    QuickenedInterpreter,
    SuperinstructionHeavy,
    SignedAotStub,
    CathedralInflated,
    RuntimePolicyJit,
    ObservationHidden,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenSessionClass {
    Public,
    Trusted,
    Ranked,
    InternalPlaytest,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenPlatformCapabilityClass {
    Portable,
    HardenedRuntime,
    SignedAotCapable,
    PolicyRuntimeJitCapable,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenCodeVariantCatalogEntry {
    pub variant_id: u16,
    pub family: WardenServerSelectedVariantFamily,
    pub package_digest: ProtectedPackageId,
    pub runtime_binary_digest: WardenRuntimeBinaryDigest,
    pub vm_abi_version: u32,
    pub function_id: ProtectedFunctionId,
    pub coverage: WardenProtectionCoverage,
    pub function_contract_digest: Option<String>,
    pub sealed_program_digest: String,
    pub handler_island_digest: String,
    pub inflation_digest: String,
    pub opcode_numbering_digest: String,
    pub register_remap_digest: String,
    pub block_layout_digest: String,
    pub superinstruction_strategy_digest: DeviceVariantSuperinstructionStrategyDigest,
    pub unlock_class: WardenVmProgramUnlockClass,
    pub profile: WardenCodeVariantProfile,
    pub revocation_epoch: u64,
    pub strategy_digest: fun_warden_core::DeviceVariantStrategyDigest,
    pub sealed_bundle_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenCodeVariantSelectionInput {
    pub account_policy: PolicyDecision,
    pub session_class: WardenSessionClass,
    pub device_subject_confidence: DeviceSubjectConfidenceClass,
    pub platform_capability: WardenPlatformCapabilityClass,
    pub region: String,
    pub cohort: String,
    pub challenge_nonce_digest: ChallengeNonceDigest,
    pub package_version_epoch: u64,
    pub risk_score: u16,
    pub backend_policy_epoch: u64,
    pub minimum_required_coverage: WardenProtectionCoverageRequirement,
    pub requested_families: Option<Vec<WardenServerSelectedVariantFamily>>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct WardenServerSelectedCodeVariant {
    pub schema_version: u32,
    pub variant_id: u16,
    pub family: WardenServerSelectedVariantFamily,
    pub profile: WardenCodeVariantProfile,
    pub function_id: ProtectedFunctionId,
    pub coverage: WardenProtectionCoverage,
    pub sealed_bundle_ref: Option<String>,
    pub unlock_class: WardenVmProgramUnlockClass,
    pub sealed_program_digest_prefix: String,
    pub selection_digest_prefix: String,
    pub strategy_digest_prefix: String,
    pub revocation_epoch: u64,
    pub selected_by_backend_policy_epoch: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct WardenVariantUnlockPolicySummary {
    pub schema_version: u32,
    pub unlock_class: WardenVmProgramUnlockClass,
    pub cache_policy: WardenVmProgramUnlockCachePolicy,
    pub max_ttl_ms: u64,
    pub sealed_bundle_ref: Option<String>,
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
    pub generation_profile: WardenVariantGenerationProfile,
    pub graph_policy: WardenVariantGraphPolicy,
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
    fn apply_account_codegen_plan(
        &mut self,
        codegen_plan: &WardenAccountCodegenVariantPlan,
    ) -> Result<(), BackendError> {
        let strategy_binding = codegen_plan
            .strategy_binding()
            .map_err(|_| BackendError::Crypto)?;
        self.handler_island_plan = strategy_binding;
        self.selected_superinstruction_strategy_digest = codegen_plan
            .superinstruction_strategy
            .superinstruction_strategy_digest;
        self.signed_aot_artifact_digests = codegen_plan
            .signed_aot_artifact_digests()
            .map_err(|_| BackendError::Crypto)?;
        self.jit_policy_epoch = codegen_plan
            .aot_variant_selection
            .runtime_jit_policy_epoch();
        Ok(())
    }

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
            generation_profile: self.generation_profile,
            graph_policy: self.graph_policy,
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
    code_variant_entries: Vec<WardenCodeVariantCatalogEntry>,
    selection_input: WardenCodeVariantSelectionInput,
    signed_package_metadata: Option<Value>,
    sealed_vm_program_bundle: Option<Value>,
}

#[derive(Debug, Serialize)]
struct WardenVariantCatalogResponse {
    schema_version: u32,
    signed_variant_catalog: SignedWardenVariantCatalog,
    strategy_digest_prefix: String,
    handler_island_plan_digest_prefix: String,
    selected_code_variant: WardenServerSelectedCodeVariant,
    sealed_bundle_ref: Option<String>,
    unlock_policy: WardenVariantUnlockPolicySummary,
    redacted_diagnostics: WardenVariantServiceDiagnostic,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WardenVariantTicketRequest {
    authority: WardenVariantAuthorityIssueRequestOwned,
    signed_catalog: SignedWardenVariantCatalog,
    selected_code_variant: WardenServerSelectedCodeVariant,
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
    selected_code_variant: WardenServerSelectedCodeVariant,
    sealed_vm_program_digest: String,
    program_key_commitment_digest: String,
    function_id: ProtectedFunctionId,
    unlock_class: WardenVmProgramUnlockClass,
    cache_policy: WardenVmProgramUnlockCachePolicy,
    function_descriptor_digest: String,
    policy_epoch: u64,
    unlock_ttl_ms: Option<u64>,
    public_digest_prefix_allowed: Option<bool>,
    client_high_assurance_report: Option<WardenClientHighAssuranceReport>,
    client_high_assurance_policy: Option<WardenClientHighAssurancePolicy>,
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

fn runtime_binding_from_ticket(
    ticket: &fun_warden_core::DeviceVariantRunTicket,
) -> Result<WardenVmProgramRuntimeBinding, BackendError> {
    Ok(WardenVmProgramRuntimeBinding {
        schema_version: WARDEN_VM_PROGRAM_RUNTIME_BINDING_SCHEMA_VERSION,
        runtime_generation_id: WardenRuntimeGenerationId::new(ticket.package_version_epoch)
            .ok_or_else(|| {
                BackendError::bad_request(
                    "warden_runtime_generation_invalid",
                    "Warden runtime generation is invalid.",
                )
            })?,
        route_epoch: ticket.variant_epoch,
        token_generation_epoch: ticket.signing_key_epoch,
        hardware_revocation_epoch: ticket.revocation_epoch,
        package_digest: ticket.package_digest,
        runtime_binary_digest: ticket.runtime_binary_digest,
        variant_strategy_digest: ticket.variant_strategy_digest,
    })
}

fn ensure_unlock_runtime_binding_current(
    config: &crate::config::WardenRouteVariantConfig,
    runtime_binding: &WardenVmProgramRuntimeBinding,
) -> Result<(), BackendError> {
    let revocations = &config.emergency_revocations;
    if runtime_binding.route_epoch < revocations.min_release_epoch
        || (!config.allow_previous_code_variants_for_rollback
            && runtime_binding.route_epoch != config.release_epoch)
    {
        return Err(BackendError::forbidden(
            "warden_route_epoch_stale",
            "Warden route epoch is stale.",
        ));
    }
    if runtime_binding.runtime_generation_id.get() < revocations.min_release_epoch
        || (!config.allow_previous_code_variants_for_rollback
            && runtime_binding.runtime_generation_id.get() != config.release_epoch)
    {
        return Err(BackendError::forbidden(
            "warden_runtime_generation_stale",
            "Warden runtime generation is stale.",
        ));
    }
    if runtime_binding.token_generation_epoch < revocations.min_token_generation_epoch {
        return Err(BackendError::forbidden(
            "warden_token_generation_stale",
            "Warden token generation is stale.",
        ));
    }
    if runtime_binding.hardware_revocation_epoch < revocations.min_hardware_revocation_epoch {
        return Err(BackendError::forbidden(
            "warden_hardware_revocation_epoch_stale",
            "Warden hardware revocation epoch is stale.",
        ));
    }
    Ok(())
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
struct WardenVariantServiceDiagnostic {
    schema_version: u32,
    status: &'static str,
    reason_class: &'static str,
    package_digest_prefix: Option<String>,
    strategy_digest_prefix: Option<String>,
}

impl StoredCodeVariantEntry {
    pub(crate) fn key(&self) -> CodeVariantKey {
        CodeVariantKey {
            function_id: self.function_id.get(),
            variant_id: self.variant_id,
        }
    }

    fn to_selected_variant(
        &self,
        selection: &WardenCodeVariantSelectionInput,
        strategy_digest: [u8; 32],
    ) -> WardenServerSelectedCodeVariant {
        WardenServerSelectedCodeVariant {
            schema_version: 1,
            variant_id: self.variant_id,
            family: self.family,
            profile: self.profile,
            function_id: self.function_id,
            coverage: self.coverage,
            sealed_bundle_ref: self.sealed_bundle_ref.clone(),
            unlock_class: self.unlock_class,
            sealed_program_digest_prefix: digest_prefix(&self.sealed_program_digest),
            selection_digest_prefix: digest_prefix(&self.selection_digest(selection)),
            strategy_digest_prefix: digest_prefix(&strategy_digest),
            revocation_epoch: self.revocation_epoch,
            selected_by_backend_policy_epoch: selection.backend_policy_epoch,
        }
    }

    fn unlock_policy_summary(&self) -> WardenVariantUnlockPolicySummary {
        let cache_policy = match self.unlock_class {
            WardenVmProgramUnlockClass::PerSession => {
                WardenVmProgramUnlockCachePolicy::CacheUntilTicketExpiry
            }
            WardenVmProgramUnlockClass::PerMatch => {
                WardenVmProgramUnlockCachePolicy::CacheUntilMatchEnd
            }
            WardenVmProgramUnlockClass::HardwareProofBound => {
                WardenVmProgramUnlockCachePolicy::CacheForTtlMs(
                    WARDEN_HARDWARE_PROOF_MAX_AGE_MS.min(u64::from(u32::MAX)) as u32,
                )
            }
            WardenVmProgramUnlockClass::PerBuild
            | WardenVmProgramUnlockClass::PerCall
            | WardenVmProgramUnlockClass::ServerChallengeBound => {
                WardenVmProgramUnlockCachePolicy::NoCache
            }
        };
        WardenVariantUnlockPolicySummary {
            schema_version: 1,
            unlock_class: self.unlock_class,
            cache_policy,
            max_ttl_ms: DEFAULT_VM_PROGRAM_UNLOCK_MATERIAL_TTL_MS,
            sealed_bundle_ref: self.sealed_bundle_ref.clone(),
        }
    }

    fn selection_digest(&self, selection: &WardenCodeVariantSelectionInput) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"fun.backend.warden.server_selected_code_variant.v1");
        hasher.update(&self.strategy_digest);
        hasher.update(&self.variant_id.to_le_bytes());
        hasher.update(&self.function_id.get().to_le_bytes());
        hasher.update(&self.sealed_program_digest);
        hasher.update(self.coverage.label().as_bytes());
        if let Some(function_contract_digest) = self.function_contract_digest {
            hasher.update(&function_contract_digest);
        } else {
            hasher.update(&[0]);
        }
        hasher.update(&self.handler_island_digest);
        hasher.update(&self.inflation_digest);
        hasher.update(&self.opcode_numbering_digest);
        hasher.update(&self.register_remap_digest);
        hasher.update(&self.block_layout_digest);
        hasher.update(&self.superinstruction_strategy_digest);
        hasher.update(&self.revocation_epoch.to_le_bytes());
        hasher.update(&selection.backend_policy_epoch.to_le_bytes());
        hasher.update(&selection.package_version_epoch.to_le_bytes());
        hasher.update(&selection.challenge_nonce_digest.as_bytes());
        hasher.update(&selection.risk_score.to_le_bytes());
        hasher.update(selection.region.as_bytes());
        hasher.update(selection.cohort.as_bytes());
        hasher.update(selection.minimum_required_coverage.label().as_bytes());
        *hasher.finalize().as_bytes()
    }

    fn matches_selected_receipt(&self, selected: &WardenServerSelectedCodeVariant) -> bool {
        selected.schema_version == 1
            && selected.variant_id == self.variant_id
            && selected.family == self.family
            && selected.profile == self.profile
            && selected.function_id == self.function_id
            && selected.coverage == self.coverage
            && selected.unlock_class == self.unlock_class
            && selected.sealed_program_digest_prefix == digest_prefix(&self.sealed_program_digest)
            && selected.strategy_digest_prefix == digest_prefix(&self.strategy_digest)
            && selected.revocation_epoch == self.revocation_epoch
            && selected.sealed_bundle_ref == self.sealed_bundle_ref
    }
}

fn validate_code_variant_catalog_entries(
    entries: &[WardenCodeVariantCatalogEntry],
    authority: &WardenVariantAuthorityIssueRequestOwned,
    codegen_plan: &WardenAccountCodegenVariantPlan,
    strategy_digest: [u8; 32],
    sealed_bundle_ref: &str,
) -> Result<BTreeMap<CodeVariantKey, StoredCodeVariantEntry>, BackendError> {
    if entries.is_empty() || entries.len() > MAX_WARDEN_CODE_VARIANT_CATALOG_ENTRIES {
        return Err(BackendError::bad_request(
            "warden_code_variant_catalog_invalid",
            "Warden code variant catalog must contain a bounded non-empty menu.",
        ));
    }

    let mut stored = BTreeMap::new();
    for entry in entries {
        let stored_entry = validate_code_variant_entry(
            entry,
            authority,
            codegen_plan,
            strategy_digest,
            sealed_bundle_ref,
        )?;
        if stored.insert(stored_entry.key(), stored_entry).is_some() {
            return Err(BackendError::bad_request(
                "warden_code_variant_duplicate",
                "Warden code variant catalog contains a duplicate variant entry.",
            ));
        }
    }
    Ok(stored)
}

fn validate_code_variant_entry(
    entry: &WardenCodeVariantCatalogEntry,
    authority: &WardenVariantAuthorityIssueRequestOwned,
    codegen_plan: &WardenAccountCodegenVariantPlan,
    strategy_digest: [u8; 32],
    sealed_bundle_ref: &str,
) -> Result<StoredCodeVariantEntry, BackendError> {
    if entry.variant_id == 0 {
        return Err(BackendError::bad_request(
            "warden_code_variant_invalid",
            "Warden code variant ID must be non-zero.",
        ));
    }
    if entry.package_digest != authority.package_digest
        || entry.runtime_binary_digest != authority.runtime_binary_digest
        || entry.vm_abi_version != authority.vm_abi_version
        || entry.strategy_digest.as_bytes() != strategy_digest
    {
        return Err(BackendError::forbidden(
            "warden_code_variant_binding_mismatch",
            "Warden code variant does not match the signed package strategy.",
        ));
    }
    if entry.revocation_epoch < authority.epochs.minimum_allowed_device_revocation_epoch {
        return Err(BackendError::forbidden(
            "warden_code_variant_revoked",
            "Warden code variant is below the active revocation epoch.",
        ));
    }
    if !variant_family_allowed_by_authority(
        entry.family,
        authority.allowed_execution_modes,
        authority.jit_policy_epoch,
        &authority.signed_aot_artifact_digests,
        authority.handler_island_plan.runtime_jit_policy_epoch,
    ) {
        return Err(BackendError::forbidden(
            "warden_code_variant_family_denied",
            "Warden code variant family is not authorized by backend policy.",
        ));
    }
    validate_variant_profile_for_authority(entry.profile, authority.policy_mode)?;
    validate_variant_unlock_class(entry.family, entry.profile, entry.unlock_class)?;
    if entry.sealed_bundle_ref.as_deref() != Some(sealed_bundle_ref) {
        return Err(BackendError::forbidden(
            "warden_account_bundle_ref_mismatch",
            "Warden sealed bundle reference does not match the account-derived code variant.",
        ));
    }
    validate_public_reference(sealed_bundle_ref)?;

    let function_contract_digest =
        validate_code_variant_coverage(entry.coverage, entry.function_contract_digest.as_deref())?;
    let sealed_program_digest =
        decode_nonzero_digest_field(&entry.sealed_program_digest, "sealed_program_digest")?;
    let handler_island_digest =
        decode_nonzero_digest_field(&entry.handler_island_digest, "handler_island_digest")?;
    let inflation_digest =
        decode_nonzero_digest_field(&entry.inflation_digest, "inflation_digest")?;
    let opcode_numbering_digest =
        decode_nonzero_digest_field(&entry.opcode_numbering_digest, "opcode_numbering_digest")?;
    let register_remap_digest =
        decode_nonzero_digest_field(&entry.register_remap_digest, "register_remap_digest")?;
    let block_layout_digest =
        decode_nonzero_digest_field(&entry.block_layout_digest, "block_layout_digest")?;
    let superinstruction_strategy_digest = entry.superinstruction_strategy_digest.as_bytes();

    if handler_island_digest != codegen_plan.handler_island.handler_island_digest.as_bytes()
        || inflation_digest != codegen_plan.function_inflation.function_inflation_digest
        || opcode_numbering_digest
            != codegen_plan
                .opcode_numbering
                .opcode_numbering_digest
                .as_bytes()
        || register_remap_digest != codegen_plan.register_remap.register_remap_digest.as_bytes()
        || block_layout_digest != codegen_plan.block_layout.block_layout_digest.as_bytes()
        || superinstruction_strategy_digest
            != codegen_plan
                .superinstruction_strategy
                .superinstruction_strategy_digest
                .as_bytes()
    {
        return Err(BackendError::forbidden(
            "warden_account_codegen_plan_mismatch",
            "Warden code variant digest fields do not match the account-derived codegen plan.",
        ));
    }

    Ok(StoredCodeVariantEntry {
        variant_id: entry.variant_id,
        family: entry.family,
        function_id: entry.function_id,
        coverage: entry.coverage,
        function_contract_digest,
        sealed_program_digest,
        handler_island_digest,
        inflation_digest,
        opcode_numbering_digest,
        register_remap_digest,
        block_layout_digest,
        superinstruction_strategy_digest,
        unlock_class: entry.unlock_class,
        profile: entry.profile,
        revocation_epoch: entry.revocation_epoch,
        strategy_digest,
        sealed_bundle_ref: Some(sealed_bundle_ref.to_owned()),
        revoked: false,
    })
}

fn validate_code_variant_coverage(
    coverage: WardenProtectionCoverage,
    function_contract_digest: Option<&str>,
) -> Result<Option<[u8; 32]>, BackendError> {
    if coverage.requires_function_contract() {
        let Some(function_contract_digest) = function_contract_digest else {
            return Err(BackendError::bad_request(
                "warden_code_variant_coverage_invalid",
                "VM-equivalent Warden variants require a function contract digest.",
            ));
        };
        return decode_nonzero_digest_field(function_contract_digest, "function_contract_digest")
            .map(Some);
    }
    if function_contract_digest.is_some() {
        return Err(BackendError::bad_request(
            "warden_code_variant_coverage_invalid",
            "Native or process-level Warden coverage must not claim a function contract digest.",
        ));
    }
    Ok(None)
}

fn select_server_code_variant<'a>(
    entries: impl IntoIterator<Item = &'a StoredCodeVariantEntry>,
    selection: &WardenCodeVariantSelectionInput,
    authority: &WardenVariantAuthorityIssueRequestOwned,
    strategy_digest: [u8; 32],
) -> Result<&'a StoredCodeVariantEntry, BackendError> {
    validate_selection_input(selection, authority)?;
    let requested = selection.requested_families.as_deref();
    let mut selected: Option<(&StoredCodeVariantEntry, u32, [u8; 32])> = None;
    for entry in entries {
        if entry.revoked
            || entry.revocation_epoch < authority.epochs.minimum_allowed_device_revocation_epoch
            || !requested.is_none_or(|families| families.contains(&entry.family))
            || !variant_family_allowed_by_authority(
                entry.family,
                authority.allowed_execution_modes,
                authority.jit_policy_epoch,
                &authority.signed_aot_artifact_digests,
                authority.handler_island_plan.runtime_jit_policy_epoch,
            )
            || !variant_family_allowed_by_platform(entry.family, selection.platform_capability)
            || !variant_profile_allowed_for_session(entry.profile, selection.session_class)
            || !variant_coverage_allowed_for_selection(entry, selection)
        {
            continue;
        }
        let score = variant_selection_score(entry, selection);
        let digest = selection_tie_break_digest(entry, selection, strategy_digest);
        selected = match selected {
            None => Some((entry, score, digest)),
            Some((_current, current_score, current_digest))
                if score > current_score || (score == current_score && digest < current_digest) =>
            {
                Some((entry, score, digest))
            }
            Some(current) => Some(current),
        };
    }
    selected.map(|(entry, _, _)| entry).ok_or_else(|| {
        BackendError::forbidden(
            "warden_code_variant_selection_denied",
            "Backend policy could not select an authorized Warden code variant.",
        )
    })
}

fn variant_coverage_allowed_for_selection(
    entry: &StoredCodeVariantEntry,
    selection: &WardenCodeVariantSelectionInput,
) -> bool {
    selection.minimum_required_coverage.accepts(entry.coverage)
}

fn validate_selection_input(
    selection: &WardenCodeVariantSelectionInput,
    authority: &WardenVariantAuthorityIssueRequestOwned,
) -> Result<(), BackendError> {
    if selection.account_policy != authority.account_policy_decision
        || !selection.account_policy.permits_protected_execution()
    {
        return Err(BackendError::forbidden(
            "warden_code_variant_policy_denied",
            "Backend policy does not allow Warden code variant selection.",
        ));
    }
    if selection.challenge_nonce_digest != authority.challenge_nonce_digest
        || selection.device_subject_confidence != authority.subject.confidence_class
        || selection.package_version_epoch != authority.epochs.package_version_epoch
        || selection.backend_policy_epoch == 0
        || selection.risk_score > 1000
    {
        return Err(BackendError::bad_request(
            "warden_code_variant_selection_invalid",
            "Warden code variant selection input is invalid.",
        ));
    }
    validate_public_label(&selection.region)?;
    validate_public_label(&selection.cohort)?;
    if selection
        .requested_families
        .as_ref()
        .is_some_and(|families| families.is_empty() || families.len() > 8)
    {
        return Err(BackendError::bad_request(
            "warden_code_variant_selection_invalid",
            "Warden code variant requested family list is invalid.",
        ));
    }
    Ok(())
}

fn variant_family_allowed_by_authority(
    family: WardenServerSelectedVariantFamily,
    modes: DeviceVariantExecutionModes,
    jit_policy_epoch: u64,
    aot_digests: &DeviceVariantAotArtifactDigests,
    strategy_jit_policy_epoch: Option<u64>,
) -> bool {
    match family {
        WardenServerSelectedVariantFamily::InterpreterPortable
        | WardenServerSelectedVariantFamily::QuickenedInterpreter
        | WardenServerSelectedVariantFamily::ObservationHidden => modes.interpreter,
        WardenServerSelectedVariantFamily::SuperinstructionHeavy
        | WardenServerSelectedVariantFamily::CathedralInflated => {
            modes.superinstruction_interpreter || modes.interpreter
        }
        WardenServerSelectedVariantFamily::SignedAotStub => {
            modes.signed_aot_stub && !aot_digests.is_empty()
        }
        WardenServerSelectedVariantFamily::RuntimePolicyJit => {
            modes.policy_runtime_jit
                && jit_policy_epoch != 0
                && strategy_jit_policy_epoch == Some(jit_policy_epoch)
        }
    }
}

fn variant_family_allowed_by_platform(
    family: WardenServerSelectedVariantFamily,
    platform: WardenPlatformCapabilityClass,
) -> bool {
    match family {
        WardenServerSelectedVariantFamily::RuntimePolicyJit => {
            matches!(
                platform,
                WardenPlatformCapabilityClass::PolicyRuntimeJitCapable
            )
        }
        WardenServerSelectedVariantFamily::SignedAotStub => matches!(
            platform,
            WardenPlatformCapabilityClass::SignedAotCapable
                | WardenPlatformCapabilityClass::PolicyRuntimeJitCapable
        ),
        WardenServerSelectedVariantFamily::InterpreterPortable
        | WardenServerSelectedVariantFamily::QuickenedInterpreter
        | WardenServerSelectedVariantFamily::SuperinstructionHeavy
        | WardenServerSelectedVariantFamily::CathedralInflated
        | WardenServerSelectedVariantFamily::ObservationHidden => true,
    }
}

fn validate_variant_profile_for_authority(
    profile: WardenCodeVariantProfile,
    policy_mode: DeviceVariantPolicyMode,
) -> Result<(), BackendError> {
    let allowed = match profile {
        WardenCodeVariantProfile::Hidden => matches!(
            policy_mode,
            DeviceVariantPolicyMode::InternalPlaytest
                | DeviceVariantPolicyMode::PublicObserve
                | DeviceVariantPolicyMode::RankedProtect
                | DeviceVariantPolicyMode::RankedEnforce
        ),
        WardenCodeVariantProfile::Protected => matches!(
            policy_mode,
            DeviceVariantPolicyMode::RankedProtect | DeviceVariantPolicyMode::RankedEnforce
        ),
        WardenCodeVariantProfile::Ranked => matches!(
            policy_mode,
            DeviceVariantPolicyMode::RankedProtect | DeviceVariantPolicyMode::RankedEnforce
        ),
        WardenCodeVariantProfile::Playtest | WardenCodeVariantProfile::Canary => {
            matches!(policy_mode, DeviceVariantPolicyMode::InternalPlaytest)
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(BackendError::forbidden(
            "warden_code_variant_profile_denied",
            "Warden code variant profile is not allowed by backend policy mode.",
        ))
    }
}

fn validate_variant_unlock_class(
    family: WardenServerSelectedVariantFamily,
    profile: WardenCodeVariantProfile,
    unlock_class: WardenVmProgramUnlockClass,
) -> Result<(), BackendError> {
    if matches!(unlock_class, WardenVmProgramUnlockClass::PerBuild)
        && !matches!(
            profile,
            WardenCodeVariantProfile::Playtest | WardenCodeVariantProfile::Canary
        )
    {
        return Err(BackendError::forbidden(
            "warden_unlock_class_denied",
            "Per-build VM program unlocks are not allowed for protected production variants.",
        ));
    }
    if matches!(family, WardenServerSelectedVariantFamily::CathedralInflated)
        && unlock_class.security_rank() < WardenVmProgramUnlockClass::PerMatch.security_rank()
    {
        return Err(BackendError::forbidden(
            "warden_unlock_class_denied",
            "Cathedral-inflated variants require a match-bound or stronger unlock class.",
        ));
    }
    Ok(())
}

fn variant_profile_allowed_for_session(
    profile: WardenCodeVariantProfile,
    session: WardenSessionClass,
) -> bool {
    match profile {
        WardenCodeVariantProfile::Hidden => true,
        WardenCodeVariantProfile::Protected => matches!(
            session,
            WardenSessionClass::Trusted
                | WardenSessionClass::Ranked
                | WardenSessionClass::InternalPlaytest
        ),
        WardenCodeVariantProfile::Ranked => matches!(session, WardenSessionClass::Ranked),
        WardenCodeVariantProfile::Playtest | WardenCodeVariantProfile::Canary => {
            matches!(session, WardenSessionClass::InternalPlaytest)
        }
    }
}

fn variant_selection_score(
    entry: &StoredCodeVariantEntry,
    selection: &WardenCodeVariantSelectionInput,
) -> u32 {
    let mut score = 1_000_u32
        + family_priority(entry.family)
        + coverage_priority(entry.coverage)
        + confidence_priority(selection.device_subject_confidence);
    score += match (entry.profile, selection.session_class) {
        (WardenCodeVariantProfile::Ranked, WardenSessionClass::Ranked) => 700,
        (WardenCodeVariantProfile::Protected, WardenSessionClass::Ranked) => 550,
        (WardenCodeVariantProfile::Protected, WardenSessionClass::Trusted) => 500,
        (WardenCodeVariantProfile::Canary, WardenSessionClass::InternalPlaytest) => 450,
        (WardenCodeVariantProfile::Playtest, WardenSessionClass::InternalPlaytest) => 350,
        (WardenCodeVariantProfile::Hidden, _) => 100,
        _ => 0,
    };
    if selection.account_policy == PolicyDecision::ObserveOnly
        || selection.risk_score >= 800
        || selection.device_subject_confidence == DeviceSubjectConfidenceClass::ContextOnly
    {
        if entry.family == WardenServerSelectedVariantFamily::ObservationHidden {
            score += 2_000;
        } else {
            score = score.saturating_sub(600);
        }
    }
    score.saturating_sub(u32::from(selection.risk_score / 5))
}

fn family_priority(family: WardenServerSelectedVariantFamily) -> u32 {
    match family {
        WardenServerSelectedVariantFamily::RuntimePolicyJit => 700,
        WardenServerSelectedVariantFamily::SignedAotStub => 650,
        WardenServerSelectedVariantFamily::CathedralInflated => 600,
        WardenServerSelectedVariantFamily::SuperinstructionHeavy => 500,
        WardenServerSelectedVariantFamily::QuickenedInterpreter => 400,
        WardenServerSelectedVariantFamily::InterpreterPortable => 300,
        WardenServerSelectedVariantFamily::ObservationHidden => 200,
    }
}

fn coverage_priority(coverage: WardenProtectionCoverage) -> u32 {
    match coverage {
        WardenProtectionCoverage::VirtualizedEquivalent => 500,
        WardenProtectionCoverage::VirtualizedObservationOnly => 300,
        WardenProtectionCoverage::NativeCallsiteGuarded => 220,
        WardenProtectionCoverage::NativeRegionIntegrityOnly => 180,
        WardenProtectionCoverage::ProcessMeasuredOnly => 80,
    }
}

fn confidence_priority(confidence: DeviceSubjectConfidenceClass) -> u32 {
    match confidence {
        DeviceSubjectConfidenceClass::Strong => 300,
        DeviceSubjectConfidenceClass::Medium => 200,
        DeviceSubjectConfidenceClass::Weak => 100,
        DeviceSubjectConfidenceClass::ContextOnly => 0,
    }
}

fn selection_tie_break_digest(
    entry: &StoredCodeVariantEntry,
    selection: &WardenCodeVariantSelectionInput,
    strategy_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fun.backend.warden.code_variant.selection_tiebreak.v1");
    hasher.update(&strategy_digest);
    hasher.update(&entry.selection_digest(selection));
    hasher.update(&entry.variant_id.to_le_bytes());
    *hasher.finalize().as_bytes()
}

#[handler]
pub async fn issue_variant_catalog(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_capability(state, req, AuthCapability::WardenRead).await?;
        let codegen_plan = account_codegen_plan_from_request(req)?;
        let body = parse_json::<WardenVariantCatalogRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_variant_catalog_request",
        )
        .await?;
        let response = issue_variant_catalog_inner(state, body, codegen_plan).await?;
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
        let codegen_plan = account_codegen_plan_from_request(req)?;
        let body = parse_json::<WardenVariantTicketRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_variant_ticket_request",
        )
        .await?;
        let response = issue_variant_ticket_inner(state, body, codegen_plan).await?;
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
        let codegen_plan = account_codegen_plan_from_request(req)?;
        let body = parse_json::<WardenVmProgramUnlockRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_vm_program_unlock_request",
        )
        .await?;
        let response = issue_vm_program_unlock_inner(
            Arc::clone(&state.warden_variants),
            state,
            body,
            codegen_plan,
        )
        .await?;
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
        let codegen_plan = account_codegen_plan_from_request(req)?;
        let bundle_ref = path_param(req, "bundle_ref")?;
        let expected_bundle_ref = account_derived_sealed_bundle_ref(
            &codegen_plan,
            ProtectedPackageId::new(state.config.warden_route_variants.package_digest)
                .map_err(|_| BackendError::Crypto)?,
            WardenRuntimeBinaryDigest::new(
                state.config.warden_route_variants.runtime_binary_digest,
            )
            .map_err(|_| BackendError::Crypto)?,
        );
        if bundle_ref != expected_bundle_ref {
            return Err(BackendError::forbidden(
                "warden_account_bundle_ref_mismatch",
                "Warden sealed bundle reference does not match this account route.",
            ));
        }
        state.warden_variants.load_bundle_by_ref(&bundle_ref).await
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
        let body = parse_json::<WardenEquivalenceReportRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_equivalence_report",
        )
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
        let body = parse_json::<WardenRuntimeEvidenceRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_warden_runtime_evidence",
        )
        .await?;
        state.warden_variants.store_runtime_evidence(body).await
    }
    .await;
    render_result(res, result);
}

async fn issue_variant_catalog_inner(
    state: &AppState,
    mut body: WardenVariantCatalogRequest,
    codegen_plan: WardenAccountCodegenVariantPlan,
) -> Result<WardenVariantCatalogResponse, BackendError> {
    body.authority.apply_account_codegen_plan(&codegen_plan)?;
    ensure_variant_authority_release_current(state, &body.authority)?;
    ensure_variant_backend_policy_current(state, body.selection_input.backend_policy_epoch)?;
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
    ensure_account_codegen_strategy_digest(&codegen_plan, strategy_digest)?;
    let handler_digest = request.handler_island_plan.handler_island_digest.as_bytes();
    let sealed_bundle_ref = account_derived_sealed_bundle_ref(
        &codegen_plan,
        request.package_digest,
        request.runtime_binary_digest,
    );
    let entries = validate_code_variant_catalog_entries(
        &body.code_variant_entries,
        &body.authority,
        &codegen_plan,
        strategy_digest,
        &sealed_bundle_ref,
    )?;
    let selected_entry = select_server_code_variant(
        entries.values(),
        &body.selection_input,
        &body.authority,
        strategy_digest,
    )?;
    let selected_code_variant =
        selected_entry.to_selected_variant(&body.selection_input, strategy_digest);
    let unlock_policy = selected_entry.unlock_policy_summary();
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
                selected_code_variant: selected_entry.clone(),
                selected_selection_digest_prefix: selected_code_variant
                    .selection_digest_prefix
                    .clone(),
                selected_backend_policy_epoch: body.selection_input.backend_policy_epoch,
                entries,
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
                sealed_bundle_ref,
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
        sealed_bundle_ref: selected_code_variant.sealed_bundle_ref.clone(),
        selected_code_variant,
        unlock_policy,
        redacted_diagnostics: WardenVariantServiceDiagnostic {
            schema_version: 1,
            status: "issued",
            reason_class: "server_selected_variant_catalog_signed",
            package_digest_prefix: Some(digest_prefix(&request.package_digest.as_bytes())),
            strategy_digest_prefix: Some(digest_prefix(&strategy_digest)),
        },
    })
}

async fn issue_variant_ticket_inner(
    state: &AppState,
    mut body: WardenVariantTicketRequest,
    codegen_plan: WardenAccountCodegenVariantPlan,
) -> Result<WardenVariantTicketResponse, BackendError> {
    body.authority.apply_account_codegen_plan(&codegen_plan)?;
    ensure_variant_authority_release_current(state, &body.authority)?;
    ensure_variant_backend_policy_current(
        state,
        body.selected_code_variant.selected_by_backend_policy_epoch,
    )?;
    let ticket_key = authority_signing_key(state, b"fun.backend.warden.ticket_signing_key.v1");
    let catalog_key = authority_signing_key(state, b"fun.backend.warden.catalog_signing_key.v1");
    let request = body.authority.as_authority_request();
    let strategy_digest = request
        .handler_island_plan
        .digest()
        .map_err(|_| BackendError::forbidden("warden_strategy_denied", "Variant strategy denied."))?
        .as_bytes();
    ensure_account_codegen_strategy_digest(&codegen_plan, strategy_digest)?;
    ensure_selected_variant_uses_account_bundle_ref(
        &body.selected_code_variant,
        &account_derived_sealed_bundle_ref(
            &codegen_plan,
            request.package_digest,
            request.runtime_binary_digest,
        ),
    )?;
    state
        .warden_variants
        .ensure_catalog_known(
            strategy_digest,
            request.package_digest.as_bytes(),
            request.runtime_binary_digest.as_bytes(),
            request.vm_abi_version,
        )
        .await?;
    state
        .warden_variants
        .ensure_catalog_revocation_current(
            strategy_digest,
            request.epochs.minimum_allowed_device_revocation_epoch,
        )
        .await?;
    state
        .warden_variants
        .ensure_selected_variant_matches(strategy_digest, &body.selected_code_variant)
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
            reason_class: "server_selected_variant_ticket_signed",
            package_digest_prefix: Some(digest_prefix(&request.package_digest.as_bytes())),
            strategy_digest_prefix: Some(digest_prefix(&strategy_digest)),
        },
    })
}

async fn issue_vm_program_unlock_inner(
    service: Arc<WardenVariantServiceState>,
    state: &AppState,
    body: WardenVmProgramUnlockRequest,
    codegen_plan: WardenAccountCodegenVariantPlan,
) -> Result<WardenVmProgramUnlockResponse, BackendError> {
    let sealed_vm_program_digest = decode_digest_hex(&body.sealed_vm_program_digest)?;
    let program_key_commitment_digest = decode_digest_hex(&body.program_key_commitment_digest)?;
    let function_descriptor_digest = decode_digest_hex(&body.function_descriptor_digest)?;
    let package_digest = body.run_gate.package_status.package_id.as_bytes();
    let strategy_digest = body.run_gate.variant_strategy_digest.as_bytes();
    ensure_variant_package_runtime_current(
        state,
        package_digest,
        body.run_gate.runtime_binary_digest.as_bytes(),
    )?;
    ensure_variant_backend_policy_current(state, body.policy_epoch)?;
    ensure_variant_backend_policy_current(
        state,
        body.selected_code_variant.selected_by_backend_policy_epoch,
    )?;
    let runtime_binding = runtime_binding_from_ticket(&body.run_gate.ticket)?;
    ensure_unlock_runtime_binding_current(&state.config.warden_route_variants, &runtime_binding)?;
    ensure_account_codegen_strategy_digest(&codegen_plan, strategy_digest)?;
    ensure_selected_variant_uses_account_bundle_ref(
        &body.selected_code_variant,
        &account_derived_sealed_bundle_ref(
            &codegen_plan,
            body.run_gate.package_status.package_id,
            body.run_gate.runtime_binary_digest,
        ),
    )?;
    ensure_run_gate_uses_account_codegen_plan(&body.run_gate, &codegen_plan)?;
    service
        .ensure_catalog_known(
            strategy_digest,
            package_digest,
            body.run_gate.runtime_binary_digest.as_bytes(),
            body.run_gate.vm_abi_version,
        )
        .await?;
    service
        .ensure_catalog_revocation_current(strategy_digest, body.run_gate.ticket.revocation_epoch)
        .await?;
    let selected_entry = service
        .ensure_selected_variant_unlock(
            strategy_digest,
            &body.selected_code_variant,
            body.function_id,
            sealed_vm_program_digest,
            body.unlock_class,
        )
        .await?;
    if selected_entry.coverage.requires_equivalence_evidence() {
        service
            .ensure_equivalence_certified(
                package_digest,
                body.function_id,
                function_descriptor_digest,
            )
            .await?;
    }
    ensure_hardware_proof_fresh(&body.hardware_run_proof, body.run_gate.now_epoch_ms)?;
    let unlock_ttl_ms = body
        .unlock_ttl_ms
        .unwrap_or(DEFAULT_VM_PROGRAM_UNLOCK_MATERIAL_TTL_MS);
    let client_high_assurance_report = body
        .client_high_assurance_report
        .unwrap_or_else(WardenClientHighAssuranceReport::software_only);
    let client_high_assurance_policy = body
        .client_high_assurance_policy
        .unwrap_or_else(WardenClientHighAssurancePolicy::software_only);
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
            runtime_binding,
            client_high_assurance_report,
            client_high_assurance_policy,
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
        self.stores.store_catalog(strategy_digest, catalog).await;
    }

    async fn load_catalog(
        &self,
        strategy_digest: [u8; 32],
    ) -> Result<StoredVariantCatalog, BackendError> {
        self.stores
            .load_catalog(strategy_digest)
            .await
            .ok_or_else(|| {
                BackendError::forbidden(
                    "warden_variant_strategy_unknown",
                    "Variant strategy is not in a signed backend catalog.",
                )
            })
    }

    async fn ensure_catalog_known(
        &self,
        strategy_digest: [u8; 32],
        package_digest: [u8; 32],
        runtime_binary_digest: [u8; 32],
        vm_abi_version: u32,
    ) -> Result<(), BackendError> {
        let catalog = self.load_catalog(strategy_digest).await?;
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

    async fn ensure_catalog_revocation_current(
        &self,
        strategy_digest: [u8; 32],
        minimum_allowed_revocation_epoch: u64,
    ) -> Result<(), BackendError> {
        let catalog = self.load_catalog(strategy_digest).await?;
        if catalog.selected_code_variant.revoked
            || catalog.selected_code_variant.revocation_epoch < minimum_allowed_revocation_epoch
        {
            return Err(BackendError::forbidden(
                "warden_variant_catalog_revoked",
                "Warden variant catalog is below the active revocation epoch.",
            ));
        }
        Ok(())
    }

    async fn ensure_selected_variant_matches(
        &self,
        strategy_digest: [u8; 32],
        selected: &WardenServerSelectedCodeVariant,
    ) -> Result<(), BackendError> {
        let catalog = self.load_catalog(strategy_digest).await?;
        if catalog.selected_backend_policy_epoch != selected.selected_by_backend_policy_epoch
            || catalog.selected_selection_digest_prefix != selected.selection_digest_prefix
            || !catalog
                .selected_code_variant
                .matches_selected_receipt(selected)
        {
            return Err(BackendError::forbidden(
                "warden_variant_selection_receipt_mismatch",
                "Warden selected variant does not match the backend signed selection.",
            ));
        }
        Ok(())
    }

    async fn ensure_selected_variant_unlock(
        &self,
        strategy_digest: [u8; 32],
        selected: &WardenServerSelectedCodeVariant,
        function_id: ProtectedFunctionId,
        sealed_program_digest: [u8; 32],
        unlock_class: WardenVmProgramUnlockClass,
    ) -> Result<StoredCodeVariantEntry, BackendError> {
        self.ensure_selected_variant_matches(strategy_digest, selected)
            .await?;
        self.ensure_code_variant_available(
            strategy_digest,
            function_id,
            selected.variant_id,
            sealed_program_digest,
            unlock_class,
        )
        .await
    }

    async fn ensure_code_variant_available(
        &self,
        strategy_digest: [u8; 32],
        function_id: ProtectedFunctionId,
        variant_id: u16,
        sealed_program_digest: [u8; 32],
        unlock_class: WardenVmProgramUnlockClass,
    ) -> Result<StoredCodeVariantEntry, BackendError> {
        let catalog = self.load_catalog(strategy_digest).await?;
        let Some(entry) = catalog.entries.get(&CodeVariantKey {
            function_id: function_id.get(),
            variant_id,
        }) else {
            return Err(BackendError::forbidden(
                "warden_code_variant_unknown",
                "Warden code variant is not in the signed backend catalog.",
            ));
        };
        if entry.revoked {
            return Err(BackendError::forbidden(
                "warden_code_variant_revoked",
                "Warden code variant has been revoked.",
            ));
        }
        if entry.sealed_program_digest != sealed_program_digest
            || entry.unlock_class != unlock_class
            || entry.strategy_digest != strategy_digest
        {
            return Err(BackendError::forbidden(
                "warden_code_variant_unlock_mismatch",
                "Warden code variant unlock does not match the selected sealed program.",
            ));
        }
        Ok(entry.clone())
    }

    #[allow(
        dead_code,
        reason = "backend admin revocation route will call this when persistent variant records land"
    )]
    async fn revoke_code_variant(
        &self,
        strategy_digest: [u8; 32],
        function_id: ProtectedFunctionId,
        variant_id: u16,
    ) -> Result<(), BackendError> {
        self.stores
            .revoke_code_variant(strategy_digest, function_id, variant_id)
            .await
    }

    async fn store_ticket(
        &self,
        strategy_digest: [u8; 32],
        ticket: &fun_warden_core::DeviceVariantRunTicket,
    ) {
        self.stores
            .store_ticket_signature_domain(
                strategy_digest,
                ticket.ticket_signature_domain_digest.as_bytes(),
            )
            .await;
    }

    async fn store_bundle(
        &self,
        package_digest: [u8; 32],
        strategy_digest: [u8; 32],
        sealed_bundle_ref: String,
        signed_package_metadata: Value,
        sealed_vm_program_bundle: Value,
    ) -> Result<(), BackendError> {
        validate_public_reference(&sealed_bundle_ref)?;
        let plaintext_bytecode_present =
            json_contains_key(&sealed_vm_program_bundle, "plaintext_bytecode");
        if plaintext_bytecode_present {
            return Err(BackendError::bad_request(
                "warden_plaintext_bytecode_forbidden",
                "Sealed VM bundle response cannot include plaintext bytecode.",
            ));
        }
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
            plaintext_bytecode_present,
        };
        let key = BundleKey {
            package_digest,
            strategy_digest,
        };
        self.stores
            .store_bundle(
                sealed_bundle_ref,
                key,
                StoredVmProgramBundle {
                    signed_package_metadata,
                    sealed_vm_program_bundle,
                    diagnostics,
                },
            )
            .await
    }

    async fn load_bundle_by_ref(
        &self,
        sealed_bundle_ref: &str,
    ) -> Result<WardenBundleResponse, BackendError> {
        validate_public_reference(sealed_bundle_ref)?;
        let bundle = self.stores.load_bundle_by_ref(sealed_bundle_ref).await?;
        Ok(WardenBundleResponse {
            schema_version: 1,
            sealed_vm_program_bundle: bundle.sealed_vm_program_bundle,
            signed_package_metadata: bundle.signed_package_metadata,
            redacted_bundle_diagnostics: bundle.diagnostics,
        })
    }

    async fn store_unlock_material(
        &self,
        handle: String,
        material: WardenIssuedVmProgramUnlockMaterial,
    ) {
        self.stores.store_unlock_material(handle, material).await;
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
            self.stores
                .store_equivalence_certification(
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
                )
                .await;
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
        let Some(certification) = self
            .stores
            .load_equivalence_certification(EquivalenceKey {
                package_digest,
                function_id: function_id.get(),
                function_descriptor_digest,
            })
            .await
        else {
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
        let stored_event_count = self
            .stores
            .record_runtime_evidence(package_digest, runtime_binary_digest)
            .await;
        Ok(WardenRuntimeEvidenceResponse {
            schema_version: 1,
            accepted: true,
            stored_event_count,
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

fn ensure_variant_authority_release_current(
    state: &AppState,
    authority: &WardenVariantAuthorityIssueRequestOwned,
) -> Result<(), BackendError> {
    ensure_variant_package_runtime_current(
        state,
        authority.package_digest.as_bytes(),
        authority.runtime_binary_digest.as_bytes(),
    )?;
    if !state
        .config
        .warden_route_variants
        .allow_previous_code_variants_for_rollback
        && variant_build_requires_update(&state.config.warden_route_variants, &authority.build_id)
    {
        return Err(BackendError::update_required());
    }
    Ok(())
}

fn ensure_variant_package_runtime_current(
    state: &AppState,
    package_digest: [u8; 32],
    runtime_binary_digest: [u8; 32],
) -> Result<(), BackendError> {
    if variant_package_runtime_requires_update(
        &state.config.warden_route_variants,
        package_digest,
        runtime_binary_digest,
    ) {
        return Err(BackendError::update_required());
    }
    Ok(())
}

fn ensure_variant_backend_policy_current(
    state: &AppState,
    backend_policy_epoch: u64,
) -> Result<(), BackendError> {
    if variant_backend_policy_requires_update(
        &state.config.warden_route_variants,
        backend_policy_epoch,
    ) {
        return Err(BackendError::update_required());
    }
    Ok(())
}

fn variant_build_requires_update(
    config: &crate::config::WardenRouteVariantConfig,
    build_id: &str,
) -> bool {
    !config.allow_previous_code_variants_for_rollback && build_id != config.min_client_build_id
}

fn variant_package_runtime_requires_update(
    config: &crate::config::WardenRouteVariantConfig,
    package_digest: [u8; 32],
    runtime_binary_digest: [u8; 32],
) -> bool {
    !config.allow_previous_code_variants_for_rollback
        && (package_digest != config.package_digest
            || runtime_binary_digest != config.runtime_binary_digest)
}

fn variant_backend_policy_requires_update(
    config: &crate::config::WardenRouteVariantConfig,
    backend_policy_epoch: u64,
) -> bool {
    !config.allow_previous_code_variants_for_rollback
        && backend_policy_epoch != config.backend_route_policy_epoch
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

async fn parse_json<T>(
    req: &mut Request,
    max_size: usize,
    code: &'static str,
) -> Result<T, BackendError>
where
    T: serde::de::DeserializeOwned,
{
    parse_json_limited::<T>(
        req,
        max_size,
        code,
        "Could not parse Warden variant service request.",
    )
    .await
}

fn account_codegen_plan_from_request(
    req: &Request,
) -> Result<WardenAccountCodegenVariantPlan, BackendError> {
    req.extensions()
        .get::<WardenAccountCodegenVariantPlan>()
        .copied()
        .ok_or_else(BackendError::update_required)
}

fn path_param(req: &Request, name: &'static str) -> Result<String, BackendError> {
    req.param::<String>(name)
        .ok_or_else(|| BackendError::bad_request("missing_path_param", "Missing path parameter."))
}

fn account_derived_sealed_bundle_ref(
    codegen_plan: &WardenAccountCodegenVariantPlan,
    package_digest: ProtectedPackageId,
    runtime_binary_digest: WardenRuntimeBinaryDigest,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fun.backend.warden.account_derived_bundle_ref.v1");
    hasher.update(&codegen_plan.codegen_plan_digest);
    hasher.update(
        &codegen_plan
            .sealed_program_selection
            .bundle_reference_digest,
    );
    hasher.update(
        &codegen_plan
            .sealed_program_selection
            .strategy_digest
            .as_bytes(),
    );
    hasher.update(&package_digest.as_bytes());
    hasher.update(&runtime_binary_digest.as_bytes());
    let digest = *hasher.finalize().as_bytes();
    let token = encode_hex(&digest);
    format!(
        "wdb_{}_{}",
        digest_prefix(
            &codegen_plan
                .sealed_program_selection
                .strategy_digest
                .as_bytes()
        ),
        &token[..32]
    )
}

fn ensure_account_codegen_strategy_digest(
    codegen_plan: &WardenAccountCodegenVariantPlan,
    strategy_digest: [u8; 32],
) -> Result<(), BackendError> {
    if codegen_plan
        .sealed_program_selection
        .strategy_digest
        .as_bytes()
        == strategy_digest
    {
        return Ok(());
    }
    Err(BackendError::forbidden(
        "warden_account_codegen_strategy_mismatch",
        "Warden code variant strategy does not match this account route.",
    ))
}

fn ensure_selected_variant_uses_account_bundle_ref(
    selected: &WardenServerSelectedCodeVariant,
    expected_bundle_ref: &str,
) -> Result<(), BackendError> {
    if selected.sealed_bundle_ref.as_deref() == Some(expected_bundle_ref) {
        return Ok(());
    }
    Err(BackendError::forbidden(
        "warden_account_bundle_ref_mismatch",
        "Warden selected variant does not match this account bundle reference.",
    ))
}

fn ensure_run_gate_uses_account_codegen_plan(
    run_gate: &WardenVmRunGateOwned,
    codegen_plan: &WardenAccountCodegenVariantPlan,
) -> Result<(), BackendError> {
    let expected_aot = codegen_plan
        .signed_aot_artifact_digests()
        .map_err(|_| BackendError::Crypto)?;
    if run_gate.selected_superinstruction_strategy_digest
        == codegen_plan
            .superinstruction_strategy
            .superinstruction_strategy_digest
        && run_gate.signed_aot_artifact_digests == expected_aot
        && run_gate.jit_policy_epoch
            == codegen_plan
                .aot_variant_selection
                .runtime_jit_policy_epoch()
    {
        return Ok(());
    }
    Err(BackendError::forbidden(
        "warden_account_codegen_plan_mismatch",
        "Warden run gate does not match this account codegen plan.",
    ))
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

fn decode_nonzero_digest_field(value: &str, field: &'static str) -> Result<[u8; 32], BackendError> {
    let digest = decode_digest_hex(value)?;
    if digest.iter().all(|byte| *byte == 0) {
        return Err(BackendError::bad_request(
            "invalid_warden_digest",
            match field {
                "function_contract_digest" => "Function contract digest must be non-zero.",
                "sealed_program_digest" => "Sealed VM program digest must be non-zero.",
                "handler_island_digest" => "Handler island digest must be non-zero.",
                "inflation_digest" => "Inflation digest must be non-zero.",
                "opcode_numbering_digest" => "Opcode numbering digest must be non-zero.",
                "register_remap_digest" => "Register remap digest must be non-zero.",
                "block_layout_digest" => "Block layout digest must be non-zero.",
                _ => "Warden digest must be non-zero.",
            },
        ));
    }
    Ok(digest)
}

fn validate_public_label(value: &str) -> Result<(), BackendError> {
    if !value.is_empty()
        && value.len() <= MAX_WARDEN_CODE_VARIANT_LABEL_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
    {
        return Ok(());
    }
    Err(BackendError::bad_request(
        "invalid_warden_selection_label",
        "Warden selection labels must be bounded public lowercase labels.",
    ))
}

fn validate_public_reference(value: &str) -> Result<(), BackendError> {
    if value.is_empty()
        || value.len() > 256
        || value.bytes().any(|byte| {
            !byte.is_ascii() || byte.is_ascii_control() || matches!(byte, b' ' | b'"' | b'\'')
        })
    {
        return Err(BackendError::bad_request(
            "invalid_warden_bundle_reference",
            "Warden sealed bundle references must be bounded public references.",
        ));
    }
    if FORBIDDEN_PUBLIC_DIAGNOSTIC_FIELDS
        .iter()
        .any(|forbidden| value.to_ascii_lowercase().contains(forbidden))
    {
        return Err(BackendError::bad_request(
            "warden_bundle_redaction_violation",
            "Warden sealed bundle reference contains forbidden raw fields.",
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
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{
        WARDEN_HARDWARE_PROOF_MAX_AGE_MS, WardenCodeVariantProfile,
        WardenCodeVariantSelectionInput, WardenPlatformCapabilityClass,
        WardenServerRunSecretShareHandle, WardenServerSelectedCodeVariant,
        WardenServerSelectedVariantFamily, WardenVariantServiceState,
        account_derived_sealed_bundle_ref, ensure_account_codegen_strategy_digest,
        ensure_hardware_proof_fresh, ensure_selected_variant_uses_account_bundle_ref,
        ensure_unlock_material_ttl_fits_ticket, ensure_unlock_runtime_binding_current,
        json_contains_forbidden_field, validate_code_variant_coverage,
        variant_backend_policy_requires_update, variant_build_requires_update,
        variant_coverage_allowed_for_selection, variant_family_allowed_by_authority,
        variant_family_allowed_by_platform, variant_package_runtime_requires_update,
        variant_selection_score,
    };
    use fun_warden_core::{
        AccountPolicyScopeDigest, ChallengeNonceDigest, DeviceSubjectConfidenceClass,
        DeviceVariantAotArtifactDigests, DeviceVariantExecutionModes, DeviceVariantStrategyDigest,
        PairwiseDeviceSubjectDigest, PolicyDecision, ProtectedFunctionId, ProtectedPackageId,
        WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION, WARDEN_VM_PROGRAM_RUNTIME_BINDING_SCHEMA_VERSION,
        WardenAccountCodegenVariantPlan, WardenAccountVariantInput, WardenDateBucket,
        WardenDateBucketKind, WardenProtectionCoverage, WardenProtectionCoverageRequirement,
        WardenRuntimeBinaryDigest, WardenRuntimeGenerationId, WardenVariantPurpose,
        WardenVmProgramRuntimeBinding, WardenVmProgramUnlockClass, derive_account_variant_root,
        derive_warden_account_codegen_variant_plan,
    };
    use fun_warden_vm::{WARDEN_VM_PROGRAM_GATE_SCHEMA_VERSION, WardenHardwareRunProof};

    use crate::{
        config::{WardenRouteEmergencyRevocations, WardenRouteVariantConfig},
        warden::stores::{CodeVariantKey, StoredCodeVariantEntry, StoredVariantCatalog},
    };

    fn stored_entry(
        function_id: ProtectedFunctionId,
        variant_id: u16,
        strategy_digest: [u8; 32],
        sealed_program_digest: [u8; 32],
        revocation_epoch: u64,
    ) -> StoredCodeVariantEntry {
        StoredCodeVariantEntry {
            variant_id,
            family: WardenServerSelectedVariantFamily::SuperinstructionHeavy,
            function_id,
            coverage: WardenProtectionCoverage::VirtualizedEquivalent,
            function_contract_digest: Some([21; 32]),
            sealed_program_digest,
            handler_island_digest: [22; 32],
            inflation_digest: [23; 32],
            opcode_numbering_digest: [24; 32],
            register_remap_digest: [25; 32],
            block_layout_digest: [26; 32],
            superinstruction_strategy_digest: [27; 32],
            unlock_class: WardenVmProgramUnlockClass::PerSession,
            profile: WardenCodeVariantProfile::Protected,
            revocation_epoch,
            strategy_digest,
            sealed_bundle_ref: Some("warden-bundles/package/strategy".to_owned()),
            revoked: false,
        }
    }

    fn selected_variant(
        entry: &StoredCodeVariantEntry,
        selection_digest_prefix: &str,
        policy_epoch: u64,
    ) -> WardenServerSelectedCodeVariant {
        WardenServerSelectedCodeVariant {
            schema_version: 1,
            variant_id: entry.variant_id,
            family: entry.family,
            profile: entry.profile,
            function_id: entry.function_id,
            coverage: entry.coverage,
            sealed_bundle_ref: entry.sealed_bundle_ref.clone(),
            unlock_class: entry.unlock_class,
            sealed_program_digest_prefix: super::digest_prefix(&entry.sealed_program_digest),
            selection_digest_prefix: selection_digest_prefix.to_owned(),
            strategy_digest_prefix: super::digest_prefix(&entry.strategy_digest),
            revocation_epoch: entry.revocation_epoch,
            selected_by_backend_policy_epoch: policy_epoch,
        }
    }

    fn selection_with_minimum_coverage(
        minimum_required_coverage: WardenProtectionCoverageRequirement,
    ) -> WardenCodeVariantSelectionInput {
        WardenCodeVariantSelectionInput {
            account_policy: PolicyDecision::Allow,
            session_class: super::WardenSessionClass::Trusted,
            device_subject_confidence: DeviceSubjectConfidenceClass::Strong,
            platform_capability: WardenPlatformCapabilityClass::Portable,
            region: "us-east".to_owned(),
            cohort: "cohort-a".to_owned(),
            challenge_nonce_digest: ChallengeNonceDigest::new([39; 32]).expect("challenge"),
            package_version_epoch: 1,
            risk_score: 100,
            backend_policy_epoch: 2,
            minimum_required_coverage,
            requested_families: None,
        }
    }

    fn codegen_plan(seed: u8) -> WardenAccountCodegenVariantPlan {
        codegen_plan_for(seed, 42)
    }

    fn codegen_plan_for(seed: u8, release_epoch: u64) -> WardenAccountCodegenVariantPlan {
        let bytes = |value: u8| [value; 32];
        let input = WardenAccountVariantInput {
            schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
            seed_id: 7,
            seed_version: 11,
            release_epoch,
            release_salt_digest: bytes(21),
            codec_set_epoch: 3,
            body_shape_set_epoch: 5,
            backend_route_policy_epoch: 8,
            date_bucket: WardenDateBucket::new(19_847, WardenDateBucketKind::Daily),
            package_digest: ProtectedPackageId::new(bytes(1)).expect("package"),
            runtime_binary_digest: WardenRuntimeBinaryDigest::new(bytes(2)).expect("runtime"),
            account_policy_scope_digest: AccountPolicyScopeDigest::new(bytes(seed))
                .expect("policy"),
            token_binding_digest: bytes(4),
            token_generation_epoch: 1_714_000_000,
            hardware_subject_digest: PairwiseDeviceSubjectDigest::new(bytes(5)).expect("subject"),
            hardware_run_proof_digest: bytes(6),
            hardware_revocation_epoch: 13,
            route_purpose: WardenVariantPurpose::SealedProgramSelection,
        };
        derive_warden_account_codegen_variant_plan(derive_account_variant_root(bytes(99), &input))
            .expect("codegen plan")
    }

    fn unlock_runtime_binding_for_config(
        config: &WardenRouteVariantConfig,
    ) -> WardenVmProgramRuntimeBinding {
        WardenVmProgramRuntimeBinding {
            schema_version: WARDEN_VM_PROGRAM_RUNTIME_BINDING_SCHEMA_VERSION,
            runtime_generation_id: WardenRuntimeGenerationId::new(config.release_epoch)
                .expect("release epoch is a runtime generation"),
            route_epoch: config.release_epoch,
            token_generation_epoch: 51,
            hardware_revocation_epoch: 61,
            package_digest: ProtectedPackageId::new(config.package_digest).expect("package"),
            runtime_binary_digest: WardenRuntimeBinaryDigest::new(config.runtime_binary_digest)
                .expect("runtime"),
            variant_strategy_digest: DeviceVariantStrategyDigest::new([71; 32]).expect("strategy"),
        }
    }

    async fn store_catalog_with_entries(
        service: &WardenVariantServiceState,
        strategy_digest: [u8; 32],
        selected_entry: StoredCodeVariantEntry,
        entries: Vec<StoredCodeVariantEntry>,
    ) -> WardenServerSelectedCodeVariant {
        let selected = selected_variant(&selected_entry, "selected1234", 9001);
        let mut entry_map = BTreeMap::new();
        for entry in entries {
            entry_map.insert(
                CodeVariantKey {
                    function_id: entry.function_id.get(),
                    variant_id: entry.variant_id,
                },
                entry,
            );
        }
        service
            .store_catalog(
                strategy_digest,
                StoredVariantCatalog {
                    package_digest: [7; 32],
                    runtime_binary_digest: [8; 32],
                    vm_abi_version: 1,
                    catalog_digest: [9; 32],
                    ticket_signature_domain_digest: None,
                    handler_island_plan_digest_prefix: "handler".to_owned(),
                    selected_code_variant: selected_entry,
                    selected_selection_digest_prefix: selected.selection_digest_prefix.clone(),
                    selected_backend_policy_epoch: selected.selected_by_backend_policy_epoch,
                    entries: entry_map,
                },
            )
            .await;
        selected
    }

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
    fn backend_logs_redact_unlock_material() {
        let handle = WardenServerRunSecretShareHandle {
            transport: "backend_held_short_lived",
            handle: "unlock-share-secret-handle".to_owned(),
            expires_at_epoch_ms: 42,
        };

        let debug = format!("{handle:?}");

        assert!(debug.contains("backend_held_short_lived"));
        assert!(!debug.contains("unlock-share-secret-handle"));
    }

    #[test]
    fn backend_refuses_unlock_on_old_route_epoch() {
        let config = WardenRouteVariantConfig::test_default();
        let mut runtime_binding = unlock_runtime_binding_for_config(&config);
        runtime_binding.route_epoch = runtime_binding.route_epoch.saturating_sub(1);

        let error = ensure_unlock_runtime_binding_current(&config, &runtime_binding)
            .expect_err("old route epoch must reject");

        assert_eq!(error.code(), "warden_route_epoch_stale");
    }

    #[test]
    fn backend_refuses_unlock_on_old_runtime_generation() {
        let config = WardenRouteVariantConfig::test_default();
        let mut runtime_binding = unlock_runtime_binding_for_config(&config);
        runtime_binding.runtime_generation_id =
            WardenRuntimeGenerationId::new(config.release_epoch.saturating_sub(1))
                .expect("old runtime generation");

        let error = ensure_unlock_runtime_binding_current(&config, &runtime_binding)
            .expect_err("old runtime generation must reject");

        assert_eq!(error.code(), "warden_runtime_generation_stale");
    }

    #[test]
    fn backend_refuses_unlock_on_token_generation_change() {
        let mut config = WardenRouteVariantConfig::test_default();
        let runtime_binding = unlock_runtime_binding_for_config(&config);
        config.emergency_revocations = WardenRouteEmergencyRevocations::new(
            0,
            0,
            runtime_binding.token_generation_epoch + 1,
            0,
            Vec::new(),
        )
        .expect("revocation config");

        let error = ensure_unlock_runtime_binding_current(&config, &runtime_binding)
            .expect_err("old token generation must reject");

        assert_eq!(error.code(), "warden_token_generation_stale");
    }

    #[test]
    fn backend_refuses_unlock_on_hardware_revocation_epoch_change() {
        let mut config = WardenRouteVariantConfig::test_default();
        let runtime_binding = unlock_runtime_binding_for_config(&config);
        config.emergency_revocations = WardenRouteEmergencyRevocations::new(
            0,
            0,
            0,
            runtime_binding.hardware_revocation_epoch + 1,
            Vec::new(),
        )
        .expect("revocation config");

        let error = ensure_unlock_runtime_binding_current(&config, &runtime_binding)
            .expect_err("old hardware revocation epoch must reject");

        assert_eq!(error.code(), "warden_hardware_revocation_epoch_stale");
    }

    #[test]
    fn code_variant_release_material_is_current_unless_rollback_is_explicit() {
        let mut config = WardenRouteVariantConfig::test_default();

        assert!(!variant_build_requires_update(
            &config,
            &config.min_client_build_id
        ));
        assert!(variant_build_requires_update(&config, "previous-client"));
        assert!(!variant_package_runtime_requires_update(
            &config,
            config.package_digest,
            config.runtime_binary_digest,
        ));
        assert!(variant_package_runtime_requires_update(
            &config,
            [99; 32],
            config.runtime_binary_digest,
        ));
        assert!(!variant_backend_policy_requires_update(
            &config,
            config.backend_route_policy_epoch
        ));
        assert!(variant_backend_policy_requires_update(
            &config,
            config.backend_route_policy_epoch + 1
        ));

        config.allow_previous_code_variants_for_rollback = true;
        assert!(!variant_build_requires_update(&config, "previous-client"));
        assert!(!variant_package_runtime_requires_update(
            &config, [99; 32], [98; 32],
        ));
        assert!(!variant_backend_policy_requires_update(
            &config,
            config.backend_route_policy_epoch + 1
        ));
    }

    #[tokio::test]
    async fn variant_service_state_debug_reports_counts_only() {
        let service = WardenVariantServiceState::default();
        let strategy_digest = [5; 32];
        let function_id = ProtectedFunctionId::new(17).expect("function");
        let entry = stored_entry(function_id, 11, strategy_digest, [31; 32], 10);
        store_catalog_with_entries(&service, strategy_digest, entry.clone(), vec![entry]).await;

        let debug = format!("{service:?}");

        assert!(debug.contains("catalog_count"));
        assert!(debug.contains("1"));
        assert!(!debug.contains(&super::encode_hex(&strategy_digest)));
        assert!(!debug.contains(&super::encode_hex(&[7; 32])));
        assert!(!debug.contains("selected1234"));
    }

    #[test]
    fn account_codegen_strategy_must_match_current_route_plan() {
        let plan = codegen_plan(3);
        let expected = plan.sealed_program_selection.strategy_digest.as_bytes();

        ensure_account_codegen_strategy_digest(&plan, expected)
            .expect("current account strategy is accepted");
        let error = ensure_account_codegen_strategy_digest(&plan, [99; 32])
            .expect_err("foreign account strategy must reject");

        assert_eq!(error.code(), "warden_account_codegen_strategy_mismatch");
    }

    #[test]
    fn account_derived_bundle_reference_changes_with_account_plan() {
        let package = ProtectedPackageId::new([1; 32]).expect("package");
        let runtime = WardenRuntimeBinaryDigest::new([2; 32]).expect("runtime");
        let plan_a = codegen_plan(3);
        let plan_b = codegen_plan(4);

        let ref_a = account_derived_sealed_bundle_ref(&plan_a, package, runtime);
        let ref_a_repeat = account_derived_sealed_bundle_ref(&plan_a, package, runtime);
        let ref_b = account_derived_sealed_bundle_ref(&plan_b, package, runtime);

        assert_eq!(ref_a, ref_a_repeat);
        assert_ne!(ref_a, ref_b);
        assert!(ref_a.starts_with("wdb_"));
        assert!(!ref_a.contains(&super::encode_hex(&package.as_bytes())));
        assert!(!ref_a.contains(&super::encode_hex(&runtime.as_bytes())));
    }

    #[test]
    fn selected_variant_must_use_account_derived_bundle_reference() {
        let package = ProtectedPackageId::new([1; 32]).expect("package");
        let runtime = WardenRuntimeBinaryDigest::new([2; 32]).expect("runtime");
        let plan = codegen_plan(3);
        let expected_ref = account_derived_sealed_bundle_ref(&plan, package, runtime);
        let entry = stored_entry(
            ProtectedFunctionId::new(171).expect("function"),
            1,
            plan.sealed_program_selection.strategy_digest.as_bytes(),
            [31; 32],
            10,
        );
        let mut selected = selected_variant(&entry, "selected1234", 9001);

        selected.sealed_bundle_ref = Some(expected_ref.clone());
        ensure_selected_variant_uses_account_bundle_ref(&selected, &expected_ref)
            .expect("account bundle ref accepted");
        selected.sealed_bundle_ref = Some(String::from("wdb_wrong"));
        let error = ensure_selected_variant_uses_account_bundle_ref(&selected, &expected_ref)
            .expect_err("wrong bundle ref must reject");

        assert_eq!(error.code(), "warden_account_bundle_ref_mismatch");
    }

    #[test]
    fn account_variant_old_release_cannot_unlock_new_program() {
        let old_release_plan = codegen_plan_for(3, 41);
        let current_release_plan = codegen_plan_for(3, 42);
        let old_strategy = old_release_plan
            .sealed_program_selection
            .strategy_digest
            .as_bytes();

        let error = ensure_account_codegen_strategy_digest(&current_release_plan, old_strategy)
            .expect_err("old release strategy cannot unlock current program");

        assert_eq!(error.code(), "warden_account_codegen_strategy_mismatch");
    }

    #[tokio::test]
    async fn bundle_delivery_uses_account_derived_bundle_reference() {
        let service = WardenVariantServiceState::default();
        let package = ProtectedPackageId::new([1; 32]).expect("package");
        let runtime = WardenRuntimeBinaryDigest::new([2; 32]).expect("runtime");
        let plan = codegen_plan(3);
        let bundle_ref = account_derived_sealed_bundle_ref(&plan, package, runtime);

        service
            .store_bundle(
                package.as_bytes(),
                plan.sealed_program_selection.strategy_digest.as_bytes(),
                bundle_ref.clone(),
                json!({"schema_version": 1, "signed": true}),
                json!({"schema_version": 1, "sealed": true}),
            )
            .await
            .expect("bundle stored under account ref");

        let loaded = service
            .load_bundle_by_ref(&bundle_ref)
            .await
            .expect("account ref resolves");
        assert!(loaded.redacted_bundle_diagnostics.sealed_bundle_present);

        let other_ref = account_derived_sealed_bundle_ref(&codegen_plan(4), package, runtime);
        let error = service
            .load_bundle_by_ref(&other_ref)
            .await
            .expect_err("another account ref must not resolve");
        assert_eq!(error.code(), "warden_bundle_not_found");
    }

    #[tokio::test]
    async fn backend_never_returns_plaintext_vm_bytecode() {
        let service = WardenVariantServiceState::default();
        let error = service
            .store_bundle(
                [1; 32],
                [2; 32],
                "warden-bundles/package/plaintext".to_owned(),
                json!({"schema_version": 1, "signed": true}),
                json!({"schema_version": 1, "plaintext_bytecode": "00"}),
            )
            .await
            .expect_err("plaintext bytecode must not enter the bundle store");

        assert_eq!(error.code(), "warden_plaintext_bytecode_forbidden");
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

    #[tokio::test]
    async fn client_cannot_swap_variant_id_before_ticket() {
        let service = WardenVariantServiceState::default();
        let strategy_digest = [5; 32];
        let function_id = ProtectedFunctionId::new(17).expect("function");
        let entry = stored_entry(function_id, 11, strategy_digest, [31; 32], 10);
        let mut selected = store_catalog_with_entries(
            &service,
            strategy_digest,
            entry.clone(),
            vec![entry.clone()],
        )
        .await;
        selected.variant_id = 12;

        let error = service
            .ensure_selected_variant_matches(strategy_digest, &selected)
            .await
            .expect_err("variant ID swapping must reject");

        assert_eq!(error.code(), "warden_variant_selection_receipt_mismatch");
    }

    #[tokio::test]
    async fn backend_refuses_catalog_below_revocation_epoch() {
        let service = WardenVariantServiceState::default();
        let strategy_digest = [6; 32];
        let function_id = ProtectedFunctionId::new(18).expect("function");
        let entry = stored_entry(function_id, 13, strategy_digest, [32; 32], 20);
        store_catalog_with_entries(&service, strategy_digest, entry.clone(), vec![entry]).await;

        let error = service
            .ensure_catalog_revocation_current(strategy_digest, 21)
            .await
            .expect_err("old catalog must reject after revocation epoch advances");

        assert_eq!(error.code(), "warden_variant_catalog_revoked");
    }

    #[tokio::test]
    async fn sealed_program_digest_must_match_selected_strategy() {
        let service = WardenVariantServiceState::default();
        let strategy_a = [7; 32];
        let strategy_b = [8; 32];
        let function_id = ProtectedFunctionId::new(19).expect("function");
        let entry_a = stored_entry(function_id, 14, strategy_a, [33; 32], 30);
        let entry_b = stored_entry(function_id, 15, strategy_b, [34; 32], 30);
        let selected_a =
            store_catalog_with_entries(&service, strategy_a, entry_a.clone(), vec![entry_a]).await;
        store_catalog_with_entries(&service, strategy_b, entry_b.clone(), vec![entry_b]).await;

        let error = service
            .ensure_selected_variant_unlock(
                strategy_b,
                &selected_a,
                function_id,
                [33; 32],
                WardenVmProgramUnlockClass::PerSession,
            )
            .await
            .expect_err("selected variant from another strategy must not unlock");

        assert_eq!(error.code(), "warden_variant_selection_receipt_mismatch");
    }

    #[tokio::test]
    async fn backend_can_revoke_one_function_variant_without_revoking_all_warden() {
        let service = WardenVariantServiceState::default();
        let strategy_digest = [9; 32];
        let first_function = ProtectedFunctionId::new(20).expect("function");
        let second_function = ProtectedFunctionId::new(21).expect("function");
        let first_entry = stored_entry(first_function, 16, strategy_digest, [35; 32], 40);
        let second_entry = stored_entry(second_function, 17, strategy_digest, [36; 32], 40);
        store_catalog_with_entries(
            &service,
            strategy_digest,
            first_entry.clone(),
            vec![first_entry.clone(), second_entry.clone()],
        )
        .await;

        service
            .revoke_code_variant(strategy_digest, first_function, 16)
            .await
            .expect("single variant revocation succeeds");

        let revoked = service
            .ensure_code_variant_available(
                strategy_digest,
                first_function,
                16,
                [35; 32],
                WardenVmProgramUnlockClass::PerSession,
            )
            .await
            .expect_err("revoked function variant must reject");
        assert_eq!(revoked.code(), "warden_code_variant_revoked");

        service
            .ensure_code_variant_available(
                strategy_digest,
                second_function,
                17,
                [36; 32],
                WardenVmProgramUnlockClass::PerSession,
            )
            .await
            .expect("neighbor function variant remains available");
    }

    #[test]
    fn runtime_policy_jit_requires_policy_gates() {
        let base_modes = DeviceVariantExecutionModes {
            interpreter: true,
            superinstruction_interpreter: true,
            signed_aot_stub: false,
            policy_runtime_jit: false,
            lab_client_jit: false,
        };
        let aot = DeviceVariantAotArtifactDigests::empty();

        assert!(!variant_family_allowed_by_authority(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            base_modes,
            9,
            &aot,
            Some(9),
        ));
        let jit_modes = DeviceVariantExecutionModes {
            policy_runtime_jit: true,
            ..base_modes
        };
        assert!(!variant_family_allowed_by_authority(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            jit_modes,
            0,
            &aot,
            Some(9),
        ));
        assert!(!variant_family_allowed_by_authority(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            jit_modes,
            9,
            &aot,
            Some(10),
        ));
        assert!(variant_family_allowed_by_authority(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            jit_modes,
            9,
            &aot,
            Some(9),
        ));
        assert!(!variant_family_allowed_by_platform(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            WardenPlatformCapabilityClass::HardenedRuntime,
        ));
        assert!(variant_family_allowed_by_platform(
            WardenServerSelectedVariantFamily::RuntimePolicyJit,
            WardenPlatformCapabilityClass::PolicyRuntimeJitCapable,
        ));
    }

    #[test]
    fn server_selection_scoring_prefers_observation_hidden_for_observe_only() {
        let function_id = ProtectedFunctionId::new(22).expect("function");
        let mut protected = stored_entry(function_id, 18, [10; 32], [37; 32], 50);
        protected.family = WardenServerSelectedVariantFamily::SuperinstructionHeavy;
        protected.profile = WardenCodeVariantProfile::Protected;
        let mut observation = stored_entry(function_id, 19, [10; 32], [38; 32], 50);
        observation.family = WardenServerSelectedVariantFamily::ObservationHidden;
        observation.profile = WardenCodeVariantProfile::Hidden;
        let selection = WardenCodeVariantSelectionInput {
            account_policy: PolicyDecision::ObserveOnly,
            session_class: super::WardenSessionClass::Public,
            device_subject_confidence: DeviceSubjectConfidenceClass::ContextOnly,
            platform_capability: WardenPlatformCapabilityClass::Portable,
            region: "us-east".to_owned(),
            cohort: "cohort-a".to_owned(),
            challenge_nonce_digest: ChallengeNonceDigest::new([39; 32]).expect("challenge"),
            package_version_epoch: 1,
            risk_score: 900,
            backend_policy_epoch: 2,
            minimum_required_coverage: WardenProtectionCoverageRequirement::AnyProtected,
            requested_families: None,
        };

        assert!(
            variant_selection_score(&observation, &selection)
                > variant_selection_score(&protected, &selection)
        );
    }

    #[test]
    fn backend_requires_virtualized_equivalent_for_high_value_routine() {
        let function_id = ProtectedFunctionId::new(23).expect("function");
        let mut native_region = stored_entry(function_id, 20, [11; 32], [40; 32], 60);
        native_region.coverage = WardenProtectionCoverage::NativeRegionIntegrityOnly;
        native_region.function_contract_digest = None;
        let virtualized = stored_entry(function_id, 21, [11; 32], [41; 32], 60);
        let selection = selection_with_minimum_coverage(
            WardenProtectionCoverageRequirement::VirtualizedEquivalent,
        );

        assert!(!variant_coverage_allowed_for_selection(
            &native_region,
            &selection
        ));
        assert!(variant_coverage_allowed_for_selection(
            &virtualized,
            &selection
        ));
    }

    #[test]
    fn backend_allows_native_region_integrity_for_low_value_routine() {
        let function_id = ProtectedFunctionId::new(24).expect("function");
        let mut native_region = stored_entry(function_id, 22, [12; 32], [42; 32], 70);
        native_region.coverage = WardenProtectionCoverage::NativeRegionIntegrityOnly;
        native_region.function_contract_digest = None;
        let selection = selection_with_minimum_coverage(
            WardenProtectionCoverageRequirement::NativeRegionIntegrityOrBetter,
        );

        assert!(variant_coverage_allowed_for_selection(
            &native_region,
            &selection
        ));
    }

    #[test]
    fn native_region_catalog_entry_rejects_function_contract_digest() {
        let digest = "11".repeat(32);
        let error = validate_code_variant_coverage(
            WardenProtectionCoverage::NativeRegionIntegrityOnly,
            Some(&digest),
        )
        .expect_err("native region coverage must not claim semantic contract");

        assert_eq!(error.code(), "warden_code_variant_coverage_invalid");

        assert_eq!(
            validate_code_variant_coverage(
                WardenProtectionCoverage::NativeRegionIntegrityOnly,
                None
            )
            .expect("native region needs no function contract"),
            None
        );
        assert!(
            validate_code_variant_coverage(
                WardenProtectionCoverage::VirtualizedEquivalent,
                Some(&digest)
            )
            .expect("VM-equivalent coverage accepts contract")
            .is_some()
        );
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
