use std::{collections::BTreeMap, fmt};

use async_trait::async_trait;
use fun_warden_core::{ProtectedFunctionId, WardenProtectionCoverage, WardenVmProgramUnlockClass};
use fun_warden_variant_authority::WardenIssuedVmProgramUnlockMaterial;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::{
    error::BackendError,
    warden::variant_service::{WardenCodeVariantProfile, WardenServerSelectedVariantFamily},
};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WardenVariantStoreDurability {
    EphemeralDevOnly,
    Durable,
}

impl WardenVariantStoreDurability {
    #[must_use]
    #[allow(
        dead_code,
        reason = "startup production guards use this once durable variant stores are configured"
    )]
    pub(crate) const fn production_safe(self) -> bool {
        matches!(self, Self::Durable)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub(crate) struct WardenVariantStoreSnapshot {
    pub equivalence_count: usize,
    pub catalog_count: usize,
    pub bundle_count: usize,
    pub bundle_reference_count: usize,
    pub unlock_material_count: usize,
    pub runtime_evidence_count: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct EquivalenceKey {
    pub package_digest: [u8; 32],
    pub function_id: u128,
    pub function_descriptor_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct BundleKey {
    pub package_digest: [u8; 32],
    pub strategy_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct CodeVariantKey {
    pub function_id: u128,
    pub variant_id: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredEquivalenceCertification {
    pub function_contract_digest: [u8; 32],
    pub equivalence_digest: [u8; 32],
    pub fuzz_seed_summary_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredVariantCatalog {
    pub package_digest: [u8; 32],
    pub runtime_binary_digest: [u8; 32],
    pub vm_abi_version: u32,
    pub catalog_digest: [u8; 32],
    pub ticket_signature_domain_digest: Option<[u8; 32]>,
    pub handler_island_plan_digest_prefix: String,
    pub selected_code_variant: StoredCodeVariantEntry,
    pub selected_selection_digest_prefix: String,
    pub selected_backend_policy_epoch: u64,
    pub entries: BTreeMap<CodeVariantKey, StoredCodeVariantEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredVmProgramBundle {
    pub signed_package_metadata: Value,
    pub sealed_vm_program_bundle: Value,
    pub diagnostics: WardenBundleDiagnostics,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredCodeVariantEntry {
    pub variant_id: u16,
    pub family: WardenServerSelectedVariantFamily,
    pub function_id: ProtectedFunctionId,
    pub coverage: WardenProtectionCoverage,
    pub function_contract_digest: Option<[u8; 32]>,
    pub sealed_program_digest: [u8; 32],
    pub handler_island_digest: [u8; 32],
    pub inflation_digest: [u8; 32],
    pub opcode_numbering_digest: [u8; 32],
    pub register_remap_digest: [u8; 32],
    pub block_layout_digest: [u8; 32],
    pub superinstruction_strategy_digest: [u8; 32],
    pub unlock_class: WardenVmProgramUnlockClass,
    pub profile: WardenCodeVariantProfile,
    pub revocation_epoch: u64,
    pub strategy_digest: [u8; 32],
    pub sealed_bundle_ref: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct WardenBundleDiagnostics {
    pub package_digest_prefix: String,
    pub strategy_digest_prefix: String,
    pub sealed_bundle_present: bool,
    pub plaintext_bytecode_present: bool,
}

#[async_trait]
pub(crate) trait VariantCatalogStore: Send + Sync {
    async fn store_catalog(&self, strategy_digest: [u8; 32], catalog: StoredVariantCatalog);

    async fn load_catalog(&self, strategy_digest: [u8; 32]) -> Option<StoredVariantCatalog>;

    async fn store_ticket_signature_domain(
        &self,
        strategy_digest: [u8; 32],
        ticket_signature_domain_digest: [u8; 32],
    );
}

#[async_trait]
pub(crate) trait UnlockMaterialStore: Send + Sync {
    async fn store_unlock_material(
        &self,
        handle: String,
        material: WardenIssuedVmProgramUnlockMaterial,
    );
}

#[async_trait]
pub(crate) trait EquivalenceStore: Send + Sync {
    async fn store_equivalence_certification(
        &self,
        key: EquivalenceKey,
        certification: StoredEquivalenceCertification,
    );

    async fn load_equivalence_certification(
        &self,
        key: EquivalenceKey,
    ) -> Option<StoredEquivalenceCertification>;
}

#[async_trait]
pub(crate) trait RuntimeEvidenceStore: Send + Sync {
    async fn record_runtime_evidence(
        &self,
        package_digest: [u8; 32],
        runtime_binary_digest: [u8; 32],
    ) -> u64;
}

#[async_trait]
#[allow(
    dead_code,
    reason = "route-manifest issuance will use this durable boundary when the manifest endpoint moves out of wire_api"
)]
pub(crate) trait RouteManifestStore: Send + Sync {
    async fn record_route_manifest_issue(
        &self,
        route_family_digest: [u8; 32],
        release_epoch: u64,
    ) -> Result<(), BackendError>;
}

#[async_trait]
pub(crate) trait VmProgramBundleStore: Send + Sync {
    async fn store_bundle(
        &self,
        sealed_bundle_ref: String,
        key: BundleKey,
        bundle: StoredVmProgramBundle,
    ) -> Result<(), BackendError>;

    async fn load_bundle_by_ref(
        &self,
        sealed_bundle_ref: &str,
    ) -> Result<StoredVmProgramBundle, BackendError>;
}

#[async_trait]
pub(crate) trait AdminRevocationStore: Send + Sync {
    async fn revoke_code_variant(
        &self,
        strategy_digest: [u8; 32],
        function_id: ProtectedFunctionId,
        variant_id: u16,
    ) -> Result<(), BackendError>;
}

pub(crate) trait WardenVariantStores:
    VariantCatalogStore
    + UnlockMaterialStore
    + EquivalenceStore
    + RuntimeEvidenceStore
    + RouteManifestStore
    + VmProgramBundleStore
    + AdminRevocationStore
    + fmt::Debug
{
    fn durability(&self) -> WardenVariantStoreDurability;
    fn snapshot(&self) -> WardenVariantStoreSnapshot;
}

#[derive(Default)]
pub(crate) struct InMemoryWardenVariantStores {
    equivalence: RwLock<BTreeMap<EquivalenceKey, StoredEquivalenceCertification>>,
    catalogs: RwLock<BTreeMap<[u8; 32], StoredVariantCatalog>>,
    bundles: RwLock<BTreeMap<BundleKey, StoredVmProgramBundle>>,
    bundle_refs: RwLock<BTreeMap<String, BundleKey>>,
    unlock_material: RwLock<BTreeMap<String, WardenIssuedVmProgramUnlockMaterial>>,
    runtime_evidence_count: RwLock<u64>,
}

impl fmt::Debug for InMemoryWardenVariantStores {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryWardenVariantStores")
            .field("durability", &self.durability())
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl WardenVariantStores for InMemoryWardenVariantStores {
    fn durability(&self) -> WardenVariantStoreDurability {
        WardenVariantStoreDurability::EphemeralDevOnly
    }

    fn snapshot(&self) -> WardenVariantStoreSnapshot {
        WardenVariantStoreSnapshot {
            equivalence_count: self
                .equivalence
                .try_read()
                .map(|equivalence| equivalence.len())
                .unwrap_or_default(),
            catalog_count: self
                .catalogs
                .try_read()
                .map(|catalogs| catalogs.len())
                .unwrap_or_default(),
            bundle_count: self
                .bundles
                .try_read()
                .map(|bundles| bundles.len())
                .unwrap_or_default(),
            bundle_reference_count: self
                .bundle_refs
                .try_read()
                .map(|bundle_refs| bundle_refs.len())
                .unwrap_or_default(),
            unlock_material_count: self
                .unlock_material
                .try_read()
                .map(|unlock_material| unlock_material.len())
                .unwrap_or_default(),
            runtime_evidence_count: self
                .runtime_evidence_count
                .try_read()
                .map(|count| *count)
                .unwrap_or_default(),
        }
    }
}

#[async_trait]
impl VariantCatalogStore for InMemoryWardenVariantStores {
    async fn store_catalog(&self, strategy_digest: [u8; 32], catalog: StoredVariantCatalog) {
        self.catalogs.write().await.insert(strategy_digest, catalog);
    }

    async fn load_catalog(&self, strategy_digest: [u8; 32]) -> Option<StoredVariantCatalog> {
        self.catalogs.read().await.get(&strategy_digest).cloned()
    }

    async fn store_ticket_signature_domain(
        &self,
        strategy_digest: [u8; 32],
        ticket_signature_domain_digest: [u8; 32],
    ) {
        if let Some(catalog) = self.catalogs.write().await.get_mut(&strategy_digest) {
            catalog.ticket_signature_domain_digest = Some(ticket_signature_domain_digest);
        }
    }
}

#[async_trait]
impl UnlockMaterialStore for InMemoryWardenVariantStores {
    async fn store_unlock_material(
        &self,
        handle: String,
        material: WardenIssuedVmProgramUnlockMaterial,
    ) {
        self.unlock_material.write().await.insert(handle, material);
    }
}

#[async_trait]
impl EquivalenceStore for InMemoryWardenVariantStores {
    async fn store_equivalence_certification(
        &self,
        key: EquivalenceKey,
        certification: StoredEquivalenceCertification,
    ) {
        self.equivalence.write().await.insert(key, certification);
    }

    async fn load_equivalence_certification(
        &self,
        key: EquivalenceKey,
    ) -> Option<StoredEquivalenceCertification> {
        self.equivalence.read().await.get(&key).cloned()
    }
}

#[async_trait]
impl RuntimeEvidenceStore for InMemoryWardenVariantStores {
    async fn record_runtime_evidence(
        &self,
        _package_digest: [u8; 32],
        _runtime_binary_digest: [u8; 32],
    ) -> u64 {
        let mut count = self.runtime_evidence_count.write().await;
        *count = count.saturating_add(1);
        *count
    }
}

#[async_trait]
impl RouteManifestStore for InMemoryWardenVariantStores {
    async fn record_route_manifest_issue(
        &self,
        _route_family_digest: [u8; 32],
        _release_epoch: u64,
    ) -> Result<(), BackendError> {
        Ok(())
    }
}

#[async_trait]
impl VmProgramBundleStore for InMemoryWardenVariantStores {
    async fn store_bundle(
        &self,
        sealed_bundle_ref: String,
        key: BundleKey,
        bundle: StoredVmProgramBundle,
    ) -> Result<(), BackendError> {
        {
            let mut refs = self.bundle_refs.write().await;
            if let Some(existing) = refs.get(&sealed_bundle_ref)
                && existing != &key
            {
                return Err(BackendError::forbidden(
                    "warden_bundle_reference_collision",
                    "Warden sealed bundle reference is already bound to another strategy.",
                ));
            }
            refs.insert(sealed_bundle_ref, key);
        }
        self.bundles.write().await.insert(key, bundle);
        Ok(())
    }

    async fn load_bundle_by_ref(
        &self,
        sealed_bundle_ref: &str,
    ) -> Result<StoredVmProgramBundle, BackendError> {
        let refs = self.bundle_refs.read().await;
        let Some(key) = refs.get(sealed_bundle_ref).copied() else {
            return Err(BackendError::bad_request(
                "warden_bundle_not_found",
                "Sealed VM program bundle was not found.",
            ));
        };
        let bundles = self.bundles.read().await;
        bundles.get(&key).cloned().ok_or_else(|| {
            BackendError::bad_request(
                "warden_bundle_not_found",
                "Sealed VM program bundle was not found.",
            )
        })
    }
}

#[async_trait]
impl AdminRevocationStore for InMemoryWardenVariantStores {
    async fn revoke_code_variant(
        &self,
        strategy_digest: [u8; 32],
        function_id: ProtectedFunctionId,
        variant_id: u16,
    ) -> Result<(), BackendError> {
        let mut catalogs = self.catalogs.write().await;
        let Some(catalog) = catalogs.get_mut(&strategy_digest) else {
            return Err(BackendError::forbidden(
                "warden_variant_strategy_unknown",
                "Variant strategy is not in a signed backend catalog.",
            ));
        };
        let Some(entry) = catalog.entries.get_mut(&CodeVariantKey {
            function_id: function_id.get(),
            variant_id,
        }) else {
            return Err(BackendError::forbidden(
                "warden_code_variant_unknown",
                "Warden code variant is not in the signed backend catalog.",
            ));
        };
        entry.revoked = true;
        if catalog.selected_code_variant.key() == entry.key() {
            catalog.selected_code_variant.revoked = true;
        }
        Ok(())
    }
}
