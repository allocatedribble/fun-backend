//! Durable Postgres-backed implementations of the seven `WardenVariantStores`
//! sub-traits.
//!
//! Phase 3.4 of the project quality runway. The first complete impl in this
//! file is [`PostgresRuntimeEvidenceStore`]; the remaining six are documented
//! in [`../../docs/postgres-warden-store-plan.md`](../../docs/postgres-warden-store-plan.md)
//! and will land as their own focused commits (one migration + one impl +
//! one round-trip test per store).
//!
//! Once all seven impls land, [`PostgresWardenVariantStores`] composes them
//! into the single [`super::stores::WardenVariantStores`] entry point that
//! `AppState::try_new` selects via `FUN_BACKEND_WARDEN_VARIANT_STORE=postgres`.
//! Until then, the in-memory backend stays the only fully-composed impl, and
//! `enforce_runtime_durability_guard` (state.rs) keeps refusing to start a
//! production deploy until `dev_mode = true` is set.

use async_trait::async_trait;
use sqlx::PgPool;

use crate::error::BackendError;

use super::stores::{
    BundleKey, EquivalenceKey, EquivalenceStore, RouteManifestStore, RuntimeEvidenceStore,
    StoredEquivalenceCertification, StoredVmProgramBundle, VmProgramBundleStore,
    WardenBundleDiagnostics,
};

/// Split a u128 into the two i64 halves we store in the
/// `warden_equivalence_certifications` table. PostgreSQL's bigint is i64;
/// reinterpreting the two halves bit-for-bit (without sign extension) keeps
/// `(high, low) -> u128` recovery exact in `recover_function_id_u128`.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "u128 to (i64, i64) is a bit-preserving split; recover_function_id_u128 is the inverse"
)]
const fn split_function_id_u128(value: u128) -> (i64, i64) {
    let high = (value >> 64) as u64;
    let low = (value & 0x_FFFF_FFFF_FFFF_FFFF) as u64;
    (high as i64, low as i64)
}

#[allow(
    clippy::cast_sign_loss,
    dead_code,
    reason = "i64 to u64 reinterprets the bits we wrote in split_function_id_u128; will be live once a load-by-package path returns full EquivalenceKeys"
)]
const fn recover_function_id_u128(high: i64, low: i64) -> u128 {
    ((high as u64 as u128) << 64) | (low as u64 as u128)
}

/// Durable counter-style implementation of [`RuntimeEvidenceStore`] backed by
/// the `warden_runtime_evidence` audit table introduced in migration 0013.
///
/// Every call to `record_runtime_evidence` appends a row recording the
/// (package_digest, runtime_binary_digest) pair the runtime reported, then
/// returns `SELECT count(*)` over the table so the caller's running-count
/// contract matches the in-memory backend exactly.
///
/// The append-only shape doubles as an audit log: the in-memory backend
/// throws away the digests and just bumps a counter, but production wants
/// the durable trail so abuse-investigation queries (`which package digests
/// have been reported by which runtime binaries, and when?`) can run after
/// the fact.
#[derive(Debug, Clone)]
pub(crate) struct PostgresRuntimeEvidenceStore {
    pool: PgPool,
}

impl PostgresRuntimeEvidenceStore {
    #[allow(
        dead_code,
        reason = "wired in once PostgresWardenVariantStores composes all seven sub-stores"
    )]
    pub(crate) fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RuntimeEvidenceStore for PostgresRuntimeEvidenceStore {
    async fn record_runtime_evidence(
        &self,
        package_digest: [u8; 32],
        runtime_binary_digest: [u8; 32],
    ) -> u64 {
        // INSERT into the append-only audit log. A failure to write here
        // means the durable trail is incomplete, which is operator-visible
        // through the tracing event but does not abort the calling runtime
        // session — the trait shape returns u64, not Result, so the
        // existing in-memory invariant (always returns *something*) holds.
        if let Err(error) = sqlx::query!(
            r#"
            INSERT INTO warden_runtime_evidence (package_digest, runtime_binary_digest)
            VALUES ($1, $2)
            "#,
            package_digest.as_slice(),
            runtime_binary_digest.as_slice(),
        )
        .execute(&self.pool)
        .await
        {
            tracing::error!(
                target: "fun_backend::warden::postgres_store",
                error = %error,
                "failed to record warden runtime evidence row"
            );
        }

        match sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!" FROM warden_runtime_evidence"#)
            .fetch_one(&self.pool)
            .await
        {
            Ok(count) => u64::try_from(count).unwrap_or(u64::MAX),
            Err(error) => {
                tracing::error!(
                    target: "fun_backend::warden::postgres_store",
                    error = %error,
                    "failed to read warden runtime evidence count"
                );
                0
            }
        }
    }
}

/// Durable Postgres-backed implementation of [`RouteManifestStore`].
///
/// Each `record_route_manifest_issue` call appends a row to
/// `warden_route_manifest_issues` keyed by `(route_family_digest,
/// release_epoch)`. The primary-key constraint surfaces a duplicate
/// issuance under retry as a typed `BackendError::conflict` rather than
/// silently overwriting the audit timestamp — operators can decide
/// retry-vs-skip policy from the surfaced error.
#[derive(Debug, Clone)]
pub(crate) struct PostgresRouteManifestStore {
    pool: PgPool,
}

impl PostgresRouteManifestStore {
    #[allow(
        dead_code,
        reason = "wired in once PostgresWardenVariantStores composes all seven sub-stores"
    )]
    pub(crate) fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RouteManifestStore for PostgresRouteManifestStore {
    async fn record_route_manifest_issue(
        &self,
        route_family_digest: [u8; 32],
        release_epoch: u64,
    ) -> Result<(), BackendError> {
        let release_epoch_i64 = i64::try_from(release_epoch).map_err(|_| {
            BackendError::bad_request(
                "warden_route_manifest_release_epoch_overflow",
                "Route manifest release epoch is out of range for the audit table.",
            )
        })?;

        let outcome = sqlx::query!(
            r#"
            INSERT INTO warden_route_manifest_issues
                (route_family_digest, release_epoch)
            VALUES ($1, $2)
            ON CONFLICT (route_family_digest, release_epoch) DO NOTHING
            "#,
            route_family_digest.as_slice(),
            release_epoch_i64,
        )
        .execute(&self.pool)
        .await?;

        if outcome.rows_affected() == 0 {
            // The pkey already existed. Surface that explicitly so callers
            // can choose retry-vs-skip rather than silently masking a
            // duplicate issuance.
            return Err(BackendError::conflict(
                "warden_route_manifest_already_issued",
                "A route manifest with this family digest and release epoch was already issued.",
            ));
        }

        Ok(())
    }
}

/// Durable Postgres-backed implementation of [`EquivalenceStore`].
///
/// Each `(package_digest, function_id, function_descriptor_digest)` row
/// stores the certification's `function_contract_digest`,
/// `equivalence_digest`, and the optional `fuzz_seed_summary_digest`. Re-
/// stores against the same key UPSERT (PRIMARY KEY conflict path).
#[derive(Debug, Clone)]
pub(crate) struct PostgresEquivalenceStore {
    pool: PgPool,
}

impl PostgresEquivalenceStore {
    #[allow(
        dead_code,
        reason = "wired in once PostgresWardenVariantStores composes all seven sub-stores"
    )]
    pub(crate) fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl EquivalenceStore for PostgresEquivalenceStore {
    async fn store_equivalence_certification(
        &self,
        key: EquivalenceKey,
        certification: StoredEquivalenceCertification,
    ) {
        let (function_id_high, function_id_low) = split_function_id_u128(key.function_id);
        let fuzz_seed = certification
            .fuzz_seed_summary_digest
            .as_ref()
            .map(<[u8; 32]>::as_slice);

        if let Err(error) = sqlx::query!(
            r#"
            INSERT INTO warden_equivalence_certifications (
                package_digest,
                function_id_high,
                function_id_low,
                function_descriptor_digest,
                function_contract_digest,
                equivalence_digest,
                fuzz_seed_summary_digest
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (
                package_digest,
                function_id_high,
                function_id_low,
                function_descriptor_digest
            ) DO UPDATE SET
                function_contract_digest = EXCLUDED.function_contract_digest,
                equivalence_digest = EXCLUDED.equivalence_digest,
                fuzz_seed_summary_digest = EXCLUDED.fuzz_seed_summary_digest,
                updated_at = now()
            "#,
            key.package_digest.as_slice(),
            function_id_high,
            function_id_low,
            key.function_descriptor_digest.as_slice(),
            certification.function_contract_digest.as_slice(),
            certification.equivalence_digest.as_slice(),
            fuzz_seed,
        )
        .execute(&self.pool)
        .await
        {
            tracing::error!(
                target: "fun_backend::warden::postgres_store",
                error = %error,
                "failed to upsert warden equivalence certification"
            );
        }
    }

    async fn load_equivalence_certification(
        &self,
        key: EquivalenceKey,
    ) -> Option<StoredEquivalenceCertification> {
        let (function_id_high, function_id_low) = split_function_id_u128(key.function_id);

        let row = match sqlx::query!(
            r#"
            SELECT
                function_contract_digest,
                equivalence_digest,
                fuzz_seed_summary_digest
            FROM warden_equivalence_certifications
            WHERE package_digest = $1
              AND function_id_high = $2
              AND function_id_low = $3
              AND function_descriptor_digest = $4
            "#,
            key.package_digest.as_slice(),
            function_id_high,
            function_id_low,
            key.function_descriptor_digest.as_slice(),
        )
        .fetch_optional(&self.pool)
        .await
        {
            Ok(row) => row?,
            Err(error) => {
                tracing::error!(
                    target: "fun_backend::warden::postgres_store",
                    error = %error,
                    "failed to load warden equivalence certification"
                );
                return None;
            }
        };

        let function_contract_digest = bytes_to_digest32(&row.function_contract_digest)?;
        let equivalence_digest = bytes_to_digest32(&row.equivalence_digest)?;
        let fuzz_seed_summary_digest = row
            .fuzz_seed_summary_digest
            .as_deref()
            .and_then(bytes_to_digest32);

        Some(StoredEquivalenceCertification {
            function_contract_digest,
            equivalence_digest,
            fuzz_seed_summary_digest,
        })
    }
}

/// Durable Postgres-backed implementation of [`VmProgramBundleStore`].
///
/// One table replaces the in-memory backend's `bundles` + `bundle_refs`
/// pair: each row is keyed by `sealed_bundle_ref` (the public-facing ref
/// the issuer prints), with the `(package_digest, strategy_digest)` pair
/// stored alongside. Storing both fields directly makes the
/// reference-collision check (a ref already pointing at a *different*
/// strategy) a single SELECT, and updating an existing bundle for the
/// same ref+key pair just rewrites the JSON columns.
#[derive(Debug, Clone)]
pub(crate) struct PostgresVmProgramBundleStore {
    pool: PgPool,
}

impl PostgresVmProgramBundleStore {
    #[allow(
        dead_code,
        reason = "wired in once PostgresWardenVariantStores composes all seven sub-stores"
    )]
    pub(crate) fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl VmProgramBundleStore for PostgresVmProgramBundleStore {
    async fn store_bundle(
        &self,
        sealed_bundle_ref: String,
        key: BundleKey,
        bundle: StoredVmProgramBundle,
    ) -> Result<(), BackendError> {
        // First, surface the ref-collision error explicitly so callers
        // see the same `BackendError::forbidden` they got from the
        // in-memory backend. Without this branch, ON CONFLICT DO UPDATE
        // would silently rebind an existing ref to a different strategy.
        let existing = sqlx::query!(
            r#"
            SELECT package_digest, strategy_digest
            FROM warden_vm_program_bundles
            WHERE sealed_bundle_ref = $1
            "#,
            sealed_bundle_ref.as_str(),
        )
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing
            && (row.package_digest != key.package_digest.as_slice()
                || row.strategy_digest != key.strategy_digest.as_slice())
        {
            return Err(BackendError::forbidden(
                "warden_bundle_reference_collision",
                "Warden sealed bundle reference is already bound to another strategy.",
            ));
        }

        sqlx::query!(
            r#"
            INSERT INTO warden_vm_program_bundles (
                sealed_bundle_ref,
                package_digest,
                strategy_digest,
                signed_package_metadata,
                sealed_vm_program_bundle,
                package_digest_prefix,
                strategy_digest_prefix,
                sealed_bundle_present,
                plaintext_bytecode_present
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (sealed_bundle_ref) DO UPDATE SET
                signed_package_metadata = EXCLUDED.signed_package_metadata,
                sealed_vm_program_bundle = EXCLUDED.sealed_vm_program_bundle,
                package_digest_prefix = EXCLUDED.package_digest_prefix,
                strategy_digest_prefix = EXCLUDED.strategy_digest_prefix,
                sealed_bundle_present = EXCLUDED.sealed_bundle_present,
                plaintext_bytecode_present = EXCLUDED.plaintext_bytecode_present,
                updated_at = now()
            "#,
            sealed_bundle_ref.as_str(),
            key.package_digest.as_slice(),
            key.strategy_digest.as_slice(),
            bundle.signed_package_metadata.clone(),
            bundle.sealed_vm_program_bundle.clone(),
            bundle.diagnostics.package_digest_prefix.as_str(),
            bundle.diagnostics.strategy_digest_prefix.as_str(),
            bundle.diagnostics.sealed_bundle_present,
            bundle.diagnostics.plaintext_bytecode_present,
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn load_bundle_by_ref(
        &self,
        sealed_bundle_ref: &str,
    ) -> Result<StoredVmProgramBundle, BackendError> {
        let Some(row) = sqlx::query!(
            r#"
            SELECT
                signed_package_metadata,
                sealed_vm_program_bundle,
                package_digest_prefix,
                strategy_digest_prefix,
                sealed_bundle_present,
                plaintext_bytecode_present
            FROM warden_vm_program_bundles
            WHERE sealed_bundle_ref = $1
            "#,
            sealed_bundle_ref,
        )
        .fetch_optional(&self.pool)
        .await?
        else {
            return Err(BackendError::bad_request(
                "warden_bundle_not_found",
                "Sealed VM program bundle was not found.",
            ));
        };

        Ok(StoredVmProgramBundle {
            signed_package_metadata: row.signed_package_metadata,
            sealed_vm_program_bundle: row.sealed_vm_program_bundle,
            diagnostics: WardenBundleDiagnostics {
                package_digest_prefix: row.package_digest_prefix,
                strategy_digest_prefix: row.strategy_digest_prefix,
                sealed_bundle_present: row.sealed_bundle_present,
                plaintext_bytecode_present: row.plaintext_bytecode_present,
            },
        })
    }
}

/// Decode a Postgres-fetched bytea slice back into `[u8; 32]` for callers
/// expecting fixed-size digests. Returns `None` (with a tracing error) if
/// the row's bytes are corrupt — the call site treats that the same as
/// "row not found" so partial reads don't crash the runtime.
fn bytes_to_digest32(bytes: &[u8]) -> Option<[u8; 32]> {
    match <[u8; 32]>::try_from(bytes) {
        Ok(digest) => Some(digest),
        Err(_) => {
            tracing::error!(
                target: "fun_backend::warden::postgres_store",
                actual_len = bytes.len(),
                "warden store fetched a digest column with unexpected byte length"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::{
        PostgresEquivalenceStore, PostgresRouteManifestStore, PostgresRuntimeEvidenceStore,
        PostgresVmProgramBundleStore, recover_function_id_u128, split_function_id_u128,
    };
    use crate::warden::stores::{
        BundleKey, EquivalenceKey, EquivalenceStore, RouteManifestStore, RuntimeEvidenceStore,
        StoredEquivalenceCertification, StoredVmProgramBundle, VmProgramBundleStore,
        WardenBundleDiagnostics,
    };

    fn sample_bundle(
        package_prefix: &str,
        strategy_prefix: &str,
        sealed_present: bool,
        plaintext_present: bool,
    ) -> StoredVmProgramBundle {
        StoredVmProgramBundle {
            signed_package_metadata: serde_json::json!({"signed": true, "package": package_prefix}),
            sealed_vm_program_bundle: serde_json::json!({"sealed": true, "strategy": strategy_prefix}),
            diagnostics: WardenBundleDiagnostics {
                package_digest_prefix: package_prefix.to_owned(),
                strategy_digest_prefix: strategy_prefix.to_owned(),
                sealed_bundle_present: sealed_present,
                plaintext_bytecode_present: plaintext_present,
            },
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn record_runtime_evidence_returns_monotonic_count(pool: PgPool) {
        let store = PostgresRuntimeEvidenceStore::new(pool);

        let first = store.record_runtime_evidence([0_u8; 32], [0_u8; 32]).await;
        let second = store.record_runtime_evidence([1_u8; 32], [1_u8; 32]).await;
        let third = store.record_runtime_evidence([2_u8; 32], [2_u8; 32]).await;

        assert_eq!(first, 1);
        assert_eq!(second, 2);
        assert_eq!(third, 3);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn record_runtime_evidence_persists_digest_pair(pool: PgPool) {
        let store = PostgresRuntimeEvidenceStore::new(pool.clone());

        let package_digest = [7_u8; 32];
        let runtime_binary_digest = [9_u8; 32];

        let count = store
            .record_runtime_evidence(package_digest, runtime_binary_digest)
            .await;
        assert_eq!(count, 1);

        // Confirm the audit row landed with the supplied digests.
        let row = sqlx::query!(
            r#"
            SELECT package_digest, runtime_binary_digest
            FROM warden_runtime_evidence
            ORDER BY id DESC
            LIMIT 1
            "#
        )
        .fetch_one(&pool)
        .await
        .expect("audit row should be present after record");

        assert_eq!(row.package_digest, package_digest.as_slice());
        assert_eq!(row.runtime_binary_digest, runtime_binary_digest.as_slice());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn record_route_manifest_issue_persists_digest_and_epoch(pool: PgPool) {
        let store = PostgresRouteManifestStore::new(pool.clone());

        let digest = [3_u8; 32];
        let epoch: u64 = 2026050501;

        store
            .record_route_manifest_issue(digest, epoch)
            .await
            .expect("first issuance must succeed");

        let row = sqlx::query!(
            r#"
            SELECT route_family_digest, release_epoch
            FROM warden_route_manifest_issues
            WHERE route_family_digest = $1 AND release_epoch = $2
            "#,
            digest.as_slice(),
            i64::try_from(epoch).expect("test epoch fits in i64"),
        )
        .fetch_one(&pool)
        .await
        .expect("row should be present after record");

        assert_eq!(row.route_family_digest, digest.as_slice());
        assert_eq!(row.release_epoch, i64::try_from(epoch).unwrap());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn record_route_manifest_issue_rejects_duplicate_with_conflict(pool: PgPool) {
        let store = PostgresRouteManifestStore::new(pool);

        let digest = [4_u8; 32];
        let epoch: u64 = 2026050502;

        store
            .record_route_manifest_issue(digest, epoch)
            .await
            .expect("first issuance must succeed");

        let duplicate = store.record_route_manifest_issue(digest, epoch).await;
        let error = duplicate.expect_err("duplicate issuance must surface as conflict");

        assert_eq!(error.code(), "warden_route_manifest_already_issued");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn record_route_manifest_issue_rejects_overflowing_epoch(pool: PgPool) {
        let store = PostgresRouteManifestStore::new(pool);

        let digest = [5_u8; 32];
        let overflowing_epoch = u64::MAX;

        let outcome = store
            .record_route_manifest_issue(digest, overflowing_epoch)
            .await;
        let error = outcome.expect_err("u64::MAX must not coerce to i64 for the audit table");

        assert_eq!(error.code(), "warden_route_manifest_release_epoch_overflow");
    }

    #[test]
    fn split_and_recover_round_trip_u128() {
        for value in [
            0_u128,
            1_u128,
            u128::MAX,
            u64::MAX as u128,
            (u64::MAX as u128) + 1,
            0x_DEAD_BEEF_CAFE_BABE_DEAD_BEEF_CAFE_BABE_u128,
        ] {
            let (high, low) = split_function_id_u128(value);
            assert_eq!(recover_function_id_u128(high, low), value);
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_and_load_equivalence_certification_round_trips(pool: PgPool) {
        let store = PostgresEquivalenceStore::new(pool);

        let key = EquivalenceKey {
            package_digest: [1_u8; 32],
            function_id: 0x_DEAD_BEEF_CAFE_BABE_DEAD_BEEF_CAFE_BABE_u128,
            function_descriptor_digest: [2_u8; 32],
        };
        let certification = StoredEquivalenceCertification {
            function_contract_digest: [3_u8; 32],
            equivalence_digest: [4_u8; 32],
            fuzz_seed_summary_digest: Some([5_u8; 32]),
        };

        store
            .store_equivalence_certification(key, certification.clone())
            .await;

        let loaded = store
            .load_equivalence_certification(key)
            .await
            .expect("just-stored certification should round-trip");

        assert_eq!(
            loaded.function_contract_digest,
            certification.function_contract_digest
        );
        assert_eq!(loaded.equivalence_digest, certification.equivalence_digest);
        assert_eq!(
            loaded.fuzz_seed_summary_digest,
            certification.fuzz_seed_summary_digest
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn load_equivalence_certification_returns_none_for_unknown_key(pool: PgPool) {
        let store = PostgresEquivalenceStore::new(pool);
        let key = EquivalenceKey {
            package_digest: [9_u8; 32],
            function_id: 12345,
            function_descriptor_digest: [10_u8; 32],
        };
        assert!(store.load_equivalence_certification(key).await.is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_equivalence_certification_upserts_on_repeat_key(pool: PgPool) {
        let store = PostgresEquivalenceStore::new(pool);

        let key = EquivalenceKey {
            package_digest: [11_u8; 32],
            function_id: 42,
            function_descriptor_digest: [12_u8; 32],
        };

        let first = StoredEquivalenceCertification {
            function_contract_digest: [13_u8; 32],
            equivalence_digest: [14_u8; 32],
            fuzz_seed_summary_digest: None,
        };
        let second = StoredEquivalenceCertification {
            function_contract_digest: [15_u8; 32],
            equivalence_digest: [16_u8; 32],
            fuzz_seed_summary_digest: Some([17_u8; 32]),
        };

        store.store_equivalence_certification(key, first).await;
        store
            .store_equivalence_certification(key, second.clone())
            .await;

        let loaded = store
            .load_equivalence_certification(key)
            .await
            .expect("upserted certification should be present");

        assert_eq!(
            loaded.function_contract_digest,
            second.function_contract_digest
        );
        assert_eq!(loaded.equivalence_digest, second.equivalence_digest);
        assert_eq!(
            loaded.fuzz_seed_summary_digest,
            second.fuzz_seed_summary_digest
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_and_load_vm_program_bundle_round_trips(pool: PgPool) {
        let store = PostgresVmProgramBundleStore::new(pool);
        let key = BundleKey {
            package_digest: [50_u8; 32],
            strategy_digest: [51_u8; 32],
        };
        let bundle = sample_bundle("pkg32", "strat33", true, false);

        store
            .store_bundle("ref-roundtrip".to_owned(), key, bundle.clone())
            .await
            .expect("store should succeed");

        let loaded = store
            .load_bundle_by_ref("ref-roundtrip")
            .await
            .expect("just-stored bundle should round-trip");

        assert_eq!(
            loaded.signed_package_metadata,
            bundle.signed_package_metadata
        );
        assert_eq!(
            loaded.sealed_vm_program_bundle,
            bundle.sealed_vm_program_bundle
        );
        assert_eq!(
            loaded.diagnostics.package_digest_prefix,
            bundle.diagnostics.package_digest_prefix
        );
        assert_eq!(
            loaded.diagnostics.strategy_digest_prefix,
            bundle.diagnostics.strategy_digest_prefix
        );
        assert_eq!(
            loaded.diagnostics.sealed_bundle_present,
            bundle.diagnostics.sealed_bundle_present
        );
        assert_eq!(
            loaded.diagnostics.plaintext_bytecode_present,
            bundle.diagnostics.plaintext_bytecode_present
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn load_bundle_by_ref_returns_not_found_for_unknown_ref(pool: PgPool) {
        let store = PostgresVmProgramBundleStore::new(pool);
        let error = store
            .load_bundle_by_ref("ref-does-not-exist")
            .await
            .expect_err("unknown ref must produce a typed not-found error");
        assert_eq!(error.code(), "warden_bundle_not_found");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_bundle_rejects_ref_collision_with_different_strategy(pool: PgPool) {
        let store = PostgresVmProgramBundleStore::new(pool);

        let key_a = BundleKey {
            package_digest: [60_u8; 32],
            strategy_digest: [61_u8; 32],
        };
        let key_b = BundleKey {
            package_digest: [60_u8; 32],
            strategy_digest: [62_u8; 32], // different strategy
        };

        store
            .store_bundle(
                "ref-collide".to_owned(),
                key_a,
                sample_bundle("pkg60", "strat61", true, false),
            )
            .await
            .expect("first store should succeed");

        let error = store
            .store_bundle(
                "ref-collide".to_owned(),
                key_b,
                sample_bundle("pkg60", "strat62", true, false),
            )
            .await
            .expect_err("re-binding the same ref to a different key must error");
        assert_eq!(error.code(), "warden_bundle_reference_collision");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_bundle_replaces_payload_when_ref_and_key_match(pool: PgPool) {
        let store = PostgresVmProgramBundleStore::new(pool);
        let key = BundleKey {
            package_digest: [70_u8; 32],
            strategy_digest: [71_u8; 32],
        };

        store
            .store_bundle(
                "ref-replace".to_owned(),
                key,
                sample_bundle("pkg-old", "strat-old", false, true),
            )
            .await
            .unwrap();

        let updated = sample_bundle("pkg-new", "strat-new", true, false);
        store
            .store_bundle("ref-replace".to_owned(), key, updated.clone())
            .await
            .expect("re-storing same ref+key must succeed (UPSERT)");

        let loaded = store.load_bundle_by_ref("ref-replace").await.unwrap();
        assert_eq!(loaded.diagnostics.package_digest_prefix, "pkg-new");
        assert!(loaded.diagnostics.sealed_bundle_present);
        assert!(!loaded.diagnostics.plaintext_bytecode_present);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn store_equivalence_certification_keys_are_independent(pool: PgPool) {
        // Different (package_digest, function_id, function_descriptor_digest)
        // tuples must not collide. Lock in: changing one component picks a
        // different row, never overwrites.
        let store = PostgresEquivalenceStore::new(pool);

        let key_a = EquivalenceKey {
            package_digest: [21_u8; 32],
            function_id: 100,
            function_descriptor_digest: [22_u8; 32],
        };
        let key_b = EquivalenceKey {
            package_digest: [21_u8; 32],
            function_id: 101, // only the function id differs
            function_descriptor_digest: [22_u8; 32],
        };

        let cert_a = StoredEquivalenceCertification {
            function_contract_digest: [30_u8; 32],
            equivalence_digest: [31_u8; 32],
            fuzz_seed_summary_digest: None,
        };
        let cert_b = StoredEquivalenceCertification {
            function_contract_digest: [40_u8; 32],
            equivalence_digest: [41_u8; 32],
            fuzz_seed_summary_digest: None,
        };

        store
            .store_equivalence_certification(key_a, cert_a.clone())
            .await;
        store
            .store_equivalence_certification(key_b, cert_b.clone())
            .await;

        let loaded_a = store.load_equivalence_certification(key_a).await.unwrap();
        let loaded_b = store.load_equivalence_certification(key_b).await.unwrap();

        assert_eq!(loaded_a.equivalence_digest, cert_a.equivalence_digest);
        assert_eq!(loaded_b.equivalence_digest, cert_b.equivalence_digest);
    }
}
