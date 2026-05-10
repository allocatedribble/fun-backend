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

use super::stores::{RouteManifestStore, RuntimeEvidenceStore};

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

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::{PostgresRouteManifestStore, PostgresRuntimeEvidenceStore};
    use crate::warden::stores::{RouteManifestStore, RuntimeEvidenceStore};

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
}
