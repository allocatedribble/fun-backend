# Postgres-backed Warden variant store: implementation plan

Phase 3.4 of the project quality runway calls for a durable
`PostgresWardenVariantStores` to back the seven `pub(crate)` traits
defined in [`src/warden/stores.rs`](../src/warden/stores.rs). Phase
3.5's startup guard already refuses to boot in production while only
the `EphemeralDevOnly` in-memory backend is available, so this work
unblocks production deploys.

This document is the contract a follow-up agent should pick up. It is
deliberately written as a checklist rather than as flowing prose so each
piece is reviewable on its own.

## Progress: 4 of 7 stores landed

Migration / impl / test trios already in `main`:

| Store | Migration | Impl | Tests |
|---|---|---|---|
| RuntimeEvidenceStore     | `0013_warden_runtime_evidence.sql`             | `PostgresRuntimeEvidenceStore`     | 2 |
| RouteManifestStore       | `0014_warden_route_manifest_issues.sql`        | `PostgresRouteManifestStore`       | 3 |
| EquivalenceStore         | `0015_warden_equivalence_certifications.sql`   | `PostgresEquivalenceStore`         | 4 + u128 split unit test |
| VmProgramBundleStore     | `0016_warden_vm_program_bundles.sql`           | `PostgresVmProgramBundleStore`     | 4 |

Remaining work:

| Store | Notes |
|---|---|
| VariantCatalogStore   | Compound 2-table schema (catalog + entries). Each entry carries 12+ digest/enum fields; enum types (`WardenServerSelectedVariantFamily`, `WardenProtectionCoverage`, `WardenVmProgramUnlockClass`, `WardenCodeVariantProfile`) need text-column encoding helpers. |
| AdminRevocationStore  | Single-method UPDATE on the catalog entries table introduced by VariantCatalogStore. Land it in the same commit as VariantCatalogStore. |
| UnlockMaterialStore   | `WardenIssuedVmProgramUnlockMaterial` carries server secrets and ships with a custom `Debug` that explicitly redacts them. **Do not** add Serialize/Deserialize. The right design is either a "durable projection" type that strips secrets before persisting (matching what the in-memory backend keeps in process memory), or store the material in encrypted bytea using the existing `CryptoRegistry`. Decide explicitly with the security owner before implementing. |

## Composition

`PostgresWardenVariantStores` (the type that impls the composed
`WardenVariantStores: VariantCatalogStore + UnlockMaterialStore + ... +
AdminRevocationStore`) cannot be constructed until all seven sub-impls
are in place. The four landed impls are usable standalone today
(constructed via `PostgresXxxStore::new(pool)`), but composition into
the single `WardenVariantStores` entry point that
`AppState::try_new` selects waits on the remaining three.

If you need a partial production rollout before all seven land, the
suggested approach is a `HybridWardenVariantStores` that holds the
landed Postgres impls plus an `InMemoryWardenVariantStores` for the
rest, and reports a new `WardenVariantStoreDurability::PartiallyDurable`
state. `enforce_runtime_durability_guard` in `state.rs` would need to
treat that as production-unsafe (same as `EphemeralDevOnly`) so
production deploys still fail loudly until composition is complete.

## Goal

Replace `InMemoryWardenVariantStores` with a Postgres-backed
`PostgresWardenVariantStores` selected via configuration:

- `FUN_BACKEND_WARDEN_VARIANT_STORE=in_memory` (current default; only
  legal under `FUN_BACKEND_DEV_MODE=true`)
- `FUN_BACKEND_WARDEN_VARIANT_STORE=postgres` (production)

`AppState::try_new` already calls
`enforce_runtime_durability_guard(config.dev_mode, …)`, so simply
reporting `WardenVariantStoreDurability::Durable` from the Postgres
backend lets production startup pass.

## Trait surface to implement

All seven trait methods declared in `stores.rs`:

| Trait | Method | Returns | Notes |
|---|---|---|---|
| `VariantCatalogStore` | `store_catalog` | `()` | best-effort write |
| `VariantCatalogStore` | `load_catalog` | `Option<StoredVariantCatalog>` | |
| `VariantCatalogStore` | `store_ticket_signature_domain` | `()` | best-effort update |
| `UnlockMaterialStore` | `store_unlock_material` | `()` | best-effort write |
| `EquivalenceStore` | `store_equivalence_certification` | `()` | best-effort write |
| `EquivalenceStore` | `load_equivalence_certification` | `Option<StoredEquivalenceCertification>` | |
| `RuntimeEvidenceStore` | `record_runtime_evidence` | `u64` | atomic increment, returns running count |
| `RouteManifestStore` | `record_route_manifest_issue` | `Result<(), BackendError>` | currently `#[allow(dead_code)]`; Phase 3.4 wires it in |
| `VmProgramBundleStore` | `store_bundle` | `Result<(), BackendError>` | enforces `bundle_ref ↔ key` uniqueness |
| `VmProgramBundleStore` | `load_bundle_by_ref` | `Result<StoredVmProgramBundle, BackendError>` | |
| `AdminRevocationStore` | `revoke_code_variant` | `Result<(), BackendError>` | conditional update on existing catalog |

Plus the `WardenVariantStores::durability()` and `snapshot()` trait
methods (`Durable` for the Postgres impl; `snapshot()` issues seven
`SELECT count(*)` queries against the new tables).

> **Trait-shape note.** Methods returning bare `()` cannot signal
> failure today. The existing in-memory impl is infallible, so the
> trait is fine for it; the Postgres impl will need to either swallow
> errors silently (bad for an audit trail), `tracing::error!` and
> continue, or change the trait shape to `Result<(), BackendError>`.
> The recommended path is to land the trait shape change in a small
> Phase 3.4-pre commit so the Postgres impl can return real errors,
> and update the in-memory impl to wrap in `Ok`. Doing this in a
> separate move-only commit keeps the postgres_store.rs commit pure.

## Schema (one migration per store concern)

Each `BTreeMap`-keyed store in the in-memory impl maps to a Postgres
table. Suggested numbering continues from `0012_observer_catalog.sql`:

```text
0013_warden_variant_catalogs.sql
0014_warden_variant_catalog_entries.sql
0015_warden_unlock_material.sql
0016_warden_equivalence_certifications.sql
0017_warden_runtime_evidence.sql
0018_warden_route_manifest_issues.sql
0019_warden_vm_program_bundles.sql
0020_warden_code_variant_revocations.sql
```

Pseudo-DDL skeleton (key columns only; full DDL belongs in the
migration files):

```sql
-- 0013 + 0014: variant catalogs
CREATE TABLE warden_variant_catalogs (
  strategy_digest bytea PRIMARY KEY,
  package_digest bytea NOT NULL,
  runtime_binary_digest bytea NOT NULL,
  vm_abi_version int NOT NULL,
  catalog_digest bytea NOT NULL,
  ticket_signature_domain_digest bytea,
  handler_island_plan_digest_prefix text NOT NULL,
  selected_variant_id smallint NOT NULL,
  selected_function_id numeric(39, 0) NOT NULL,
  selected_selection_digest_prefix text NOT NULL,
  selected_backend_policy_epoch bigint NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE warden_variant_catalog_entries (
  strategy_digest bytea NOT NULL REFERENCES warden_variant_catalogs ON DELETE CASCADE,
  function_id numeric(39, 0) NOT NULL,
  variant_id smallint NOT NULL,
  family text NOT NULL,
  coverage text NOT NULL,
  function_contract_digest bytea,
  sealed_program_digest bytea NOT NULL,
  handler_island_digest bytea NOT NULL,
  inflation_digest bytea NOT NULL,
  opcode_numbering_digest bytea NOT NULL,
  register_remap_digest bytea NOT NULL,
  block_layout_digest bytea NOT NULL,
  superinstruction_strategy_digest bytea NOT NULL,
  unlock_class text NOT NULL,
  profile text NOT NULL,
  revocation_epoch bigint NOT NULL,
  strategy_digest_index bytea NOT NULL,
  sealed_bundle_ref text,
  revoked boolean NOT NULL DEFAULT false,
  PRIMARY KEY (strategy_digest, function_id, variant_id)
);

-- 0015: unlock material
CREATE TABLE warden_unlock_material (
  handle text PRIMARY KEY,
  material jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

-- 0016: equivalence certifications
CREATE TABLE warden_equivalence_certifications (
  package_digest bytea NOT NULL,
  function_id numeric(39, 0) NOT NULL,
  function_descriptor_digest bytea NOT NULL,
  function_contract_digest bytea NOT NULL,
  equivalence_digest bytea NOT NULL,
  fuzz_seed_summary_digest bytea,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (package_digest, function_id, function_descriptor_digest)
);

-- 0017: runtime evidence (audit log; counter is `SELECT count(*)`)
CREATE TABLE warden_runtime_evidence (
  id bigserial PRIMARY KEY,
  package_digest bytea NOT NULL,
  runtime_binary_digest bytea NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

-- 0018: route manifest issues (currently #[allow(dead_code)])
CREATE TABLE warden_route_manifest_issues (
  route_family_digest bytea NOT NULL,
  release_epoch bigint NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (route_family_digest, release_epoch)
);

-- 0019: VM program bundles
CREATE TABLE warden_vm_program_bundles (
  sealed_bundle_ref text PRIMARY KEY,
  package_digest bytea NOT NULL,
  strategy_digest bytea NOT NULL,
  signed_package_metadata jsonb NOT NULL,
  sealed_vm_program_bundle jsonb NOT NULL,
  package_digest_prefix text NOT NULL,
  strategy_digest_prefix text NOT NULL,
  sealed_bundle_present boolean NOT NULL,
  plaintext_bytecode_present boolean NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (package_digest, strategy_digest)
);

-- 0020: code variant revocations (compound update against catalog entries)
-- (No new table; this is `UPDATE warden_variant_catalog_entries SET revoked = true ...`)
```

`function_id` uses `numeric(39, 0)` because `ProtectedFunctionId` is a
`u128`. PostgreSQL's `numeric` is the only built-in type that fits.
sqlx requires the `bigdecimal` or `rust_decimal` feature to bind to it
— pick one and add it to the workspace.

## Implementation outline

```text
src/warden/postgres_store.rs   ~600 lines

pub(crate) struct PostgresWardenVariantStores {
    pool: PgPool,
}

impl PostgresWardenVariantStores {
    pub(crate) fn new(pool: PgPool) -> Self { ... }
}

#[async_trait]
impl VariantCatalogStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl UnlockMaterialStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl EquivalenceStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl RuntimeEvidenceStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl RouteManifestStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl VmProgramBundleStore for PostgresWardenVariantStores { ... }
#[async_trait]
impl AdminRevocationStore for PostgresWardenVariantStores { ... }
impl WardenVariantStores for PostgresWardenVariantStores {
    fn durability(&self) -> WardenVariantStoreDurability {
        WardenVariantStoreDurability::Durable
    }
    fn snapshot(&self) -> WardenVariantStoreSnapshot { ... }
}
```

`WardenVariantServiceState::with_durable_postgres(pool)` selects the
new backend; `Default::default()` keeps returning the in-memory
backend. `AppState::try_new` reads `config.warden_variant_store` and
constructs whichever is selected, then runs through the existing
durability guard.

## Test plan

For each of the 11 trait methods, add a `#[sqlx::test(migrations =
"./migrations")]` integration test in
`src/warden/postgres_store_tests.rs` (gated behind `#[cfg(test)]`):

- `store_catalog_round_trips_through_load`
- `store_ticket_signature_domain_updates_existing_catalog`
- `store_unlock_material_inserts_or_replaces_handle`
- `store_equivalence_certification_round_trips_through_load`
- `record_runtime_evidence_returns_monotonic_count`
- `record_route_manifest_issue_idempotent_on_pkey_collision`
- `store_bundle_rejects_ref_collision_with_different_strategy`
- `load_bundle_by_ref_returns_not_found_for_unknown_ref`
- `revoke_code_variant_marks_entry_revoked`
- `revoke_code_variant_propagates_to_selected_when_match`
- `snapshot_counts_match_inserted_rows`

The existing `test_support::app_state` already starts with the
in-memory store; add a parallel
`test_support::app_state_with_postgres_warden_store` that wires the
durable backend so existing tests can opt in.

## Acceptance criteria (all from the project quality plan)

- [ ] Production config plus the durable Postgres store passes startup.
- [ ] `WardenVariantServiceState::store_durability()` returns
      `Durable` when constructed against Postgres.
- [ ] Variant assignment logic can be tested without HTTP (already
      true today via `WardenVariantServiceState::default()`; preserve
      that with the Postgres backend).
- [ ] Store behavior can be tested independently — see test plan above.
- [ ] Dev-only ephemeral store is not used accidentally in production
      (already enforced by `enforce_runtime_durability_guard` in
      `state.rs`; this commit just makes the production path
      *available*).

## Out of scope for this phase

- Migrating writes from the in-memory backend on upgrade. Each table
  is empty on first deploy; operators can warm the catalog via the
  existing variant issuance flows.
- Performance tuning. The first version should be correct;
  index/partition decisions belong in a follow-up after production
  load shape is observable.
- Schema migration tools beyond `sqlx migrate` (no need for online
  migrations yet).
- The `RouteManifestStore` integration into the route-manifest
  issuance flow itself. The `#[allow(dead_code)]` attribute on the
  trait points at this gap; plumbing the call site is a separate
  scope from making the storage backend exist.
