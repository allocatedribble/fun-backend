-- Phase 3.4 of the project quality runway, store 4 of 7.
--
-- `warden_vm_program_bundles` is the durable replacement for the
-- `InMemoryWardenVariantStores` two-map pair `bundles` (keyed by BundleKey)
-- + `bundle_refs` (keyed by sealed_bundle_ref). Folding the two maps into
-- one table keyed by sealed_bundle_ref preserves the in-memory backend's
-- invariants:
--
--   - one sealed_bundle_ref maps to one (package_digest, strategy_digest)
--     pair (PRIMARY KEY on sealed_bundle_ref).
--   - the same (package_digest, strategy_digest) can have multiple refs
--     pointing at it, but each ref binds exclusively to one key
--     (enforced in the Rust impl: collision check before insert).
--   - the bundle's signed_package_metadata and sealed_vm_program_bundle
--     are opaque JSON blobs from the issuer; jsonb gives us indexable
--     storage without needing a typed schema.
--   - the four WardenBundleDiagnostics fields are pulled out as proper
--     columns so audit/admin queries don't have to parse jsonb.

CREATE TABLE warden_vm_program_bundles (
    sealed_bundle_ref            text PRIMARY KEY,
    package_digest               bytea NOT NULL,
    strategy_digest              bytea NOT NULL,
    signed_package_metadata      jsonb NOT NULL,
    sealed_vm_program_bundle     jsonb NOT NULL,
    package_digest_prefix        text NOT NULL,
    strategy_digest_prefix       text NOT NULL,
    sealed_bundle_present        boolean NOT NULL,
    plaintext_bytecode_present   boolean NOT NULL,
    recorded_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX warden_vm_program_bundles_key_idx
    ON warden_vm_program_bundles (package_digest, strategy_digest);

CREATE INDEX warden_vm_program_bundles_recorded_at_idx
    ON warden_vm_program_bundles (recorded_at DESC);
