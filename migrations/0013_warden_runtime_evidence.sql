-- Phase 3.4 of the project quality runway begins here.
--
-- `warden_runtime_evidence` is the durable replacement for the in-memory
-- counter that `InMemoryWardenVariantStores::record_runtime_evidence`
-- increments today. Each row records that a (package_digest,
-- runtime_binary_digest) pair was reported by the runtime, with the
-- timestamp the backend observed. The trait method returns the running
-- count, which is `SELECT count(*)` against this table.
--
-- The follow-up migrations 0014-0020 will add the remaining six tables
-- documented in `docs/postgres-warden-store-plan.md`. They are intentionally
-- not bundled here so each store ships with its own reviewable migration +
-- impl + tests pair.

CREATE TABLE warden_runtime_evidence (
    id              bigserial PRIMARY KEY,
    package_digest  bytea NOT NULL,
    runtime_binary_digest bytea NOT NULL,
    recorded_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX warden_runtime_evidence_package_digest_idx
    ON warden_runtime_evidence (package_digest);

CREATE INDEX warden_runtime_evidence_runtime_binary_digest_idx
    ON warden_runtime_evidence (runtime_binary_digest);

CREATE INDEX warden_runtime_evidence_recorded_at_idx
    ON warden_runtime_evidence (recorded_at DESC);
