-- Phase 3.4 of the project quality runway, store 3 of 7.
--
-- `warden_equivalence_certifications` is the durable replacement for the
-- `InMemoryWardenVariantStores::equivalence` BTreeMap keyed by
-- (package_digest, function_id, function_descriptor_digest).
--
-- ProtectedFunctionId is a u128 in Rust, but PostgreSQL's bigint is i64
-- and sqlx cannot bind u128 without the bigdecimal feature. Storing the
-- function id as two bigint halves (high/low 64-bit) avoids growing the
-- workspace's sqlx dependency surface and matches how every other
-- store in this phase encodes 128-bit identifiers.

CREATE TABLE warden_equivalence_certifications (
    package_digest                bytea NOT NULL,
    function_id_high              bigint NOT NULL,
    function_id_low               bigint NOT NULL,
    function_descriptor_digest    bytea NOT NULL,
    function_contract_digest      bytea NOT NULL,
    equivalence_digest            bytea NOT NULL,
    fuzz_seed_summary_digest      bytea,
    recorded_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (package_digest, function_id_high, function_id_low, function_descriptor_digest)
);

CREATE INDEX warden_equivalence_certifications_function_id_idx
    ON warden_equivalence_certifications (function_id_high, function_id_low);

CREATE INDEX warden_equivalence_certifications_equivalence_digest_idx
    ON warden_equivalence_certifications (equivalence_digest);
