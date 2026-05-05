\set ON_ERROR_STOP on
\timing on

-- Admin-search regression gate.
--
-- Run after applying migrations to a disposable database:
--
--   psql "$env:DATABASE_URL" -f scripts/explain-admin-search.sql
--
-- This reuses the seeded Pass 9 smoke plan: 1,000 accounts, 10,000 Warden
-- attestations, and 25,000 flags inside a transaction that rolls back.
-- Override counts for the 10k scale gate:
--
--   psql "$env:DATABASE_URL" \
--     -v PASS17_ACCOUNT_COUNT=10000 \
--     -v PASS17_ATTESTATION_COUNT=100000 \
--     -v PASS17_FLAG_COUNT=250000 \
--     -v PASS17_PROBE_ORDINAL=5000 \
--     -f scripts/explain-admin-search.sql
\ir ../tools/warden_admin_perf_smoke.sql
