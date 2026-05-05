\set ON_ERROR_STOP on
\timing on

\if :{?PASS17_ACCOUNT_COUNT}
\else
\set PASS17_ACCOUNT_COUNT 1000
\endif
\if :{?PASS17_ATTESTATION_COUNT}
\else
\set PASS17_ATTESTATION_COUNT 10000
\endif
\if :{?PASS17_FLAG_COUNT}
\else
\set PASS17_FLAG_COUNT 25000
\endif
\if :{?PASS17_PROBE_ORDINAL}
\else
\set PASS17_PROBE_ORDINAL 500
\endif

BEGIN;
SET LOCAL synchronous_commit = off;

CREATE TEMP TABLE pass9_accounts AS
SELECT
  gen_random_uuid() AS account_id,
  gen_random_uuid() AS subject_id,
  n AS ordinal
FROM generate_series(1, :PASS17_ACCOUNT_COUNT) AS n;

CREATE TEMP TABLE pass9_devices AS
SELECT
  gen_random_uuid() AS device_subject_id,
  ((n - 1) % :PASS17_ACCOUNT_COUNT) + 1 AS account_ordinal,
  n AS ordinal
FROM generate_series(1, :PASS17_ACCOUNT_COUNT) AS n;

INSERT INTO accounts (
  id,
  subject_id,
  status,
  email_lookup_hash,
  email_ciphertext,
  email_nonce,
  email_key_id,
  email_verified_at
)
SELECT
  account_id,
  subject_id,
  CASE WHEN ordinal % 19 = 0 THEN 'warden_blocked' ELSE 'active' END::account_status,
  gen_random_bytes(32),
  gen_random_bytes(48),
  gen_random_bytes(12),
  'v1',
  now()
FROM pass9_accounts;

INSERT INTO account_profiles (account_id, display_name, handle, avatar_seed)
SELECT
  account_id,
  'Perf Operator ' || ordinal::text,
  'perf_operator_' || ordinal::text,
  'PO'
FROM pass9_accounts;

INSERT INTO warden_device_subjects (
  id,
  subject_digest,
  subject_digest_key_id,
  device_key_attestation_kind,
  device_key_attestation_status,
  confidence_score,
  status,
  last_seen_at
)
SELECT
  device_subject_id,
  gen_random_bytes(32),
  'warden:device_lookup:v1',
  'unavailable'::warden_device_attestation_kind,
  'unavailable'::warden_device_attestation_status,
  100,
  CASE
    WHEN ordinal % 23 = 0 THEN 'blocked'
    WHEN ordinal % 11 = 0 THEN 'watch'
    ELSE 'active'
  END::warden_device_subject_status,
  now() - (ordinal::text || ' seconds')::interval
FROM pass9_devices;

INSERT INTO warden_account_device_links (
  account_id,
  device_subject_id,
  status,
  confidence_score,
  last_seen_at,
  last_decision
)
SELECT
  a.account_id,
  d.device_subject_id,
  'active'::warden_account_device_link_status,
  100,
  now() - (d.ordinal::text || ' seconds')::interval,
  CASE WHEN d.ordinal % 7 = 0 THEN 'observe' ELSE 'allow' END
FROM pass9_devices d
JOIN pass9_accounts a ON a.ordinal = d.account_ordinal;

INSERT INTO warden_attestations (
  account_id,
  device_subject_id,
  challenge_id_hash,
  challenge_hash_key_id,
  package_digest,
  executable_digest,
  policy_mode,
  decision,
  reason_class,
  device_confidence_score,
  service_health,
  driver_health,
  process_protection,
  event_counters,
  compact_evidence,
  created_at
)
SELECT
  a.account_id,
  d.device_subject_id,
  gen_random_bytes(32),
  'warden:challenge_id:v1',
  gen_random_bytes(32),
  gen_random_bytes(32),
  'ranked',
  CASE WHEN n % 17 = 0 THEN 'blocked' ELSE 'allowed' END,
  CASE WHEN n % 17 = 0 THEN 'tamper' ELSE 'clean' END,
  100,
  'healthy',
  'healthy',
  'protected',
  '{}'::jsonb,
  '{}'::jsonb,
  now() - (n::text || ' seconds')::interval
FROM generate_series(1, :PASS17_ATTESTATION_COUNT) AS n
JOIN pass9_accounts a ON a.ordinal = ((n - 1) % :PASS17_ACCOUNT_COUNT) + 1
JOIN pass9_devices d ON d.ordinal = ((n - 1) % :PASS17_ACCOUNT_COUNT) + 1;

INSERT INTO warden_flags (
  account_id,
  device_subject_id,
  severity,
  status,
  reason_class,
  source,
  summary,
  created_at
)
SELECT
  a.account_id,
  d.device_subject_id,
  CASE WHEN n % 29 = 0 THEN 'policy_blocking' ELSE 'suspicious' END::warden_flag_severity,
  CASE WHEN n % 5 = 0 THEN 'cleared' ELSE 'open' END::warden_flag_status,
  CASE WHEN n % 13 = 0 THEN 'tamper' ELSE 'runtime_signal' END,
  'perf_smoke',
  'redacted performance smoke flag',
  now() - (n::text || ' seconds')::interval
FROM generate_series(1, :PASS17_FLAG_COUNT) AS n
JOIN pass9_accounts a ON a.ordinal = ((n - 1) % :PASS17_ACCOUNT_COUNT) + 1
JOIN pass9_devices d ON d.ordinal = ((n - 1) % :PASS17_ACCOUNT_COUNT) + 1;

ANALYZE accounts;
ANALYZE account_profiles;
ANALYZE warden_device_subjects;
ANALYZE warden_account_device_links;
ANALYZE warden_attestations;
ANALYZE warden_flags;

CREATE TEMP VIEW pass9_admin_list_probe AS
WITH flagged_filter_accounts AS MATERIALIZED (
  SELECT DISTINCT wf.account_id
  FROM warden_flags wf
  WHERE 'tamper'::text IS NOT NULL
    AND wf.status = 'open'::warden_flag_status
    AND wf.reason_class = 'tamper'
),
device_status_filter_accounts AS MATERIALIZED (
  SELECT DISTINCT wadl.account_id
  FROM warden_account_device_links wadl
  JOIN warden_device_subjects wds ON wds.id = wadl.device_subject_id
  WHERE 'active'::text IS NOT NULL
    AND wadl.unlinked_at IS NULL
    AND wds.status = 'active'::warden_device_subject_status
),
matching_accounts AS MATERIALIZED (
  SELECT
    a.id,
    a.subject_id,
    a.status::text AS status,
    p.display_name,
    p.handle
  FROM accounts a
  JOIN account_profiles p ON p.account_id = a.id
  LEFT JOIN flagged_filter_accounts ffa ON ffa.account_id = a.id
  LEFT JOIN device_status_filter_accounts dsfa ON dsfa.account_id = a.id
  WHERE a.deleted_at IS NULL
    AND (
      p.display_name ILIKE '%Perf Operator 9%' ESCAPE '\'
      OR p.handle ILIKE '%Perf Operator 9%' ESCAPE '\'
    )
    AND ffa.account_id IS NOT NULL
    AND dsfa.account_id IS NOT NULL
),
open_flag_counts AS (
  SELECT wf.account_id, count(*)::bigint AS open_flag_count
  FROM warden_flags wf
  JOIN matching_accounts ma ON ma.id = wf.account_id
  WHERE wf.status = 'open'::warden_flag_status
  GROUP BY wf.account_id
),
active_link_counts AS (
  SELECT
    wadl.account_id,
    count(*)::bigint AS linked_device_count,
    max(wadl.last_seen_at) AS last_seen_at
  FROM warden_account_device_links wadl
  JOIN matching_accounts ma ON ma.id = wadl.account_id
  WHERE wadl.unlinked_at IS NULL
  GROUP BY wadl.account_id
),
latest_link_decisions AS (
  SELECT DISTINCT ON (wadl.account_id)
    wadl.account_id,
    wadl.last_decision
  FROM warden_account_device_links wadl
  JOIN matching_accounts ma ON ma.id = wadl.account_id
  WHERE wadl.unlinked_at IS NULL
  ORDER BY wadl.account_id, wadl.last_seen_at DESC, wadl.device_subject_id
)
SELECT
  ma.subject_id,
  ma.status,
  ma.display_name,
  ma.handle,
  COALESCE(ofc.open_flag_count, 0)::bigint AS open_flag_count,
  COALESCE(alc.linked_device_count, 0)::bigint AS linked_device_count,
  lld.last_decision,
  alc.last_seen_at
FROM matching_accounts ma
LEFT JOIN open_flag_counts ofc ON ofc.account_id = ma.id
LEFT JOIN active_link_counts alc ON alc.account_id = ma.id
LEFT JOIN latest_link_decisions lld ON lld.account_id = ma.id
ORDER BY alc.last_seen_at DESC NULLS LAST, ma.subject_id
LIMIT 25;

EXPLAIN (ANALYZE, BUFFERS)
SELECT * FROM pass9_admin_list_probe;

CREATE TEMP VIEW pass9_detail_probe AS
SELECT
  id,
  decision,
  reason_class,
  created_at
FROM warden_attestations
WHERE account_id = (SELECT account_id FROM pass9_accounts WHERE ordinal = :PASS17_PROBE_ORDINAL)
ORDER BY created_at DESC
LIMIT 25;

EXPLAIN (ANALYZE, BUFFERS)
SELECT * FROM pass9_detail_probe;

CREATE TEMP TABLE pass9_probe_timings (
  probe text NOT NULL,
  elapsed_ms double precision NOT NULL
);

DO $$
DECLARE
  started_at timestamptz;
  sample_index integer;
BEGIN
  FOR sample_index IN 1..50 LOOP
    started_at := clock_timestamp();
    PERFORM count(*) FROM pass9_admin_list_probe;
    INSERT INTO pass9_probe_timings (probe, elapsed_ms)
    VALUES ('admin_list', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);

    started_at := clock_timestamp();
    PERFORM count(*) FROM pass9_detail_probe;
    INSERT INTO pass9_probe_timings (probe, elapsed_ms)
    VALUES ('detail_lookup', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);
  END LOOP;
END
$$;

SELECT
  probe,
  count(*) AS samples,
  round((percentile_cont(0.50) WITHIN GROUP (ORDER BY elapsed_ms))::numeric, 3) AS p50_ms,
  round((percentile_cont(0.95) WITHIN GROUP (ORDER BY elapsed_ms))::numeric, 3) AS p95_ms,
  round(max(elapsed_ms)::numeric, 3) AS max_ms
FROM pass9_probe_timings
GROUP BY probe
ORDER BY probe;

ROLLBACK;
