\set ON_ERROR_STOP on
\timing on

-- Auth lookup regression gate.
--
-- Run after applying migrations to a disposable database:
--
--   psql "$env:DATABASE_URL" -f scripts/explain-auth-lookups.sql
--
-- The script seeds only fake local rows and rolls back all mutations.

BEGIN;
SET LOCAL synchronous_commit = off;

CREATE TEMP TABLE pass17_auth_accounts AS
SELECT
  gen_random_uuid() AS account_id,
  gen_random_uuid() AS subject_id,
  gen_random_bytes(32) AS email_lookup_hash,
  gen_random_bytes(32) AS session_hash,
  gen_random_bytes(32) AS ticket_hash,
  gen_random_bytes(32) AS verification_hash,
  n AS ordinal
FROM generate_series(1, 1000) AS n;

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
  CASE WHEN ordinal % 11 = 0 THEN 'pending_verification' ELSE 'active' END::account_status,
  email_lookup_hash,
  gen_random_bytes(48),
  gen_random_bytes(12),
  'v1',
  CASE WHEN ordinal % 11 = 0 THEN NULL ELSE now() END
FROM pass17_auth_accounts;

INSERT INTO account_credentials (account_id, kind, password_hash)
SELECT
  account_id,
  'password_argon2id'::credential_kind,
  '$argon2id$v=19$m=65536,t=3,p=1$c29tZV9mYWtlX3NhbHQ$c29tZV9mYWtlX3ZlcmlmaWVy'
FROM pass17_auth_accounts;

INSERT INTO account_profiles (account_id, display_name, handle, avatar_seed)
SELECT
  account_id,
  'Auth Probe ' || ordinal::text,
  'auth_probe_' || ordinal::text,
  'AP'
FROM pass17_auth_accounts;

INSERT INTO email_verifications (account_id, purpose, token_hash, expires_at)
SELECT
  account_id,
  'email_login'::verification_purpose,
  verification_hash,
  now() + interval '30 minutes'
FROM pass17_auth_accounts;

INSERT INTO sessions (account_id, session_token_hash, expires_at, revoked_at)
SELECT
  account_id,
  session_hash,
  now() + interval '1 hour',
  CASE WHEN ordinal % 29 = 0 THEN now() ELSE NULL END
FROM pass17_auth_accounts;

INSERT INTO auth_tickets (account_id, session_id, ticket_hash, audience, expires_at, revoked_at)
SELECT
  probe.account_id,
  session.id,
  probe.ticket_hash,
  'fun_backend'::auth_audience,
  now() + interval '10 minutes',
  CASE WHEN probe.ordinal % 31 = 0 THEN now() ELSE NULL END
FROM pass17_auth_accounts probe
JOIN sessions session ON session.session_token_hash = probe.session_hash;

ANALYZE accounts;
ANALYZE account_credentials;
ANALYZE account_profiles;
ANALYZE email_verifications;
ANALYZE sessions;
ANALYZE auth_tickets;
ANALYZE abuse_rate_counters;

EXPLAIN (ANALYZE, BUFFERS)
SELECT
  a.id,
  a.subject_id,
  a.status,
  c.password_hash,
  p.display_name,
  p.handle
FROM accounts a
JOIN account_credentials c ON c.account_id = a.id
JOIN account_profiles p ON p.account_id = a.id
WHERE a.email_lookup_hash = (SELECT email_lookup_hash FROM pass17_auth_accounts WHERE ordinal = 500)
  AND a.deleted_at IS NULL;

EXPLAIN (ANALYZE, BUFFERS)
SELECT
  s.id,
  s.account_id,
  s.expires_at,
  a.subject_id,
  a.status,
  p.display_name,
  p.handle
FROM sessions s
JOIN accounts a ON a.id = s.account_id
JOIN account_profiles p ON p.account_id = a.id
WHERE s.session_token_hash = (SELECT session_hash FROM pass17_auth_accounts WHERE ordinal = 500)
  AND s.revoked_at IS NULL
  AND s.expires_at > now()
  AND a.deleted_at IS NULL;

EXPLAIN (ANALYZE, BUFFERS)
SELECT
  t.id,
  t.account_id,
  t.session_id,
  t.audience,
  t.expires_at,
  a.subject_id,
  a.status,
  p.display_name,
  p.handle
FROM auth_tickets t
JOIN accounts a ON a.id = t.account_id
JOIN account_profiles p ON p.account_id = a.id
WHERE t.ticket_hash = (SELECT ticket_hash FROM pass17_auth_accounts WHERE ordinal = 500)
  AND t.revoked_at IS NULL
  AND t.expires_at > now()
  AND t.audience = 'fun_backend'::auth_audience
  AND a.deleted_at IS NULL;

EXPLAIN (ANALYZE, BUFFERS)
SELECT id, account_id
FROM email_verifications
WHERE token_hash = (SELECT verification_hash FROM pass17_auth_accounts WHERE ordinal = 990)
  AND consumed_at IS NULL
  AND expires_at > now();

EXPLAIN (ANALYZE, BUFFERS)
INSERT INTO abuse_rate_counters (
  bucket_start,
  window_seconds,
  endpoint,
  dimension,
  discriminator,
  count
)
VALUES (
  date_trunc('minute', now()),
  60,
  'login_email',
  'subject',
  (SELECT email_lookup_hash FROM pass17_auth_accounts WHERE ordinal = 500),
  1
)
ON CONFLICT (bucket_start, window_seconds, endpoint, dimension, discriminator)
DO UPDATE
SET
  count = abuse_rate_counters.count + EXCLUDED.count,
  updated_at = now();

CREATE TEMP TABLE pass17_auth_probe_timings (
  probe text NOT NULL,
  elapsed_ms double precision NOT NULL
);

DO $$
DECLARE
  started_at timestamptz;
  sample_index integer;
BEGIN
  FOR sample_index IN 1..100 LOOP
    started_at := clock_timestamp();
    PERFORM a.id
    FROM accounts a
    JOIN account_credentials c ON c.account_id = a.id
    WHERE a.email_lookup_hash = (SELECT email_lookup_hash FROM pass17_auth_accounts WHERE ordinal = 500)
      AND a.deleted_at IS NULL;
    INSERT INTO pass17_auth_probe_timings (probe, elapsed_ms)
    VALUES ('email_lookup', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);

    started_at := clock_timestamp();
    PERFORM s.id
    FROM sessions s
    JOIN accounts a ON a.id = s.account_id
    WHERE s.session_token_hash = (SELECT session_hash FROM pass17_auth_accounts WHERE ordinal = 500)
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND a.deleted_at IS NULL;
    INSERT INTO pass17_auth_probe_timings (probe, elapsed_ms)
    VALUES ('session_lookup', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);

    started_at := clock_timestamp();
    PERFORM t.id
    FROM auth_tickets t
    JOIN accounts a ON a.id = t.account_id
    WHERE t.ticket_hash = (SELECT ticket_hash FROM pass17_auth_accounts WHERE ordinal = 500)
      AND t.revoked_at IS NULL
      AND t.expires_at > now()
      AND t.audience = 'fun_backend'::auth_audience
      AND a.deleted_at IS NULL;
    INSERT INTO pass17_auth_probe_timings (probe, elapsed_ms)
    VALUES ('ticket_lookup', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);

    started_at := clock_timestamp();
    PERFORM id
    FROM email_verifications
    WHERE token_hash = (SELECT verification_hash FROM pass17_auth_accounts WHERE ordinal = 500)
      AND consumed_at IS NULL
      AND expires_at > now();
    INSERT INTO pass17_auth_probe_timings (probe, elapsed_ms)
    VALUES ('verification_lookup', EXTRACT(EPOCH FROM (clock_timestamp() - started_at)) * 1000.0);
  END LOOP;
END
$$;

SELECT
  probe,
  count(*) AS samples,
  round((percentile_cont(0.50) WITHIN GROUP (ORDER BY elapsed_ms))::numeric, 3) AS p50_ms,
  round((percentile_cont(0.95) WITHIN GROUP (ORDER BY elapsed_ms))::numeric, 3) AS p95_ms,
  round(max(elapsed_ms)::numeric, 3) AS max_ms
FROM pass17_auth_probe_timings
GROUP BY probe
ORDER BY probe;

ROLLBACK;
