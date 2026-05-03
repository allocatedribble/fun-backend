ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'warden_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'warden_investigate';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'warden_block';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'warden_artifact_upload';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'admin_users_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'admin_users_write';

CREATE TABLE warden_challenges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  challenge_id_hash bytea NOT NULL UNIQUE,
  challenge_nonce_hash bytea NOT NULL,
  challenge_hash_key_id text NOT NULL,
  package_digest bytea NOT NULL,
  executable_digest bytea NOT NULL,
  requested_policy_mode text NOT NULL,
  deployment_id text NOT NULL,
  process_binding_required boolean NOT NULL DEFAULT true,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  consumed_by_attestation_id uuid REFERENCES warden_attestations(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT warden_challenges_id_hash_len CHECK (octet_length(challenge_id_hash) = 32),
  CONSTRAINT warden_challenges_nonce_hash_len CHECK (octet_length(challenge_nonce_hash) = 32),
  CONSTRAINT warden_challenges_package_digest_len CHECK (octet_length(package_digest) = 32),
  CONSTRAINT warden_challenges_executable_digest_len CHECK (octet_length(executable_digest) = 32),
  CONSTRAINT warden_challenges_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX warden_challenges_active_account_idx
  ON warden_challenges(account_id, expires_at DESC)
  WHERE consumed_at IS NULL;

CREATE INDEX warden_challenges_expiry_idx
  ON warden_challenges(expires_at)
  WHERE consumed_at IS NULL;
