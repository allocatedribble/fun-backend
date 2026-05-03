ALTER TYPE account_status ADD VALUE IF NOT EXISTS 'warden_blocked';
ALTER TYPE account_event_kind ADD VALUE IF NOT EXISTS 'warden_device_linked';
ALTER TYPE account_event_kind ADD VALUE IF NOT EXISTS 'warden_device_blocked';

CREATE TYPE warden_device_attestation_kind AS ENUM (
  'tpm_sealed_device_key',
  'platform_secure_storage',
  'dpapi_machine_scope',
  'warden_install_secret',
  'unavailable'
);

CREATE TYPE warden_device_attestation_status AS ENUM (
  'verified',
  'self_reported',
  'unavailable',
  'rejected'
);

CREATE TYPE warden_device_signal_kind AS ENUM (
  'device_key_public',
  'tpm_attested_public_material',
  'warden_install_continuity',
  'firmware_dmi_bundle',
  'cpu_platform_bucket',
  'storage_device_bundle',
  'storage_boot_volume',
  'gpu_adapter_bundle',
  'network_adapter_bundle',
  'os_install_instance',
  'warden_service_instance',
  'secure_boot_state',
  'package_digest_mismatch',
  'executable_digest_mismatch',
  'protected_bundle_digest_mismatch',
  'integrity_mesh_failure',
  'stale_or_replayed_challenge',
  'driver_unavailable',
  'driver_unhealthy',
  'process_protection_unavailable',
  'suspicious_runtime_counter',
  'service_restart_during_protected_session',
  'impossible_loader_state',
  'protected_region_failure_count'
);

CREATE TYPE warden_account_device_link_status AS ENUM (
  'active',
  'block_propagated',
  'unlinked'
);

CREATE TYPE warden_device_block_reason AS ENUM (
  'tpm_continuity_high_confidence_tamper',
  'repeated_high_confidence_tamper',
  'developer_admin_manual_action',
  'composite_score_threshold'
);

CREATE TABLE warden_device_subjects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subject_digest bytea NOT NULL UNIQUE,
  device_key_public_digest bytea NULL,
  install_secret_digest bytea NULL,
  device_key_attestation_kind warden_device_attestation_kind NOT NULL,
  device_key_attestation_status warden_device_attestation_status NOT NULL,
  confidence_score smallint NOT NULL DEFAULT 0,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  blocked_at timestamptz NULL,
  block_reason warden_device_block_reason NULL,
  block_policy_version text NULL,
  CONSTRAINT warden_device_subjects_subject_digest_len CHECK (octet_length(subject_digest) = 32),
  CONSTRAINT warden_device_subjects_key_digest_len CHECK (
    device_key_public_digest IS NULL OR octet_length(device_key_public_digest) = 32
  ),
  CONSTRAINT warden_device_subjects_install_digest_len CHECK (
    install_secret_digest IS NULL OR octet_length(install_secret_digest) = 32
  ),
  CONSTRAINT warden_device_subjects_confidence_score_range CHECK (
    confidence_score BETWEEN 0 AND 100
  ),
  CONSTRAINT warden_device_subjects_block_reason_requires_time CHECK (
    (blocked_at IS NULL AND block_reason IS NULL)
    OR (blocked_at IS NOT NULL AND block_reason IS NOT NULL)
  )
);

CREATE INDEX warden_device_subjects_blocked_idx
  ON warden_device_subjects (blocked_at)
  WHERE blocked_at IS NOT NULL;

CREATE TABLE warden_device_signal_digests (
  device_subject_id uuid NOT NULL REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  signal_kind warden_device_signal_kind NOT NULL,
  signal_digest bytea NOT NULL,
  quality_weight smallint NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (device_subject_id, signal_kind, signal_digest),
  CONSTRAINT warden_device_signal_digests_digest_len CHECK (octet_length(signal_digest) = 32),
  CONSTRAINT warden_device_signal_digests_quality_weight_range CHECK (
    quality_weight BETWEEN 0 AND 100
  )
);

CREATE INDEX warden_device_signal_digests_lookup_idx
  ON warden_device_signal_digests (signal_kind, signal_digest);

CREATE TABLE warden_account_device_links (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_subject_id uuid NOT NULL REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  status warden_account_device_link_status NOT NULL DEFAULT 'active',
  confidence_score smallint NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  unlinked_at timestamptz NULL,
  PRIMARY KEY (account_id, device_subject_id),
  CONSTRAINT warden_account_device_links_confidence_score_range CHECK (
    confidence_score BETWEEN 0 AND 100
  ),
  CONSTRAINT warden_account_device_links_unlinked_state CHECK (
    (status = 'unlinked' AND unlinked_at IS NOT NULL)
    OR (status <> 'unlinked' AND unlinked_at IS NULL)
  )
);

CREATE INDEX warden_account_device_links_subject_idx
  ON warden_account_device_links (device_subject_id, status, last_seen_at DESC);

CREATE TABLE warden_device_blocks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_subject_id uuid NOT NULL REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  reason warden_device_block_reason NOT NULL,
  actor_account_id uuid NULL REFERENCES accounts(id) ON DELETE SET NULL,
  policy_version text NOT NULL,
  evidence_summary jsonb NOT NULL,
  linked_account_count integer NOT NULL DEFAULT 0,
  revoked_session_count integer NOT NULL DEFAULT 0,
  revoked_ticket_count integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT warden_device_blocks_linked_account_count_nonnegative CHECK (
    linked_account_count >= 0
  ),
  CONSTRAINT warden_device_blocks_revoked_session_count_nonnegative CHECK (
    revoked_session_count >= 0
  ),
  CONSTRAINT warden_device_blocks_revoked_ticket_count_nonnegative CHECK (
    revoked_ticket_count >= 0
  )
);

CREATE INDEX warden_device_blocks_subject_created_idx
  ON warden_device_blocks (device_subject_id, created_at DESC);

CREATE TABLE warden_device_restricted_evidence (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_subject_id uuid NOT NULL REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  purpose text NOT NULL,
  evidence_kind text NOT NULL,
  key_id text NOT NULL,
  nonce bytea NOT NULL,
  ciphertext bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  CONSTRAINT warden_device_restricted_evidence_purpose_len CHECK (
    char_length(purpose) BETWEEN 1 AND 64
  ),
  CONSTRAINT warden_device_restricted_evidence_kind_len CHECK (
    char_length(evidence_kind) BETWEEN 1 AND 64
  ),
  CONSTRAINT warden_device_restricted_evidence_nonce_len CHECK (octet_length(nonce) = 12),
  CONSTRAINT warden_device_restricted_evidence_ciphertext_nonempty CHECK (
    octet_length(ciphertext) > 0
  ),
  CONSTRAINT warden_device_restricted_evidence_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX warden_device_restricted_evidence_expiry_idx
  ON warden_device_restricted_evidence (expires_at);
