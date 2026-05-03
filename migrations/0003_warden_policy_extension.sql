CREATE TYPE warden_device_subject_status AS ENUM (
  'active',
  'watch',
  'quarantined',
  'blocked',
  'revoked'
);

CREATE TYPE warden_signal_kind AS ENUM (
  'tpm_device_key',
  'tpm_attestation_public',
  'warden_install_secret',
  'smbios_system_uuid',
  'smbios_baseboard_serial',
  'smbios_bios_serial',
  'smbios_chassis_serial',
  'cpu_platform_bucket',
  'storage_device_serial',
  'storage_nvme_eui_or_nguid',
  'gpu_adapter_identity',
  'network_adapter_identity',
  'os_machine_guid',
  'os_install_instance',
  'warden_service_instance'
);

CREATE TYPE warden_signal_stability AS ENUM (
  'hardware_anchored',
  'hardware_likely_stable',
  'install_stable',
  'session_stable',
  'volatile'
);

CREATE TYPE warden_signal_confidence AS ENUM (
  'strong',
  'medium',
  'weak',
  'context_only'
);

CREATE TYPE warden_flag_status AS ENUM (
  'open',
  'confirmed',
  'cleared',
  'expired'
);

CREATE TYPE warden_flag_severity AS ENUM (
  'info',
  'watch',
  'suspicious',
  'high_confidence',
  'policy_blocking'
);

CREATE TYPE warden_block_scope AS ENUM (
  'account',
  'device_subject',
  'device_subject_linked_accounts'
);

CREATE TYPE warden_artifact_status AS ENUM (
  'uploaded',
  'queued',
  'analyzed',
  'quarantined',
  'rejected',
  'deleted'
);

ALTER TABLE warden_device_subjects
  DROP CONSTRAINT IF EXISTS warden_device_subjects_confidence_score_range;

ALTER TABLE warden_device_subjects
  ALTER COLUMN confidence_score TYPE integer;

ALTER TABLE warden_device_subjects
  ADD CONSTRAINT warden_device_subjects_confidence_score_range CHECK (
    confidence_score >= 0 AND confidence_score <= 1000
  );

ALTER TABLE warden_device_subjects
  ADD COLUMN subject_digest_key_id text NOT NULL DEFAULT 'server_warden_lookup_key:v1',
  ADD COLUMN status warden_device_subject_status NOT NULL DEFAULT 'active',
  ADD COLUMN strong_signal_count integer NOT NULL DEFAULT 0,
  ADD COLUMN medium_signal_count integer NOT NULL DEFAULT 0,
  ADD COLUMN weak_signal_count integer NOT NULL DEFAULT 0,
  ADD COLUMN blocked_by_account_id uuid REFERENCES accounts(id),
  ADD COLUMN block_reason_class text,
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX warden_device_subjects_status_idx
  ON warden_device_subjects(status, last_seen_at DESC);

ALTER TABLE warden_device_signal_digests
  DROP CONSTRAINT IF EXISTS warden_device_signal_digests_pkey,
  DROP CONSTRAINT IF EXISTS warden_device_signal_digests_digest_len,
  DROP CONSTRAINT IF EXISTS warden_device_signal_digests_quality_weight_range;

ALTER TABLE warden_device_signal_digests
  RENAME COLUMN signal_kind TO legacy_signal_kind;

ALTER TABLE warden_device_signal_digests
  RENAME COLUMN signal_digest TO legacy_signal_digest;

ALTER TABLE warden_device_signal_digests
  ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN signal_kind warden_signal_kind,
  ADD COLUMN stability warden_signal_stability,
  ADD COLUMN confidence warden_signal_confidence,
  ADD COLUMN digest bytea,
  ADD COLUMN digest_key_id text,
  ADD COLUMN source_version text,
  ADD COLUMN seen_count bigint NOT NULL DEFAULT 1;

UPDATE warden_device_signal_digests
SET signal_kind = CASE legacy_signal_kind::text
    WHEN 'device_key_public' THEN 'tpm_device_key'::warden_signal_kind
    WHEN 'tpm_attested_public_material' THEN 'tpm_attestation_public'::warden_signal_kind
    WHEN 'warden_install_continuity' THEN 'warden_install_secret'::warden_signal_kind
    WHEN 'firmware_dmi_bundle' THEN 'smbios_system_uuid'::warden_signal_kind
    WHEN 'cpu_platform_bucket' THEN 'cpu_platform_bucket'::warden_signal_kind
    WHEN 'storage_device_bundle' THEN 'storage_device_serial'::warden_signal_kind
    WHEN 'storage_boot_volume' THEN 'storage_nvme_eui_or_nguid'::warden_signal_kind
    WHEN 'gpu_adapter_bundle' THEN 'gpu_adapter_identity'::warden_signal_kind
    WHEN 'network_adapter_bundle' THEN 'network_adapter_identity'::warden_signal_kind
    WHEN 'os_install_instance' THEN 'os_install_instance'::warden_signal_kind
    ELSE 'warden_service_instance'::warden_signal_kind
  END,
  stability = 'session_stable'::warden_signal_stability,
  confidence = 'context_only'::warden_signal_confidence,
  digest = legacy_signal_digest,
  digest_key_id = 'legacy-v1',
  source_version = 'legacy-v1'
WHERE signal_kind IS NULL;

ALTER TABLE warden_device_signal_digests
  ALTER COLUMN signal_kind SET NOT NULL,
  ALTER COLUMN stability SET NOT NULL,
  ALTER COLUMN confidence SET NOT NULL,
  ALTER COLUMN digest SET NOT NULL,
  ALTER COLUMN digest_key_id SET NOT NULL,
  ALTER COLUMN source_version SET NOT NULL,
  ADD PRIMARY KEY (id),
  ADD CONSTRAINT warden_device_signal_digests_digest_len CHECK (octet_length(digest) = 32),
  ADD CONSTRAINT warden_device_signal_digests_kind_key_digest_unique UNIQUE (
    signal_kind,
    digest_key_id,
    digest
  );

CREATE INDEX warden_device_signal_subject_idx
  ON warden_device_signal_digests(device_subject_id, signal_kind);

ALTER TABLE warden_account_device_links
  DROP CONSTRAINT IF EXISTS warden_account_device_links_confidence_score_range;

ALTER TABLE warden_account_device_links
  ALTER COLUMN confidence_score TYPE integer;

ALTER TABLE warden_account_device_links
  ADD CONSTRAINT warden_account_device_links_confidence_score_range CHECK (
    confidence_score >= 0 AND confidence_score <= 1000
  );

ALTER TABLE warden_account_device_links
  ADD COLUMN seen_count bigint NOT NULL DEFAULT 1,
  ADD COLUMN last_attestation_id uuid,
  ADD COLUMN last_decision text;

CREATE INDEX warden_account_device_links_device_idx
  ON warden_account_device_links(device_subject_id, last_seen_at DESC);

CREATE INDEX warden_account_device_links_account_idx
  ON warden_account_device_links(account_id, last_seen_at DESC);

CREATE TABLE warden_attestations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  device_subject_id uuid REFERENCES warden_device_subjects(id) ON DELETE SET NULL,
  challenge_id_hash bytea NOT NULL,
  challenge_hash_key_id text NOT NULL,
  package_digest bytea NOT NULL,
  executable_digest bytea NOT NULL,
  policy_mode text NOT NULL,
  decision text NOT NULL,
  reason_class text NOT NULL,
  device_confidence_score integer NOT NULL DEFAULT 0,
  service_health text NOT NULL,
  driver_health text NOT NULL,
  process_protection text NOT NULL,
  protected_profile text,
  protected_bundle_digest bytea,
  protected_integrity_status text,
  event_counters jsonb NOT NULL DEFAULT '{}'::jsonb,
  compact_evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT warden_attestations_challenge_hash_len CHECK (octet_length(challenge_id_hash) = 32),
  CONSTRAINT warden_attestations_package_digest_len CHECK (octet_length(package_digest) = 32),
  CONSTRAINT warden_attestations_executable_digest_len CHECK (octet_length(executable_digest) = 32),
  CONSTRAINT warden_attestations_device_confidence_range CHECK (
    device_confidence_score >= 0 AND device_confidence_score <= 1000
  ),
  CONSTRAINT warden_attestations_protected_bundle_digest_len CHECK (
    protected_bundle_digest IS NULL OR octet_length(protected_bundle_digest) = 32
  )
);

CREATE INDEX warden_attestations_account_idx
  ON warden_attestations(account_id, created_at DESC);

CREATE INDEX warden_attestations_device_idx
  ON warden_attestations(device_subject_id, created_at DESC);

CREATE INDEX warden_attestations_decision_idx
  ON warden_attestations(decision, reason_class, created_at DESC);

CREATE TABLE warden_code_artifacts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  uploaded_by_account_id uuid NOT NULL REFERENCES accounts(id),
  status warden_artifact_status NOT NULL DEFAULT 'uploaded',
  original_filename_redacted text NOT NULL,
  byte_len bigint NOT NULL CHECK (byte_len > 0 AND byte_len <= 16777216),
  blake3_digest bytea NOT NULL UNIQUE,
  sha256_digest bytea NOT NULL,
  encrypted_key_id text NOT NULL,
  encrypted_nonce bytea NOT NULL,
  encrypted_ciphertext bytea NOT NULL,
  static_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  analysis_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  CONSTRAINT warden_code_artifacts_blake3_digest_len CHECK (octet_length(blake3_digest) = 32),
  CONSTRAINT warden_code_artifacts_sha256_digest_len CHECK (octet_length(sha256_digest) = 32),
  CONSTRAINT warden_code_artifacts_nonce_len CHECK (octet_length(encrypted_nonce) = 12),
  CONSTRAINT warden_code_artifacts_ciphertext_nonempty CHECK (octet_length(encrypted_ciphertext) > 0)
);

CREATE INDEX warden_code_artifacts_status_idx
  ON warden_code_artifacts(status, created_at DESC);

CREATE TABLE warden_flags (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid REFERENCES accounts(id) ON DELETE CASCADE,
  device_subject_id uuid REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  attestation_id uuid REFERENCES warden_attestations(id) ON DELETE SET NULL,
  artifact_id uuid REFERENCES warden_code_artifacts(id) ON DELETE SET NULL,
  severity warden_flag_severity NOT NULL,
  status warden_flag_status NOT NULL DEFAULT 'open',
  reason_class text NOT NULL,
  source text NOT NULL,
  summary text NOT NULL,
  created_by_account_id uuid REFERENCES accounts(id),
  cleared_by_account_id uuid REFERENCES accounts(id),
  cleared_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX warden_flags_account_idx
  ON warden_flags(account_id, status, severity, created_at DESC);

CREATE INDEX warden_flags_device_idx
  ON warden_flags(device_subject_id, status, severity, created_at DESC);

CREATE TABLE warden_blocks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scope warden_block_scope NOT NULL,
  account_id uuid REFERENCES accounts(id) ON DELETE CASCADE,
  device_subject_id uuid REFERENCES warden_device_subjects(id) ON DELETE CASCADE,
  reason_class text NOT NULL,
  evidence_flag_id uuid REFERENCES warden_flags(id) ON DELETE SET NULL,
  created_by_account_id uuid NOT NULL REFERENCES accounts(id),
  active boolean NOT NULL DEFAULT true,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  lifted_at timestamptz,
  lifted_by_account_id uuid REFERENCES accounts(id),
  CHECK (account_id IS NOT NULL OR device_subject_id IS NOT NULL)
);

CREATE INDEX warden_blocks_active_account_idx
  ON warden_blocks(account_id)
  WHERE active = true;

CREATE INDEX warden_blocks_active_device_idx
  ON warden_blocks(device_subject_id)
  WHERE active = true;

CREATE TABLE warden_account_blocks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_subject_id uuid REFERENCES warden_device_subjects(id) ON DELETE SET NULL,
  block_id uuid REFERENCES warden_blocks(id) ON DELETE CASCADE,
  reason_class text NOT NULL,
  created_by_account_id uuid NOT NULL REFERENCES accounts(id),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX warden_account_blocks_active_account_idx
  ON warden_account_blocks(account_id)
  WHERE active = true;

CREATE INDEX warden_account_blocks_device_idx
  ON warden_account_blocks(device_subject_id, created_at DESC);

CREATE TABLE warden_admin_audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_account_id uuid NOT NULL REFERENCES accounts(id),
  action text NOT NULL,
  target_account_id uuid REFERENCES accounts(id),
  target_device_subject_id uuid REFERENCES warden_device_subjects(id),
  target_artifact_id uuid REFERENCES warden_code_artifacts(id),
  request_id uuid,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX warden_admin_audit_actor_idx
  ON warden_admin_audit_events(actor_account_id, created_at DESC);
