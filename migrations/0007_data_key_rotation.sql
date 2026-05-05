CREATE INDEX accounts_email_key_id_idx
  ON accounts (email_key_id);

CREATE INDEX account_private_metadata_key_id_idx
  ON account_private_metadata (key_id);

CREATE INDEX account_history_key_id_idx
  ON account_history (key_id);

CREATE INDEX warden_device_restricted_evidence_key_id_idx
  ON warden_device_restricted_evidence (key_id);

CREATE INDEX warden_code_artifacts_encrypted_key_id_idx
  ON warden_code_artifacts (encrypted_key_id);

CREATE TABLE data_key_rotation_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id text NOT NULL,
  operator_id text NOT NULL,
  table_name text NOT NULL,
  old_key_id text NOT NULL,
  new_key_id text NOT NULL,
  row_count bigint NOT NULL,
  missing_key_failures bigint NOT NULL DEFAULT 0,
  malformed_envelope_count bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT data_key_rotation_audit_job_id_len CHECK (char_length(job_id) BETWEEN 1 AND 80),
  CONSTRAINT data_key_rotation_audit_operator_id_len CHECK (
    char_length(operator_id) BETWEEN 1 AND 80
  ),
  CONSTRAINT data_key_rotation_audit_row_count_nonnegative CHECK (row_count >= 0),
  CONSTRAINT data_key_rotation_audit_missing_nonnegative CHECK (missing_key_failures >= 0),
  CONSTRAINT data_key_rotation_audit_malformed_nonnegative CHECK (malformed_envelope_count >= 0)
);

CREATE INDEX data_key_rotation_audit_created_idx
  ON data_key_rotation_audit (created_at DESC);

CREATE INDEX data_key_rotation_audit_job_idx
  ON data_key_rotation_audit (job_id, table_name);
