ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_artifacts_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_artifacts_write';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_artifacts_raw_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_reports_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_reports_generate';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_benchmarks_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_dx12_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_datasets_read';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_datasets_write';
ALTER TYPE auth_capability ADD VALUE IF NOT EXISTS 'observer_diagnostics_live';

CREATE TABLE observer_retention_policies (
  retention_class text PRIMARY KEY,
  retain_days integer NOT NULL,
  raw_access_allowed boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT observer_retention_class_shape CHECK (retention_class ~ '^[a-z][a-z0-9_]{1,63}$'),
  CONSTRAINT observer_retention_days_positive CHECK (retain_days BETWEEN 1 AND 3650)
);

INSERT INTO observer_retention_policies (retention_class, retain_days, raw_access_allowed)
VALUES
  ('ephemeral', 7, false),
  ('short', 30, false),
  ('project_history', 365, false),
  ('release_evidence', 1095, true)
ON CONFLICT (retention_class) DO NOTHING;

CREATE TABLE observer_artifacts (
  artifact_id text PRIMARY KEY,
  source_project text NOT NULL,
  artifact_kind text NOT NULL,
  object_key text NOT NULL UNIQUE,
  original_digest text NOT NULL,
  byte_len bigint NOT NULL,
  captured_at timestamptz NOT NULL DEFAULT now(),
  redaction jsonb NOT NULL,
  payload_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  retention_class text NOT NULL REFERENCES observer_retention_policies(retention_class),
  registered_by_account_id uuid NULL REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT observer_artifact_id_shape CHECK (artifact_id ~ '^[a-z][a-z0-9_-]{1,127}$'),
  CONSTRAINT observer_artifact_digest_shape CHECK (original_digest ~ '^[a-z0-9:_-]{16,256}$'),
  CONSTRAINT observer_artifact_byte_len_nonnegative CHECK (byte_len >= 0),
  CONSTRAINT observer_artifact_object_key_relative CHECK (object_key !~ '(^/|\\|\\.\\.)')
);

CREATE INDEX observer_artifacts_kind_captured_idx
  ON observer_artifacts (source_project, artifact_kind, captured_at DESC);

CREATE INDEX observer_artifacts_registered_by_idx
  ON observer_artifacts (registered_by_account_id, created_at DESC)
  WHERE registered_by_account_id IS NOT NULL;

CREATE TABLE observer_datasets (
  dataset_id text PRIMARY KEY,
  name text NOT NULL,
  entity_family text NOT NULL,
  parquet_object_key text NOT NULL UNIQUE,
  row_count bigint NOT NULL,
  artifact_id text NULL REFERENCES observer_artifacts(artifact_id) ON DELETE SET NULL,
  registered_by_account_id uuid NULL REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT observer_dataset_id_shape CHECK (dataset_id ~ '^[a-z][a-z0-9_-]{1,127}$'),
  CONSTRAINT observer_dataset_name_len CHECK (char_length(name) BETWEEN 1 AND 128),
  CONSTRAINT observer_dataset_row_count_nonnegative CHECK (row_count >= 0),
  CONSTRAINT observer_dataset_object_key_relative CHECK (parquet_object_key !~ '(^/|\\|\\.\\.)')
);

CREATE INDEX observer_datasets_family_created_idx
  ON observer_datasets (entity_family, created_at DESC);

CREATE TABLE observer_reports (
  report_id text PRIMARY KEY,
  report_kind text NOT NULL,
  title text NOT NULL,
  report_object_key text NOT NULL UNIQUE,
  redaction jsonb NOT NULL,
  generated_by_account_id uuid NULL REFERENCES accounts(id) ON DELETE SET NULL,
  generated_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT observer_report_id_shape CHECK (report_id ~ '^[a-z][a-z0-9_-]{1,127}$'),
  CONSTRAINT observer_report_title_len CHECK (char_length(title) BETWEEN 1 AND 160),
  CONSTRAINT observer_report_object_key_relative CHECK (report_object_key !~ '(^/|\\|\\.\\.)')
);

CREATE INDEX observer_reports_kind_generated_idx
  ON observer_reports (report_kind, generated_at DESC);

CREATE TABLE observer_jobs (
  job_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  job_kind text NOT NULL,
  status text NOT NULL,
  input_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  output_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  requested_by_account_id uuid NULL REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz NULL,
  CONSTRAINT observer_job_kind_shape CHECK (job_kind ~ '^[a-z][a-z0-9_]{1,63}$'),
  CONSTRAINT observer_job_status_shape CHECK (status ~ '^[a-z][a-z0-9_]{1,63}$')
);

CREATE INDEX observer_jobs_status_created_idx
  ON observer_jobs (status, created_at DESC);
