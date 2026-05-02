CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE account_status AS ENUM (
  'pending_verification',
  'active',
  'disabled',
  'deleted'
);

CREATE TYPE credential_kind AS ENUM (
  'password_argon2id'
);

CREATE TYPE verification_purpose AS ENUM (
  'email_login',
  'email_change',
  'account_recovery'
);

CREATE TYPE auth_audience AS ENUM (
  'fun_backend',
  'fun_editor',
  'game_launcher',
  'game_server',
  'cdn'
);

CREATE TYPE auth_capability AS ENUM (
  'read_entities',
  'read_components',
  'read_resources',
  'read_diagnostics',
  'control_runtime',
  'mutate_entities',
  'apply_scene_patch',
  'execute_server_code',
  'execute_client_code',
  'persist_iteration'
);

CREATE TYPE account_event_kind AS ENUM (
  'account_registered',
  'account_verified',
  'profile_updated',
  'password_changed',
  'login_succeeded',
  'login_failed',
  'ticket_issued',
  'ticket_revoked',
  'session_revoked',
  'account_deleted'
);

CREATE TABLE accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subject_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  status account_status NOT NULL DEFAULT 'pending_verification',
  email_lookup_hash bytea NOT NULL UNIQUE,
  email_ciphertext bytea NOT NULL,
  email_nonce bytea NOT NULL,
  email_key_id text NOT NULL,
  email_verified_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz NULL,
  CONSTRAINT accounts_email_lookup_hash_len CHECK (octet_length(email_lookup_hash) = 32),
  CONSTRAINT accounts_email_nonce_len CHECK (octet_length(email_nonce) = 12)
);

CREATE INDEX accounts_active_subject_idx ON accounts (subject_id) WHERE deleted_at IS NULL;
CREATE INDEX accounts_active_email_idx ON accounts (email_lookup_hash) WHERE deleted_at IS NULL;

CREATE TABLE account_credentials (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  kind credential_kind NOT NULL,
  password_hash text NOT NULL,
  password_needs_rehash boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT account_credentials_password_kind CHECK (kind = 'password_argon2id'),
  CONSTRAINT account_credentials_password_hash_len CHECK (char_length(password_hash) BETWEEN 60 AND 512)
);

CREATE TABLE account_profiles (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  display_name text NOT NULL,
  handle text NOT NULL UNIQUE,
  avatar_seed text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT account_profiles_display_name_len CHECK (char_length(display_name) BETWEEN 1 AND 64),
  CONSTRAINT account_profiles_handle_shape CHECK (handle ~ '^[a-z0-9_]{3,32}$')
);

CREATE TABLE email_verifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  purpose verification_purpose NOT NULL,
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NULL,
  attempt_count integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT email_verifications_token_hash_len CHECK (octet_length(token_hash) = 32),
  CONSTRAINT email_verifications_expiry_order CHECK (expires_at > created_at),
  CONSTRAINT email_verifications_attempt_count_nonnegative CHECK (attempt_count >= 0)
);

CREATE INDEX email_verifications_active_account_purpose_idx
  ON email_verifications (account_id, purpose, expires_at)
  WHERE consumed_at IS NULL;

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  session_token_hash bytea NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  last_used_at timestamptz NULL,
  CONSTRAINT sessions_token_hash_len CHECK (octet_length(session_token_hash) = 32),
  CONSTRAINT sessions_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX sessions_active_account_idx
  ON sessions (account_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE auth_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  session_id uuid NULL REFERENCES sessions(id) ON DELETE SET NULL,
  ticket_hash bytea NOT NULL UNIQUE,
  audience auth_audience NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  CONSTRAINT auth_tickets_hash_len CHECK (octet_length(ticket_hash) = 32),
  CONSTRAINT auth_tickets_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX auth_tickets_active_account_idx
  ON auth_tickets (account_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE auth_ticket_capabilities (
  ticket_id uuid NOT NULL REFERENCES auth_tickets(id) ON DELETE CASCADE,
  capability auth_capability NOT NULL,
  PRIMARY KEY (ticket_id, capability)
);

CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE role_capabilities (
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  capability auth_capability NOT NULL,
  PRIMARY KEY (role_id, capability)
);

CREATE TABLE account_roles (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, role_id)
);

INSERT INTO roles (name)
VALUES ('local_operator')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_capabilities (role_id, capability)
SELECT roles.id, capabilities.capability
FROM roles
CROSS JOIN (
  VALUES
    ('read_entities'::auth_capability),
    ('read_components'::auth_capability),
    ('read_resources'::auth_capability),
    ('read_diagnostics'::auth_capability),
    ('control_runtime'::auth_capability),
    ('mutate_entities'::auth_capability),
    ('apply_scene_patch'::auth_capability)
) AS capabilities(capability)
WHERE roles.name = 'local_operator'
ON CONFLICT DO NOTHING;

CREATE TABLE account_private_metadata (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  namespace text NOT NULL,
  schema_version integer NOT NULL,
  key_id text NOT NULL,
  nonce bytea NOT NULL,
  ciphertext bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (account_id, namespace),
  CONSTRAINT account_private_metadata_namespace_len CHECK (char_length(namespace) BETWEEN 1 AND 64),
  CONSTRAINT account_private_metadata_schema_version_positive CHECK (schema_version > 0),
  CONSTRAINT account_private_metadata_nonce_len CHECK (octet_length(nonce) = 12),
  CONSTRAINT account_private_metadata_ciphertext_nonempty CHECK (octet_length(ciphertext) > 0)
);

CREATE TABLE account_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  event_kind account_event_kind NOT NULL,
  key_id text NOT NULL,
  nonce bytea NOT NULL,
  ciphertext bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  actor_subject_id uuid NULL,
  correlation_id uuid NULL,
  CONSTRAINT account_history_nonce_len CHECK (octet_length(nonce) = 12),
  CONSTRAINT account_history_ciphertext_nonempty CHECK (octet_length(ciphertext) > 0)
);

CREATE INDEX account_history_account_created_idx ON account_history (account_id, created_at DESC);
CREATE INDEX account_history_kind_created_idx ON account_history (event_kind, created_at DESC);
