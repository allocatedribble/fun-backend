CREATE TABLE idempotency_records (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  action text NOT NULL,
  idempotency_key text NOT NULL,
  response jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT idempotency_records_action_len CHECK (char_length(action) BETWEEN 1 AND 160),
  CONSTRAINT idempotency_records_key_len CHECK (char_length(idempotency_key) BETWEEN 8 AND 128),
  CONSTRAINT idempotency_records_completed_has_response CHECK (
    (completed_at IS NULL AND response IS NULL)
    OR (completed_at IS NOT NULL AND response IS NOT NULL)
  ),
  CONSTRAINT idempotency_records_key_shape CHECK (idempotency_key ~ '^[A-Za-z0-9_.:-]+$')
);

CREATE UNIQUE INDEX idempotency_records_actor_action_key_idx
  ON idempotency_records(actor_account_id, action, idempotency_key);

CREATE INDEX idempotency_records_created_idx
  ON idempotency_records(created_at DESC);
