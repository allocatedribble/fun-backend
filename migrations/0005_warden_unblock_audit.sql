ALTER TABLE warden_account_blocks
  ADD COLUMN lifted_at timestamptz,
  ADD COLUMN lifted_by_account_id uuid REFERENCES accounts(id);

CREATE INDEX warden_account_blocks_lifted_idx
  ON warden_account_blocks(lifted_at)
  WHERE lifted_at IS NOT NULL;
