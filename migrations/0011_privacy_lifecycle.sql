ALTER TABLE warden_admin_audit_events
  DROP CONSTRAINT IF EXISTS warden_admin_audit_events_target_artifact_id_fkey;

ALTER TABLE warden_admin_audit_events
  ADD CONSTRAINT warden_admin_audit_events_target_artifact_id_fkey
  FOREIGN KEY (target_artifact_id)
  REFERENCES warden_code_artifacts(id)
  ON DELETE SET NULL;

CREATE INDEX sessions_lifecycle_terminal_idx
  ON sessions ((COALESCE(revoked_at, expires_at)));

CREATE INDEX auth_tickets_lifecycle_terminal_idx
  ON auth_tickets ((COALESCE(revoked_at, expires_at)));

CREATE INDEX email_verifications_lifecycle_terminal_idx
  ON email_verifications ((COALESCE(consumed_at, expires_at)));

CREATE INDEX warden_challenges_lifecycle_terminal_idx
  ON warden_challenges ((COALESCE(consumed_at, expires_at)));

CREATE INDEX warden_admin_audit_created_idx
  ON warden_admin_audit_events (created_at);

CREATE INDEX warden_code_artifacts_created_idx
  ON warden_code_artifacts (created_at);
