CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX account_profiles_display_name_trgm_idx
  ON account_profiles USING gin (display_name gin_trgm_ops);

CREATE INDEX account_profiles_handle_trgm_idx
  ON account_profiles USING gin (handle gin_trgm_ops);

CREATE INDEX accounts_admin_status_subject_idx
  ON accounts(status, subject_id)
  WHERE deleted_at IS NULL;

CREATE INDEX warden_account_device_links_active_account_seen_idx
  ON warden_account_device_links(account_id, last_seen_at DESC, device_subject_id)
  WHERE unlinked_at IS NULL;

CREATE INDEX warden_account_device_links_active_subject_account_idx
  ON warden_account_device_links(device_subject_id, account_id)
  WHERE unlinked_at IS NULL;

CREATE INDEX warden_flags_open_account_reason_idx
  ON warden_flags(account_id, reason_class, created_at DESC)
  WHERE status = 'open'::warden_flag_status;

CREATE INDEX warden_flags_open_reason_account_idx
  ON warden_flags(reason_class, account_id)
  WHERE status = 'open'::warden_flag_status;

CREATE INDEX warden_admin_audit_target_account_created_idx
  ON warden_admin_audit_events(target_account_id, created_at DESC)
  WHERE target_account_id IS NOT NULL;
