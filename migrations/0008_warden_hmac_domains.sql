ALTER TABLE warden_challenges
  ADD COLUMN challenge_nonce_hash_key_id text NOT NULL DEFAULT 'warden:challenge_nonce:v1';

ALTER TABLE warden_challenges
  ALTER COLUMN challenge_hash_key_id SET DEFAULT 'warden:challenge_id:v1';

ALTER TABLE warden_attestations
  ALTER COLUMN challenge_hash_key_id SET DEFAULT 'warden:challenge_id:v1';

ALTER TABLE warden_device_subjects
  ALTER COLUMN subject_digest_key_id SET DEFAULT 'warden:device_lookup:v1';

ALTER TABLE warden_device_signal_digests
  ALTER COLUMN digest_key_id SET DEFAULT 'warden:device_lookup:v1';
