ALTER TABLE backup_jobs
  ADD COLUMN IF NOT EXISTS include_certificates BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS private_key_passphrase_sealed TEXT NULL;
