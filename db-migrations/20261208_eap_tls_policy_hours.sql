-- Change the former default for new links; issued links retain their stored expiry.
ALTER TABLE eap_tls_tenants
  DROP CONSTRAINT IF EXISTS ck_eap_tls_enroll_ttl,
  ALTER COLUMN enroll_ttl_minutes SET DEFAULT 1440,
  ADD CONSTRAINT ck_eap_tls_enroll_ttl CHECK (enroll_ttl_minutes BETWEEN 1 AND 10080);
UPDATE eap_tls_tenants SET enroll_ttl_minutes = 1440 WHERE enroll_ttl_minutes = 15;
