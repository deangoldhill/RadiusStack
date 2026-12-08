-- Extend the existing tenant state without changing the expiry of issued enrollments.
ALTER TABLE eap_tls_tenants
  ADD COLUMN enroll_ttl_minutes SMALLINT UNSIGNED NOT NULL DEFAULT 15 AFTER enabled,
  ADD COLUMN min_bundle_password_length TINYINT UNSIGNED NOT NULL DEFAULT 12 AFTER enroll_ttl_minutes,
  ADD CONSTRAINT ck_eap_tls_enroll_ttl CHECK (enroll_ttl_minutes BETWEEN 1 AND 1440),
  ADD CONSTRAINT ck_eap_tls_bundle_password_length CHECK (min_bundle_password_length BETWEEN 5 AND 30);
