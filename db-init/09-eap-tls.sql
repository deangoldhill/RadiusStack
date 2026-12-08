-- EAP-TLS feature state is off by default and bound to an existing tenant and credential row.
CREATE TABLE IF NOT EXISTS eap_tls_tenants (
  tenant_id INT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  enroll_ttl_minutes SMALLINT UNSIGNED NOT NULL DEFAULT 1440,
  min_bundle_password_length TINYINT UNSIGNED NOT NULL DEFAULT 12,
  ca_certificate TEXT CHARACTER SET ascii COLLATE ascii_bin NULL,
  encrypted_ca_key TEXT CHARACTER SET ascii COLLATE ascii_bin NULL,
  PRIMARY KEY (tenant_id),
  CONSTRAINT fk_eap_tls_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT ck_eap_tls_enroll_ttl CHECK (enroll_ttl_minutes BETWEEN 1 AND 10080),
  CONSTRAINT ck_eap_tls_bundle_password_length CHECK (min_bundle_password_length BETWEEN 5 AND 30),
  CONSTRAINT ck_eap_tls_tenant_ca CHECK ((ca_certificate IS NULL) = (encrypted_ca_key IS NULL) AND (enabled = 0 OR ca_certificate IS NOT NULL))
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS eap_tls_users (
  tenant_id INT NOT NULL,
  username VARCHAR(64) NOT NULL,
  credential_id INT UNSIGNED NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, username),
  UNIQUE KEY uq_eap_tls_credential (credential_id),
  CONSTRAINT fk_eap_tls_user_tenant FOREIGN KEY (tenant_id) REFERENCES eap_tls_tenants(tenant_id) ON DELETE CASCADE,
  CONSTRAINT fk_eap_tls_user_credential FOREIGN KEY (credential_id) REFERENCES radcheck(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS eap_tls_enrollments (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  username VARCHAR(64) NOT NULL,
  token_hash BINARY(32) NOT NULL,
  label VARCHAR(128) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  consumed_at DATETIME(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_eap_tls_enrollment_hash (token_hash),
  UNIQUE KEY uq_eap_tls_enrollment_owner (tenant_id, username, id),
  CONSTRAINT fk_eap_tls_enrollment_user FOREIGN KEY (tenant_id, username) REFERENCES eap_tls_users(tenant_id, username) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS eap_tls_certificates (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  username VARCHAR(64) NOT NULL,
  enrollment_id BIGINT UNSIGNED NOT NULL,
  fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  serial VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  label VARCHAR(128) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_eap_tls_certificate_enrollment (enrollment_id),
  UNIQUE KEY uq_eap_tls_fingerprint (fingerprint_sha256),
  UNIQUE KEY uq_eap_tls_tenant_serial (tenant_id, serial),
  KEY idx_eap_tls_certificate_owner (tenant_id, username, enrollment_id),
  CONSTRAINT fk_eap_tls_certificate_enrollment FOREIGN KEY (tenant_id, username, enrollment_id)
    REFERENCES eap_tls_enrollments(tenant_id, username, id) ON DELETE CASCADE,
  CONSTRAINT ck_eap_tls_fingerprint CHECK (fingerprint_sha256 REGEXP '^[a-f0-9]{64}$'),
  CONSTRAINT ck_eap_tls_serial CHECK (serial REGEXP '^[a-f0-9]{1,40}$')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- No rename endpoint exists in 6.3.0. If a credential is renamed, moved or
-- repurposed by another workflow, invalidate its enrollment codes and certs.
CREATE TRIGGER IF NOT EXISTS eap_tls_invalidate_renamed_credential AFTER UPDATE ON radcheck FOR EACH ROW
  DELETE FROM eap_tls_users WHERE credential_id = OLD.id
    AND (BINARY OLD.username <> BINARY NEW.username OR OLD.tenant_id <> NEW.tenant_id OR BINARY OLD.attribute <> BINARY NEW.attribute);
