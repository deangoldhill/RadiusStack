-- Local EAP-TLS HA cursor and public, authentication-only standby projection.
-- Exclude all three tables from generic HA SQL replay, full sync and app backup/restore.
CREATE TABLE IF NOT EXISTS eap_tls_ha_state (
  id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  source_generation BIGINT UNSIGNED NOT NULL DEFAULT 0,
  source_checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  applied_generation BIGINT UNSIGNED NOT NULL DEFAULT 0,
  applied_checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  roots_checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  published_roots_checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  CONSTRAINT ck_eap_tls_ha_state_singleton CHECK (id = 1)
) ENGINE=InnoDB;

INSERT INTO eap_tls_ha_state (id) VALUES (1) ON DUPLICATE KEY UPDATE id=VALUES(id);

CREATE TABLE IF NOT EXISTS eap_tls_ha_replica_tenants (
  tenant_id INT NOT NULL PRIMARY KEY,
  ca_certificate TEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS eap_tls_ha_replica_certificates (
  tenant_id INT NOT NULL,
  username VARCHAR(64) NOT NULL,
  credential_id INT UNSIGNED NOT NULL,
  fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  serial VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  UNIQUE KEY uq_eap_tls_ha_tenant_serial (tenant_id, serial),
  CONSTRAINT ck_eap_tls_ha_fingerprint CHECK (fingerprint_sha256 REGEXP '^[a-f0-9]{64}$'),
  CONSTRAINT ck_eap_tls_ha_serial CHECK (serial REGEXP '^[a-f0-9]{1,40}$')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
