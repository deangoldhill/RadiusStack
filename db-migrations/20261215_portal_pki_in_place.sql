-- Node-local transaction receipts; never included in portal backups or HA Full Sync.
CREATE TABLE IF NOT EXISTS portal_pki_restore_receipts (
    restore_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    bundle_sha CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    db_sha CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    ha BOOLEAN NOT NULL,
    committed_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;
