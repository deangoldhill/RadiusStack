-- Exact version markers are durable and are never copied by generic HA sync.
CREATE TABLE IF NOT EXISTS ha_log_retention_tombstones (
    log_table ENUM('radpostauth','admin_audit_log') NOT NULL,
    log_id BIGINT NOT NULL,
    digest BINARY(32) NOT NULL,
    legacy_digest BINARY(32) NOT NULL,
    event_time DATETIME(6) NOT NULL,
    pending TINYINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (log_table,log_id,digest),
    KEY log_retention_legacy (log_table,log_id,legacy_digest),
    KEY log_retention_pending (log_table,pending,event_time,log_id,digest)
) ENGINE=InnoDB;
