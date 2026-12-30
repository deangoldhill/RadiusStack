-- Node-local progress for configuration-only HA sync. Never copied by Full Sync.
CREATE TABLE IF NOT EXISTS ha_config_sync_job (
  id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  run_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  epoch CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  peer VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  receiver_epoch CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  phase VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  total INT UNSIGNED NOT NULL DEFAULT 0,
  applied INT UNSIGNED NOT NULL DEFAULT 0,
  conflicts INT UNSIGNED NOT NULL DEFAULT 0,
  after_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  through_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  error VARCHAR(255) NULL
) ENGINE=InnoDB;

-- The latest typed receipt per peer makes an acknowledgement lost after
-- commit retryable without reapplying writes or using ordinary/log cursors.
CREATE TABLE IF NOT EXISTS ha_config_sync_receipt (
  source_peer VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  run_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  last_id BIGINT UNSIGNED NOT NULL,
  digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  outcomes JSON NOT NULL
) ENGINE=InnoDB;
