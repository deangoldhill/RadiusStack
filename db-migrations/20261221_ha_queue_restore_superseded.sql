-- Retain the original SQL and values, but never deliver configuration that a
-- committed authoritative PKI restore replaced. NULL means still deliverable.
ALTER TABLE ha_queue
    ADD COLUMN IF NOT EXISTS superseded_by_restore_id CHAR(32) NULL DEFAULT NULL,
    ADD INDEX IF NOT EXISTS idx_ha_queue_deliverable (superseded_by_restore_id, id);