-- Older versions marked these operations ineligible for replay. Prune only
-- previously tagged rows; do not infer retirement from pending SQL or queue IDs.
-- Keep the nullable legacy column so older senders can still read the schema.
DELETE FROM ha_queue WHERE superseded_by_restore_id IS NOT NULL;
