-- Opt-in Global settings only. The existing radacct.acctstoptime index supports bounded scans.
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES
  ('accounting_purge_enabled', 'false'), ('accounting_purge_days', '90'), ('accounting_purge_interval', '60');