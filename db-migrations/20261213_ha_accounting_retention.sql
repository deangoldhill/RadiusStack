-- Local exact-version proofs, never replicated by the generic HA SQL queue.
CREATE TABLE IF NOT EXISTS ha_accounting_retention_tombstones (
  radacctid BIGINT NOT NULL,
  digest BINARY(32) NOT NULL,
  acctuniqueid VARCHAR(32) NOT NULL,
  username VARCHAR(64) NOT NULL,
  tenant_id INT NULL,
  acctstoptime DATETIME NOT NULL,
  pending BOOLEAN NOT NULL,
  PRIMARY KEY (radacctid,digest),
  KEY accounting_pending (pending,acctstoptime,radacctid,digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
