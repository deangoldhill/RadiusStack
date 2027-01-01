CREATE TABLE IF NOT EXISTS radsec_client_exports (
    credential_set_id BIGINT NOT NULL PRIMARY KEY,
    envelope MEDIUMTEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    CONSTRAINT fk_radsec_client_exports_set FOREIGN KEY (credential_set_id)
        REFERENCES radsec_credential_sets(id) ON DELETE CASCADE
) ENGINE=InnoDB;
