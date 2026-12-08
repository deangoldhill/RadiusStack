CREATE TABLE IF NOT EXISTS saml_configuration (
    id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
    payload JSON NULL,
    CONSTRAINT ck_saml_configuration_singleton CHECK (id = 1)
) ENGINE=InnoDB;
INSERT IGNORE INTO saml_configuration (id, payload) VALUES (1, NULL);
