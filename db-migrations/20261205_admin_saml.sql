CREATE TABLE IF NOT EXISTS admin_saml (
    admin_id INT NOT NULL PRIMARY KEY,
    issuer VARBINARY(512) NOT NULL,
    subject VARBINARY(512) NOT NULL,
    UNIQUE KEY uq_admin_saml_identity (issuer, subject),
    CONSTRAINT fk_admin_saml_admin FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
) ENGINE=InnoDB;
