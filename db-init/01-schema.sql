CREATE TABLE IF NOT EXISTS radcheck ( id int(11) unsigned NOT NULL auto_increment, username varchar(64) NOT NULL default '', attribute varchar(64)  NOT NULL default '', op char(2) NOT NULL default '==', value varchar(253) NOT NULL default '', PRIMARY KEY  (id), KEY username (username(32)) );

CREATE TABLE IF NOT EXISTS radreply ( id int(11) unsigned NOT NULL auto_increment, username varchar(64) NOT NULL default '', attribute varchar(64) NOT NULL default '', op char(2) NOT NULL default '=', value varchar(253) NOT NULL default '', PRIMARY KEY  (id), KEY username (username(32)) );
CREATE TABLE IF NOT EXISTS radgroupcheck ( id int(11) unsigned NOT NULL auto_increment, groupname varchar(64) NOT NULL default '', attribute varchar(64)  NOT NULL default '', op char(2) NOT NULL default '==', value varchar(253)  NOT NULL default '', PRIMARY KEY  (id), KEY groupname (groupname(32)) );
CREATE TABLE IF NOT EXISTS radgroupreply ( id int(11) unsigned NOT NULL auto_increment, groupname varchar(64) NOT NULL default '', attribute varchar(64)  NOT NULL default '=', op char(2) NOT NULL default '=', value varchar(253)  NOT NULL default '', PRIMARY KEY  (id), KEY groupname (groupname(32)) );
CREATE TABLE IF NOT EXISTS radusergroup ( id int(11) unsigned NOT NULL auto_increment, username varchar(64) NOT NULL default '', groupname varchar(64) NOT NULL default '', priority int(11) NOT NULL default '1', PRIMARY KEY  (id), KEY username (username(32)) );
CREATE TABLE IF NOT EXISTS radacct ( radacctid bigint(21) NOT NULL auto_increment, acctsessionid varchar(64) NOT NULL default '', acctuniqueid varchar(32) NOT NULL default '', username varchar(64) NOT NULL default '', realm varchar(64) default '', nasipaddress varchar(15) NOT NULL default '', nasportid varchar(32) default NULL, nasporttype varchar(32) default NULL, acctstarttime datetime NULL default NULL, acctupdatetime datetime NULL default NULL, acctstoptime datetime NULL default NULL, acctinterval int(12) default NULL, acctsessiontime int(12) unsigned default NULL, acctauthentic varchar(32) default NULL, connectinfo_start varchar(128) default NULL, connectinfo_stop varchar(128) default NULL, acctinputoctets bigint(20) default NULL, acctoutputoctets bigint(20) default NULL, calledstationid varchar(50) NOT NULL default '', callingstationid varchar(50) NOT NULL default '', acctterminatecause varchar(32) NOT NULL default '', servicetype varchar(32) default NULL, framedprotocol varchar(32) default NULL, framedipaddress varchar(15) NOT NULL default '', framedipv6address varchar(45) NOT NULL default '', framedipv6prefix varchar(45) NOT NULL default '', framedinterfaceid varchar(44) NOT NULL default '', delegatedipv6prefix varchar(45) NOT NULL default '', PRIMARY KEY (radacctid), UNIQUE KEY acctuniqueid (acctuniqueid), KEY username (username(32)), KEY framedipaddress (framedipaddress), KEY acctsessionid (acctsessionid(32)), KEY acctsessiontime (acctsessiontime), KEY acctstarttime (acctstarttime), KEY acctinterval (acctinterval), KEY acctstoptime (acctstoptime), KEY nasipaddress (nasipaddress) );
CREATE TABLE IF NOT EXISTS radpostauth ( id int(11) NOT NULL auto_increment, username varchar(64) NOT NULL default '', pass varchar(64) NOT NULL default '', reply varchar(32) NOT NULL default '', authdate timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6), class varchar(64) NOT NULL default '', nasipaddress varchar(15) NOT NULL default '', callingstationid varchar(50) NOT NULL default '', calledstationid varchar(50) NOT NULL default '', replymessage varchar(255) NOT NULL default '', origin_node TINYINT UNSIGNED NULL DEFAULT NULL, PRIMARY KEY  (id), KEY username (username(32)), KEY class (class), KEY idx_radpostauth_authdate (authdate), KEY idx_radpostauth_reply (reply) );
CREATE TABLE IF NOT EXISTS nas ( id int(10) NOT NULL auto_increment, nasname varchar(128) NOT NULL, shortname varchar(32) default NULL, type varchar(30) default 'other', ports int(5) default NULL, secret varchar(60) NOT NULL default 'secret', server varchar(64) default NULL, community varchar(50) default NULL, description varchar(200) default 'RADIUS Client', PRIMARY KEY  (id), KEY nasname (nasname) );

CREATE TABLE IF NOT EXISTS admins ( id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(50) UNIQUE NOT NULL, password_hash VARCHAR(255) NOT NULL, require_password_change BOOLEAN DEFAULT FALSE, two_factor_enabled BOOLEAN DEFAULT FALSE, two_factor_secret VARCHAR(100), two_factor_setup_complete BOOLEAN DEFAULT FALSE, api_key VARCHAR(100) UNIQUE, permissions JSON NOT NULL, last_login_at DATETIME(6) NULL );
CREATE TABLE IF NOT EXISTS admin_saml (
    admin_id INT NOT NULL PRIMARY KEY,
    issuer VARBINARY(512) NOT NULL,
    subject VARBINARY(512) NOT NULL,
    idp_group_managed BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE KEY uq_admin_saml_identity (issuer, subject),
    CONSTRAINT fk_admin_saml_admin FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS saml_configuration (
    id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
    payload JSON NULL,
    CONSTRAINT ck_saml_configuration_singleton CHECK (id = 1)
) ENGINE=InnoDB;
INSERT IGNORE INTO saml_configuration (id, payload) VALUES (1, NULL);
CREATE TABLE IF NOT EXISTS settings ( setting_key VARCHAR(50) PRIMARY KEY, setting_value TEXT );

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    admin_username VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP(6) DEFAULT CURRENT_TIMESTAMP(6),
    origin VARCHAR(10) NOT NULL,
    action TEXT NOT NULL,
    result VARCHAR(20) NOT NULL,
    details TEXT,
    ip_address VARCHAR(50),
    KEY idx_admin (admin_username),
    KEY idx_timestamp (timestamp),
    KEY idx_result (result)
);

INSERT INTO settings (setting_key, setting_value) VALUES ('enforce_2fa', 'false') ON DUPLICATE KEY UPDATE setting_key=setting_key;
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('ui_theme', 'blue');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES
  ('accounting_purge_enabled', 'false'), ('accounting_purge_days', '90'), ('accounting_purge_interval', '60');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('mac_auth_autocreate', 'false');


INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_enabled', 'false');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_host', '');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_port', '514');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_protocol', 'udp');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_send_audit', 'false');
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('syslog_send_authlogs', 'false');

CREATE TABLE IF NOT EXISTS syslog_auth_checkpoint (
  id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  last_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
);

CREATE TABLE IF NOT EXISTS plans (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) UNIQUE,
  data_limit_mb INT DEFAULT 0,
  time_limit_seconds INT DEFAULT 0,
  reset_period ENUM('daily', 'weekly', 'monthly', 'never') DEFAULT 'never'
);

CREATE TABLE IF NOT EXISTS user_plans (
  username VARCHAR(64) PRIMARY KEY,
  plan_id INT,
  manual_reset_date DATETIME,
  FOREIGN KEY (plan_id) REFERENCES plans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_plan_usage (
  username VARCHAR(64) PRIMARY KEY,
  cycle_started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  base_input_octets BIGINT UNSIGNED NOT NULL DEFAULT 0,
  base_output_octets BIGINT UNSIGNED NOT NULL DEFAULT 0,
  base_session_seconds BIGINT UNSIGNED NOT NULL DEFAULT 0,
  KEY idx_cycle_started_at (cycle_started_at)
);


CREATE TABLE IF NOT EXISTS user_totp (
    username varchar(64) NOT NULL,
    enabled tinyint(1) NOT NULL DEFAULT 0,
    secret varchar(64) DEFAULT NULL,
    pending_secret varchar(64) DEFAULT NULL,
    enrolled_at datetime DEFAULT NULL,
    enrollment_code_hash varchar(255) DEFAULT NULL,
    enrollment_expires_at datetime DEFAULT NULL,
    created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (username),
    KEY idx_user_totp_enabled (enabled)
);


-- MAC Authentication support
CREATE TABLE IF NOT EXISTS mac_auth_devices (
    mac_address VARCHAR(64) NOT NULL,
    mac_id VARCHAR(100) NOT NULL,
    vendor_name VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (mac_address),
    UNIQUE KEY uq_mac_auth_mac_id (mac_id),
    KEY idx_mac_auth_mac_id (mac_id)
);

-- Multi-tenancy is mandatory. Global is reserved for platform controls.
INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('multi_tenant_enabled', 'true');
CREATE TABLE IF NOT EXISTS tenants (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) NOT NULL UNIQUE, description VARCHAR(255) NOT NULL DEFAULT '', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
INSERT IGNORE INTO tenants (name, description) VALUES ('Default', 'Default operational tenant');
CREATE TABLE IF NOT EXISTS admin_tenants (admin_id INT NOT NULL, tenant_id INT NOT NULL, PRIMARY KEY (admin_id,tenant_id), FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE, FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE);
-- Tenant configuration is deliberately separate from platform settings. Never copy global values into this table at read time.
CREATE TABLE IF NOT EXISTS tenant_settings (
  tenant_id INT NOT NULL,
  setting_key VARCHAR(50) NOT NULL,
  setting_value TEXT NOT NULL,
  PRIMARY KEY (tenant_id, setting_key),
  CONSTRAINT fk_tenant_settings_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
ALTER TABLE admins ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE nas ADD COLUMN IF NOT EXISTS tenant_id INT NULL, ADD CONSTRAINT fk_nas_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT, ADD UNIQUE KEY uq_nas_tenant_ip (tenant_id,nasname);
ALTER TABLE nas ADD COLUMN IF NOT EXISTS dynamic_auth_attributes TEXT NOT NULL DEFAULT '["User-Name","Acct-Session-Id","NAS-IP-Address","NAS-Identifier","Calling-Station-Id","Framed-IP-Address","Profile-Reply-Attributes"]';
ALTER TABLE radcheck ADD COLUMN IF NOT EXISTS tenant_id INT NULL, ADD UNIQUE KEY uq_radcheck_username_attribute (username,attribute);
ALTER TABLE radreply ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE radusergroup ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE radgroupcheck ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE radgroupreply ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE plans ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE mac_auth_devices ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE user_plans ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE user_plan_usage ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE user_totp ADD COLUMN IF NOT EXISTS tenant_id INT NULL;
ALTER TABLE radacct ADD COLUMN IF NOT EXISTS tenant_id INT NULL, ADD KEY idx_radacct_tenant (tenant_id);
ALTER TABLE radacct ADD COLUMN IF NOT EXISTS nasidentifier VARCHAR(64) NOT NULL DEFAULT '', ADD KEY idx_radacct_nasidentifier (nasidentifier);
ALTER TABLE radpostauth ADD COLUMN IF NOT EXISTS tenant_id INT NULL, ADD KEY idx_radpostauth_tenant (tenant_id);
ALTER TABLE admin_audit_log ADD COLUMN IF NOT EXISTS tenant_id INT NULL, ADD KEY idx_audit_tenant (tenant_id);
-- Usernames stay globally unique; only non-identity names are tenant-scoped.
ALTER TABLE plans DROP INDEX name, ADD UNIQUE KEY uq_plans_tenant_name (tenant_id,name);
ALTER TABLE radgroupcheck ADD UNIQUE KEY uq_radgroupcheck_tenant_group_attribute_value (tenant_id,groupname,attribute,value);
ALTER TABLE radgroupreply ADD UNIQUE KEY uq_radgroupreply_tenant_group_attribute (tenant_id,groupname,attribute);

-- Migrate every former single-tenant operational row into Default before tenant IDs become mandatory.
SET @default_tenant_id = (SELECT id FROM tenants WHERE name = 'Default' LIMIT 1);
UPDATE nas SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radcheck SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radreply SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radusergroup SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radgroupcheck SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radgroupreply SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE plans SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE mac_auth_devices SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE user_plans SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE user_plan_usage SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE user_totp SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radacct SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
UPDATE radpostauth SET tenant_id = @default_tenant_id WHERE tenant_id IS NULL;
ALTER TABLE nas MODIFY tenant_id INT NOT NULL;
ALTER TABLE radcheck MODIFY tenant_id INT NOT NULL;
ALTER TABLE radreply MODIFY tenant_id INT NOT NULL;
ALTER TABLE radusergroup MODIFY tenant_id INT NOT NULL;
ALTER TABLE radgroupcheck MODIFY tenant_id INT NOT NULL;
ALTER TABLE radgroupreply MODIFY tenant_id INT NOT NULL;
ALTER TABLE plans MODIFY tenant_id INT NOT NULL;
ALTER TABLE mac_auth_devices MODIFY tenant_id INT NOT NULL;
ALTER TABLE user_plans MODIFY tenant_id INT NOT NULL;
ALTER TABLE user_plan_usage MODIFY tenant_id INT NOT NULL;
ALTER TABLE user_totp MODIFY tenant_id INT NOT NULL;
ALTER TABLE radacct MODIFY tenant_id INT NOT NULL;
ALTER TABLE radpostauth MODIFY tenant_id INT NOT NULL;

-- Per-plan automatic PoD is opt-in. Outcomes are durable and never retried automatically.
ALTER TABLE plans ADD COLUMN IF NOT EXISTS auto_pod_on_data_depleted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE plans ADD COLUMN IF NOT EXISTS auto_pod_on_time_depleted BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS plan_pod_enforcements (
  radacctid BIGINT(21) NOT NULL, tenant_id INT NULL, reason ENUM('data','time') NOT NULL,
  status ENUM('pending','acknowledged','nak','failed') NOT NULL, error_message VARCHAR(500) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, completed_at DATETIME NULL,
  PRIMARY KEY (radacctid, reason), KEY idx_plan_pod_enforcements_tenant_status (tenant_id, status),
  CONSTRAINT fk_plan_pod_enforcements_session FOREIGN KEY (radacctid) REFERENCES radacct(radacctid) ON DELETE CASCADE
);

-- Tenant-scoped RadSec state; private material is stored only in the radsec_volume.
ALTER TABLE nas ADD COLUMN IF NOT EXISTS radsec_enabled TINYINT(1) NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS radsec_clients ( id BIGINT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL, nas_id INT NOT NULL, serial VARCHAR(64) NOT NULL, common_name VARCHAR(128) NOT NULL, certificate_path VARCHAR(255) NOT NULL, issued_at DATETIME NOT NULL, revoked_at DATETIME NULL, UNIQUE KEY uq_radsec_client_serial (serial), KEY idx_radsec_clients_tenant_nas (tenant_id,nas_id), CONSTRAINT fk_radsec_clients_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE, CONSTRAINT fk_radsec_clients_nas FOREIGN KEY (nas_id) REFERENCES nas(id) ON DELETE CASCADE );

-- Fresh-init parity for downstream RADIUS routing.
-- Downstream RADIUS destinations and routing; no secrets are exposed by API reads.
CREATE TABLE IF NOT EXISTS schema_migrations (migration_name VARCHAR(128) NOT NULL PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS downstream_radius_destinations (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id INT NULL,
  name VARCHAR(100) NOT NULL,
  ipv4 VARCHAR(15) NOT NULL,
  auth_port SMALLINT UNSIGNED NOT NULL DEFAULT 1812,
  accounting_port SMALLINT UNSIGNED NOT NULL DEFAULT 1813,
  proxy_traffic ENUM('auth','accounting','both') NOT NULL DEFAULT 'both',
  shared_secret VARCHAR(253) NOT NULL,
  UNIQUE KEY uq_downstream_tenant_id (tenant_id,id),
  KEY idx_downstream_tenant_name (tenant_id,name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
ALTER TABLE nas ADD COLUMN IF NOT EXISTS downstream_destination_id INT NULL;
ALTER TABLE nas ADD COLUMN IF NOT EXISTS downstream_mode ENUM('duplicate','proxy-only') NULL;
ALTER TABLE nas ADD COLUMN IF NOT EXISTS downstream_validate_response BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE nas ADD CONSTRAINT fk_nas_downstream_destination FOREIGN KEY (downstream_destination_id) REFERENCES downstream_radius_destinations(id) ON DELETE SET NULL;
CREATE TABLE IF NOT EXISTS profile_downstream_routes (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id INT NULL,
  profile_name VARCHAR(64) NOT NULL,
  destination_id INT NOT NULL,
  mode ENUM('duplicate','proxy-only') NOT NULL,
  validate_response BOOLEAN NOT NULL DEFAULT FALSE,
  KEY idx_profile_downstream_tenant_name (tenant_id,profile_name),
  KEY idx_profile_downstream_tenant_destination (tenant_id,destination_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (destination_id) REFERENCES downstream_radius_destinations(id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,destination_id) REFERENCES downstream_radius_destinations(tenant_id,id) ON DELETE CASCADE
);

-- Per-destination minute buckets; legacy databases receive the matching migration.
CREATE TABLE IF NOT EXISTS downstream_proxy_stats_minutes (
  destination_id INT NOT NULL,
  tenant_id INT NULL,
  bucket_start DATETIME NOT NULL,
  route_mode ENUM('proxy-only','duplicate','validated') NOT NULL,
  auth_requests BIGINT UNSIGNED NOT NULL DEFAULT 0,
  accounting_requests BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (destination_id,bucket_start,route_mode),
  KEY idx_downstream_proxy_stats_tenant_time (tenant_id,destination_id,bucket_start),
  KEY idx_downstream_proxy_stats_retention (bucket_start),
  CONSTRAINT fk_downstream_proxy_stats_destination FOREIGN KEY (destination_id)
    REFERENCES downstream_radius_destinations(id) ON DELETE CASCADE
);

-- Private node-local JSON backups; catalog rows may replicate but files remain local.
CREATE TABLE IF NOT EXISTS backup_jobs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  frequency ENUM('hourly','daily','weekly','interval_hours') NOT NULL,
  interval_hours SMALLINT UNSIGNED NULL,
  type ENUM('full','partial') NOT NULL,
  acct BOOLEAN NOT NULL DEFAULT FALSE,
  auth BOOLEAN NOT NULL DEFAULT FALSE,
  audit BOOLEAN NOT NULL DEFAULT FALSE,
  keep_count TINYINT UNSIGNED NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  next_run DATETIME(6) NOT NULL,
  last_run DATETIME(6) NULL,
  last_error VARCHAR(500) NULL,
  lease_until DATETIME(6) NULL,
  lease_token CHAR(32) NULL,
  include_certificates BOOLEAN NOT NULL DEFAULT FALSE,
  private_key_passphrase_sealed TEXT NULL,
  KEY idx_backup_jobs_due (enabled,next_run)
);
CREATE TABLE IF NOT EXISTS local_backups (
  id CHAR(32) PRIMARY KEY,
  job_id BIGINT UNSIGNED NULL,
  type ENUM('full','partial') NOT NULL,
  size BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(6) NOT NULL,
  checksum CHAR(64) NOT NULL,
  KEY idx_local_backups_job_time (job_id,created_at),
  CONSTRAINT fk_local_backups_job FOREIGN KEY (job_id) REFERENCES backup_jobs(id) ON DELETE SET NULL
);
