"""Versioned RadiusStack MariaDB migrations."""
import argparse
import os
import re
import sys
import hashlib
from pathlib import Path
from typing import NamedTuple


class Migration(NamedTuple):
    name: str
    checksum: str
    sql: str


def discover(path):
    root = Path(path)
    if not root.is_dir():
        raise ValueError(f'Migration directory missing: {root}')
    result = []
    for file in sorted(root.glob('*.sql')):
        if not re.fullmatch(r'[0-9]{8}_[a-z0-9_]+', file.stem) or len(file.stem) > 128:
            raise ValueError(f'Invalid versioned migration filename: {file.name}')
        data = file.read_bytes()
        result.append(Migration(file.stem, hashlib.sha256(data).hexdigest(), data.decode('utf-8')))
    if not result:
        raise ValueError(f'No SQL migrations in {root}')
    return result


def audit(message):
    if os.environ.get('RADIUS_MIGRATION_DEBUG') == '1':
        from datetime import datetime, timezone
        print(f'[migration {datetime.now(timezone.utc).isoformat()}] {message}', file=sys.stderr, flush=True)


def statement_type(sql):
    # SQL may contain customer values or secrets; log only the operation and hash.
    match = re.search(r'\b(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|REPLACE|SET|WITH)\b', sql, re.I)
    return match.group(1).upper() if match else 'SQL'


def execute(db, sql, params=None):
    digest = hashlib.sha256(sql.encode('utf-8')).hexdigest()
    audit(f'db statement begin type={statement_type(sql)} sha256={digest} bytes={len(sql.encode("utf-8"))} bound_params={len(params) if params else 0}')
    with db.cursor() as cur:
        cur.execute(sql, params)
        part = 1
        while True:
            audit(f'db statement result sha256={digest} part={part} affected_rows={getattr(cur, "rowcount", "unknown")}')
            if not cur.nextset():
                break
            part += 1
    audit(f'db statement complete sha256={digest} parts={part}')


def query(db, sql, params=None):
    digest = hashlib.sha256(sql.encode('utf-8')).hexdigest()
    audit(f'db query begin type={statement_type(sql)} sha256={digest} bound_params={len(params) if params else 0}')
    with db.cursor() as cur:
        cur.execute(sql, params)
        result = cur.fetchall()
    audit(f'db query complete sha256={digest} result_rows={len(result)} (values withheld)')
    return result


def metadata(db):
    tables = {r[0] for r in query(db, 'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()')}
    columns = {(t, c): nullable for t, c, nullable in query(db, 'SELECT TABLE_NAME,COLUMN_NAME,IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()')}
    indexes = {(t, idx) for t, idx in query(db, 'SELECT TABLE_NAME,INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()')}
    return tables, columns, indexes


TENANT_TABLES = {'tenants', 'admin_tenants', 'tenant_settings', 'plan_pod_enforcements'}
LEGACY_TABLES = {'admins', 'nas', 'radcheck', 'radreply', 'radacct', 'settings', 'plans'}
TENANT_COLUMNS = {('admins', 'is_super_admin'), ('nas', 'dynamic_auth_attributes'),
    ('plans', 'auto_pod_on_data_depleted'), ('plans', 'auto_pod_on_time_depleted'),
    ('radacct', 'nasidentifier'), ('admin_audit_log', 'tenant_id'),
    ('plan_pod_enforcements', 'radacctid'), ('plan_pod_enforcements', 'tenant_id'),
    ('plan_pod_enforcements', 'reason'), ('plan_pod_enforcements', 'status')}
TENANT_SCOPED = ('nas', 'radcheck', 'radreply', 'radusergroup', 'radgroupcheck',
    'radgroupreply', 'plans', 'mac_auth_devices', 'user_plans', 'user_plan_usage',
    'user_totp', 'radacct', 'radpostauth')
TENANT_INDEXES = {('admin_tenants', 'PRIMARY'), ('tenant_settings', 'PRIMARY'),
    ('nas', 'uq_nas_tenant_ip'), ('radacct', 'idx_radacct_tenant'),
    ('radacct', 'idx_radacct_nasidentifier'), ('radcheck', 'uq_radcheck_username_attribute'),
    ('radpostauth', 'idx_radpostauth_tenant'), ('admin_audit_log', 'idx_audit_tenant'),
    ('plans', 'uq_plans_tenant_name'), ('plan_pod_enforcements', 'PRIMARY'),
    ('plan_pod_enforcements', 'idx_plan_pod_enforcements_tenant_status'),
    ('radgroupcheck', 'uq_radgroupcheck_tenant_group_attribute_value'),
    ('radgroupreply', 'uq_radgroupreply_tenant_group_attribute')}


def validate_tenant_baseline(db):
    """Return True for fully verified tenant schema, False for genuine legacy HEAD.

    Any tenant footprint that does not satisfy all postconditions is unsafe.
    """
    tables, columns, indexes = metadata(db)
    if not LEGACY_TABLES <= tables:
        raise RuntimeError(f'Unknown baseline: missing core tables {sorted(LEGACY_TABLES - tables)}')
    if 'tenants' not in tables and not any((t, 'tenant_id') in columns for t in TENANT_SCOPED):
        return False
    required = TENANT_COLUMNS | {(t, 'tenant_id') for t in TENANT_SCOPED} | {
        ('tenant_settings', 'tenant_id'), ('tenant_settings', 'setting_value')}
    missing = (TENANT_TABLES - tables) or (required - columns.keys()) or (TENANT_INDEXES - indexes)
    nullable = [t for t in TENANT_SCOPED if columns.get((t, 'tenant_id')) != 'NO']
    if missing or nullable or columns.get(('tenant_settings', 'setting_value')) != 'NO':
        raise RuntimeError(f'Incomplete tenant baseline (missing={missing}, nullable={nullable})')
    if query(db, "SELECT COUNT(*) FROM tenants WHERE name='Default'")[0][0] != 1:
        raise RuntimeError('Incomplete tenant baseline: Default tenant missing')
    return True


POSTCONDITIONS = {
    '20270101_radsec_client_exports': (
        {'radsec_client_exports'},
        {('radsec_client_exports', col) for col in ('credential_set_id', 'envelope')},
        {('radsec_client_exports', 'PRIMARY')}),
    '20261213_ha_accounting_retention': (
        {'ha_accounting_retention_tombstones'},
        {('ha_accounting_retention_tombstones', col) for col in ('radacctid', 'digest', 'acctuniqueid', 'username', 'tenant_id', 'acctstoptime', 'pending')},
        {('ha_accounting_retention_tombstones', idx) for idx in ('PRIMARY', 'accounting_pending')}),
    '20260802_tenant_settings_stats': ({'radius_stats', 'settings', 'tenant_settings'}, {('radius_stats', 'tenant_id')}, {('radius_stats', 'idx_radius_stats_tenant_time')}),
    '20260918_radsec': ({'radsec_clients'}, {('nas', 'radsec_enabled'), ('radsec_clients', 'tenant_id'), ('radsec_clients', 'nas_id')}, {('radsec_clients', 'uq_radsec_client_serial')}),
    '20260919_radsec_credential_sets': ({'radsec_credential_sets', 'radsec_credential_set_nas'}, {('radsec_clients', 'credential_set_id')}, {('radsec_clients', 'idx_radsec_clients_set'), ('radsec_credential_sets', 'uq_radsec_credential_sets_serial')}),
    '20260924_radsec_proxy_enrollments': ({'radsec_proxy_enrollments'}, {('radsec_proxy_enrollments', 'tenant_id'), ('radsec_proxy_enrollments', 'radsec_client_id')}, {('radsec_proxy_enrollments', 'uq_radsec_proxy_enrollments_client')}),
    '20260929_radsec_nas_passphrases': ({'radsec_nas_passphrases'}, {('radsec_nas_passphrases', 'ciphertext'), ('radsec_nas_passphrases', 'auth_tag')}, {('nas', 'uq_nas_tenant_id'), ('radsec_nas_passphrases', 'uq_radsec_nas_passphrase_tenant_nas')}),
    '20261009_ha_columns': (set(), {('ha_queue', 'insert_id'), ('ha_sync_state', 'last_time'), ('radacct', 'ha_updated_at')}, set()),
    '20261010_authlog_called_station': (set(), {('radpostauth', 'calledstationid')}, set()),
    '20261011_admin_last_login': (set(), {('admins', 'last_login_at')}, set()),
    '20261011_syslog_auth_checkpoint': ({'syslog_auth_checkpoint'}, {('syslog_auth_checkpoint', 'last_id')}, set()),
    '20261020_ha_replay_state': ({'ha_replay_state'}, {('ha_replay_state', 'last_queue_id'), ('ha_replay_state', 'radsec_restart_pending')}, {('ha_replay_state', 'PRIMARY')}),
    '20261027_downstream_radius': (
        {'downstream_radius_destinations', 'profile_downstream_routes'},
        {('nas', field) for field in ('downstream_destination_id', 'downstream_mode', 'downstream_validate_response')}
        | {('downstream_radius_destinations', field) for field in ('id', 'tenant_id', 'name', 'ipv4', 'auth_port', 'accounting_port', 'shared_secret')}
        | {('profile_downstream_routes', field) for field in ('id', 'tenant_id', 'profile_name', 'destination_id', 'mode', 'validate_response')},
        {('downstream_radius_destinations', 'uq_downstream_tenant_id'), ('downstream_radius_destinations', 'idx_downstream_tenant_name'),
         ('profile_downstream_routes', 'idx_profile_downstream_tenant_name'), ('profile_downstream_routes', 'idx_profile_downstream_tenant_destination')}),
    # Data-only migration: empty schema footprint forces the seed SQL to run.
    '20261026_ha_sync_state_seed': (set(), set(), set()),
    '20261028_ha_control': (
        {'ha_control_state', 'ha_log_reconcile_state'},
        {('ha_control_state', 'paused'), ('ha_control_state', 'paused_at'),
         ('ha_log_reconcile_state', 'run_id'), ('ha_log_reconcile_state', 'status'),
         ('ha_log_reconcile_state', 'expected_radacct'), ('ha_log_reconcile_state', 'expected_radpostauth'),
         ('ha_log_reconcile_state', 'expected_admin_audit_log')},
        {('ha_control_state', 'PRIMARY'), ('ha_log_reconcile_state', 'PRIMARY')}),
    '20261029_downstream_proxy_traffic': (
        {'downstream_radius_destinations'},
        {('downstream_radius_destinations', 'proxy_traffic')}, set()),
    '20261103_authlog_origin_node': (set(), {('radpostauth', 'origin_node')}, set()),
    '20261215_authlog_method': (set(), {('radpostauth', 'auth_method')}, set()),
    '20261112_mac_vendor': (set(), {('mac_auth_devices', 'vendor_name')}, set()),
    '20261228_deployment_env_state': ({'deployment_env_state'},
        {('deployment_env_state', 'id')}, {('deployment_env_state', 'PRIMARY')}),
    '20261205_admin_saml': ({'admin_saml'},
        {('admin_saml', field) for field in ('admin_id', 'issuer', 'subject')},
        {('admin_saml', 'PRIMARY'), ('admin_saml', 'uq_admin_saml_identity')}),
    '20261205_saml_configuration': ({'saml_configuration'},
        {('saml_configuration', field) for field in ('id', 'payload')}, {('saml_configuration', 'PRIMARY')}),
    '20261207_admin_saml_idp_group_managed': (set(), {('admin_saml', 'idp_group_managed')}, set()),
    '20261208_eap_tls': (
        {'eap_tls_tenants', 'eap_tls_users', 'eap_tls_enrollments', 'eap_tls_certificates'},
        {('eap_tls_tenants', col) for col in ('tenant_id', 'enabled', 'ca_certificate', 'encrypted_ca_key')}
        | {('eap_tls_users', col) for col in ('tenant_id', 'username', 'enabled', 'credential_id')}
        | {('eap_tls_enrollments', col) for col in ('id', 'tenant_id', 'username', 'token_hash', 'label', 'expires_at', 'consumed_at')}
        | {('eap_tls_certificates', col) for col in ('id', 'tenant_id', 'username', 'enrollment_id', 'fingerprint_sha256', 'serial', 'label', 'expires_at', 'revoked_at')},
        {('eap_tls_enrollments', 'uq_eap_tls_enrollment_hash'), ('eap_tls_users', 'uq_eap_tls_credential'),
         ('eap_tls_certificates', 'uq_eap_tls_certificate_enrollment'), ('eap_tls_certificates', 'uq_eap_tls_fingerprint')}),
    '20261208_eap_tls_policy': (set(),
        {('eap_tls_tenants', col) for col in ('enroll_ttl_minutes', 'min_bundle_password_length')}, set()),
    # Always run the hours SQL when unstamped: column presence predates the data update.
    '20261208_eap_tls_policy_hours': (set(), set(), set()),
    '20261208_eap_tls_ha_replica': ({'eap_tls_ha_state', 'eap_tls_ha_replica_tenants', 'eap_tls_ha_replica_certificates'},
        {('eap_tls_ha_state', column) for column in ('source_generation', 'source_checksum', 'applied_generation', 'applied_checksum', 'roots_checksum', 'published_roots_checksum')} |
        {('eap_tls_ha_replica_tenants', column) for column in ('tenant_id', 'ca_certificate')} |
        {('eap_tls_ha_replica_certificates', column) for column in ('tenant_id', 'username', 'credential_id', 'fingerprint_sha256', 'serial', 'expires_at')},
        {('eap_tls_ha_replica_certificates', 'uq_eap_tls_ha_tenant_serial')}),
    '20261113_downstream_proxy_stats': (
        {'downstream_proxy_stats_minutes'},
        {('downstream_proxy_stats_minutes', field) for field in
         ('destination_id', 'tenant_id', 'bucket_start', 'route_mode', 'auth_requests', 'accounting_requests')},
        {('downstream_proxy_stats_minutes', 'idx_downstream_proxy_stats_tenant_time'),
         ('downstream_proxy_stats_minutes', 'idx_downstream_proxy_stats_retention')}),
    '20261120_ha_enforcement_reconcile': (set(), {('ha_log_reconcile_state', 'expected_plan_pod_enforcements')}, set()),
    '20261230_ha_config_sync': (
        {'ha_config_sync_job', 'ha_config_sync_receipt'},
        {('ha_config_sync_job', field) for field in ('id', 'run_id', 'epoch', 'peer', 'receiver_epoch', 'phase', 'total', 'applied', 'conflicts', 'after_id', 'through_id', 'error')}
        | {('ha_config_sync_receipt', field) for field in ('source_peer', 'run_id', 'last_id', 'digest', 'outcomes')},
        {('ha_config_sync_job', 'PRIMARY'), ('ha_config_sync_receipt', 'PRIMARY')}),
    '20261215_pki_json_backups': (set(),
        {('backup_jobs', field) for field in ('include_certificates', 'private_key_passphrase_sealed')}, set()),
    '20261121_local_backups': (
        {'backup_jobs', 'local_backups'},
        {('backup_jobs', field) for field in ('frequency', 'interval_hours', 'next_run', 'last_run', 'last_error', 'lease_until', 'lease_token', 'keep_count', 'enabled')}
        | {('local_backups', field) for field in ('id', 'job_id', 'size', 'checksum', 'created_at')},
        {('backup_jobs', 'idx_backup_jobs_due'), ('local_backups', 'idx_local_backups_job_time')}),
}


def validate_postcondition(db, name):
    if name == '20260801_legacy_to_tenants':
        if not validate_tenant_baseline(db):
            raise RuntimeError(f'Migration postcondition absent: {name}')
        return
    if name not in POSTCONDITIONS:
        return
    tables, columns, indexes = metadata(db)
    required_tables, required_columns, required_indexes = POSTCONDITIONS[name]
    missing_tables = required_tables - tables
    missing_columns = required_columns - columns.keys()
    missing_indexes = required_indexes - indexes
    audit(f'postcondition name={name} missing_tables={sorted(missing_tables)} missing_columns={sorted(missing_columns)} missing_indexes={sorted(missing_indexes)}')
    if missing_tables or missing_columns or missing_indexes:
        raise RuntimeError(f'Migration postcondition incomplete: {name}')
    if name == '20270101_radsec_client_exports':
        columns = query(db, "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, COLLATION_NAME "
                            "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() "
                            "AND TABLE_NAME='radsec_client_exports' ORDER BY ORDINAL_POSITION")
        primary = query(db, "SELECT COLUMN_NAME FROM information_schema.STATISTICS "
                            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='radsec_client_exports' "
                            "AND INDEX_NAME='PRIMARY' ORDER BY SEQ_IN_INDEX")
        fk = query(db, "SELECT k.COLUMN_NAME, k.REFERENCED_TABLE_SCHEMA=DATABASE(), k.REFERENCED_TABLE_NAME, "
                       "k.REFERENCED_COLUMN_NAME, r.DELETE_RULE FROM information_schema.KEY_COLUMN_USAGE k "
                       "JOIN information_schema.REFERENTIAL_CONSTRAINTS r USING (CONSTRAINT_SCHEMA, CONSTRAINT_NAME, TABLE_NAME) "
                       "WHERE k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME='radsec_client_exports' "
                       "AND k.CONSTRAINT_NAME='fk_radsec_client_exports_set'")
        engine = query(db, "SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
                           "AND TABLE_NAME='radsec_client_exports'")
        if (len(columns) != 2 or columns[0][:2] != ('credential_set_id', 'bigint')
                or 'unsigned' in columns[0][2] or columns[0][3:] != ('NO', None)
                or columns[1] != ('envelope', 'mediumtext', 'mediumtext', 'NO', 'ascii_bin')
                or tuple(primary) != (('credential_set_id',),)
                or tuple(fk) != (('credential_set_id', 1, 'radsec_credential_sets', 'id', 'CASCADE'),)
                or tuple(engine) != (('InnoDB',),)):
            raise RuntimeError(f'Migration postcondition incomplete: {name} expected private export table, primary key and cascading credential foreign key')
    if name == '20261215_authlog_method':
        shape = query(db, "SELECT COLUMN_TYPE, IS_NULLABLE, COLLATION_NAME, COLUMN_DEFAULT "
                          "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() "
                          "AND TABLE_NAME='radpostauth' AND COLUMN_NAME='auth_method'")
        if len(shape) != 1 or shape[0][:3] != ('varchar(16)', 'YES', 'ascii_bin') or shape[0][3] not in (None, 'NULL'):
            raise RuntimeError(f'Migration postcondition incomplete: {name} expected nullable method without a historical default')
    if name == '20261208_eap_tls':
        links = query(db, "SELECT CONSTRAINT_NAME, DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS "
                          "WHERE CONSTRAINT_SCHEMA=DATABASE() AND TABLE_NAME IN "
                          "('eap_tls_tenants','eap_tls_users','eap_tls_enrollments','eap_tls_certificates')")
        expected = {'fk_eap_tls_tenant', 'fk_eap_tls_user_tenant', 'fk_eap_tls_user_credential',
                    'fk_eap_tls_enrollment_user', 'fk_eap_tls_certificate_enrollment'}
        trigger = query(db, "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() "
                            "AND TRIGGER_NAME='eap_tls_invalidate_renamed_credential' AND EVENT_OBJECT_TABLE='radcheck' "
                            "AND EVENT_MANIPULATION='UPDATE' AND ACTION_TIMING='AFTER'")
        if not expected <= {constraint for constraint, rule in links if rule == 'CASCADE'} or trigger[0][0] != 1:
            raise RuntimeError(f'Migration postcondition incomplete: {name} credential lifecycle protection missing')
    if name in ('20261208_eap_tls_policy', '20261208_eap_tls_policy_hours'):
        fields = query(db, "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT "
                           "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='eap_tls_tenants' "
                           "AND COLUMN_NAME IN ('enroll_ttl_minutes', 'min_bundle_password_length')")
        accepted_defaults = {'1440'} if name.endswith('_hours') else {'15', '1440'}
        expected_password = ('min_bundle_password_length', 'tinyint', 'NO', '12')
        checks = {name: ''.join(clause.lower().replace('`', '').split()).strip('()')
                  for name, clause in query(db, "SELECT CONSTRAINT_NAME, CHECK_CLAUSE FROM information_schema.CHECK_CONSTRAINTS "
                      "WHERE CONSTRAINT_SCHEMA=DATABASE() AND TABLE_NAME='eap_tls_tenants'")}
        actual = {(col, kind, nullable, default) for col, kind, shape, nullable, default in fields if shape.endswith(' unsigned')}
        ttl_checks = {'enroll_ttl_minutesbetween1and10080'} if name.endswith('_hours') else {
            'enroll_ttl_minutesbetween1and1440', 'enroll_ttl_minutesbetween1and10080'}
        if (not any(actual == {('enroll_ttl_minutes', 'smallint', 'NO', default), expected_password} for default in accepted_defaults)
                or checks.get('ck_eap_tls_enroll_ttl') not in ttl_checks
                or checks.get('ck_eap_tls_bundle_password_length') != 'min_bundle_password_lengthbetween5and30'):
            raise RuntimeError(f'Migration postcondition incomplete: {name} expected policy bounds and defaults')
    if name == '20261208_eap_tls_ha_replica' and query(db, 'SELECT COUNT(*) FROM eap_tls_ha_state WHERE id=1')[0][0] != 1:
        raise RuntimeError(f'Migration postcondition incomplete: {name} singleton missing')
    if name == '20261026_ha_sync_state_seed':
        rows = query(db, "SELECT table_name FROM ha_sync_state WHERE table_name IN ('radacct', 'radpostauth')")
        if {row[0] for row in rows} != {'radacct', 'radpostauth'}:
            raise RuntimeError(f'Migration postcondition incomplete: {name} accounting cursors missing')
    if name == '20261028_ha_control':
        for table in ('ha_control_state', 'ha_log_reconcile_state'):
            if query(db, f'SELECT COUNT(*) FROM `{table}` WHERE id=1')[0][0] != 1:
                raise RuntimeError(f'Migration postcondition incomplete: {name} {table} singleton missing')
    if name == '20261205_saml_configuration' and query(db, 'SELECT COUNT(*) FROM saml_configuration WHERE id=1')[0][0] != 1:
        raise RuntimeError(f'Migration postcondition incomplete: {name} singleton missing')
    if name == '20261207_admin_saml_idp_group_managed':
        shape = query(db, "SELECT COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
                          "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='admin_saml' AND COLUMN_NAME='idp_group_managed'")
        if len(shape) != 1 or shape[0] != ('tinyint(1)', 'NO', '0'):
            raise RuntimeError(f'Migration postcondition incomplete: {name} expected a nonnullable boolean defaulting to false')
    if name == '20260802_tenant_settings_stats':
        for table in ('settings', 'tenant_settings'):
            types = query(db, 'SELECT DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=\'setting_value\'', (table,))
            if len(types) != 1 or types[0][0] != 'text':
                raise RuntimeError(f'Migration postcondition incomplete: {name} {table}.setting_value')
            audit(f'postcondition name={name} {table}.setting_value type=text PASS')
    if name in ('20260919_radsec_credential_sets', '20261231_radsec_credential_ownership'):
        # The issuing NAS is provenance only. A valid tenant credential may
        # intentionally have no source assignments or omit that original NAS.
        incomplete = query(db,
            'SELECT COUNT(*) FROM radsec_clients rc LEFT JOIN radsec_credential_sets cs ON cs.id=rc.credential_set_id AND cs.tenant_id=rc.tenant_id AND cs.serial=rc.serial AND cs.common_name=rc.common_name WHERE cs.id IS NULL')[0][0]
        if incomplete:
            # A client enrolled after the one-time backfill can be malformed without
            # making the schema or other tenants unsafe to upgrade. Bound diagnostics
            # and never print serials, certificate paths or key material.
            examples = query(db,
                'SELECT rc.id, rc.tenant_id, rc.nas_id FROM radsec_clients rc LEFT JOIN radsec_credential_sets cs ON cs.id=rc.credential_set_id AND cs.tenant_id=rc.tenant_id AND cs.serial=rc.serial AND cs.common_name=rc.common_name WHERE cs.id IS NULL ORDER BY rc.id LIMIT 10')
            affected = ', '.join(f'tenant={tenant} NAS={nas} client={client}'
                                 for client, tenant, nas in examples)
            print(f'WARNING: {incomplete} RadSec client{"s" if incomplete != 1 else ""} '
                  f'{"have" if incomplete != 1 else "has"} incomplete credential-set/NAS links; '
                  f'upgrade continues. Repair after upgrade. Examples: {affected}', file=sys.stderr)
        else:
            audit('postcondition RadSec credential-set links incomplete_clients=0 PASS')


def run(db, path, migrate=False):
    """Check or apply migrations, holding one session-level MariaDB lock throughout."""
    try:
        migrations = discover(path)
        audit(f'migration discovered count={len(migrations)} directory={path}')
        for migration in migrations:
            audit(f'migration discovered name={migration.name} sha256={migration.checksum} sql_bytes={len(migration.sql.encode("utf-8"))}')
        audit('schema lock acquire name=radiusstack_schema_migrations timeout_seconds=60')
        if query(db, "SELECT GET_LOCK('radiusstack_schema_migrations', 60)")[0][0] != 1:
            raise RuntimeError('Could not acquire migration lock')
        audit('schema lock acquired')
        try:
            tables = {row[0] for row in query(db, 'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()')}
            columns = {(t, c) for t, c, _ in query(db, 'SELECT TABLE_NAME,COLUMN_NAME,IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()')}
            if any(m.name == '20260801_legacy_to_tenants' for m in migrations):
                validate_tenant_baseline(db)
            if 'schema_migrations' in tables:
                if not {('schema_migrations', 'checksum'), ('schema_migrations', 'state')} <= columns:
                    if not migrate:
                        raise RuntimeError('Legacy ledger lacks checksum/state; run --migrate')
                    execute(db, 'ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum CHAR(64) NULL, ADD COLUMN IF NOT EXISTS state VARCHAR(16) NOT NULL DEFAULT \'applied\'')
                applied = {name: (checksum, state) for name, checksum, state in query(db, 'SELECT migration_name, checksum, state FROM schema_migrations')}
            else:
                applied = {}
                if migrate:
                    execute(db, "CREATE TABLE schema_migrations (migration_name VARCHAR(128) PRIMARY KEY, checksum CHAR(64) NULL, state VARCHAR(16) NOT NULL DEFAULT 'applied', applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)")
            known = {m.name: m for m in migrations}
            audit(f'migration ledger loaded applied_rows={len(applied)}')
            for name, (checksum, state) in applied.items():
                audit(f'migration ledger check name={name} state={state} checksum={checksum or "absent"}')
                if name not in known:
                    raise RuntimeError(f'Unknown applied migration: {name}')
                if state != 'applied':
                    raise RuntimeError(f'Incomplete migration: {name}')
                if checksum and checksum != known[name].checksum:
                    raise RuntimeError(f'Changed applied migration: {name}')
                validate_postcondition(db, name)
                audit(f'migration applied validation passed name={name}')
                if not checksum:
                    if not migrate:
                        raise RuntimeError(f'Unchecked legacy checksum: {name}; run --migrate')
                    execute(db, 'UPDATE schema_migrations SET checksum=%s, state=\'applied\', applied_at=CURRENT_TIMESTAMP WHERE migration_name=%s', (known[name].checksum, name))
                    db.commit()
            pending = [m for m in migrations if m.name not in applied]
            audit(f'migration pending count={len(pending)} names={[m.name for m in pending]}')
            # Detect unledgered DDL before executing anything: MariaDB DDL is not rollbackable.
            completed = set()
            for m in pending:
                if m.name == '20260801_legacy_to_tenants':
                    if validate_tenant_baseline(db):
                        completed.add(m.name)
                elif m.name in POSTCONDITIONS:
                    tables_now, cols_now, idx_now = metadata(db)
                    required_tables, required_cols, required_idx = POSTCONDITIONS[m.name]
                    footprint = (required_tables & tables_now or required_cols & cols_now.keys() or required_idx & idx_now)
                    if m.name == '20260802_tenant_settings_stats':
                        # The legacy database already has both settings tables and radius_stats.
                        footprint = ('radius_stats', 'tenant_id') in cols_now
                    if m.name == '20261009_ha_columns':
                        # Two HA fields were present in both fresh and legacy init SQL;
                        # only radacct.ha_updated_at marks this migration as complete.
                        footprint = ('radacct', 'ha_updated_at') in cols_now
                    if m.name == '20261029_downstream_proxy_traffic':
                        # The destination table belongs to 6.0.2. Only the new column
                        # indicates this migration has run outside the ledger.
                        footprint = ('downstream_radius_destinations', 'proxy_traffic') in cols_now
                    if footprint:
                        audit(f'migration schema footprint found name={m.name}; validating before stamping')
                        validate_postcondition(db, m.name)
                        completed.add(m.name)
            if migrate:
                for m in pending:
                    if m.name in completed:
                        audit(f'migration schema already complete name={m.name}; stamping ledger only')
                        execute(db, "INSERT INTO schema_migrations (migration_name, checksum, state) VALUES (%s, %s, 'applied')", (m.name, m.checksum))
                        db.commit()
                        audit(f'migration applied name={m.name} reason=existing_verified_schema')
                        continue
                    audit(f'migration applying name={m.name}; writing applying marker')
                    execute(db, 'INSERT INTO schema_migrations (migration_name, checksum, state) VALUES (%s, %s, \'applying\')', (m.name, m.checksum))
                    db.commit()
                    audit(f'migration SQL begin name={m.name} sha256={m.checksum}')
                    execute(db, m.sql)
                    audit(f'migration SQL complete name={m.name}; validating postcondition')
                    validate_postcondition(db, m.name)
                    execute(db, 'UPDATE schema_migrations SET checksum=%s, state=\'applied\', applied_at=CURRENT_TIMESTAMP WHERE migration_name=%s', (m.checksum, m.name))
                    db.commit()
                    audit(f'migration applied name={m.name} ledger_committed=yes')
            return [m.name for m in pending]
        finally:
            query(db, "SELECT RELEASE_LOCK('radiusstack_schema_migrations')")
            audit('schema lock released')
    finally:
        db.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check or run RadiusStack MariaDB migrations')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='read-only validation and pending list')
    mode.add_argument('--migrate', action='store_true', help='apply verified migrations')
    parser.add_argument('--migrations', default='/migrations', help='directory of immutable SQL migrations')
    args = parser.parse_args(argv)
    import pymysql
    db = pymysql.connect(host=os.environ.get('DB_HOST', 'mariadb'),
                         user=os.environ.get('DB_USER', 'radius'),
                         password=os.environ.get('DB_PASSWORD', ''),
                         database=os.environ.get('DB_NAME', 'radius'),
                         charset='utf8mb4', autocommit=True,
                         client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS)
    pending = run(db, args.migrations, migrate=args.migrate)
    for name in pending:
        print(('applied' if args.migrate else 'pending') + ': ' + name)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'Migration failed: {exc}', file=sys.stderr)
        sys.exit(1)
