'use strict';

const fs = require('node:fs/promises');
const { constants, lstatSync } = require('node:fs');
const { join, dirname } = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const listener = require('./backup_pki_radius');
const { ROOTS, MARKER, captureFiles, validateFiles, trustedDir, syncDir } = require('./backup_pki_files');
const { SQL, insertPki, lockEmptyTarget, isTargetSetting } = require('./backup_pki');
const {TABLE:CLIENT_EXPORTS,readCertificate}=require('./radsec_client_exports');
const {PURGE_SQL_TAG,isPurged,assertPurgeContinuity}=require('./radsec_credential_purge');
const {isPushbulletSetting,mergePushbullet} = require('./backup_pushbullet');

// Older releases left this artifact on the RadSec volume. Preserve it for
// rollback, but do not count it as active certificate data or recovery state.
const LEGACY_HA_ARTIFACT = '.portal-pki-ha-hold';
const START_PENDING = '.portal-pki-start-pending';
const DEGRADED_PERMIT = '.portal-pki-degraded-once';
const RECEIPTS = 'portal_pki_restore_receipts';
const JOURNALS = '/backups/.pki-in-place';
const LIMIT = 192 * 1024 * 1024;
const ID = /^[a-f0-9]{32}$/;
const SHA = /^[a-f0-9]{64}$/;
const BASE = ['tenants','admins','admin_tenants','tenant_settings','user_totp','downstream_radius_destinations','nas',
    'profile_downstream_routes','plans','mac_auth_devices','radcheck','radreply','radgroupcheck','radgroupreply',
    'user_plans','user_plan_usage','radusergroup','settings'];
const ORDER = ['admins','admin_tenants','tenant_settings','nas','profile_downstream_routes','plans','mac_auth_devices',
    'radcheck','radreply','radgroupcheck','radgroupreply','radusergroup','user_plans','user_plan_usage','user_totp','settings'];
const CHANGED = [...BASE,...SQL];
// Match the destination of the application's queued DML, including its
// DELETE alias FROM table form. Never classify by a table mentioned in JOINs
// or values: operational log SQL may read the very configuration we replace.
const REPLACED_QUEUE_SQL = '^[[:space:]]*(INSERT[[:space:]]+(IGNORE[[:space:]]+)?INTO|REPLACE[[:space:]]+INTO|UPDATE|DELETE[[:space:]]+([a-z0-9_]+[[:space:]]+)?FROM)[[:space:]]+`?('+CHANGED.join('|')+')`?([[:space:](]|$)';
const REPLACED_CONFIG_TAG = '^HA_CONFIG_SYNC_V1:[0-9a-f]{32}:('+BASE.join('|')+')$';
const FEATURE = Object.freeze({
    eap_tls:{prefix:'eap_tls_',root:'eap'},
    radsec:{prefix:'radsec_',root:'radsec'}
});
function withoutUnavailable(material) {
    const scopes=material.unavailable.map(feature=>FEATURE[feature]);
    return {...material,
        tables:Object.fromEntries(Object.entries(material.tables).map(([table,rows])=>[table,scopes.some(scope=>table.startsWith(scope.prefix)) ? [] : rows])),
        files:material.files.filter(file=>!scopes.some(scope=>file.root===scope.root))
    };
}

const TABLE = name => `\`${name}\``;
const err = (code,message,status=409) => Object.assign(new Error(message),{code,status});
const unsafe = () => err('PKI_IN_PLACE_FILE_LAYOUT','Certificate mounts or restore journal are not safe regular files and directories.');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

const mainRole = (env=process.env, runtime=global.haRole) => (env.HA_ROLE || 'primary') === 'primary' && runtime === 'primary';
function pathExists(name) {
    try { lstatSync(name); return true; } catch (e) { if (e.code !== 'ENOENT') throw e; return false; }
}
async function regular(path) {
    try {
        const stat = await fs.lstat(path);
        if (!stat.isFile() || stat.nlink !== 1) throw unsafe();
        return stat;
    } catch (e) { if (e.code !== 'ENOENT') throw e; return null; }
}
async function read(path, max=LIMIT) {
    await trustedDir(dirname(path),unsafe);
    const handle = await fs.open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.nlink !== 1 || stat.size > max) throw unsafe();
        const data = await handle.readFile();
        if (data.length !== stat.size) throw unsafe();
        return data;
    } finally { await handle.close(); }
}
async function write(path, bytes, permission=0o600) {
    const handle = await fs.open(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,permission);
    try { await handle.writeFile(bytes); await handle.chmod(permission); await handle.sync(); }
    finally { await handle.close(); }
    await syncDir(dirname(path));
}
async function ensureDir(path) {
    await trustedDir(dirname(path),unsafe);
    try { await fs.mkdir(path,{mode:0o700}); await syncDir(dirname(path)); }
    catch (e) { if (e.code !== 'EEXIST') throw e; }
    await trustedDir(path,unsafe);
}
async function unlink(path) { await fs.unlink(path); await syncDir(dirname(path)); }
function encoded(files) { return files.map(({root,path,content}) => ({root,path,content:content.toString('base64')})); }
const fileKey = file => `${file.root}/${file.path}`;

function validateArchive(data, material, metadata) {
    if (metadata?.version !== '1.2' || !BASE.filter(t=>t!=='radcheck').concat('radcheck_users','radcheck_mac').every(t=>Array.isArray(data[t])))
        throw err('PKI_IN_PLACE_CONTRACT','In-place restore requires a complete RadiusStack 1.2 configuration and PKI archive.');
    const byPath = new Set(material.files.map(fileKey));
    for (const row of [...material.tables.radsec_clients,...material.tables.radsec_credential_sets]) {
        if (!row.revoked_at && !byPath.has(`radsec/${row.certificate_path.slice('/certs_radsec/'.length)}`))
            throw err('PKI_IN_PLACE_CONTRACT','The archive is missing an active RadSec certificate file.');
    }
    for (const {path,content} of material.files) {
        if (path.endsWith('.srl') && !/^[0-9a-f]+\r?\n?$/i.test(content.toString('ascii')) ||
            path.endsWith('.key') && path.includes('/clients/') && !/^-----BEGIN ENCRYPTED PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END ENCRYPTED PRIVATE KEY-----\s*$/.test(content.toString('ascii')) ||
            path.endsWith('.p12') && content[0] !== 0x30) throw unsafe();
    }
}
async function lock(conn) {
    const [[row]] = await conn.query("SELECT GET_LOCK(SHA2(CONCAT(DATABASE(), ':portal-pki-in-place'),256),0) AS acquired");
    if (row?.acquired !== 1) throw err('PKI_BUSY','An in-place restore or recovery is already operating on this database.');
}
async function unlock(conn) {
    try { await conn.query("SELECT RELEASE_LOCK(SHA2(CONCAT(DATABASE(), ':portal-pki-in-place'),256))"); }
    catch { conn.destroy?.(); }
}
async function haFence(conn, locking=true) {
    if (process.env.HA_ENABLED !== 'true') return;
    const suffix=locking?' FOR UPDATE':'';
    const [[control]] = await conn.query('SELECT paused FROM ha_control_state WHERE id=1'+suffix);
    const [[reconcile]] = await conn.query('SELECT status FROM ha_log_reconcile_state WHERE id=1'+suffix);
    if (!control?.paused || !['idle','completed','partial','failed-pre-drain'].includes(reconcile?.status))
        throw err('PKI_HA_FENCE','Pause primary HA delivery and finish any log reconciliation before in-place restore.');
}
async function deleteReplacedQueuedConfiguration(conn) {
    // Share the configuration replacement/receipt transaction. If the restore
    // rolls back, these operations remain queued with their original values.
    // An incoming archive must preserve committed tombstones, but the peer
    // can still need the corresponding removal. Keep these durable writes.
    await conn.query('DELETE FROM ha_queue WHERE superseded_by_restore_id IS NULL AND RIGHT(`query`,?)<>? AND (LOWER(`query`) REGEXP ? OR BINARY `query` REGEXP ?)',
        [PURGE_SQL_TAG.length,PURGE_SQL_TAG,REPLACED_QUEUE_SQL.toLowerCase(),REPLACED_CONFIG_TAG]);
}
async function captureDb(conn, data, material, admin, locking=true) {
    let incoming = {...data,...material.tables,radcheck:[...data.radcheck_users,...data.radcheck_mac]};
    // mysql2 decodes the JSON alias on some MariaDB schemas; MariaDB constraints
    // expect a JSON string, not mysql2's expansion of a JavaScript object.
    incoming.admins = data.admins.map(row=>({...row,permissions:typeof row.permissions==='string' ? row.permissions : JSON.stringify(row.permissions)}));
    const [[policy]] = await conn.query('SELECT @@SESSION.foreign_key_checks AS fks, @@SESSION.sql_mode AS mode, @@GLOBAL.innodb_flush_log_at_trx_commit AS durable');
    const [engines] = await conn.query('SELECT TABLE_NAME AS name, ENGINE AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()');
    if (policy.fks !== 1 || policy.durable !== 1 || !/\bSTRICT_(TRANS|ALL)_TABLES\b/.test(policy.mode) ||
        [...CHANGED, RECEIPTS, 'downstream_proxy_stats_minutes', ...(process.env.HA_ENABLED==='true'?['ha_queue']:[])].some(t=>!engines.some(row=>row.name===t&&row.engine==='InnoDB')))
        throw err('PKI_IN_PLACE_SCHEMA','The target requires current InnoDB migrations, durable commits, strict SQL mode and enabled foreign keys.');
    const [edges] = await conn.query(`SELECT DISTINCT TABLE_NAME AS child, REFERENCED_TABLE_NAME AS parent FROM information_schema.KEY_COLUMN_USAGE
        WHERE REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL`);
    if (edges.some(({child,parent})=>CHANGED.includes(parent) && !CHANGED.includes(child) &&
        !(child==='downstream_proxy_stats_minutes' && parent==='downstream_radius_destinations')))
        throw err('PKI_IN_PLACE_SCHEMA','An unarchived table depends on a restore table. Restore is blocked to protect retained rows.');
    const snapshot = {};
    let size = 0;
    for (const table of CHANGED) {
        const [rows,columns] = await conn.query({sql:`SELECT * FROM ${TABLE(table)}${locking?' FOR UPDATE':''}`,supportBigNumbers:true,bigNumberStrings:true,dateStrings:true});
        const names = columns.map(c=>c.name);
        if (incoming[table].some(row=>!row || typeof row!=='object' || Object.keys(row).length!==names.length || names.some(name=>!Object.hasOwn(row,name))))
            throw err('PKI_IN_PLACE_SCHEMA','The archive configuration columns do not match the installed schema. Use a matching-version backup.');
        snapshot[table] = rows;
        size += Buffer.byteLength(JSON.stringify(rows));
        if (size > LIMIT) throw err('PKI_TOO_LARGE','The scoped SQL safety snapshot exceeds the in-place limit.',413);
    }
    const actor = snapshot.admins.find(row=>row.id===admin.id && row.api_key===admin.api_key && row.username===admin.username);
    const permissions = typeof actor?.permissions === 'string' ? JSON.parse(actor.permissions) : actor?.permissions;
    if (!actor || Number(actor.is_super_admin)!==1 || permissions?.settings!=='read-write' || snapshot.admin_saml.some(row=>row.admin_id===actor.id))
        throw err('PKI_IN_PLACE_AUTH','Sign in with an unbound local Global administrator with Settings write access.',403);
    const incomingTenants = new Map(incoming.tenants.map(row=>[row.id,row]));
    if (snapshot.tenants.some(row=>incomingTenants.get(row.id)?.name!==row.name))
        throw err('PKI_IN_PLACE_TENANTS','Existing tenant ID/name pairs must be present unchanged to preserve retained operational history.');
    const archived = new Map(incoming.downstream_radius_destinations.map(row=>[row.id,row]));
    const [stats] = await conn.query('SELECT DISTINCT destination_id FROM downstream_proxy_stats_minutes'+(locking?' FOR UPDATE':''));
    const protectedIds = new Set(stats.map(row=>row.destination_id));
    for (const current of snapshot.downstream_radius_destinations) {
        if (!protectedIds.has(current.id)) continue;
        const row = archived.get(current.id);
        if (!row || row.tenant_id!==current.tenant_id || row.name!==current.name)
            throw err('PKI_IN_PLACE_DESTINATIONS','A downstream destination with retained traffic history is missing or has a different identity in the archive.');
    }
    const index=table=>new Map(incoming[table].map(row=>[String(row.id),row]));
    const credentials=index('radcheck'), nas=index('nas'), sets=index('radsec_credential_sets');
    const clients=index('radsec_clients'), destinations=index('downstream_radius_destinations'), plans=index('plans');
    const retainedExports=[];
    if (!material.hasClientExports && !material.unavailable?.includes('radsec') && snapshot[CLIENT_EXPORTS].length) {
        // Older archives cannot assert that a compatible local export should
        // be removed. Carry it forward only for the same restored identity
        // and exact same verified public leaf; all other restore rules stand.
        const previous=new Map(snapshot.radsec_credential_sets.map(row=>[String(row.id),row]));
        const files=new Map(material.files.filter(row=>row.root==='radsec').map(row=>[`/certs_radsec/${row.path}`,row.content]));
        for (const row of snapshot[CLIENT_EXPORTS]) {
            const id=String(row.credential_set_id),current=previous.get(id),restored=sets.get(id);
            if (!current || !restored || isPurged(current) || isPurged(restored) || String(current.tenant_id)!==String(restored.tenant_id) || current.serial!==restored.serial) continue;
            const local=await readCertificate(current);
            const incomingLeaf=files.get(restored.certificate_path);
            if (local && incomingLeaf?.equals(local.pem)) retainedExports.push(row);
        }
    }
    const sameTenant=(left,right)=>Boolean(left&&right&&String(left.tenant_id??'')===String(right.tenant_id??''));
    if (incoming.eap_tls_users.some(r=>{const cred=credentials.get(String(r.credential_id)); return !sameTenant(r,cred) || r.username!==cred.username;}) ||
        incoming.radsec_clients.some(r=>!sameTenant(r,nas.get(String(r.nas_id))) || (r.credential_set_id!=null && !sameTenant(r,sets.get(String(r.credential_set_id))))) ||
        incoming.radsec_credential_set_nas.some(r=>!sameTenant(nas.get(String(r.nas_id)),sets.get(String(r.credential_set_id)))) ||
        incoming.radsec_proxy_enrollments.some(r=>{const client=clients.get(String(r.radsec_client_id)); return !sameTenant(r,nas.get(String(r.nas_id))) || !sameTenant(r,client) || String(r.nas_id)!==String(client.nas_id);}) ||
        incoming.nas.some(r=>r.downstream_destination_id!=null && !sameTenant(r,destinations.get(String(r.downstream_destination_id)))) ||
        incoming.user_plans.some(r=>!sameTenant(r,plans.get(String(r.plan_id)))))
        throw err('PKI_IN_PLACE_TENANTS','The archive has a cross-tenant or missing authoritative identity or credential link.');
    if (material.unavailable?.length) {
        // Check the original archive, including rows that will not be installed.
        // These relationships would otherwise no longer be checked by InnoDB.
        const tenants=index('tenants');
        const eapTenants=new Set(incoming.eap_tls_tenants.map(r=>String(r.tenant_id)));
        const owner=r=>JSON.stringify([String(r.tenant_id),r.username]);
        const eapUsers=new Set(incoming.eap_tls_users.map(owner));
        const enrollments=index('eap_tls_enrollments');
        if (SQL.filter(table=>table.startsWith('eap_tls_') || table.startsWith('radsec_')).some(table=>
                incoming[table].some(row=>Object.hasOwn(row,'tenant_id') && !tenants.has(String(row.tenant_id)))) ||
            incoming.eap_tls_users.some(row=>!eapTenants.has(String(row.tenant_id))) ||
            incoming.eap_tls_enrollments.some(row=>!eapUsers.has(owner(row))) ||
            incoming.eap_tls_certificates.some(row=>{ const enrollment=enrollments.get(String(row.enrollment_id)); return !enrollment || owner(row)!==owner(enrollment); }) ||
            incoming.radsec_nas_passphrases.some(row=>!sameTenant(row,nas.get(String(row.nas_id)))))
            throw err('PKI_IN_PLACE_TENANTS','The archive has a cross-tenant or missing certificate identity link.');
        incoming={...incoming,...withoutUnavailable(material).tables};
        if (material.unavailable.includes('radsec')) {
            // The NAS records themselves belong to ordinary RADIUS configuration.
            // Restore their archive values, not the target's, with RadSec disabled.
            incoming.nas=incoming.nas.map(row=>({...row,radsec_enabled:0}));
            incoming.tenant_settings=[...incoming.tenant_settings.filter(row=>String(row.setting_key).toLowerCase()!=='radsec_enabled'),
                ...incoming.tenants.map(row=>({tenant_id:row.id,setting_key:'radsec_enabled',setting_value:'false'}))];
        }
    }
    // The restore calls preflight twice with the same decoded material. Keep
    // locally retained rows in this transaction's input, not in that material.
    if (retainedExports.length) incoming[CLIENT_EXPORTS]=retainedExports;
    // Older archives have no authoritative Pushbullet section. Never use rows
    // from the ordinary archive for these settings, including old plaintext tokens.
    const keep = row => isTargetSetting(row) || isPushbulletSetting(row);
    for (const table of ['settings','tenant_settings']) {
        const pushbullet=mergePushbullet(snapshot[table],material.pushbullet?.[table]);
        incoming[table]=[...incoming[table].filter(row=>!keep(row)),
            ...snapshot[table].filter(isTargetSetting),...pushbullet];
    }
    assertPurgeContinuity(snapshot.radsec_credential_sets,incoming.radsec_credential_sets);
    return {incoming,snapshot,protectedIds};
}
async function replaceDb(conn, {incoming,snapshot,protectedIds}, insert) {
    for (const table of [...SQL].reverse().filter(table=>table!=='saml_configuration')) await conn.query(`DELETE FROM ${TABLE(table)}`);
    for (const table of [...ORDER].reverse()) await conn.query(`DELETE FROM ${TABLE(table)}`);
    const existingTenants = new Set(snapshot.tenants.map(row=>row.id));
    for (const row of incoming.tenants) {
        if (existingTenants.has(row.id)) await conn.query('UPDATE tenants SET description=?, created_at=? WHERE id=?',[row.description,row.created_at,row.id]);
        else await insert(conn,'tenants',[row],100,false);
    }
    for (const row of snapshot.downstream_radius_destinations) if (!protectedIds.has(row.id))
        await conn.query('DELETE FROM downstream_radius_destinations WHERE id=?',[row.id]);
    for (const row of incoming.downstream_radius_destinations) {
        if (protectedIds.has(row.id)) {
            const {id,tenant_id,name,...mutable} = row;
            await conn.query('UPDATE downstream_radius_destinations SET ? WHERE id=?',[mutable,id]);
        } else await insert(conn,'downstream_radius_destinations',[row],100,false);
    }
    for (const table of ORDER) await insert(conn,table,incoming[table],100,false);
    await insertPki(conn,incoming,insert);
    // Authoritative linkage that is not fully expressed by the installed FKs.
    const invariants = [
        'SELECT 1 FROM eap_tls_users u JOIN radcheck r ON r.id=u.credential_id WHERE NOT (u.tenant_id <=> r.tenant_id) OR BINARY u.username<>BINARY r.username',
        'SELECT 1 FROM radsec_clients c JOIN nas n ON n.id=c.nas_id LEFT JOIN radsec_credential_sets s ON s.id=c.credential_set_id WHERE c.tenant_id<>n.tenant_id OR (c.credential_set_id IS NOT NULL AND (s.id IS NULL OR c.tenant_id<>s.tenant_id))',
        'SELECT 1 FROM radsec_credential_set_nas l JOIN nas n ON n.id=l.nas_id JOIN radsec_credential_sets s ON s.id=l.credential_set_id WHERE n.tenant_id<>s.tenant_id',
        'SELECT 1 FROM radsec_proxy_enrollments p JOIN nas n ON n.id=p.nas_id JOIN radsec_clients c ON c.id=p.radsec_client_id WHERE n.tenant_id<>p.tenant_id OR c.tenant_id<>p.tenant_id OR c.nas_id<>n.id',
        'SELECT 1 FROM nas n JOIN downstream_radius_destinations d ON d.id=n.downstream_destination_id WHERE NOT (n.tenant_id <=> d.tenant_id)',
        'SELECT 1 FROM user_plans u JOIN plans p ON u.plan_id=p.id WHERE NOT (u.tenant_id <=> p.tenant_id)'
    ];
    for (const sql of invariants) if ((await conn.query(`${sql} LIMIT 1`))[0].length)
        throw err('PKI_IN_PLACE_TENANTS','The archive has a cross-tenant authoritative identity or credential link.');
}
async function stage(id, snapshot, files, target, dbHost, availability) {
    const old = await captureFiles();
    const bundle = Buffer.from(JSON.stringify({old,next:encoded(files)}));
    if (bundle.length > LIMIT) throw err('PKI_TOO_LARGE','The certificate safety snapshot exceeds the in-place limit.',413);
    const beforeDb = Buffer.from(JSON.stringify(snapshot));
    if (beforeDb.length > LIMIT) throw err('PKI_TOO_LARGE','The scoped SQL safety snapshot exceeds the in-place limit.',413);
    await ensureDir(JOURNALS);
    const dir = join(JOURNALS,id);
    await fs.mkdir(dir,{mode:0o700});
    await syncDir(JOURNALS);
    await write(join(dir,'before-db.json'),beforeDb);
    await write(join(dir,'certificates.json'),bundle);
    const state={id, bundleSha:sha(bundle), dbSha:sha(beforeDb), ha:process.env.HA_ENABLED==='true',
        target:{id:target.id,dbId:target.dbId,project:target.project}, dbHost, wasRunning:target.status==='running', availability};
    await write(join(dir,'job.json'),JSON.stringify(state));
    return state;
}
function markerPath() { return join(ROOTS.radsec,MARKER); }
const at = name => join(ROOTS.radsec,name);
const isPending = () => [MARKER,START_PENDING,DEGRADED_PERMIT].some(name=>pathExists(at(name)));
const targetChanged = () => err('PKI_TARGET','The target changed during restore preflight. Review the target before retrying.');
async function isFreshTarget(conn,target,admin,ignoreMarker=false) {
    if (process.env.HA_ENABLED==='true' || target.status!=='created') return false;
    for (const [root,dir] of Object.entries(ROOTS)) {
        await trustedDir(dir,unsafe);
        if ((await fs.readdir(dir)).some(name=>root!=='radsec' ||
            (name!==LEGACY_HA_ARTIFACT && (!ignoreMarker || name!==MARKER))))
            return false;
    }
    try {
        await lockEmptyTarget(conn,admin);
        return true;
    } catch (error) {
        if (error.code==='PKI_TARGET') return false; // Known occupancy, not an inspection failure.
        throw error;
    }
}
async function publish(name, state, replace=false) {
    // All in-place writers hold the DB mutex; publish one complete marker without renaming a mount root.
    const tmp = join(ROOTS.radsec,`.restore-state-${state.id}`);
    await trustedDir(ROOTS.radsec,unsafe);
    if (await regular(tmp)) await unlink(tmp);
    await write(tmp,JSON.stringify(state));
    if (!replace && pathExists(name)) throw unsafe();
    await fs.rename(tmp,name);
    await syncDir(ROOTS.radsec);
}
async function journal(state) {
    const dir = join(JOURNALS,state.id);
    const {dbSha:initialSha,...intent}=JSON.parse(await read(join(dir,'job.json'),2048));
    const {dbSha:currentSha,stoppedSnapshot,...markerIntent}=state;
    if (JSON.stringify(intent)!==JSON.stringify(markerIntent) || (!stoppedSnapshot && initialSha!==currentSha)) throw unsafe();
    const raw = await read(join(dir,'certificates.json'));
    if (sha(raw)!==state.bundleSha || sha(await read(join(dir,state.stoppedSnapshot?'before-db.json.stopped':'before-db.json')))!==state.dbSha) throw unsafe();
    const contents = JSON.parse(raw);
    return {old:validateFiles(contents.old),next:validateFiles(contents.next)};
}
async function verifyFiles(files) {
    const current=await captureFiles(ROOTS,{ignoreActiveMarker:true});
    const expected=new Map(files.map(f=>[fileKey(f),f.content.toString('base64')]));
    if (current.length!==expected.size || current.some(f=>expected.get(fileKey(f))!==f.content)) throw unsafe();
}
async function install(state) {
    const files=await journal(state);
    const old = new Map(files.old.map(file=>[fileKey(file),file]));
    const next = new Map(files.next.map(file=>[fileKey(file),file]));
    for (const key of new Set([...next.keys(),...old.keys()])) {
        const from = old.get(key), to = next.get(key);
        const {root,path} = to || from;
        let parent = ROOTS[root];
        await trustedDir(parent,unsafe);
        const parts = path.split('/');
        const base = parts.pop();
        for (const part of parts) {
            parent = join(parent,part);
            if (to) await ensureDir(parent); else await trustedDir(parent,unsafe);
        }
        const target = join(parent,base);
        const current = await regular(target) ? await read(target,1024*1024) : null;
        if (to && current?.equals(to.content)) {
            // Equal bytes still need the private/public mode and durable directory entry.
            const fd = await fs.open(target,constants.O_RDONLY|constants.O_NOFOLLOW);
            try { await fd.chmod(/\.(key|srl|p12)$/.test(base)?0o600:0o644); await fd.sync(); }
            finally { await fd.close(); }
            await syncDir(parent);
            continue;
        }
        if (current && (!from || !current.equals(from.content))) throw unsafe();
        if (!to) { if (current) await unlink(target); continue; }
        const temp = join(parent,`.portal-pki-${state.id}-${sha(base).slice(0,16)}`);
        if (await regular(temp)) await unlink(temp);
        await write(temp,to.content,/\.(key|srl|p12)$/.test(base)?0o600:0o644);
        await fs.rename(temp,target);
        await syncDir(parent);
    }
    await verifyFiles(files.next);
}
function pending(id, phase, radius='not_started') {
    const message = phase==='files' ? 'Database committed; certificate installation is incomplete or unconfirmed.' : 'Restore did not complete; the stop, database outcome, or rollback requires verification.';
    const status = {degraded_ready:'RADIUS is listening in degraded mode (RadSec and native EAP-TLS unavailable); authentication is not verified.',
        degraded_start_failed:'The degraded RADIUS startup attempt failed; inspect status before resuming.',not_started:'No degraded RADIUS restart was authorized or safe to attempt.'}[radius];
    return Object.assign(err('PKI_IN_PLACE_RECOVERY_REQUIRED',`${message} ${status} Keep HA fenced and resume the pending restore in Settings. Do not retry the upload.`,500),{restore_id:id,phase,radius_status:radius});
}
const dbHostname = async conn => (await conn.query('SELECT @@hostname AS host'))[0][0].host;
async function verifiedReceipt(conn,state) {
    const [[receipt]] = await conn.query(`SELECT bundle_sha,db_sha,ha FROM ${RECEIPTS} WHERE restore_id=?`,[state.id]);
    if (receipt && (receipt.bundle_sha!==state.bundleSha || receipt.db_sha!==state.dbSha || Boolean(receipt.ha)!==state.ha)) throw unsafe();
    return Boolean(receipt);
}
async function finishService(state, committed) {
    // Rename atomically: the startup-blocking fence only disappears after both
    // stores are known consistent. The renamed marker blocks retries/API exit
    // from maintenance and retains restart intent across API or daemon crashes.
    if (pathExists(markerPath())) {
        if (pathExists(at(START_PENDING))) throw unsafe();
        await fs.rename(markerPath(),at(START_PENDING));
        await syncDir(ROOTS.radsec);
    }
    let radius = 'left_stopped';
    if (state.wasRunning) {
        try { radius=await listener.start(state.target,state.dbHost); }
        catch {
            let stopped=false;
            try { await listener.stop(state.target,state.dbHost,true); stopped=true; } catch { /* no unsafe fallback */ }
            throw Object.assign(err('PKI_RADIUS_START_FAILED',`${committed?'Database and certificate files restored':'Changes rolled back; active files untouched'}, but RADIUS did not become ready.${stopped?' It was stopped after the attempt.':' Its final state could not be confirmed.'} Resume the pending restore in Settings; do not repeat the upload.`,500),
                {restore_id:state.id,phase:'radius_start',radius_status:stopped?'start_failed_stopped':'start_failed_unconfirmed',stores_restored:committed});
        }
    } else if (!listener.idle((await listener.checked(state.target,state.dbHost)).status)) {
        throw pending(state.id,'radius_start');
    }
    await unlink(at(START_PENDING));
    return radius;
}
async function degraded(state) {
    if (!state.availability || !state.wasRunning) return 'not_started';
    const permit=at(DEGRADED_PERMIT);
    try {
        await listener.stop(state.target,state.dbHost);
        // The only startup exception is expiring, bound to this restore and
        // container, and consumed by the entrypoint before loading any state.
        await publish(permit,{id:state.id,listener:state.target.id,expires:Math.floor(Date.now()/1000)+30});
        await listener.start(state.target,state.dbHost);
        if (pathExists(permit)) throw unsafe();
        return 'degraded_ready';
    } catch {
        try { if (pathExists(permit)) await unlink(permit); } catch { /* permit expires */ }
        try { await listener.stop(state.target,state.dbHost,true); } catch { /* diagnose via recovery */ }
        return 'degraded_start_failed';
    }
}
async function restore(pool, {data,prepare,metadata,admin,insert,availability=false,restoreLogs,drain,confirmUnavailable}) {
    const conn = await pool.getConnection();
    const id = randomUUID().replaceAll('-','');
    let locked = false, tx = false, state, fenced = false, phase = 'database', uncertain = false, release;
    try {
        await lock(conn); locked = true;
        if (isPending())
            throw err('PKI_BUSY','An interrupted certificate restore requires recovery before restoring another archive.');
        if (!mainRole()) throw err('PKI_PRIMARY','Certificate restore requires the configured and current primary.');
        const host=await dbHostname(conn);
        const target=await listener.checked(null,host);
        await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await conn.beginTransaction(); tx = true;
        // Only a verified never-started listener with empty stores and no HA
        // is eligible to import archive logs and leave isolated key handling on.
        const fresh=await isFreshTarget(conn,target,admin);
        const material=await prepare(fresh);
        validateArchive(data,material,metadata);
        if (!fresh) await haFence(conn,false);
        await captureDb(conn,data,material,admin,false);
        await captureFiles();
        await conn.rollback(); tx=false;
        const unavailable=material.unavailable || [];
        await confirmUnavailable?.(unavailable,{host,target:target.id},material.legacyRecoverable===true,fresh);
        if (unavailable.length && !confirmUnavailable) throw err('PKI_SOURCE_KEYS','Unavailable certificate data requires explicit confirmation.');
        const next=unavailable.length ? withoutUnavailable(material) : material;
        release=await drain();
        if (!mainRole()) throw err('PKI_PRIMARY','The configured or current primary role changed during preflight.');
        // Recheck preconditions after in-flight portal, worker and peer activity
        // has finished. A preflight snapshot is not authority to replace state.
        await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await conn.beginTransaction(); tx=true;
        if (fresh!==await isFreshTarget(conn,target,admin)) throw targetChanged();
        if (!fresh) await haFence(conn,false);
        const drained=await captureDb(conn,data,material,admin,false);
        state=await stage(id,drained.snapshot,next.files,target,host,!fresh && availability);
        await conn.rollback(); tx=false;
        const beforeStop=await listener.checked(state.target,host);
        if (beforeStop.status!==target.status) throw err('PKI_RADIUS_FENCE','RADIUS changed state during preflight; no traffic was interrupted by the restore.');
        await publish(markerPath(),state);
        fenced=true;
        if (state.wasRunning) await listener.stop(state.target,host);
        if (!listener.idle((await listener.checked(state.target,host)).status)) throw unsafe();
        await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await conn.beginTransaction(); tx=true;
        await haFence(conn);
        if (fresh && !await isFreshTarget(conn,beforeStop,admin,true)) throw targetChanged();
        const preparation = await captureDb(conn,data,material,admin);
        // RADIUS may have written accounting or plan usage during preflight.
        // Fsync the exact stopped before-image before replacing any SQL rows.
        const exact=Buffer.from(JSON.stringify(preparation.snapshot));
        if (exact.length>LIMIT) throw err('PKI_TOO_LARGE','The stopped SQL safety snapshot exceeds the in-place limit.',413);
        if (sha(exact)!==state.dbSha) {
            const before=join(JOURNALS,state.id,'before-db.json');
            const updated={...state,dbSha:sha(exact),stoppedSnapshot:true};
            // Separate generation: the original recovery marker remains usable
            // until the new snapshot and marker have both been durably published.
            await write(before+'.stopped',exact);
            await publish(markerPath(),updated,true);
            state=updated;
        }
        await verifyFiles((await journal(state)).old);
        if (state.ha) await deleteReplacedQueuedConfiguration(conn);
        await replaceDb(conn,preparation,insert);
        const importedLogs=fresh && restoreLogs ? await restoreLogs(conn) : {};
        await conn.query(`INSERT INTO ${RECEIPTS} (restore_id,bundle_sha,db_sha,ha) VALUES (?,?,?,?)`,[id,state.bundleSha,state.dbSha,state.ha]);
        uncertain = true;
        await conn.commit(); tx = false; phase = 'files';
        if (!await verifiedReceipt(conn,state)) throw unsafe();
        try { await install(state); }
        catch { throw pending(id,phase,await degraded(state)); }
        const radius=await finishService(state,true);
        return {id,fresh,ha:state.ha,radius,listener:material.listener,radsecIdentityMismatch:material.radsecIdentityMismatch,
            unavailable,pushbulletRestored:material.pushbullet !== undefined,pushbulletWarnings:material.pushbulletWarnings,
            result:{...Object.fromEntries(CHANGED.map(t=>[t,preparation.incoming[t].length])),...importedLogs}};
    } catch (failure) {
        if (['PKI_RADIUS_START_FAILED','PKI_IN_PLACE_RECOVERY_REQUIRED'].includes(failure.code)) throw failure;
        if (uncertain) {
            conn.destroy(); locked=false;
            // On lost COMMIT acknowledgement, never authorize an entrypoint
            // exception until a new session owns the same mutex and can read
            // the receipt. Failure to prove quiescence leaves the fence intact.
            if (phase==='database' && state.availability && state.wasRunning) {
                let probe, acquired=false, decision;
                try {
                    probe=await pool.getConnection(); await lock(probe); acquired=true;
                    if (await dbHostname(probe)!==state.dbHost) throw unsafe();
                    if (await verifiedReceipt(probe,state)) {
                        decision=pending(id,'files',await degraded(state));
                    } else {
                        await verifyFiles((await journal(state)).old);
                        const radius=await finishService(state,false);
                        decision=Object.assign(err('PKI_IN_PLACE_ROLLED_BACK','No committed restore receipt; original active files were verified.',500),{restore_id:id,phase,radius_status:radius});
                    }
                } catch (e) { if (e.code==='PKI_RADIUS_START_FAILED') decision=e; }
                finally { if (acquired) await unlock(probe); probe?.release(); }
                if (decision) throw decision;
            }
            throw pending(id,phase);
        }
        if (tx) {
            try { await conn.rollback(); }
            catch { conn.destroy(); locked=false; throw pending(id,phase); }
        }
        if (fenced || (state && pathExists(markerPath()))) {
            let radius;
            try {
                if (!listener.idle((await listener.checked(state.target,state.dbHost)).status)) throw unsafe();
                await verifyFiles((await journal(state)).old);
                radius=await finishService(state,false);
            } catch (e) { if (e.code==='PKI_RADIUS_START_FAILED') throw e; throw pending(id,phase); }
            if (!failure.status) throw Object.assign(err('PKI_IN_PLACE_ROLLED_BACK','Database transaction rolled back; active certificate files were not changed.',500),{restore_id:id,phase,radius_status:radius});
            Object.assign(failure,{restore_id:id,phase,radius_status:radius});
        }
        if (!failure.status && failure.code==='ER_NO_SUCH_TABLE') throw err('PKI_IN_PLACE_SCHEMA','Apply the current database migrations before in-place restore.');
        throw failure;
    } finally { try { if (locked) await unlock(conn); conn.release(); } finally { release?.(); } }
}
async function pendingJob() {
    const active=pathExists(markerPath()), startup=pathExists(at(START_PENDING));
    if (active && startup) throw unsafe();
    if (!active && !startup) return null;
    const state=JSON.parse(await read(active?markerPath():at(START_PENDING),2048));
    if (!ID.test(state?.id)) throw unsafe();
    return {restore_id:state.id,phase:startup?'radius_start':'restore_pending'};
}
async function recover(conn, expectedId, admin, drain) {
    if (!mainRole()) throw err('PKI_PRIMARY','Recovery requires the original target API on the configured and current primary.');
    await lock(conn);
    let release;
    try {
        const [[actor]] = await conn.query(`SELECT a.id FROM admins a WHERE a.id=? AND BINARY a.username=BINARY ?
            AND a.api_key=? AND a.is_super_admin=1 AND JSON_UNQUOTE(JSON_EXTRACT(a.permissions,'$.settings'))='read-write'
            AND NOT EXISTS(SELECT 1 FROM admin_saml s WHERE s.admin_id=a.id)`,[admin.id,admin.username,admin.api_key]);
        if (!actor) throw err('PKI_IN_PLACE_AUTH','Sign in with an unbound local Global administrator with Settings write access.',403);
        if ((await pendingJob())?.restore_id!==expectedId) throw err('PKI_IN_PLACE_ID','The pending restore changed. Refresh its status before continuing.');
        release=await drain();
        const active=pathExists(markerPath()), startup=pathExists(at(START_PENDING));
        if (active===startup) throw unsafe();
        const state = JSON.parse(await read(active?markerPath():at(START_PENDING),2048));
        if (!state || !ID.test(state.id) || !SHA.test(state.bundleSha) || !SHA.test(state.dbSha) || typeof state.ha!=='boolean' ||
            typeof state.wasRunning!=='boolean' || typeof state.availability!=='boolean' || !SHA.test(state.target?.id) || !SHA.test(state.target?.dbId) ||
            state.dbHost!==await dbHostname(conn) ||
            state.ha!==(process.env.HA_ENABLED==='true')) throw unsafe();
        const current=await listener.checked(state.target,state.dbHost,state.wasRunning);
        if (!state.wasRunning && !listener.idle(current.status)) throw unsafe();
        if (pathExists(at(DEGRADED_PERMIT))) await unlink(at(DEGRADED_PERMIT));
        const files=await journal(state);
        const committed=await verifiedReceipt(conn,state);
        if (active) {
            await listener.stop(state.target,state.dbHost,state.wasRunning);
            await haFence(conn,false);
            if (committed) await install(state);
            else await verifyFiles(files.old);
        } else {
            await verifyFiles(committed?files.next:files.old);
        }
        const radius=await finishService(state,committed);
        return {restore_id:state.id,outcome:committed?'files_installed':'database_not_committed_files_unchanged',radius_status:radius};
    } finally { try { await unlock(conn); } finally { release?.(); } }
}
module.exports = { START_PENDING, mainRole, pathExists, isPending, restore, recover, pendingJob, deleteReplacedQueuedConfiguration };
