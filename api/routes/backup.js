const {createLocalBackups, createScheduler, validateJob, nextRun, utcMysql, jobView, backupView, backupFailure} = require('../local_backups');
const {createRestoreUpload, MAX_BACKUP_BYTES} = require('../backup_upload');
const {pipeline} = require('node:stream/promises');
const {readBackup} = require('../backup_reader');
const {readCredentialSections,restoreRadiusCredentials} = require('../backup_radius_credentials');
const {readNasSection,mergeNas} = require('../backup_nas');
const {backupChunks} = require('../backup_writer');
const {omitAuthLogPass} = require('../auth_log');
const {logTables,retired} = require('../ha_log_retention_rows');
const {Readable} = require('node:stream');
const {createHmac,randomBytes,timingSafeEqual,X509Certificate} = require('node:crypto');
const {parseOptions,capturePki,preparePki,isTargetSetting,DEPLOYMENT_SETTING_KEYS,RADSEC_IDENTITY_WARNING} = require('../backup_pki');
const {PUSHBULLET_KEYS,isPushbulletSetting,capturePushbullet,validatePushbullet,wrapPushbullet,mergePushbullet} = require('../backup_pushbullet');
const retainSettingKeys=[...PUSHBULLET_KEYS,...DEPLOYMENT_SETTING_KEYS];
const retainSettingPlaceholders=retainSettingKeys.map(()=>'?').join(',');
const retainedSetting=row=>isPushbulletSetting(row) || isTargetSetting(row);
const {sealScheduled,openScheduled,SCHEDULE_PLAINTEXT} = require('../backup_pki_crypto');
const {captureEnvReference,parseReferenceOptions} = require('../backup_env_reference');
const {lstat,readFile} = require('node:fs/promises');
const {ROOTS} = require('../backup_pki_files');
const inPlace = require('../backup_pki_in_place');
const {MARKER: SAML_MARKER} = require('../saml_portal');
const confirmationKey=randomBytes(32);
const HAS_JOB_PASSPHRASE=`(private_key_passphrase_sealed IS NOT NULL AND private_key_passphrase_sealed <> '${SCHEDULE_PLAINTEXT}') AS has_private_key_passphrase`;
const sealJob=({include,secret})=>!include || secret===undefined ? null : secret ? sealScheduled(secret) : SCHEDULE_PLAINTEXT;
const recoveryEffects=Object.freeze({
    eap_tls:'EAP-TLS client certificate sign-in and enrollment will be disabled. Issuers, certificates, and revocations will be removed from active use. Existing password authentication and the shared RADIUS server certificate are restored normally.',
    radsec:'RadSec connections will stop working. The listener, trust, client certificates, NAS passphrases and proxy enrollments will be removed or disabled. Ordinary UDP NAS configuration is restored normally.'
});
function requireUnavailableConfirmation(token, features, binding, legacyRecoverable, mode) {
    if (!features.length) {
        if (token!==undefined) throw Object.assign(new Error('Certificate availability changed. Start restore again to review what will be restored.'),{status:409,code:'PKI_RECOVERY_CHANGED'});
        return;
    }
    const expiresIn=15*60*1000;
    const sign=expires=>createHmac('sha256',confirmationKey).update(JSON.stringify([expires,features,binding,legacyRecoverable])).digest('hex');
    const match=typeof token==='string' && /^(\d{13})\.([a-f0-9]{64})$/.exec(token);
    const now=Date.now();
    if (match && (!legacyRecoverable || mode==='legacy-recoverable') && Number(match[1])>=now && Number(match[1])<=now+expiresIn &&
        timingSafeEqual(Buffer.from(match[2],'hex'),Buffer.from(sign(Number(match[1])),'hex'))) return;
    const expires=now+expiresIn;
    throw Object.assign(new Error(legacyRecoverable
        ? 'This older unencrypted archive cannot establish why its certificate data failed to open. Restore only recoverable data, or cancel and supply the original deployment keys.'
        : 'Original deployment keys are unavailable. No changes were applied. Review the affected certificate features before retrying.'),{
        status:409,code:'PKI_RECOVERY_CONFIRMATION',affected_features:features,effects:features.map(feature=>recoveryEffects[feature]),
        unavailable_certificate_confirmation:`${expires}.${sign(expires)}`,legacy_recoverable:legacyRecoverable
    });
}
const publicPkiError = error => ({PKI_INPUT:400,PKI_FORMAT:400,PKI_FILES:400,PKI_PASSPHRASE_REQUIRED:400,
    PKI_PASSPHRASE_INVALID:400,PKI_BUSY:409,PKI_TARGET:409,PKI_SOURCE_KEYS:409,PKI_TOO_LARGE:413,PKI_SCHEDULE_KEY:503,
    PKI_SAML_RECOVERY:409,PKI_TARGET_KEYS:409,PKI_PRIMARY:409,
    PKI_PUSHBULLET_PASSPHRASE:409,PKI_PUSHBULLET_TARGET:409,PKI_SCHEDULE_CONSENT:409,PKI_RADSEC_ARTIFACT:409,PKI_RADSEC_LISTENER:409})[error.code];
module.exports = function(app, pool, requireApiAuth, auditLog, dependencies) {
    const { bcrypt, jwt, crypto, exec, fs, qrcode, authenticator, upload, multer, JWT_SECRET, TOTP_ISSUER, generateEnrollmentCode, syncUserTotpToRadius, getRadiusPassword, snapshotUserPlanUsage, calculateRadiusStats, calculateTrendHourly, calculateTrendDaily, requireGlobalSuperAdmin } = dependencies;

const primary = dependencies.isPrimary || (() => process.env.HA_ENABLED !== 'true' || global.haRole === 'primary');
const maintenance = dependencies.maintenance;
const localAdmin = (req,res,next) => req.headers?.['x-api-key'] === SAML_MARKER
    ? res.status(403).json({error:'Sign in as a local Global administrator to use protected backups.'}) : next();

async function buildBackup(pool, job) {
    let connection;
    try {
        if (job.strict) {
            connection = await pool.getConnection();
            await connection.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
            await connection.query('START TRANSACTION WITH CONSISTENT SNAPSHOT');
        }
        const source = connection || pool;
    const type = job.type;
    const include_accounting = !job.omitLogs && (job.acct || type === 'full');
    const include_authlogs = !job.omitLogs && (job.auth || type === 'full');
    const include_auditlogs = !job.omitLogs && (job.audit || type === 'full');
    const safeQuery = async (q) => { try { const [r] = await source.query(q); return r; } catch (error) { if (job.strict || job.strictQueries) throw error; return []; } };

        const admins = await safeQuery('SELECT * FROM admins');
        const tenants = await safeQuery('SELECT * FROM tenants');
        const admin_tenants = await safeQuery('SELECT * FROM admin_tenants');
        const tenant_settings = await safeQuery('SELECT * FROM tenant_settings');
        const user_totp = await safeQuery('SELECT * FROM user_totp');
        const nas = await safeQuery('SELECT * FROM nas');
        const downstream_radius_destinations = await safeQuery('SELECT * FROM downstream_radius_destinations');
        const profile_downstream_routes = await safeQuery('SELECT * FROM profile_downstream_routes');
        const plans = await safeQuery('SELECT * FROM plans');
        const radcheck = await safeQuery('SELECT * FROM radcheck');
        const radreply = await safeQuery('SELECT * FROM radreply');
        const radgroupcheck = await safeQuery('SELECT * FROM radgroupcheck');
        const radgroupreply = await safeQuery('SELECT * FROM radgroupreply');
        const radusergroup = await safeQuery('SELECT * FROM radusergroup');
        const mac_auth_devices = await safeQuery('SELECT * FROM mac_auth_devices');
        const user_plans = await safeQuery('SELECT * FROM user_plans');
        const user_plan_usage = await safeQuery('SELECT * FROM user_plan_usage');
        const settings = await safeQuery('SELECT * FROM settings');

        const macSet = new Set(mac_auth_devices.map(d => d.mac_address.toLowerCase()));
        const radcheck_users = radcheck.filter(r => !macSet.has(r.username.toLowerCase()));
        const radcheck_mac = radcheck.filter(r => macSet.has(r.username.toLowerCase()));

        const backup = {
            metadata: { type, timestamp: new Date().toISOString(), version: '1.2' },
            data: {
                admins,
                tenants,
                admin_tenants,
                tenant_settings,
                user_totp,
                downstream_radius_destinations,
                nas,
                profile_downstream_routes,
                plans,
                mac_auth_devices,
                radcheck_users,
                radcheck_mac,
                radreply,
                radgroupcheck,
                radgroupreply,
                user_plans,
                user_plan_usage,
                radusergroup,
                settings,
            }
        };

        for (const table of ['settings','tenant_settings']) {
            backup.data[table]=backup.data[table].filter(row=>!retainedSetting(row));
        }
        const warnings=[];
        backup.data.pushbullet=capturePushbullet({settings,tenant_settings},tenants,warnings,process.env);
        if (job.include_certificates) {
            const secret = job.private_key_passphrase ?? openScheduled(job.private_key_passphrase_sealed);
            backup.private_material = await capturePki(source, backup.data, secret, undefined, process.env, warnings);
            if (warnings.includes(RADSEC_IDENTITY_WARNING)) job.onRadsecWarning?.();
        }
        if(warnings.length) backup.metadata.warnings=warnings;

        if (include_accounting) {
            backup.data.radacct = await safeQuery('SELECT * FROM radacct');
        }
        if (include_authlogs) {
            backup.data.radpostauth = (await safeQuery('SELECT * FROM radpostauth')).map(omitAuthLogPass);
        }
        if (include_auditlogs) {
            backup.data.admin_audit_log = await safeQuery('SELECT *, CAST(id AS CHAR) AS id FROM admin_audit_log');
        }

    return backup;
    } finally {
        if (connection) {
            try { await connection.rollback(); }
            finally { connection.release(); }
        }
    }
}

app.get('/api/system/backup', requireApiAuth('settings', 'read-write'), requireGlobalSuperAdmin, async (req, res) => {
    res.setHeader('Cache-Control','no-store');
    const type = req.query.type || 'full';
    const include_accounting = req.query.acct === 'true' || type === 'full';
    const include_authlogs = req.query.auth === 'true' || type === 'full';
    const include_auditlogs = req.query.audit === 'true' || type === 'full';

    try {
        const backup = await buildBackup(pool, {type, acct: include_accounting, auth: include_authlogs, audit: include_auditlogs});
        const filename = `radius_${type}_backup_${new Date().toISOString().slice(0, 10)}.json`;
        await auditLog(req.admin.username, req.origin, `Downloaded ${type} backup`, 'success', '', req.ip);
        res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
        res.setHeader('Content-Type', 'application/json');
        res.send(JSON.stringify(backup, null, 2));

    } catch (err) {
        console.error('[JSON Backup] Failed:', /^[A-Z0-9_]+$/.test(err.code || '') ? err.code : 'error');
        res.status(500).json({ error: 'Unable to build JSON backup.' });
    }
});

app.post('/api/system/backup', requireApiAuth('settings','read-write'), requireGlobalSuperAdmin, localAdmin, async (req,res) => {
    res.setHeader('Cache-Control','no-store');
    if (!writeAllowed(res)) return;
    let iterator;
    try {
        const referenceSecret = parseReferenceOptions(req.body);
        const {include,secret} = parseOptions(req.body, false, Boolean(referenceSecret));
        const {type,acct,auth,audit} = req.body || {};
        if ((!include && !referenceSecret) || !['full','partial'].includes(type) || [acct,auth,audit].some(v=>v!==undefined && typeof v!=='boolean'))
            return res.status(400).json({error:'Choose a valid backup type and opt in to at least one protected backup section.'});
        if (referenceSecret && !inPlace.mainRole()) return res.status(409).json({error:'Deployment environment export requires the configured and current primary.'});
        const deploymentReference = referenceSecret && await (dependencies.captureEnvReference || captureEnvReference)(referenceSecret);
        let warnRadsec=false;
        iterator = backupChunks(pool,{type,acct,auth,audit,include_certificates:include,private_key_passphrase:secret,
            onRadsecWarning:()=>{warnRadsec=true;}},buildBackup,deploymentReference);
        const first = await iterator.next(); // Validate and seal recovery data before any response bytes.
        await auditLog(req.admin.username,req.origin,deploymentReference?'Requested protected JSON backup download':'Downloaded private-key JSON backup','success','',req.ip);
        res.setHeader('Content-Type','application/json');
        res.setHeader('Content-Disposition',`attachment; filename="radius_${type}_backup_${new Date().toISOString().slice(0,10)}.json"`);
        if (warnRadsec) res.setHeader('X-RadiusStack-RadSec-Warning',RADSEC_IDENTITY_WARNING);
        await pipeline(Readable.from((async function*(){
            let size = Buffer.byteLength(first.value);
            yield first.value;
            for await (const chunk of iterator) {
                if (deploymentReference && (size+=Buffer.byteLength(chunk)) > MAX_BACKUP_BYTES) throw Error('Backup exceeds the restore size limit.');
                yield chunk;
            }
        })()),res);
    } catch (error) {
        if (res.headersSent || res.destroyed) return;
        const referenceStatus = {ENV_REFERENCE_INPUT:400,ENV_REFERENCE_SIZE:413}[error.code];
        if (referenceStatus) return res.status(referenceStatus).json({error:error.message,code:error.code});
        const status = publicPkiError(error);
        if (status) return res.status(['PKI_FORMAT','PKI_FILES'].includes(error.code)?409:status).json({error:error.message,code:error.code});
        console.error('[Private-key Backup] Failed:', /^[A-Z0-9_]+$/.test(error.code || '') ? error.code : 'error');
        res.status(500).json({error:'Unable to back up private-key data.'});
    } finally {await iterator?.return();}
});

function normalizeAdminRows(rows) {
    return (rows || []).map(row => {
        const permissions = row.permissions;
        let normalized;
        if (permissions === null || permissions === undefined || permissions === '') normalized = '{}';
        else if (typeof permissions === 'string') {
            try { normalized = JSON.stringify(JSON.parse(permissions)); }
            catch { throw new Error(`Invalid admins.permissions value for ${row.username || 'unknown admin'}`); }
        } else if (typeof permissions === 'object') normalized = JSON.stringify(permissions);
        else throw new Error(`Invalid admins.permissions value for ${row.username || 'unknown admin'}`);
        return { ...row, permissions: normalized };
    });
}

async function chunkInsert(pool, table, rows, chunkSize = 100, ignoreDuplicates = true) {
    if (!rows || rows.length === 0) return { inserted: 0 };
    let inserted = 0;
    for (let i = 0; i < rows.length; i += chunkSize) {
        let chunk = rows.slice(i, i + chunkSize);
        const keys = Object.keys(chunk[0]);
        if (!keys.length || keys.some(key=>!/^\w+$/.test(key)) || chunk.some(row=>Object.keys(row).length!==keys.length || keys.some(key=>!Object.hasOwn(row,key))))
            throw new Error('Invalid backup table columns');
        if (Object.hasOwn(logTables,table)) {
            const keep=[];
            for (const row of chunk) if (!await retired(pool,table,row,{legacy:true})) keep.push(row);
            chunk=keep;
            if (!chunk.length) continue;
        }
        const placeholders = chunk.map(() => `(${keys.map(() => '?').join(',')})`).join(',');
        const values = chunk.flatMap(row => keys.map(k => row[k] ?? null));
        await pool.query(
            `INSERT${ignoreDuplicates ? ' IGNORE' : ''} INTO \`${table}\` (\`${keys.join('`,`')}\`) VALUES ${placeholders}`,
            values
        );
        inserted += chunk.length;
    }
    return { inserted };
}

// Restore changes only the Pushbullet rows for scopes present in the section.
// The decrypted archive values must never reach a database query or audit record.
async function restorePushbullet(conn, material, insert) {
    if (!material) return;
    for (const table of ['settings','tenant_settings']) {
        if (!material[table].length) continue;
        const tenant=table==='tenant_settings';
        const scopes=tenant ? [...new Set(material[table].map(row=>row.tenant_id))] : [];
        const scoped=tenant ? ` AND tenant_id IN (${scopes.map(()=>'?').join(',')})` : '';
        const [current]=await conn.query(`SELECT * FROM ${table} WHERE TRIM(setting_key) IN (${PUSHBULLET_KEYS.map(()=>'?').join(',')})${scoped} FOR UPDATE`,[...PUSHBULLET_KEYS,...scopes]);
        const merged=mergePushbullet(current,material[table]);
        const rowId=row=>JSON.stringify([row.tenant_id ?? null,row.setting_key]);
        const before=new Map(current.map(row=>[rowId(row),row]));
        const after=new Map(merged.map(row=>[rowId(row),row]));
        try {
            for (const [id,row] of before) {
                if (after.get(id)?.setting_value === row.setting_value && after.has(id)) continue;
                await conn.query(`DELETE FROM ${table} WHERE setting_key=?${tenant?' AND tenant_id=?':''}`,tenant?[row.setting_key,row.tenant_id]:[row.setting_key]);
            }
            await insert(conn,table,merged.filter(row=>!before.has(rowId(row)) || before.get(rowId(row)).setting_value!==row.setting_value),100,false);
        } catch {
            throw Object.assign(new Error('Unable to save Pushbullet settings. No configuration was imported.'),{code:'RESTORE_PUSHBULLET_WRITE'});
        }
    }
}

const restoreHandler = async (req, res) => {
    let conn, parsed, committed = false;
    const results = {};
    const errors = [];

    try {
        if (!req.file) return res.status(400).json({ error: 'No backup file uploaded' });

        try {
            // Fully validate the file before opening a database transaction. Large log
            // arrays are staged on disk and subsequently read in the existing batches.
            parsed = await readBackup(req.file);
        } catch (e) {
            return res.status(400).json({ error: 'Invalid JSON in backup file' });
        }

        const { metadata, data, logs } = parsed;
        if (!data) return res.status(400).json({ error: 'Backup file has no data section' });

        const hasPushbullet=Object.hasOwn(data,'pushbullet');
        const pushbulletWarnings=[];
        const preparePushbullet=()=>hasPushbullet
            ? wrapPushbullet(validatePushbullet(data.pushbullet,data.tenants,true),process.env,pushbulletWarnings)
            : undefined;
        const option=req.body?.in_place_degraded_restart;
        if (parsed.hasPrivateMaterial) {
            if (req.headers?.['x-api-key'] === SAML_MARKER) return res.status(403).json({error:'Sign in as a local Global administrator to restore private-key material.'});
            res.set('Cache-Control','no-store');
            const token=req.body?.unavailable_certificate_confirmation;
            const mode=req.body?.certificate_recovery_mode;
            if (mode!==undefined && mode!=='legacy-recoverable') return res.status(400).json({error:'Invalid certificate recovery mode.'});
            if (![undefined,true,false,'true','false'].includes(option)) return res.status(400).json({error:'The degraded restart option must be true or false.'});
            const restored=await inPlace.restore(pool,{
                data,metadata,admin:req.admin,insert:chunkInsert,availability:option!==false && option!=='false',
                async prepare(fresh) {
                    const prepare=async legacyRecoverable=>{
                        const material=await preparePki(parsed.privateMaterial,data,req.body?.private_key_passphrase,process.env,
                            {isolatedRestore:fresh,deferUnavailable:true,legacyRecoverable});
                        if (hasPushbullet) {
                            if (material.pushbullet !== undefined) throw Object.assign(new Error('The archive contains two Pushbullet sections.'),{code:'PKI_FORMAT'});
                            material.pushbullet=preparePushbullet();
                            material.pushbulletWarnings=pushbulletWarnings;
                        }
                        return material;
                    };
                    try { return await prepare(mode==='legacy-recoverable'); }
                    catch (error) {
                        // Produce an offer only after the separate legacy mode passes preflight.
                        // An explicit mode AND digest-bound token are required to commit it.
                        if (mode===undefined && error.code==='PKI_SOURCE_KEYS' && parsed.privateMaterial?.version===1 &&
                            parsed.privateMaterial?.protection==='none') return prepare(true);
                        throw error;
                    }
                },
                confirmUnavailable:(features,target,legacy,fresh)=>requireUnavailableConfirmation(token,features,[parsed.digest,req.params?.id??null,
                    req.admin.id,req.admin.username,target,fresh,option??null],legacy,mode),
                drain:()=>maintenance.drain(res),
                async restoreLogs(conn) {
                    const counts={};
                    for (const [table,size] of [['radacct',50],['radpostauth',100],['admin_audit_log',100]]) {
                        if (!logs[table]?.length) continue;
                        counts[table]=0;
                        for await (const batch of logs[table].batches(size)) counts[table]+=(await chunkInsert(conn,table,batch,size,table==='admin_audit_log')).inserted;
                    }
                    return counts;
                }
            });
            const {fresh}=restored;
            const activation=fresh
                ? 'Keep the isolated listener stopped until configuration and restored data are verified, then start it deliberately and test authentication and accounting.'
                : (restored.radius==='ready'?'RADIUS restarted and is listening. Verify authentication and accounting.':'RADIUS was already stopped and was not started.')+
                    ' Existing logs were retained; archived logs were not imported.'+
                    (restored.ha?` HA delivery is still paused. Superseded configuration operations were removed from the HA queue. If the secondary needs a different EAP server identity, import its certificate and key there (with the required CA chain). Run Log Reconcile while paused; when it completes, Resume HA Sync, then Perform Full Sync. Verify peer state before returning it to service. No HA sync ran during restore.`:'');
            const skipped=restored.unavailable;
            const notice=skipped.length ? `${mode==='legacy-recoverable'?'Restored recoverable data and eligible SAML only.':'Restored without unavailable certificate data.'} ${skipped.map(feature=>recoveryEffects[feature]).join(' ')}` : '';
            const settingsNote=(restored.pushbulletRestored
                ? ' Global and tenant Pushbullet settings were restored. Review notification recipients before resuming normal operation.'
                : ' This archive does not contain Pushbullet settings; existing Pushbullet settings were kept.')+
                (restored.pushbulletWarnings?.length ? ' '+restored.pushbulletWarnings.join(' ') : '')+
                ' Deployment environment settings (.env) were not applied.';
            const listenerNote=' Verify that clients trust the restored server certificates and that the hostname/IP they verify matches the certificate identity. Restore does not change listener settings or reissue certificates.';
            const radsecWarning=restored.radsecIdentityMismatch && !skipped.includes('radsec') ? RADSEC_IDENTITY_WARNING : '';
            await auditLog(req.admin.username,req.origin,`Restored private-key JSON (${fresh?'fresh':'in place'}${skipped.length ? '; skipped '+skipped.join(', ') : ''})`,'success',restored.id,req.ip).catch(()=>{});
            return res.json({success:true,activation_required:true,restart_required:false,radius_status:restored.radius,
                activation:(notice ? `${notice}\n\n${activation}` : activation)+settingsNote+listenerNote+(radsecWarning ? '\n\n'+radsecWarning : ''),
                ...(notice ? {warning:notice,skipped_certificate_features:skipped} : {}),...(radsecWarning ? {warnings:[radsecWarning]} : {}),
                restore_id:restored.id,results:restored.result,archive_logs_skipped:fresh?{}:Object.fromEntries(Object.entries(logs).map(([table,log])=>[table,log.length])),listener_settings:restored.listener});
        } else if (req.body?.unavailable_certificate_confirmation !== undefined || req.body?.certificate_recovery_mode!==undefined) return res.status(409).json({error:'Certificate recovery options require an archive that includes certificates and private keys.'});

        const pushbullet=preparePushbullet();
        // Legacy loose settings rows are not Pushbullet restore data. New archives
        // explicitly identify their supported configuration in data.pushbullet.
        for (const table of ['settings','tenant_settings']) {
            if (Array.isArray(data[table])) data[table]=data[table].filter(row=>!retainedSetting(row));
        }
        const isV11 = metadata?.version === '1.1' || metadata?.version === '1.2';
        const credentials = readCredentialSections(data,isV11);
        const nas = readNasSection(data.nas);

        // Old archives contain tenant IDs on objects but not the tenant identities.
        // Guessing their names or attaching them to a different tenant is unsafe.
        const tenantScopedTables = ['nas', 'downstream_radius_destinations', 'profile_downstream_routes', 'plans', 'mac_auth_devices', 'radcheck_users', 'radcheck_mac', 'radcheck', 'radreply', 'radgroupcheck', 'radgroupreply', 'radusergroup', 'user_plans', 'user_plan_usage', 'user_totp', 'radacct', 'radpostauth'];
        const referencedIds = new Set(tenantScopedTables.flatMap(table =>
            (data[table] || []).map(row => row.tenant_id).filter(id => id !== null && id !== undefined)
        ));
        for (const table of ['radacct', 'radpostauth']) {
            if (logs[table]) for await (const batch of logs[table].batches(100)) {
                for (const row of batch) if (row.tenant_id !== null && row.tenant_id !== undefined) referencedIds.add(row.tenant_id);
            }
        }
        for (const table of ['admin_tenants', 'tenant_settings']) {
            for (const row of data[table] || []) referencedIds.add(row.tenant_id);
        }
        if (referencedIds.size && !Array.isArray(data.tenants)) {
            return res.status(400).json({ error: 'This backup contains tenant-scoped objects but no tenants. Re-export from the source with backup format 1.2; tenant names cannot be recovered from IDs alone.' });
        }
        const backupTenants = data.tenants || [];
        if (new Set(backupTenants.map(t => t.id)).size !== backupTenants.length ||
            new Set(backupTenants.map(t => t.name)).size !== backupTenants.length ||
            backupTenants.some(t => !Number.isInteger(t.id) || t.id < 1 || !t.name)) {
            return res.status(400).json({ error: 'Backup contains invalid or duplicate tenants' });
        }
        const archivedIds = new Set(backupTenants.map(t => t.id));
        if ([...referencedIds].some(id => !archivedIds.has(id))) {
            return res.status(400).json({ error: 'Backup references tenant IDs not present in its tenants section' });
        }

        // A configuration-only archive cannot supply a CA. If the local CA
        // is unusable, restore that tenant's flag as false. Normalize the row
        // before the transaction so HA captures exactly the values we commit.
        const disabledRadsecTenants = new Set();
        for (const row of data.tenant_settings || []) {
            if (String(row.setting_key).toLowerCase()!=='radsec_enabled' || !['1','true'].includes(String(row.setting_value).toLowerCase().trim())) continue;
            const file=`${ROOTS.radsec}/tenant-${row.tenant_id}/ca.pem`;
            try {
                const stat=await lstat(file);
                if (!stat.isFile() || stat.size>1024*1024 || !new X509Certificate(await readFile(file)).ca) throw new Error();
            } catch {
                row.setting_value = 'false';
                disabledRadsecTenants.add(row.tenant_id);
            }
        }

        conn = await (dependencies.configurationRestoreConnection?.() ?? pool.getConnection());
        if (nas.length || credentials.byId.size || data.mac_auth_devices?.length) {
            await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        }
        await conn.beginTransaction();
        const insertBase = (table,rows) => chunkInsert(conn,table,rows);

        // Application JSON does not carry the node-local IdP configuration or
        // bindings. Do not cascade-delete a binding or apply archived RBAC to it.
        const [linkedAdmins] = (data.admins?.length || Array.isArray(data.admin_tenants))
            ? await conn.query('SELECT a.id, a.username FROM admins a JOIN admin_saml s ON s.admin_id = a.id FOR UPDATE')
            : [[]];
        const linkedById = new Map(linkedAdmins.map(row => [Number(row.id), row.username]));
        const linkedIds = [...linkedById.keys()];
        if (linkedIds.length) {
            if ((data.admins || []).some(row => linkedById.has(Number(row.id)) && linkedById.get(Number(row.id)) !== row.username)) {
                throw Object.assign(new Error('Backup administrator identity conflicts with an existing SAML binding'), { code: 'RESTORE_SAML_IDENTITY_CONFLICT' });
            }
            results.saml_admins_preserved = linkedIds.length;
        }
        const placeholders = linkedIds.map(() => '?').join(',');

        const [currentTenants] = await conn.query('SELECT id, name FROM tenants FOR UPDATE');
        for (const tenant of backupTenants) {
            const byId = currentTenants.find(t => t.id === tenant.id);
            const byName = currentTenants.find(t => t.name === tenant.name);
            if ((byId && byId.name !== tenant.name) || (byName && byName.id !== tenant.id)) {
                throw new Error(`Tenant identity conflict for ID ${tenant.id}; restore to an empty instance or reconcile IDs first`);
            }
            if (!byId) {
                await conn.query('INSERT INTO tenants (id, name, description, created_at) VALUES (?, ?, ?, ?)',
                    [tenant.id, tenant.name, tenant.description || '', tenant.created_at || new Date()]);
            }
        }
        if (Array.isArray(data.tenants)) results.tenants = backupTenants.length;

        if (Array.isArray(data.downstream_radius_destinations)) {
            // Remove dependent routing rules before replacing destinations.
            await conn.query('DELETE FROM profile_downstream_routes');
            // HA replay disables FK checks. Explicitly detach existing NAS
            // links before reusing destination IDs on either node.
            await conn.query('UPDATE nas SET downstream_destination_id=NULL WHERE downstream_destination_id IS NOT NULL');
            await conn.query('DELETE FROM downstream_radius_destinations');
            await insertBase('downstream_radius_destinations', data.downstream_radius_destinations);
            results.downstream_radius_destinations = data.downstream_radius_destinations.length;
        }

        await mergeNas(conn,nas,results,chunkInsert);

        if (data.plans?.length) {
            await conn.query('DELETE FROM plans');
            await insertBase('plans', data.plans);
            results.plans = data.plans.length;
        }

        const removedEap = await restoreRadiusCredentials(conn,credentials,data,chunkInsert,results);

        if (data.radreply?.length) {
            await conn.query('DELETE FROM radreply');
            await insertBase('radreply', data.radreply);
            results.radreply = data.radreply.length;
        }

        if (data.radgroupcheck?.length) {
            await conn.query('DELETE FROM radgroupcheck');
            await insertBase('radgroupcheck', data.radgroupcheck);
            results.radgroupcheck = data.radgroupcheck.length;
        }
        if (data.radgroupreply?.length) {
            await conn.query('DELETE FROM radgroupreply');
            await insertBase('radgroupreply', data.radgroupreply);
            results.radgroupreply = data.radgroupreply.length;
        }

        if (data.radusergroup?.length) {
            await conn.query('DELETE FROM radusergroup');
            await insertBase('radusergroup', data.radusergroup);
            results.radusergroup = data.radusergroup.length;
        }

        if (Array.isArray(data.profile_downstream_routes)) {
            await conn.query('DELETE FROM profile_downstream_routes');
            await insertBase('profile_downstream_routes', data.profile_downstream_routes);
            results.profile_downstream_routes = data.profile_downstream_routes.length;
        }

        if (data.settings?.length) {
            for (const s of data.settings) {
                await conn.query('INSERT INTO settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = ?', [s.setting_key, s.setting_value, s.setting_value]);
            }
            results.settings = data.settings.length;
        }

        if (data.user_plans?.length) {
            await conn.query('DELETE FROM user_plans');
            await insertBase('user_plans', data.user_plans);
            results.user_plans = data.user_plans.length;
        }

        if (data.user_plan_usage?.length) {
            await conn.query('DELETE FROM user_plan_usage');
            await insertBase('user_plan_usage', data.user_plan_usage);
            results.user_plan_usage = data.user_plan_usage.length;
        }

        const optionalLogFailure = (table,e) => {
            // A deadlock can roll back the whole transaction. Never continue
            // with subsequent writes in autocommit, or report success without an HA outbox.
            if (e.fatal || e.sqlState === '40001' || ['ER_LOCK_DEADLOCK','ER_LOCK_WAIT_TIMEOUT','RESTORE_HA_QUEUE_FAILED'].includes(e.code)) throw e;
            errors.push(`${table}: ${e.message}`);
            console.error(`${table} restore error:`,e);
        };

        if (logs.radacct?.length) {
            try {
                for await (const batch of logs.radacct.batches(50)) await chunkInsert(conn, 'radacct', batch, 50);
                results.radacct = logs.radacct.length;
            } catch (e) {
                optionalLogFailure('radacct',e);
            }
        }

        if (logs.radpostauth?.length) {
            try {
                results.radpostauth = 0;
                for await (const batch of logs.radpostauth.batches(100)) results.radpostauth += (await chunkInsert(conn, 'radpostauth', batch, 100)).inserted;
            } catch (e) {
                optionalLogFailure('radpostauth',e);
            }
        }

        if (logs.admin_audit_log?.length) {
            try {
                results.admin_audit_log = 0;
                for await (const batch of logs.admin_audit_log.batches(100)) results.admin_audit_log += (await chunkInsert(conn, 'admin_audit_log', batch, 100)).inserted;
            } catch (e) {
                optionalLogFailure('admin_audit_log',e);
            }
        }

        if (data.admins?.length) {
            const admins = normalizeAdminRows(data.admins.filter(row => !linkedById.has(Number(row.id))));
            if (linkedIds.length) await conn.query(`DELETE FROM admins WHERE id NOT IN (${placeholders})`, linkedIds);
            else await conn.query('DELETE FROM admins');
            // A case/collation-equivalent username or another unique identity
            // conflict with a preserved account must roll back, not be skipped.
            await chunkInsert(conn, 'admins', admins, 100, !linkedIds.length);
            results.admins = admins.length;
        }

        if (Array.isArray(data.admin_tenants)) {
            const memberships = data.admin_tenants.filter(row => !linkedById.has(Number(row.admin_id)));
            if (linkedIds.length) await conn.query(`DELETE FROM admin_tenants WHERE admin_id NOT IN (${placeholders})`, linkedIds);
            else await conn.query('DELETE FROM admin_tenants');
            await insertBase('admin_tenants', memberships);
            results.admin_tenants = memberships.length;
        }
        if (Array.isArray(data.tenant_settings)) {
            await conn.query(`DELETE FROM tenant_settings WHERE TRIM(setting_key) NOT IN (${retainSettingPlaceholders})`,retainSettingKeys);
            await insertBase('tenant_settings', data.tenant_settings);
            results.tenant_settings = data.tenant_settings.length;
        }
        if (Array.isArray(data.user_totp)) {
            await conn.query('DELETE FROM user_totp');
            await insertBase('user_totp', data.user_totp);
            results.user_totp = data.user_totp.length;
        }

        await restorePushbullet(conn,pushbullet,chunkInsert);
        await conn.commit();
        committed = true;

        const warnings = [...errors,...pushbulletWarnings];
        if (disabledRadsecTenants.size) {
            const ids = [...disabledRadsecTenants].sort((a,b)=>a-b).join(', ');
            warnings.push(`RadSec was left disabled for tenant IDs: ${ids}. Their destination RadSec CA is missing or invalid. Verify or recover each CA before re-enabling RadSec.`);
        }
        if (results.nas_radsec_preserved) warnings.push(`Kept the existing RADIUS shared secret and RadSec enablement for ${results.nas_radsec_preserved} NAS record(s) linked to RadSec credentials.`);
        let removalNotice = '';
        if (removedEap) {
            results.eap_tls_removed = removedEap;
            const counted = (count,noun) => `${count} ${noun}${count === 1 ? '' : 's'}`;
            removalNotice = 'EAP-TLS removals: '+[counted(removedEap.bindings,'binding'),counted(removedEap.enrollments,'enrollment'),counted(removedEap.certificates,'certificate')].join(', ');
            warnings.push(`${removalNotice}. Certificates for removed users can no longer authenticate on this node. On HA, isolate the standby until credential replay and EAP-TLS replication are confirmed; it may still accept them before catching up.`);
        }
        const message = warnings.length
            ? `Restore completed with warnings: ${warnings.join('; ')}`
            : 'Restore completed successfully';
        const auditMessage = warnings.length
            ? `Restore completed with warnings (${warnings.length})${removalNotice ? '; '+removalNotice : ''}`
            : 'Restore completed successfully';
        await auditLog(req.admin.username, req.origin, 'Restored JSON backup', 'success', auditMessage, req.ip)
            .catch(()=>console.error('[Restore] Audit unavailable'));
        res.json({ success:true, message, results, warnings });

    } catch (err) {
        if (conn && !committed) {
            try { await conn.rollback(); }
            catch { conn.destroy(); }
        }
        if (parsed?.hasPrivateMaterial && err.status) return res.status(err.status).json({error:err.message,code:err.code,restore_id:err.restore_id,
            phase:err.phase,radius_status:err.radius_status,stores_restored:err.stores_restored,
            affected_features:err.affected_features,effects:err.effects,unavailable_certificate_confirmation:err.unavailable_certificate_confirmation,
            legacy_recoverable:err.legacy_recoverable});
        const nasStatus = {RESTORE_NAS_IDENTITY_CONFLICT:409,RESTORE_NAS_DESTINATION_CONFLICT:409,RESTORE_INVALID_NAS:400,RESTORE_NAS_WRITE_FAILED:500}[err.code];
        if (nasStatus) {
            await auditLog(req.admin.username,req.origin,'Restore failed','error',err.code,req.ip).catch(()=>{});
            return res.status(nasStatus).json({error:err.message,code:err.code});
        }
        if (err.code==='RESTORE_PUSHBULLET_WRITE') return res.status(500).json({error:err.message,code:err.code});
        const pkiStatus = publicPkiError(err);
        if (pkiStatus) return res.status(pkiStatus).json({error:err.message,code:err.code});
        if (parsed?.hasPrivateMaterial) {
            console.error('[Restore] Private-key restore failed:', /^[A-Z0-9_]+$/.test(err.code || '') ? err.code : 'error');
            await auditLog(req.admin.username,req.origin,'Private-key restore failed','error','',req.ip).catch(()=>{});
            return res.status(500).json({error:'Private-key restore failed. Check pending restore status before retrying.'});
        }
        if (err.code === 'RESTORE_EAP_TLS_ANCHOR_CONFLICT') {
            await auditLog(req.admin.username, req.origin, 'Restore failed', 'error', `EAP-TLS credential anchor conflicts: ${err.count}`, req.ip)
                .catch(()=>console.error('[Restore] Audit unavailable'));
            return res.status(409).json({error:err.message,code:err.code,conflict_count:err.count,conflicts:err.sample});
        }
        const credentialStatus = {RESTORE_INVALID_CREDENTIALS:400,RESTORE_CREDENTIAL_IDENTITY_CONFLICT:409,RESTORE_CREDENTIAL_WRITE_FAILED:500}[err.code];
        if (credentialStatus) {
            await auditLog(req.admin.username, req.origin, 'Restore failed', 'error', err.code, req.ip)
                .catch(()=>console.error('[Restore] Audit unavailable'));
            return res.status(credentialStatus).json({error:err.message,code:err.code});
        }
        if (err.code === 'RESTORE_SAML_IDENTITY_CONFLICT' || (results.saml_admins_preserved && err.code === 'ER_DUP_ENTRY')) {
            await auditLog(req.admin.username, req.origin, 'Restore failed', 'error', 'Administrator identity conflict', req.ip);
            return res.status(409).json({ error: 'Restore conflicts with an existing administrator identity; no changes were applied.' });
        }
        console.error('Restore error:', err);
        await auditLog(req.admin.username, req.origin, 'Restore failed', 'error', 'Restore failed', req.ip);
        res.status(500).json({ error: 'Restore failed: ' + err.message, results, warnings: errors });
    } finally {
        conn?.release();
        await parsed?.cleanup();
    }
};
app.post('/api/system/restore', requireApiAuth('settings', 'read-write'), requireGlobalSuperAdmin, createRestoreUpload(), restoreHandler);


    const local = dependencies.localBackups || createLocalBackups({pool,buildBackup:job=>buildBackup(pool,{...job,strict:true}),streamBackup:job=>backupChunks(pool,job,buildBackup),isPrimary:primary});
    const scheduler = dependencies.scheduler || createScheduler({pool,local,isPrimary:primary,auditLog});
    module.exports.startScheduler = () => scheduler.start(fn=>maintenance.run(fn));
    const guard = [requireApiAuth('settings','read-write'),requireGlobalSuperAdmin,localAdmin];
    const auditAction=(req,action,result='success')=>auditLog(req.admin.username,req.origin,action,result,'',req.ip);
    const pkiError=(res,e)=>res.status(e.status||500).json({error:e.status?e.message:'Recovery could not be verified. Leave writers and HA fenced.',
        code:e.status?e.code:'PKI_IN_PLACE_RECOVERY_REQUIRED',restore_id:e.restore_id,radius_status:e.radius_status,stores_restored:e.stores_restored});
    const pkiMaintenance=(req,res,next)=>{
        res.set('Cache-Control','no-store');
        if (!inPlace.mainRole()) return res.status(409).json({code:'PKI_PRIMARY',error:'Certificate recovery requires the configured and current primary.'});
        next();
    };
    app.get('/api/system/pki-restore/recovery',...guard,pkiMaintenance,async(req,res)=>{
        try { res.json({pending:await inPlace.pendingJob()}); }
        catch(e) { pkiError(res,e); }
    });
    app.post('/api/system/pki-restore/recovery',...guard,pkiMaintenance,async(req,res)=>{
        if (req.body?.confirmation!=='RESUME_PENDING_PKI_RESTORE' || !/^[0-9a-f]{32}$/.test(req.body?.restore_id||''))
            return res.status(400).json({error:'The current restore ID and recovery confirmation are required.'});
        let conn;
        try {
            conn=await pool.getConnection();
            const result=await inPlace.recover(conn,req.body.restore_id,req.admin,()=>maintenance.drain(res,{recovery:true}));
            await auditAction(req,'Resumed pending in-place certificate restore').catch(()=>{});
            res.json(result);
        } catch(e) { pkiError(res,e); }
        finally { conn?.release(); }
    });
    const fail = (res,e) => {
        const status=publicPkiError(e);
        if (status) return res.status(status).json({error:e.message,code:e.code});
        const reason=backupFailure(e);
        console.error('[Local Backup] Operation failed:', e.code||'error', e.backupTable||'', reason);
        return res.status(e.code==='BACKUP_TOO_LARGE'?413:500).json({error:reason});
    };
    const idParam = req => {
        const id=Number(req.params.id);
        if(!Number.isSafeInteger(id) || id<1) throw Error('Invalid job ID');
        return id;
    };
    const writeAllowed = res => {if(!primary()) {res.status(503).json({error:'Primary node required'});return false;}return true;};
    app.get('/api/system/backup-jobs',...guard,async(req,res)=>{
        try {const [rows]=await pool.query(`SELECT id,name,frequency,interval_hours,type,acct,auth,audit,keep_count,enabled,next_run,last_run,last_error,include_certificates,${HAS_JOB_PASSPHRASE} FROM backup_jobs ORDER BY id`);res.setHeader('Cache-Control','no-store');res.json(rows.map(jobView));} catch(e){fail(res,e);}
    });
    app.post('/api/system/backup-jobs',...guard,async(req,res)=>{
        if(!writeAllowed(res))return;
        let job,options;try {parseReferenceOptions(req.body,false);job=validateJob(req.body);options=parseOptions(req.body);}catch(e){return res.status(400).json({error:e.message});}
        let sealed;try {sealed=sealJob(options);}catch(e){return fail(res,e);}
        try {const [result]=await pool.query('INSERT INTO backup_jobs (name,frequency,interval_hours,type,acct,auth,audit,keep_count,enabled,next_run,include_certificates,private_key_passphrase_sealed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',[job.name,job.frequency,job.interval_hours,job.type,+job.acct,+job.auth,+job.audit,job.keep_count,+job.enabled,utcMysql(nextRun(job,new Date())),+options.include,sealed]);await auditAction(req,`Created backup job ${result.insertId}`);res.status(201).json(jobView({id:result.insertId,...job,include_certificates:options.include,has_private_key_passphrase:!!options.secret,next_run:utcMysql(nextRun(job,new Date())),last_run:null}));}catch(e){fail(res,e);}
    });
    app.put?.('/api/system/backup-jobs/:id',...guard,async(req,res)=>{
        if(!writeAllowed(res))return;
        let job,id,options;try {parseReferenceOptions(req.body,false);id=idParam(req);job=validateJob(req.body);options=parseOptions(req.body,true);}catch(e){return res.status(400).json({error:e.message});}
        let sealed;try {sealed=sealJob(options);}catch(e){return fail(res,e);}
        try {const [result]=await pool.query('UPDATE backup_jobs SET name=?,frequency=?,interval_hours=?,type=?,acct=?,auth=?,audit=?,keep_count=?,enabled=?,next_run=?,include_certificates=?,private_key_passphrase_sealed=IF(?,private_key_passphrase_sealed,?) WHERE id=? AND (lease_until IS NULL OR lease_until < UTC_TIMESTAMP())',[job.name,job.frequency,job.interval_hours,job.type,+job.acct,+job.auth,+job.audit,job.keep_count,+job.enabled,utcMysql(nextRun(job,new Date())),+options.include,options.secret===undefined,sealed,id]);if(!result.affectedRows)return res.status(404).json({error:'Job not found or running'});await auditAction(req,`Updated backup job ${id}`);const [[saved]]=await pool.query(`SELECT id,name,frequency,interval_hours,type,acct,auth,audit,keep_count,enabled,next_run,last_run,last_error,include_certificates,${HAS_JOB_PASSPHRASE} FROM backup_jobs WHERE id=?`,[id]);res.json(jobView(saved));}catch(e){fail(res,e);}
    });
    app.delete?.('/api/system/backup-jobs/:id',...guard,async(req,res)=>{
        if(!writeAllowed(res))return;
        let id;try{id=idParam(req);}catch(e){return res.status(400).json({error:e.message});}
        try {const [result]=await pool.query('DELETE FROM backup_jobs WHERE id=? AND (lease_until IS NULL OR lease_until < UTC_TIMESTAMP())',[id]);if(!result.affectedRows)return res.status(404).json({error:'Job not found or running'});await auditAction(req,`Deleted backup job ${id}`);res.json({success:true});}catch(e){fail(res,e);}
    });
    app.post('/api/system/backup-jobs/:id/run',...guard,async(req,res)=>{
        if(!writeAllowed(res))return;
        let id;try{id=idParam(req);}catch(e){return res.status(400).json({error:e.message});}
        try {const [rows]=await pool.query('SELECT * FROM backup_jobs WHERE id=?',[id]);if(!rows.length)return res.status(404).json({error:'Job not found'});const backup=await scheduler.run(rows[0],true);await auditAction(req,`Ran backup job ${id}`);res.json(backupView(backup));}catch(e){fail(res,e);}
    });
    app.get('/api/system/local-backups',...guard,async(req,res)=>{
        try {res.setHeader('Cache-Control','no-store');res.json((await local.list()).map(backupView));}catch(e){fail(res,e);}
    });
    app.get('/api/system/local-backups/:id/download',...guard,async(req,res)=>{
        let verified;
        try {
            verified=local.open ? await local.open(req.params.id) : null;
            const content=verified?null:await local.read(req.params.id);
            await auditAction(req,`Downloaded local backup ${req.params.id}`);
            res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');
            res.setHeader('Content-Disposition',`attachment; filename="radius_backup_${req.params.id}.json"`);
            if(verified) await pipeline(verified.createReadStream(),res);else res.send(content);
        } catch(e) {
            if(res.headersSent) res.destroy(e);else res.status(404).json({error:'Local backup unavailable or corrupt'});
        } finally {await verified?.close();}
    });
    app.post('/api/system/local-backups/:id/restore',...guard,async(req,res)=>{
        if(!writeAllowed(res))return;
        if(req.body?.confirm!=='RESTORE_BACKUP')return res.status(400).json({error:'Explicit RESTORE_BACKUP confirmation required'});
        let verified;
        try {
            // The existing restore handler remains the only implementation of restore SQL.
            if(local.open) {
                verified=await local.open(req.params.id);
                return await restoreHandler({...req,file:{stream:verified.createReadStream()}},res);
            }
            const content=await local.read(req.params.id);
            if(content.length>MAX_BACKUP_BYTES)return res.status(413).json({error:'Backup exceeds 700 MB restore limit'});
            return await restoreHandler({...req,file:{buffer:content}},res);
        }catch(e){return res.status(e.code==='BACKUP_TOO_LARGE'?413:404).json({error:e.code==='BACKUP_TOO_LARGE'?backupFailure(e):'Local backup unavailable or corrupt'});}
        finally {await verified?.close();}
    });
    module.exports.buildBackup = buildBackup;
};
