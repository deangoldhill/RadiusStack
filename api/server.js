const {createOperationAudit, runHaReconciliation} = require('./operation_audit');
const {RESTORE_TIMEOUT_MS} = require('./backup_upload');
const {normalizeAuthLogUpsert} = require('./auth_log');
const inPlace = require('./backup_pki_in_place');
const maintenance = require('./backup_maintenance').createMaintenance({pending:inPlace.isPending});
if (maintenance.durable()) console.warn('[Startup] Pending certificate restore; ordinary traffic remains fenced.');
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { authenticator } = require('otplib');
const qrcode = require('qrcode');
const { v4: uuidv4 } = require('uuid');
const { exec, execFile } = require('child_process');
const multer = require('multer');
const fs = require('fs').promises;
const crypto = require('crypto');
const { createTotpHelpers } = require('./totp_helpers');
const { createHaTransport, createHaCodec } = require('./ha_transport');
const { normalizeHaSqlValues } = require('./ha_admin_json');
const { includeHaCertificate } = require('./ha_certificate_bundle');
const { excludedPurgeFiles } = require('./radsec_credential_purge');
const { createCertificateReconciler, needsRadsecCertificateSync, applySyncedWrite, createCertificateInstaller, secondaryRadiusReady } = require('./ha_radsec_sync');
const {setHaReplayInsertId, MAX_BATCH_ITEMS, deliverHaBatch, applyHaBatch, shouldFullSyncTable, canProduceHaSync, isEapTlsReplicationSql, isRadsecExportSql} = require('./ha_batch');
const {createHaWriteCapture, isLocalSamlWrite, captureConfigurationRestore, auditInsert} = require('./ha_write_capture');
const {createHaPauseControl} = require('./ha_pause');
const {createConfigurationSync,createSnapshotFence} = require('./ha_config_sync_job');
const {isConfigQueueRow} = require('./ha_config_sync');
const {createHaLogReconciler,CUTOVER_MS} = require('./ha_log_reconcile');
const {recoverSecondaryRadiusMaintenance} = require('./ha_secondary_maintenance');
const {createSecondaryLogWriteFence} = require('./ha_secondary_log_fence');
const {createPrimaryHaLogReconciler} = require('./ha_log_reconcile_primary');
const {reverseReplayAllowed} = require('./ha_reconcile_gate');
const {validateReverseLogBatch,checkReverseLogOwnership} = require('./ha_reverse_logs');
const { loadTenantScope } = require('./tenant');
const { registerSamlRoutes, validateSamlConfig } = require('./saml');
const { createSamlPortal, isSamlAdmin, MARKER: SAML_MARKER, NO_LOCAL_PASSWORD } = require('./saml_portal');
const { createSamlSettings, registerSamlSettingsRoutes } = require('./saml_settings');
const { blocksSamlGroupAccess } = require('./saml_group_access');
const { summarizeRequest } = require('./debug_request');
const { createTenantMaintenanceWorkers } = require('./workers/tenantMaintenanceWorkers');
const { createPushbulletService } = require('./pushbullet_notifications');
const notificationConfig = require('./routes/notifications');
const { publicClientIp, newPublicAdminIp } = require('./notification_events');
const { createHaPeerHealth } = require('./ha_peer_health');
const { createPlanPodEnforcementWorker } = require('./workers/planPodEnforcementWorker');
const { createPlanCycleWorker } = require('./workers/planCycleWorker');
const { createAuthLogPurgeWorker, createAuditLogPurgeWorker, logRetentionBlocked } = require('./workers/logPurgeWorker');
const { registerAdmin: registerEapTlsAdmin, registerPublic: registerEapTlsPublic } = require('./eap_tls');
const {createEapTlsHa,createEapTlsHaPublisher,EapTlsHaError,EAP_TLS_HA_DEFERRED,MAX_ENVELOPE_BYTES} = require('./ha_eap_tls');
const {createActivation:createEapTlsActivation} = require('./eap_tls_activation');
const {registerRetentionPeer,createRetentionSender,createPrimaryRetention,shouldSkipReplay,isRetentionSql,snapshotFromReplay,projection: retentionProjection} = require('./ha_accounting_retention');
const {registerLogRetentionPeer,createLogRetentionSender,createPrimaryLogRetention,canConfigureLogRetention} = require('./ha_log_retention');
const {isLogRetentionSql,isLogReplay,filterLogReplay} = require('./ha_log_retention_rows');
const {createReceiver: createEapTlsHaReceiver,isAckChallenge,matchesAck} = require('./ha_eap_tls_receiver');
const { createStore: createEapTlsStore } = require('./eap_tls_store');
require('./workers/radiusStatsWorker').start(fn=>maintenance.run(fn));

const haBase = createHaTransport(process.env);
const isStandaloneLogRetentionBlocked = () => haBase.enabled || logRetentionBlocked(process.env, global.haRole);
const haTransport = {
    ...haBase,
    get enabled() { return haBase.enabled && !maintenance.blocked(); },
    allowIncoming(req) { return this.enabled && haBase.allowIncoming(req); },
    peerURL(path) { if (!this.enabled) throw new Error('HA transport is fenced'); return haBase.peerURL(path); }
};
const {encrypt:encryptHaPayload,decrypt:decryptHaPayload} = createHaCodec(haBase.enabled ? process.env.HA_API_TOKEN : null);
const app = express();
const cors = require('cors');
const maintenanceTask = fn => (...args) => maintenance.run(()=>fn(...args)).catch(e=>console.error('[Background task]',e.code||'error'));
const workerInterval = (fn,ms) => setInterval(maintenanceTask(fn),ms);
const workerTimeout = (fn,ms) => setTimeout(maintenanceTask(fn),ms);
app.use(cors());
app.use((req,res,next)=>{
    if (maintenance.admit(req,res)) return next();
    const path=req.path;
    // Durable recovery permits authenticated status/read-only local login only,
    // never password reset or a new two-factor enrollment. No exception can
    // start while an exclusive restore or recovery is running.
    if (!maintenance.exclusive() && (
        (req.method==='GET' && /^\/api\/(?:auth\/(?:me|context)|settings|system\/pki-restore\/recovery)$/.test(path)) ||
        (req.method==='POST' && /^(?:\/auth\/(?:login|verify-2fa)|\/api\/system\/pki-restore\/recovery)$/.test(path)))) {
        req.pkiRecoveryReadOnly=true;
        return next();
    }
    if (!maintenance.exclusive() && /^\/api\/system\/(?:restore|local-backups\/[a-f0-9]{32}\/restore)$/.test(path))
        return res.status(409).json({error:'An interrupted certificate restore must be recovered before restoring another archive.',code:'PKI_BUSY'});
    return res.status(503).json({error:'Certificate restore maintenance is active. Use local sign-in and the recovery panel if it remains pending.',code:'PKI_MAINTENANCE'});
});
// Reject non-peer HA traffic before parsing a potentially large sync body.
app.use('/api/sync', (req, res, next) => {
    if (!haTransport.allowIncoming(req)) return res.status(403).json({ error: 'Configured HA peer required' });
    next();
});

const upload = multer({ dest: '/tmp/' });
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-container_config.env';
const TOTP_ISSUER = process.env.TOTP_ISSUER || 'RadiusStack';

if (!process.env.JWT_SECRET) {
    console.warn('[WARN] JWT_SECRET not set in environment — using insecure default. Set it in container_config.env.');
}
if (!process.env.DB_PASS) {
    console.warn('[WARN] DB_PASS not set in environment — DB connections may fail.');
}

function signTotpEnrollmentToken(username, tenantId) {
    return jwt.sign(
        { username, tenantId, scope: 'totp-enroll' },
        JWT_SECRET,
        { expiresIn: '10m' }
    );
}

function verifyTotpEnrollmentToken(token) {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.scope !== 'totp-enroll' || !Number.isSafeInteger(decoded.tenantId) || decoded.tenantId < 1) {
        throw new Error('Invalid enrollment scope');
    }
    return decoded;
}

const pool = mysql.createPool({
    host: process.env.DB_HOST || 'mariadb',
    user: process.env.DB_USER || 'radius',
    password: process.env.DB_PASS || '',
    database: process.env.DB_NAME || 'radius',
    dateStrings: true
});
const eapTlsStore = createEapTlsStore({pool});
const eapTlsHaConfigured = () => haTransport.enabled;
const eapTlsRole = () => global.haRole;
registerEapTlsPublic(app,{json:express.json,store:eapTlsStore,role:eapTlsRole,replicationReady:eapTlsHaConfigured});
app.post('/api/sync/eap-tls',express.json({limit:MAX_ENVELOPE_BYTES,inflate:false}),receiveEapTlsFrame);
registerRetentionPeer(app,{json:express.json,transport:haTransport,encrypt:encryptHaPayload,decrypt:decryptHaPayload,
    getConnection:()=>originalGetConnection.call(pool),role:()=>global.haRole});
registerLogRetentionPeer(app,{json:express.json,transport:haTransport,encrypt:encryptHaPayload,decrypt:decryptHaPayload,
    getConnection:()=>originalGetConnection.call(pool),role:()=>global.haRole});
// Manual backup POST only carries typed options and at most two passphrases.
app.post('/api/system/backup',express.json({limit:'16kb',inflate:false}));
app.post('/api/sync/configuration',express.json({limit:'768kb',inflate:false}));
app.use(express.json({ limit: '50mb' }));
app.use((error,req,res,next)=>{
    if (/^\/api\/sync\/configuration\/?$/i.test(req.path))
        return res.status(error.status===413?413:400).json({error:'Invalid configuration sync request'});
    if (!/^\/api\/system\/(backup|backup-jobs|local-backups|restore)(?:\/|$)/i.test(req.path)) return next(error);
    // Body-parser errors can contain submitted bytes. Do not use its default logger or error response here.
    return res.status(error.status===413?413:400).json({error:'Invalid backup request body.'});
});
app.use(createOperationAudit({auditLog}));
app.use(cors());
const samlSettings = createSamlSettings({ pool, validate: validateSamlConfig,
    onChange: () => samlPortal.revokeAll() });
const samlPortal = createSamlPortal({ pool, getConfig: samlSettings.active });
const isSamlRecoveryAccount = async (admin, state) => {
    const { enabled, config } = state || await samlSettings.state();
    return (enabled || Boolean(config.issuer && config.certificates)) &&
        typeof admin?.username === 'string' && admin.username.toLowerCase() === config.recoveryUsername.toLowerCase();
};
const { getRadiusCredential, syncUserTotpToRadius, generateEnrollmentCode } = createTotpHelpers(pool, crypto, bcrypt);
const pushbullet = createPushbulletService({pool, configLoader: tenantId => notificationConfig.loadConfig(pool, tenantId === null ? {enabled:false} : {enabled:true, tenantId})});
function sendNotification(message) {
    return pushbullet.send(message).catch(error => {
        console.error('[Pushbullet] Notification delivery unavailable', JSON.stringify({
            scope:message.tenantId == null ? 'global' : `tenant:${message.tenantId}`,
            event:message.event,
            httpStatus:error.httpStatus || null,
            transportCode:error.transportCode || null
        }));
    });
}

let apiDebugEnabled = false;

pool.query("SELECT setting_value FROM settings WHERE setting_key = 'api_debug'").then(([rows]) => {
    if (rows.length && rows[0].setting_value === 'true') {
        apiDebugEnabled = true;
        console.log('[API DEBUG] API Debug logging is ENABLED from database.');
    }
}).catch(err => {
});

function apiDebugLog(msg) {
    if (apiDebugEnabled) {
        console.log(`[API DEBUG] ${new Date().toISOString()} | ${msg}`);
    }
}

app.use((req, res, next) => {
    if (apiDebugEnabled && !req.originalUrl.includes('/api/ha/status') && !req.path.startsWith('/auth/saml/') && !['/api/sync/eap-tls','/api/sync/configuration'].includes(req.path.toLowerCase().replace(/\/$/,'')) &&
        !req.path.toLowerCase().startsWith('/api/eap-tls/')) {
        apiDebugLog(summarizeRequest(req));
    }
    next();
});


global.haRole = process.env.HA_ROLE || 'primary';
global.haStats = { success: 0, failed: 0, lastSync: null };
const haPeerHealth = createHaPeerHealth({
    peerURL: path => haTransport.peerURL(path), encrypt: encryptHaPayload, decrypt: decryptHaPayload,
    onTransition: ({from,to}) => {
        if (global.haRole !== 'primary' || (from === 'unknown' && to === 'connected')) return;
        const event = to === 'connected' ? 'ha_reconnected' : 'ha_disconnected';
        void sendNotification({tenantId:null,event,title:`HA secondary ${to}`,body:`HA secondary peer ${haTransport.peer} is ${to}.`});
    }
});
if (!haBase.enabled) void haPeerHealth.probe({enabled:false});
app.post('/api/sync/heartbeat', (req,res) => {
    if (!haTransport.enabled) return res.status(403).json({error:'HA unavailable'});
    try {
        const payload = decryptHaPayload(req.body);
        if (!Number.isSafeInteger(payload._ts) || Math.abs(Date.now()-payload._ts)>30000 ||
            typeof payload.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(payload.nonce))
            return res.status(400).json({error:'Invalid heartbeat'});
        return res.json(encryptHaPayload({success:true,nonce:payload.nonce}));
    } catch { return res.status(400).json({error:'Invalid heartbeat'}); }
});

app.use((req, res, next) => {
    if (process.env.HA_ENABLED === 'true' && global.haRole === 'secondary') {
        const isWrite = ['POST', 'PUT', 'DELETE'].includes(req.method);
        const isHaEndpoint = req.path.startsWith('/api/ha') || req.path.startsWith('/api/sync') || req.path.startsWith('/auth');
        const isRestart = req.path.startsWith('/api/system/restart');
        // EAP and RadSec listener leaf material is node-local. Keep every other secondary write blocked;
        // the matching routes still enforce settings write permission and Global super-admin.
        const isLocalEapCertificateWrite = req.method === 'POST' &&
            (req.path === '/api/certs/generate' || req.path === '/api/certs/upload');
        const isLocalRadsecWrite = require('./routes/radsec_server_cert').isLocalRadsecCertificateWrite(req.method,req.path);
        // Page accounting is a bounded, read-only lookup despite using a POST body.
        const isReadOnlyPageAccounting = req.method === 'POST' &&
            (req.path === '/api/users/page-accounting' || req.path === '/api/mac-auth/page-accounting');
        if (isWrite && !isHaEndpoint && !isRestart && !isLocalEapCertificateWrite && !isLocalRadsecWrite && !isReadOnlyPageAccounting) {
            return res.status(403).json({ error: 'Secondary node is read-only. Please promote to primary to make changes.' });
        }
    }
    next();
});

async function pushToHaQueue(queryStr, valuesStr, insertId = null) {
    try {
        await originalPoolQuery.call(pool, "INSERT INTO ha_queue (query, values_json, insert_id) VALUES (?, ?, ?)", [queryStr, valuesStr, insertId], { isSync: true });
    } catch (err) {
        console.error('[HA Queue Error]', err);
    }
}

const originalPoolQuery = pool.query;
const databaseHealth = require('./database_health').createDatabaseHealth({
    pool: { query: originalPoolQuery.bind(pool) }
});
const originalGetConnection = pool.getConnection;
const originalPoolExecute = pool.execute;
const haSecondaryLogFence = createSecondaryLogWriteFence({isSecondary:()=>global.haRole==='secondary' && process.env.HA_ENABLED==='true'});
// Work admitted before a drain still captures its writes. The restore
// transaction retires superseded configuration only after that work settles.
const captureHa = () => haBase.enabled && global.haRole === 'primary' && !maintenance.durable();
const haWriteCapture = createHaWriteCapture({
    pool, getConnection: originalGetConnection, query: originalPoolQuery, execute: originalPoolExecute,
    isPrimary: captureHa
});
const configurationSnapshotFence=createSnapshotFence();
pool.query = async function() { return haSecondaryLogFence.run(arguments[0],()=>haWriteCapture.query(...arguments)); };

pool.getConnection = async function() {
    const leave=haBase.enabled ? await configurationSnapshotFence.enter() : ()=>{};
    let conn;
    try { conn=await originalGetConnection.apply(this, arguments); }
    catch(error) { leave();throw error; }
    const release=conn.release.bind(conn), destroy=conn.destroy.bind(conn);
    conn.release=(...args)=>{try{return release(...args);}finally{leave();}};
    conn.destroy=(...args)=>{try{return destroy(...args);}finally{leave();}};
    const originalConnQuery = conn.query;
    const originalConnExecute = conn.execute;
    conn.query = async function() {
        const args = Array.from(arguments);
        const sqlQuery = args[0] ? args[0].toString().trim().toUpperCase() : '';
        const isWrite = sqlQuery.startsWith('INSERT') || sqlQuery.startsWith('UPDATE') || sqlQuery.startsWith('DELETE') || sqlQuery.startsWith('REPLACE');
        const options = args[2] || {};
        const isSync = options.isSync === true;

        const result = await haSecondaryLogFence.runConnection(conn,args[0],()=>originalConnQuery.apply(this,args));
        const insertId = (result && result[0] && result[0].insertId) ? result[0].insertId : null;

        if (captureHa() && isWrite && !isSync && !isLocalSamlWrite(args[0]) && !isRadsecExportSql(args[0]) && !sqlQuery.includes('HA_QUEUE') && !sqlQuery.includes('HA_SYNC_STATE') && !(sqlQuery.includes('INTO RADIUS_STATS') || sqlQuery.includes('UPDATE RADIUS_STATS') || sqlQuery.includes('FROM RADIUS_STATS'))) {
            await pushToHaQueue(args[0], JSON.stringify(args[1] || []), insertId);
        }
        return result;
    };
    conn.execute = async function() {
        const args=Array.from(arguments);
        return haSecondaryLogFence.runConnection(conn,args[0],()=>originalConnExecute.apply(this,args));
    };
    return conn;
};

pool.execute = async function() { return haSecondaryLogFence.run(arguments[0],()=>haWriteCapture.execute(...arguments)); };

const haPause = createHaPauseControl({
    query: (sql, values, options) => originalPoolQuery.call(pool, sql, values, options),
    role: () => global.haRole
});
let haQueueInFlight = false;
async function processHaQueue() {
    if(global.haRole==='secondary')return secondaryLogReconciler.runProducer(processHaQueueUnpaused);
    return haPause.runDelivery(processHaQueueUnpaused);
}
async function processHaQueueUnpaused(throughId = null, reconcileRun = null, signal) {
    if (throughId !== null && (global.haRole !== 'primary' || !Number.isSafeInteger(throughId) || throughId < 0))
        throw new Error('Invalid primary HA catch-up fence');
    if (!haTransport.enabled || !['primary','secondary'].includes(global.haRole) || haQueueInFlight) return;
    haQueueInFlight = true;

    try {
        if(global.haRole==='primary'){
            try { await reconcileHaCertificates(); }
            catch (error) { console.error('[HA Certificate Reconcile]', error.message); }
        }
        const deadline=Date.now()+20000;
        for(let batchNumber=0;batchNumber<20 && Date.now()<deadline;batchNumber++) {
            signal?.throwIfAborted();
            const [rows]=await originalPoolQuery.call(pool,
                `SELECT id, query, values_json, CAST(insert_id AS CHAR) AS insert_id FROM ha_queue WHERE superseded_by_restore_id IS NULL ${global.haRole==='secondary' ? "AND (query LIKE 'INSERT INTO radacct (%' OR query LIKE 'INSERT INTO radpostauth (%') " : throughId !== null ? 'AND id <= ? ' : ''}ORDER BY id ASC LIMIT ${MAX_BATCH_ITEMS}`,
                throughId === null ? [] : [throughId],{isSync:true});
            if(!rows.length)break;
            const configurationIndex=rows.findIndex(isConfigQueueRow);
            if(configurationIndex===0){
                const delivered=await configurationSync.deliver(rows,{reconciliation:throughId!==null,signal});
                global.haStats.success+=delivered.count;
                if(delivered.count)global.haStats.lastSync=new Date().toISOString();
                continue;
            }
            const delivered=await deliverHaBatch({
                rows:configurationIndex<0?rows:rows.slice(0,configurationIndex),
                post:async batch=>{
                    if(global.haRole==='primary' && batch.entries.some(entry=>needsRadsecCertificateSync(entry.query,entry.values)))await reconcileHaCertificates();
                    const response=await fetch(haTransport.peerURL(global.haRole==='secondary'?'/api/sync/logs':'/api/sync/batch'),{
                        method:'POST',headers:{'Content-Type':'application/json'},signal:signal?AbortSignal.any([signal,AbortSignal.timeout(60000)]):AbortSignal.timeout(60000),
                        body:JSON.stringify(encryptHaPayload({...batch,_ts:Date.now(),...(reconcileRun?{reconcileRun}:{})}))
                    });
                    if(!response.ok)throw new Error(`HA batch peer rejected request (HTTP ${response.status})`);
                    return response.json();
                },
                deleteRows:ids=>originalPoolQuery.call(pool,
                    `DELETE FROM ha_queue WHERE id IN (${ids.map(()=>'?').join(',')})`,ids,{isSync:true})
            });
            if (delivered.excluded) console.warn('[HA Batch Worker] Dropped obsolete EAP-TLS, retention, or node-local syslog queue entries:', delivered.excluded);
            global.haStats.success+=delivered.count;
            global.haStats.lastSync=new Date().toISOString();
        }
    } catch (err) {
        console.error('[HA Batch Worker]', err.message);
        global.haStats.failed++;
        throw err;
    } finally {
        haQueueInFlight = false;
    }
}

let haAccountingInFlight = false;
async function syncRadiusTables() {
    if (global.haRole === 'primary') return haPause.runProducer(syncRadiusTablesUnpaused);
    return secondaryLogReconciler.runProducer(syncRadiusTablesUnpaused);
}
async function syncRadiusTablesUnpaused() {
    if (!haTransport.enabled || !['primary','secondary'].includes(global.haRole) || haAccountingInFlight) return;
    haAccountingInFlight = true;
    try {
        let hasUpdatedCol = true;
        try { await originalPoolQuery.call(pool, "SELECT ha_updated_at FROM radacct LIMIT 1", [], { isSync: true }); } 
        catch(e) { hasUpdatedCol = false; }

        const tables = [
            { name: 'radacct', idCol: 'radacctid', timeCol: hasUpdatedCol ? 'ha_updated_at' : 'acctupdatetime' },
            { name: 'radpostauth', idCol: 'id', timeCol: 'authdate' }
        ];

        for (let table of tables) {
            const [stateRows] = await originalPoolQuery.call(pool, "SELECT last_time, CAST(last_id AS CHAR) AS last_id FROM ha_sync_state WHERE table_name = ?", [table.name], { isSync: true });
            // An upgraded primary may have the table but not its seed rows. Never
            // enqueue from the epoch unless there is a durable cursor to advance.
            if (stateRows.length !== 1) throw new Error(`Missing ha_sync_state cursor for ${table.name}; apply database migrations`);
            let lastId = stateRows[0].last_id;
            let lastTimeStr = stateRows[0].last_time || '1970-01-01 00:00:00.000000';

            if (lastTimeStr instanceof Date) lastTimeStr = lastTimeStr.toISOString().replace('T', ' ').replace('Z', '');

            const [offsetRows] = await originalPoolQuery.call(pool, "SHOW VARIABLES LIKE 'auto_increment_offset'", [], { isSync: true });
            const dbOffset = parseInt(offsetRows[0].Value, 10) || 1;
            const offsetRem = dbOffset % 2;

            let sql = '';
            let params = [];

            if (table.name === 'radpostauth') {
                sql = `SELECT *, authdate AS ha_effective_time FROM ${table.name} WHERE ((authdate > ?) OR (authdate = ? AND ${table.idCol} > ?)) AND (${table.idCol} % 2) = ? ORDER BY authdate ASC, ${table.idCol} ASC LIMIT 200`;
                params = [lastTimeStr, lastTimeStr, lastId, offsetRem];
            } else {
                const effectiveTimeExpr = hasUpdatedCol ? table.timeCol : `COALESCE(${table.timeCol}, acctstarttime, acctstoptime)`;
                sql = `SELECT ${retentionProjection}, ${effectiveTimeExpr} AS ha_effective_time FROM ${table.name} WHERE ((${effectiveTimeExpr} > ?) OR (${effectiveTimeExpr} = ? AND ${table.idCol} > CAST(? AS SIGNED))) AND (${table.idCol} % 2) = ? ORDER BY ${effectiveTimeExpr} ASC, ${table.idCol} ASC LIMIT 200`;
                params = [lastTimeStr, lastTimeStr, lastId, offsetRem];
            }

            const [dataRows] = await originalPoolQuery.call(pool, sql, params, { isSync: true });

            let maxTimeProcessed = lastTimeStr;
            let maxIdProcessed = lastId;

            if (dataRows.length > 0) {
                for (let row of dataRows) {
                    const haEffectiveTime = row.ha_effective_time;
                    delete row.ha_effective_time;
                    delete row.ha_updated_at; // Ensure we don't push the local microsecond tracker to the remote
                    if (table.name === 'radpostauth') {
                        row.pass = '';
                        if (row.auth_method === null) delete row.auth_method;
                    }

                    const keys = Object.keys(row).join(', ');
                    const placeholders = Object.keys(row).map(() => '?').join(', ');
                    const updateStmts = Object.keys(row).map(k => `${k}=VALUES(${k})`).join(', ');
                    const values = Object.values(row);
                    const query = `INSERT INTO ${table.name} (${keys}) VALUES (${placeholders}) ON DUPLICATE KEY UPDATE ${updateStmts}`;

                    await originalPoolQuery.call(pool, "INSERT INTO ha_queue (query, values_json) VALUES (?, ?)", [query, JSON.stringify(values)], { isSync: true });

                    if (table.name === 'radacct') {
                        let rowTime = haEffectiveTime || lastTimeStr;
                        if (rowTime instanceof Date) rowTime = rowTime.toISOString().replace('T', ' ').replace('Z', '');
                        else if (typeof rowTime === 'string') rowTime = rowTime.includes('.') ? rowTime.padEnd(26, '0') : rowTime + '.000000';
                        maxTimeProcessed = rowTime;
                        maxIdProcessed = row[table.idCol];
                    } else {
                        maxIdProcessed = Math.max(maxIdProcessed, row[table.idCol]);
                        let rowTime = row[table.timeCol] || lastTimeStr;
                        if (rowTime instanceof Date) rowTime = rowTime.toISOString().replace('T', ' ').replace('Z', '');
                        else if (typeof rowTime === 'string') rowTime = rowTime.includes('.') ? rowTime.padEnd(26, '0') : rowTime + '.000000';
                        maxTimeProcessed = rowTime;
                    }
                }

                const [updated] = await originalPoolQuery.call(pool, "UPDATE ha_sync_state SET last_time = ?, last_id = ? WHERE table_name = ?", [maxTimeProcessed, maxIdProcessed, table.name], { isSync: true });
                if (updated.affectedRows !== 1) throw new Error(`HA cursor update failed for ${table.name}`);
            }
        }
    } catch (err) {
        console.error('[HA RADIUS Sync Error]', err);
    } finally {
        haAccountingInFlight = false;
    }
}

if (haBase.enabled) {
    workerInterval(() => processHaQueue().catch(error => console.error('[HA Delivery]',error.message)), 2000);
    workerInterval(syncRadiusTables, 5000);
    if (global.haRole === 'primary') {
        const checkPeer = async () => {
            let paused = false;
            try { paused = (await haPause.status()).paused === true; }
            catch { return; }
            await haPeerHealth.probe({enabled:true,paused});
        };
        workerInterval(() => checkPeer().catch(() => console.error('[HA Peer] Probe unavailable')), 5000);
        workerTimeout(() => checkPeer().catch(() => console.error('[HA Peer] Probe unavailable')), 1000);
    }
}

function requireHaAdmin(level) {
    return async (req, res, next) => {
        const key = req.header('X-API-Key');
        if (!key) return res.status(401).json({ error: 'API Key missing' });
        const admin = key === SAML_MARKER ? await samlPortal.authenticate(req) :
            (await pool.query('SELECT username, is_super_admin, permissions FROM admins WHERE api_key = ? LIMIT 1', [key]))[0][0];
        // Trusted identity for HA command audit events; never read actor names from the body.
        if(admin) req.admin=admin;
        req.origin=req.header('User-Agent')?.includes('Mozilla')?'webui':'api';
        req.tenantScope={enabled:false};
        if (!admin || Number(admin.is_super_admin) !== 1) return res.status(403).json({ error: 'Global super-admin required' });
        let permissions = {}; try { permissions = typeof admin.permissions === 'string' ? JSON.parse(admin.permissions || '{}') : (admin.permissions || {}); } catch (_) {}
        if (!permissions.settings || (level === 'read-write' && permissions.settings !== 'read-write')) return res.status(403).json({ error: 'Settings permission required' });
        req.haSettingsWrite=permissions.settings==='read-write';
        next();
    };
}

app.get('/api/ha/status', requireHaAdmin('read-only'), async (req, res) => {
    try {
    const pause = haBase.enabled && global.haRole === 'primary' ? await haPause.status() : null;
    const [q] = await originalPoolQuery.call(pool, 'SELECT COUNT(*) AS c FROM ha_queue WHERE superseded_by_restore_id IS NULL', [], { isSync: true });
    const queueLength = Number(q[0].c);
    const [jobs] = await originalPoolQuery.call(pool, 'SELECT run_id, status, detail, error, updated_at FROM ha_log_reconcile_state WHERE id=1', [], {isSync:true});
    const running=global.haRole==='primary'&&haPrimaryReconciler.running();
    const stale=global.haRole==='primary'&&!running&&['starting','pre-draining','preparing','staging','sealed','finalizing','catching-up'].includes(jobs[0]?.status);
    const reconcile = jobs.length ? {runId:jobs[0].run_id,phase:stale?'interrupted':jobs[0].status,
        detail:jobs[0].status==='finalizing'||jobs[0].detail?.startsWith('cutover:')?'Standby atomic cutover':jobs[0].detail,
        error:stale?'Interrupted reconciliation. Retry while paused, or resume ordinary HA delivery.':jobs[0].error,updatedAt:jobs[0].updated_at,running} : null;
    const configProgress=await configurationSync.status().catch(()=>({phase:'unavailable'}));
    const canWriteConfig=req.haSettingsWrite&&haTransport.enabled&&global.haRole==='primary'&&req.header('X-Tenant-ID')==='global';
    const configurationSyncStatus={...configProgress,canWrite:canWriteConfig,canStart:canWriteConfig&&
        configProgress.phase!=='unavailable'&&!pause?.paused&&!running&&
        !['queued','queueing'].includes(configProgress.phase)};
    res.json({
        enabled: process.env.HA_ENABLED === 'true',
        role: global.haRole,
        peer: haTransport.enabled ? haTransport.peer : 'Not configured',
        transport: haTransport.mode,
        queueLength,
        pause,
        reconcile,
        configurationSync:configurationSyncStatus,
        stats: global.haStats,
        peerHealth: haPeerHealth.status(),
        certificateSync: reconcileHaCertificates.status,
        eapTlsSync: {enabled:eapTlsHaConfigured(), ...eapTlsSyncStatus}
    });
    } catch(error) { console.error('[HA Status]',error.message);res.status(503).json({error:'HA state unavailable'}); }
});

app.post('/api/ha/pause', requireHaAdmin('read-write'), async (req, res) => {
    if (!haTransport.enabled || global.haRole !== 'primary' || req.header('X-Tenant-ID') !== 'global')
        return res.status(403).json({error:'Enabled primary and Global super-admin context required'});
    try { res.json({success:true,pause:await serializeReconcileControl(()=>haPause.pause('Secondary maintenance'))}); }
    catch(error) { console.error('[HA Pause]',error.message);res.status(503).json({error:'Unable to persist HA pause state'}); }
});
// Process-local serialization for the single API instance; the authorization
// deadline is stored in MariaDB so an API restart cannot extend an old cutover.
let reconcileTransition=Promise.resolve(), reconcileController=null;
function serializeReconcileControl(work){
    const next=reconcileTransition.then(work);
    reconcileTransition=next.catch(()=>{});
    return next;
}
const rawReconcileQuery=(sql,params=[])=>originalPoolQuery.call(pool,
    `SET STATEMENT max_statement_time=8, lock_wait_timeout=3, innodb_lock_wait_timeout=3 FOR ${sql}`,params,{isSync:true});
async function waitForCutoverLease(){
    const [[state]]=await rawReconcileQuery('SELECT detail FROM ha_log_reconcile_state WHERE id=1');
    if(!state)throw Error('Missing HA reconciliation state');
    const deadline=Number(/^cutover:(\d{13})$/.exec(state.detail||'')?.[1]||0);
    const wait=deadline+5000-Date.now(); // include the permitted peer clock skew
    if(wait>0)await new Promise(resolve=>setTimeout(resolve,Math.min(wait,CUTOVER_MS+5000)));
}
app.post('/api/ha/resume', requireHaAdmin('read-write'), async (req, res) => {
    if (!haTransport.enabled || global.haRole !== 'primary' || req.header('X-Tenant-ID') !== 'global')
        return res.status(403).json({error:'Enabled primary and Global super-admin context required'});
    try {
        let retiredRun;
        const pause=await serializeReconcileControl(async()=>{
            const [[job]]=await rawReconcileQuery('SELECT run_id FROM ha_log_reconcile_state WHERE id=1');
            retiredRun=job?.run_id;
            reconcileController?.abort(Error('Operator resumed HA delivery'));
            // Fence new progress / mutation sends before waiting out any issued cutover.
            await rawReconcileQuery('UPDATE ha_log_reconcile_state SET run_id=NULL WHERE id=1');
            await waitForCutoverLease();
            await rawReconcileQuery("UPDATE ha_log_reconcile_state SET status='idle',detail=NULL,error=NULL WHERE id=1");
            return haPause.resume();
        });
        if(retiredRun)postHaReconcile('/api/sync/log-reconcile',{action:'release',runId:retiredRun}).catch(()=>{});
        res.json({success:true,pause});
    } catch(error) { console.error('[HA Resume]',error.message);res.status(503).json({error:'Unable to persist HA resume state'}); }
});

async function postHaReconcile(path,payload,signal){
    for(let attempt=0;;attempt++){
        signal?.throwIfAborted();
        const _ts=Date.now(), leaseUntil=_ts+CUTOVER_MS;
        if(payload.action==='replace'){
            // This update and Resume are mutually exclusive; the request itself
            // stays outside the mutex so a disconnected peer cannot block Resume.
            await serializeReconcileControl(async()=>{
                signal?.throwIfAborted();
                const [r]=await rawReconcileQuery("UPDATE ha_log_reconcile_state SET detail=? WHERE id=1 AND run_id=? AND status='finalizing'",[`cutover:${leaseUntil}`,payload.runId]);
                if(r.affectedRows!==1)throw Error('Primary cutover authorization revoked');
            });
        }
        signal?.throwIfAborted();
        const timeout=AbortSignal.timeout(payload.action==='replace'?CUTOVER_MS+12000:18000);
        const response=await fetch(haTransport.peerURL(path),{
            method:'POST',headers:{'Content-Type':'application/json'},signal:signal?AbortSignal.any([signal,timeout]):timeout,
            body:JSON.stringify(encryptHaPayload({...payload,_ts,...(payload.action==='replace'?{leaseUntil}:{})}))
        });
        if(response.status===423&&attempt<20){await response.body?.cancel();await new Promise(r=>setTimeout(r,250));continue;}
        if(!response.ok)throw Error(`HA reconciliation ${payload.action} returned HTTP ${response.status}`);
        return response.json();
    }
}
const secondaryLogReconciler=createHaLogReconciler({
    getConnection:()=>originalGetConnection.call(pool),role:()=>global.haRole,
    withCutoverFence:fn=>haSecondaryLogFence.withFence(fn)
});
const haPrimaryReconciler=createPrimaryHaLogReconciler({
    post:postHaReconcile,
    getConnection:()=>originalGetConnection.call(pool),
    pauseStatus:async()=>{const [[state]]=await rawReconcileQuery('SELECT paused FROM ha_control_state WHERE id=1');return {paused:Boolean(state?.paused)};},
    queueDrainable:async()=>haTransport.enabled && global.haRole==='primary',
    queueFence:async()=>{
        const [rows]=await originalPoolQuery.call(pool,'SELECT COALESCE(MAX(id),0) AS id FROM ha_queue WHERE superseded_by_restore_id IS NULL',[],{isSync:true});
        const id=Number(rows[0]?.id);
        if(!Number.isSafeInteger(id)||id<0)throw new Error('HA queue ID exceeds supported range');
        return id;
    },
    drainQueue:async (throughId,runId,signal)=>{
        let last=null;
        for(;;){
            signal?.throwIfAborted();
            const [[head]]=await rawReconcileQuery('SELECT CAST(id AS CHAR) AS id FROM ha_queue WHERE superseded_by_restore_id IS NULL AND id<=? ORDER BY id LIMIT 1',[throughId]);
            if(!head)return {drained:true};
            if(last===head.id)return {drained:false};
            last=head.id;
            await processHaQueueUnpaused(throughId,runId,signal);
        }
    },
    onProgress:async value=>{
        const detail=value.status==='completed'?Object.entries(value.counts).map(([table,n])=>`${table}: ${n}`).join(', '):
            [value.table||'',Number.isSafeInteger(value.sent)?`${value.sent} rows staged`:''].filter(Boolean).join(' ');
        const [result]=await rawReconcileQuery(
            "UPDATE ha_log_reconcile_state SET status=?,detail=IF(?='failed' AND detail LIKE 'cutover:%',detail,?),error=? WHERE id=1 AND run_id=?",
            [value.status,value.status,detail,value.status==='failed'?'Reconciliation failed. Retry or resume HA; see restricted API logs.':null,value.runId]);
        if(result.affectedRows!==1)throw Error('Reconciliation progress state changed');
    }
});
const configurationSync=createConfigurationSync({
    query:(sql,args)=>originalPoolQuery.call(pool,sql,args,{isSync:true}),
    getConnection:()=>originalGetConnection.call(pool),role:()=>global.haRole,transport:haTransport,
    pause:haPause,maintenance,reconcileIsRunning:()=>haPrimaryReconciler.running(),
    encrypt:encryptHaPayload,decrypt:decryptHaPayload,fence:configurationSnapshotFence
});
app.post('/api/ha/config-sync', requireHaAdmin('read-write'), async(req,res)=>{
    if (!haTransport.enabled || global.haRole!=='primary' || req.header('X-Tenant-ID')!=='global')
        return res.status(403).json({error:'Enabled primary and Global super-admin context required'});
    try{
        const result=await configurationSync.start();
        if(result.error)return res.status(409).json(result);
        return res.status(202).json({success:true,...result});
    }catch{ return res.status(503).json({error:'Unable to admit configuration sync. Check HA status before retrying.'}); }
});
app.post('/api/sync/configuration',async(req,res)=>{
    if(!haTransport.enabled||global.haRole!=='secondary')return res.status(403).json({error:'Enabled standby required'});
    let payload;
    try {payload=decryptHaPayload(req.body);}catch{return res.status(401).json({error:'Invalid configuration sync request'});}
    try{
        const result=await configurationSync.receive(payload,secondaryLogReconciler.runConfigurationReplay);
        return res.json(encryptHaPayload(result));
    }catch{return res.status(409).json({error:'Standby configuration sync unavailable; retry later'});}
});
app.post('/api/ha/log-reconcile', requireHaAdmin('read-write'), async (req,res)=>{
    if (!haTransport.enabled || global.haRole!=='primary' || req.header('X-Tenant-ID')!=='global')
        return res.status(403).json({error:'Enabled primary and Global super-admin context required'});
    if (req.body?.confirm !== 'RECONCILE_LOG_DATA') return res.status(400).json({error:'Explicit reconciliation confirmation required'});
    try {
        return await serializeReconcileControl(async()=>{
            if(!(await haPause.status()).paused)return res.status(409).json({error:'Pause HA delivery first'});
            if(haPrimaryReconciler.running())return res.status(409).json({error:'A reconciliation is already running'});
            await waitForCutoverLease();
            const runId=require('node:crypto').randomBytes(16).toString('hex');
            const controller=new AbortController();
            const [result]=await rawReconcileQuery("UPDATE ha_log_reconcile_state SET run_id=?,status='starting',detail=NULL,error=NULL WHERE id=1",[runId]);
            if(result.affectedRows!==1)throw Error('Missing HA reconciliation state');
            reconcileController=controller;
            runHaReconciliation(req,{run:()=>haPrimaryReconciler.run({runId,signal:controller.signal})},auditLog)
                .catch(error=>console.error('[HA Log Reconciliation]',error.message))
                .finally(()=>{if(reconcileController===controller)reconcileController=null;});
            return res.status(202).json({success:true,message:'Log reconciliation started; monitor HA status'});
        });
    } catch(error) { console.error('[HA Reconciliation Start]',error.message);res.status(503).json({error:'Unable to start reconciliation'}); }
});

app.post('/api/ha/promote', requireHaAdmin('read-write'), (req, res) => {
    if(global.haRole!=='primary')configurationSync.invalidate();
    global.haRole = 'primary';
    res.json({ success: true, message: 'Promoted for general HA operations. The configured EAP-TLS issuer is unchanged.' });
});

app.post('/api/ha/demote', requireHaAdmin('read-write'), (req, res) => {
    if(global.haRole!=='secondary')configurationSync.invalidate();
    global.haRole = 'secondary';
    res.json({ success: true, message: 'Demoted to secondary. Node is now read-only.' });
});

// Display-only, process-local counters. Never reset HA cursors, queue, or pause state.
app.post('/api/ha/reset-stats', requireHaAdmin('read-write'), async (req, res) => {
    if (req.header('X-Tenant-ID') !== 'global') return res.status(403).json({error:'Global context required'});
    if (!haTransport.enabled) return res.status(409).json({error:'HA is disabled'});
    global.haStats = { success: 0, failed: 0, lastSync: null };
    return res.json({success:true,message:'Reset this node’s local HA sync statistics'});
});

app.post('/api/ha/sync-now', requireHaAdmin('read-write'), async (req, res) => {
    if (!canProduceHaSync(haTransport.enabled,global.haRole)) return res.status(403).json({error:'Sync can only be triggered from an enabled primary'});
    try {
        if ((await haPause.status()).paused) return res.status(409).json({error:'HA delivery is paused'});
        await syncRadiusTables();
        if (!(await processHaQueue())) return res.status(409).json({error:'HA delivery is paused or busy'});
        res.json({ success: true, message: 'Manual sync completed' });
    } catch(error) { console.error('[HA Manual Sync]',error.message);res.status(503).json({error:'HA manual sync failed'}); }
});


const HA_CERT_ROOTS = ['/certs_radsec'];
async function excludedHaRadsecFiles() {
    const [rows]=await originalPoolQuery.call(pool,'SELECT tenant_id,certificate_path,private_material_available FROM radsec_credential_sets');
    return excludedPurgeFiles(rows);
}
async function readHaCertificateBundle() {
    const files=[], excluded=await excludedHaRadsecFiles();
    async function walk(root,dir=root) {
        for(const entry of await fs.readdir(dir,{withFileTypes:true})) {
            const full=`${dir}/${entry.name}`, relative=full.slice(root.length+1);
            if(entry.isDirectory()) await walk(root,full);
            else if(entry.isFile() && includeHaCertificate(root,relative) && !excluded.has(relative)) {
                const data=await fs.readFile(full);
                if(data.length>1048576) throw new Error('Certificate artifact too large');
                files.push({path:relative,root,data:data.toString('base64')});
            }
        }
    }
    for(const root of HA_CERT_ROOTS) await walk(root);
    return {version:Date.now(),files};
}
const reconcileHaCertificates = createCertificateReconciler({
  readBundle: readHaCertificateBundle,
  enabledTenants: async () => {
    const [rows] = await originalPoolQuery.call(pool, "SELECT tenant_id FROM tenant_settings WHERE setting_key='radsec_enabled' AND setting_value IN ('true','1') ORDER BY tenant_id", [], {isSync:true});
    return rows.map(row => Number(row.tenant_id));
  },
  send: async bundle => {
    const response = await fetch(haTransport.peerURL('/api/sync/certificates'), {
      method:'POST',headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(20000),
      body:JSON.stringify(encryptHaPayload({_ts:Date.now(),bundle}))
    });
    if (!response.ok) throw new Error(`HA certificate peer rejected bundle (HTTP ${response.status})`);
  }
});
async function restartRadiusForHa() {
  await new Promise((resolve,reject)=>exec('docker restart radius_server', {timeout:60000}, error=>error?reject(error):resolve()));
}
const eapTlsSyncStatus = {generation:null, lastSuccess:null, lastError:null, lastErrorCode:null};
const eapTlsReplica = createEapTlsHa({getConnection:()=>originalGetConnection.call(pool)});
const trustStatus = () => new Promise(resolve => execFile('docker',['exec','radius_server','/usr/bin/python3','/opt/native-radius/eap_tls_policy.py','ha-ready'],{timeout:8000,maxBuffer:16384},(error,stdout)=>{
    if (error && error.code !== 2) return resolve(null);
    try {
        const status = JSON.parse(stdout);
        resolve(status?.daemon_ready === true ? status : null);
    } catch {resolve(null);}
}));
async function currentDaemonReady(status) {
    const current = await trustStatus();
    return current?.boot_id === status.boot_id && current.reload_required === false &&
        current.prepared?.roots_checksum === status.prepared.roots_checksum &&
        current.prepared?.bundle_sha256 === status.prepared.bundle_sha256;
}
const receiveEapTlsReplica = createEapTlsHaReceiver({
    applySnapshot:eapTlsReplica.applySnapshot,acknowledgeRoots:eapTlsReplica.acknowledgeRoots,
    readTrust:trustStatus,restart:restartRadiusForHa,daemonReady:currentDaemonReady
});
function markEapTlsSync(generation) {
    Object.assign(eapTlsSyncStatus,{generation,lastSuccess:new Date().toISOString(),lastError:null,lastErrorCode:null});
}
const eapTlsActivation = createEapTlsActivation();
const canPublishEapTls = () => !eapTlsActivation.publicationFenced() && eapTlsHaConfigured() &&
    process.env.HA_ROLE === 'primary' && global.haRole === 'primary';
const eapTlsPublisher = createEapTlsHaPublisher({
    buildSnapshot:eapTlsReplica.buildSnapshot,
    canSend:canPublishEapTls,
    async send(snapshot) {
        let ack;
        const delivered = await haPause.runDelivery(async()=>{
            // Pause state does I/O; check again immediately before publishing on the wire.
            if (!canPublishEapTls()) { ack=EAP_TLS_HA_DEFERRED; return; }
            const challenge = crypto.randomBytes(16).toString('hex');
            const url = haTransport.peerURL('/api/sync/eap-tls');
            const body = JSON.stringify(encryptHaPayload({kind:'eap-tls-projection',_ts:Date.now(),snapshot,challenge}));
            const unavailable = () => new EapTlsHaError('EAP_TLS_HA_PEER_UNAVAILABLE','EAP-TLS standby is unavailable or not ready.');
            const invalidAck = () => new EapTlsHaError('EAP_TLS_HA_ACK','EAP-TLS standby returned an invalid acknowledgement.');
            let response, envelope;
            try {
                response = await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
                    signal:AbortSignal.timeout(75000),redirect:'error',body});
            } catch { throw unavailable(); }
            if (!response.ok) {
                void response.body?.cancel().catch(()=>{});
                if (response.status === 503) throw unavailable();
                throw new EapTlsHaError('EAP_TLS_HA_PEER_HTTP',`EAP-TLS standby rejected the projection (HTTP ${response.status}).`);
            }
            try { envelope = await response.json(); }
            catch (error) { throw error instanceof SyntaxError ? invalidAck() : unavailable(); }
            try { ack = decryptHaPayload(envelope); } catch { throw invalidAck(); }
            if (!matchesAck(ack,snapshot,challenge)) throw invalidAck();
        });
        // A pause or another delivery can prevent the callback from running. No request means no ACK is due.
        return delivered ? ack : EAP_TLS_HA_DEFERRED;
    },
    onSuccess:({generation})=>markEapTlsSync(generation),
    onError:(error,{report})=>{
        const expected=error instanceof EapTlsHaError && ['EAP_TLS_HA_ACK','EAP_TLS_HA_PEER_UNAVAILABLE','EAP_TLS_HA_PEER_HTTP'].includes(error.code);
        eapTlsSyncStatus.lastErrorCode=expected ? error.code : 'EAP_TLS_HA_FAILED';
        eapTlsSyncStatus.lastError=expected ? error.message : 'Could not prepare or deliver the EAP-TLS projection.';
        if (report) console.warn('[EAP-TLS HA]',eapTlsSyncStatus.lastErrorCode,eapTlsSyncStatus.lastError);
    }
});
async function receiveEapTlsFrame(req,res) {
    res.set('Cache-Control','no-store');
    if (!eapTlsHaConfigured() || !haTransport.allowIncoming(req) || process.env.HA_ROLE !== 'secondary')
        return res.status(403).json({error:'EAP-TLS standby required'});
    const {iv,authTag,data} = req.body || {};
    if (typeof iv !== 'string' || iv.length !== 16 || typeof authTag !== 'string' || authTag.length !== 24 || typeof data !== 'string' || data.length > MAX_ENVELOPE_BYTES)
        return res.status(400).json({error:'Invalid EAP-TLS HA envelope'});
    let frame;
    try {frame = decryptHaPayload({iv,authTag,data});} catch {return res.status(401).json({error:'Invalid EAP-TLS HA payload'});}
    const age = Date.now()-frame?._ts;
    if (frame?.kind !== 'eap-tls-projection' || !isAckChallenge(frame.challenge) || !Number.isFinite(age) || age > 60000 || age < -5000)
        return res.status(401).json({error:'Invalid EAP-TLS HA payload'});
    try {
        const [[legacy]] = await originalPoolQuery.call(pool,`SELECT
            EXISTS(SELECT 1 FROM eap_tls_tenants WHERE encrypted_ca_key IS NOT NULL) AS signing_keys,
            EXISTS(SELECT 1 FROM eap_tls_enrollments WHERE consumed_at IS NULL) AS unused_codes`);
        if (legacy.signing_keys || legacy.unused_codes) {
            eapTlsSyncStatus.lastError='Review legacy EAP-TLS issuer data on the standby before enabling replication.';
            return res.status(409).json({error:'Legacy EAP-TLS issuer state on standby'});
        }
        const ack = await receiveEapTlsReplica(frame.snapshot);
        markEapTlsSync(ack.generation);
        return res.json(encryptHaPayload({kind:'eap-tls-ack',...ack,challenge:frame.challenge}));
    } catch {
        eapTlsSyncStatus.lastError='Could not apply or load the EAP-TLS standby state.';
        return res.status(503).json({error:'EAP-TLS standby state unavailable'});
    }
}
if (haBase.enabled && process.env.HA_ROLE === 'primary') workerInterval(eapTlsPublisher.poll,5000);
app.post('/api/ha/radsec-bundle', requireHaAdmin('read-write'), async (req,res)=>{if(global.haRole!=='primary'||!haTransport.enabled)return res.status(409).json({error:'HA peer is not configured'});try{await reconcileHaCertificates(true);const bundle=await readHaCertificateBundle();res.json({success:true,version:bundle.version,files:bundle.files.length});}catch(e){console.error('[HA Certificate Sync]',e.message);res.status(500).json({error:'Certificate sync failed'});}});
async function enabledRadsecTenants() {
  const [rows]=await originalPoolQuery.call(pool,"SELECT tenant_id FROM tenant_settings WHERE setting_key='radsec_enabled' AND setting_value IN ('true','1') ORDER BY tenant_id",[],{isSync:true});
  return rows.map(row=>Number(row.tenant_id));
}
async function isDockerRadiusRunning() {
  const running=await new Promise((resolve,reject)=>exec('docker inspect --format {{.State.Running}} radius_server',{timeout:5000},(error,stdout)=>error?reject(error):resolve(stdout.trim())));
  return running==='true';
}
const {createStore:createRadsecCertificateStore,readServedChain} = require('./radsec_server_cert');
const radsecCertificateStore=createRadsecCertificateStore({enabled:async()=>(await enabledRadsecTenants()).length>0,
    restart:restartRadiusForHa,servedChain:()=>readServedChain()});
async function isSecondaryRadiusReady() {
  return secondaryRadiusReady({
    running:isDockerRadiusRunning,
    identity:radsecCertificateStore.isActive
  });
}
async function verifySyncedRadiusReady() {
  return (await enabledRadsecTenants()).length ? isSecondaryRadiusReady() : isDockerRadiusRunning();
}
const installHaCertificates = createCertificateInstaller({
  roots:{'/certs_radsec':'/certs_radsec','/certs_shared':'/certs_shared'},
  enabledTenants:enabledRadsecTenants,
  restart:restartRadiusForHa,
  isRadiusRunning:isSecondaryRadiusReady,
  excludeRadsecFiles:excludedHaRadsecFiles
});
app.post('/api/sync/certificates', async (req,res)=>{
  let payload;
  try {payload=decryptHaPayload(req.body);} catch {return res.status(401).json({error:'Decryption failed'});}
  if(global.haRole!=='secondary'||Date.now()-payload._ts>60000||Date.now()-payload._ts < -5000||!Array.isArray(payload.bundle?.files))
    return res.status(401).json({error:'Invalid certificate bundle'});
  try {await installHaCertificates(payload.bundle);res.json({success:true,version:payload.bundle.version});}
  catch(error){console.error('[HA Certificate Install]',error.message);res.status(503).json({error:'Certificate install failed'});}
});

app.post('/api/ha/full-sync', requireHaAdmin('read-write'), async (req, res) => {
    if (global.haRole !== 'primary') return res.status(403).json({ error: 'Full sync can only be triggered from the primary node.' });
    try { if ((await haPause.status()).paused) return res.status(409).json({error:'HA delivery is paused'}); }
    catch(error) { return res.status(503).json({error:'HA state unavailable'}); }

    const leaveConfigurationFence=await configurationSnapshotFence.enter();
    try {
        const [tables] = await originalPoolQuery.call(pool, "SHOW TABLES", [], { isSync: true });
        const dbName = Object.values(tables[0])[0] ? Object.keys(tables[0])[0] : 'Tables_in_radius';

        for (let t of tables) {
            const tableName = t[dbName];
            if (!shouldFullSyncTable(tableName)) continue;

            const [rows] = await originalPoolQuery.call(pool, `SELECT ${tableName==='radacct'?retentionProjection:tableName==='admin_audit_log'?'*, CAST(id AS CHAR) AS id':'*'} FROM ${tableName}`, [], { isSync: true });
            for (let row of rows) {
                if (tableName === 'radpostauth') {
                    row.pass = '';
                    if (row.auth_method === null) delete row.auth_method;
                }
                const keys = Object.keys(row).join(', ');
                const placeholders = Object.keys(row).map(() => '?').join(', ');
                const updateStmts = Object.keys(row).map(k => `${k}=VALUES(${k})`).join(', ');
                const query = `INSERT INTO ${tableName} (${keys}) VALUES (${placeholders}) ON DUPLICATE KEY UPDATE ${updateStmts}`;
                const values = normalizeHaSqlValues(query, Object.values(row));
                await originalPoolQuery.call(pool, "INSERT INTO ha_queue (query, values_json) VALUES (?, ?)", [query, JSON.stringify(values)], { isSync: true });
            }
        }
        res.json({ success: true, message: 'Full sync queued successfully.' });
    } catch (err) {
        console.error('[HA Full Sync Error]', err);
        res.status(500).json({ error: err.message });
    } finally { leaveConfigurationFence(); }
});

const SECONDARY_RADIUS_RECOVERY='secondary-radius-maintenance';
async function clearSecondaryRadiusRecovery(runId){
    const [result]=await originalPoolQuery.call(pool,'UPDATE ha_log_reconcile_state SET error=NULL WHERE id=1 AND run_id=? AND error=?',[runId,SECONDARY_RADIUS_RECOVERY],{isSync:true});
    if(result.affectedRows!==1)throw new Error('Secondary Radius recovery marker could not be cleared');
}
async function recoverMarkedSecondaryRadius(){
    if(process.env.HA_ENABLED!=='true'||global.haRole!=='secondary')return;
    const [[state]]=await originalPoolQuery.call(pool,'SELECT run_id,error FROM ha_log_reconcile_state WHERE id=1',[],{isSync:true});
    if(!state)throw new Error('Missing secondary HA reconciliation state');
    await recoverSecondaryRadiusMaintenance({marker:async()=>state.error===SECONDARY_RADIUS_RECOVERY,
        clearStopped:()=>clearSecondaryRadiusRecovery(state.run_id)});
}
app.post('/api/sync/log-reconcile', async (req,res)=>{
    let payload;
    try { payload=decryptHaPayload(req.body); } catch { return res.status(401).json({error:'Decryption failed'}); }
    if (!haTransport.enabled || global.haRole!=='secondary') return res.status(403).json({error:'Enabled secondary required'});
    const age=Date.now()-payload._ts;
    if (!Number.isFinite(age) || age>60000 || age < -5000) return res.status(401).json({error:'Payload expired'});
    if(!['open','prepare','stage','seal','replace','cleanup','release'].includes(payload.action))
        return res.status(400).json({error:'Unsupported reconciliation action'});
    if(payload.action==='replace'&&Math.abs(age)>5000)return res.status(401).json({error:'Cutover request expired or peer clock skew exceeds five seconds'});
    try {
        const output=await secondaryLogReconciler.dispatch(payload);
        res.json({success:true,...output});
    } catch(error) {
        if(error.code==='HA_RECONCILE_BUSY')return res.status(423).json({error:'Standby HA step is busy; retry shortly'});
        console.error('[HA Secondary Reconciliation]',error.message);
        res.status(409).json({error:'Reconciliation step failed; inspect standby API logs'});
    }
});

app.post('/api/sync/logs',async(req,res)=>{
    class ReconciliationBusy extends Error {}
    let payload;
    try {payload=decryptHaPayload(req.body);}catch{return res.status(401).json({error:'Decryption failed'});}
    if(!haTransport.enabled || global.haRole!=='primary')return res.status(403).json({error:'Enabled primary required'});
    const age=Date.now()-payload._ts;
    if(!Number.isFinite(age)||age>60000||age < -5000)return res.status(401).json({error:'Payload expired'});
    try {
        let replayResult;
        const delivered=await haPause.runDelivery(async()=>{
            const [maintenance]=await originalPoolQuery.call(pool,'SELECT status FROM ha_log_reconcile_state WHERE id=1',[],{isSync:true});
            if(!maintenance.length || !reverseReplayAllowed(maintenance[0].status))
                throw new ReconciliationBusy('HA log reconciliation in progress');
            const [offsetRows]=await originalPoolQuery.call(pool,"SHOW VARIABLES LIKE 'auto_increment_offset'",[],{isSync:true});
            const localOffset=Number(offsetRows[0]?.Value);
            if(localOffset!==1 && localOffset!==2)throw new Error('Invalid local HA database offset');
            validateReverseLogBatch(payload.entries,3-localOffset);
            replayResult=await applyHaBatch({entries:payload.entries,sourcePeer:haTransport.peer,
                getConnection:()=>originalGetConnection.call(pool),restart:restartRadiusForHa,
                beforeEntry:checkReverseLogOwnership,shouldSkipEntry:shouldSkipReplay});
        });
        if(!delivered)return res.status(409).json({error:'HA delivery paused or busy'});
        res.json({success:true,...replayResult});
    }catch(error){
        if(error instanceof ReconciliationBusy)return res.status(409).json({error:'HA log reconciliation in progress'});
        console.error('[HA Reverse Log Replay]',error.message);
        res.status(503).json({error:'HA reverse log replay failed'});
    }
});

app.post('/api/sync/batch',async(req,res)=>{
    let payload;
    try {payload=decryptHaPayload(req.body);}catch{return res.status(401).json({error:'Decryption failed'});}
    if(global.haRole!=='secondary')return res.status(403).json({error:'Secondary required'});
    const age=Date.now()-payload._ts;
    if(!Number.isFinite(age)||age>60000||age < -5000)return res.status(401).json({error:'Payload expired'});
    try {
        const result=await secondaryLogReconciler.runReplay({ts:payload._ts,runId:payload.reconcileRun},()=>
            applyHaBatch({entries:payload.entries,sourcePeer:haTransport.peer,
                getConnection:()=>originalGetConnection.call(pool),restart:restartRadiusForHa,ready:verifySyncedRadiusReady,
                reloadNasClients:eapTlsHaConfigured(),shouldSkipEntry:shouldSkipReplay}));
        res.json({success:true,...result});
    }catch(error){console.error('[HA Batch Replay]',error.message);res.status(503).json({error:'HA batch replay failed'});}
});

app.post('/api/sync/execute', async (req, res) => {
    let payload;
    try {
        payload = decryptHaPayload(req.body);
    } catch (err) {
        console.error('[HA Sync] Decryption failed - possible token mismatch or tampering');
        return res.status(401).json({ error: 'Decryption failed' });
    }

    const age = Date.now() - payload._ts;
    if (!Number.isFinite(age) || age > 60000 || age < -5000) {
        console.warn('[HA Sync] Rejected expired or replayed payload');
        return res.status(401).json({ error: 'Payload expired' });
    }
    if(global.haRole!=='secondary')return res.status(403).json({error:'Secondary required'});
    let leave;
    try { leave=await secondaryLogReconciler.beginReplay({ts:payload._ts}); }
    catch(error) { return res.status(503).json({error:'Standby HA replay temporarily unavailable'}); }

    let conn;
    try {
        conn = await originalGetConnection.call(pool);
        const { insertId } = payload;
        const { query, values } = normalizeAuthLogUpsert(payload.query, payload.values || []);
        if (isRadsecExportSql(query)) return res.status(400).json({error:'Private RadSec client exports are node-local'});
        if (isEapTlsReplicationSql(query)) return res.status(400).json({error:'EAP-TLS requires dedicated replication'});
        if (isRetentionSql(query)) return res.status(400).json({error:'Accounting retention requires dedicated coordination'});
        if (isLogRetentionSql(query)) return res.status(400).json({error:'Log retention requires dedicated coordination'});

        const sanitizedValues = normalizeHaSqlValues(query, (values || []).map(v => {
            if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/.test(v)) {
                return v.replace('T', ' ').replace('Z', '');
            }
            return v;
        }));

        let success = false;
        let retries = 3;

        while (retries > 0 && !success) {
            try {
                await conn.query("SET FOREIGN_KEY_CHECKS=0", []);
                try {
                    const setInsertId=()=>setHaReplayInsertId(conn,insertId);
                    if (isLogReplay(query,values,insertId)) {
                        await conn.beginTransaction();
                        try {
                            const replay=await filterLogReplay(conn,{query,insertId},values);
                            if (!replay.skip) { await setInsertId(); await conn.query(replay.query,replay.values); }
                            await conn.commit();
                        } catch(error) { await conn.rollback(); throw error; }
                    } else if (snapshotFromReplay(query,sanitizedValues)) {
                        await setInsertId();
                        await conn.beginTransaction();
                        try {
                            if (!await shouldSkipReplay(conn,{query},sanitizedValues)) await conn.query(query,sanitizedValues);
                            await conn.commit();
                        } catch(error) { await conn.rollback(); throw error; }
                    } else {
                        await setInsertId();
                        await applySyncedWrite({query,values:sanitizedValues,
                            execute:()=>conn.query(query,sanitizedValues),restart:restartRadiusForHa,ready:verifySyncedRadiusReady});
                    }
                } finally {
                    await conn.query("SET FOREIGN_KEY_CHECKS=1", []);
                }
                success = true;
            } catch (err) {
                if (err.code === 'ER_LOCK_DEADLOCK' && retries > 1) {
                    retries--;
                    console.warn(`[HA Sync] Deadlock detected. Retrying... (${retries} attempts left)`);
                    await new Promise(resolve => setTimeout(resolve, 200));
                    continue;
                }
                throw err;
            }
        }
        res.json({ success: true });
    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            console.warn('[HA Sync] Ignored duplicate entry:', error.message);
            return res.json({ success: true, ignored: true });
        }
        console.error('[HA Execute Error]', error.message);
        res.status(500).json({ error: error.message });
    } finally {
        if (conn) {
            try {
                await conn.query("SET FOREIGN_KEY_CHECKS=1", []);
            } catch(e) {}
            conn.release();
        }
        leave();
    }
});


async function auditLog(admin_username, origin, action, result, details = '', ip = '', tenantScope = null) {
    return maintenance.run(async()=>{
    try {
        const tenantId = tenantScope?.enabled ? tenantScope.tenantId : null;
        await pool.query(
            auditInsert,
            [admin_username, origin, action, result, details, ip, tenantId]
        );
        const syslog = require('./utils/syslog');
        syslog.sendAuditLog({ admin_username, origin, action, result, details, ip_address: ip, tenant_id: tenantId }).catch(e => console.error('[Syslog] auditLog error:', e.message));
    } catch (err) {
        console.error('Audit log failed:', err);
    }
    });
}

const { snapshotUserPlanUsage } = require('./utils/snapshotUserPlanUsage');

async function initDb() {
    await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('radius_debug', 'false')");
    await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('mask_user_passwords', 'false')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('mac_auth_autocreate', 'false')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('mac_auth_autocreate_plan', '')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('mac_auth_autocreate_profile', '')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('radius_stats_retention_days', '7')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('radius_stats_purge_interval', '60')");
  await pool.query("INSERT IGNORE INTO settings (setting_key, setting_value) VALUES ('radius_stats_poll_interval', '60000')");

    const [rows] = await pool.query('SELECT COUNT(*) as count FROM admins');
    if (rows[0].count === 0) {
        const hash = await bcrypt.hash('admin', 10);
        const perms = JSON.stringify({ nas: 'read-write', users: 'read-write', admins: 'read-write', reports: 'read-write', settings: 'read-write', plans: 'read-write' });
        const defaultApiKey = crypto.randomBytes(32).toString('hex');
        await pool.query('INSERT INTO admins (username, password_hash, api_key, permissions, is_super_admin) VALUES (?, ?, ?, ?, 1)', ['admin', hash, defaultApiKey, perms]);
        await auditLog('system', 'system', 'Created default admin account', 'success', 'Initial setup');
    }
}
const dbReady=maintenance.durable() ? pool.query('SELECT 1 FROM admins LIMIT 1') : initDb();

const { resolveLoginAuditScope } = require('./routes/auth_self');
const trustedLoginProxies = (process.env.TRUSTED_LOGIN_PROXY_IPS || '').split(',').map(ip => ip.trim()).filter(Boolean);
async function loginNotificationTenant(admin, scope) {
    if (Number(admin.is_super_admin) === 1) return null;
    if (scope?.enabled) return Number(scope.tenantId);
    const [[setting]] = await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'");
    return ['true','1'].includes(String(setting?.setting_value).toLowerCase()) ? undefined : null;
}
function notifyLogin(tenantId, event, username, ip) {
    if (tenantId === undefined) return; // Multi-tenant administrator with ambiguous ownership.
    void sendNotification({tenantId,event,title:event === 'admin_failed_login' ? 'Failed administrator login' : 'Administrator login from a new public IP',body:`Administrator ${username} from ${ip || 'unknown address'}.`});
}
async function notifyNewLoginIfNeeded(req, admin, scope, ip) {
    const publicIp = publicClientIp(req, trustedLoginProxies);
    if (!publicIp) return;
    try {
        const tenantId = await loginNotificationTenant(admin, scope);
        if (tenantId !== undefined && await newPublicAdminIp(pool, admin.username, publicIp))
            notifyLogin(tenantId, 'admin_new_public_ip', admin.username, publicIp);
    } catch { console.error('[Pushbullet] New-IP check unavailable'); }
}
app.post('/auth/login', async (req, res) => {
    const { username, password } = req.body;
    const ip = publicClientIp(req, trustedLoginProxies) || req.connection.remoteAddress;

    const [admins] = await pool.query('SELECT * FROM admins WHERE username = ?', [username]);
    const admin = admins[0];

    if (!admin) {
        await auditLog(username, 'webui', 'Login attempt', 'failed', 'User not found', ip);
        if (!req.pkiRecoveryReadOnly) notifyLogin(null,'admin_failed_login',username,publicClientIp(req,trustedLoginProxies) || ip);
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    const loginAuditScope = await resolveLoginAuditScope(pool, admin);
    if (admin.password_hash === NO_LOCAL_PASSWORD || await isSamlAdmin(pool, admin.id) || !(await bcrypt.compare(password, admin.password_hash))) {
        await auditLog(username, 'webui', 'Login attempt', 'failed', 'Local sign-in denied', ip, loginAuditScope);
        if (!req.pkiRecoveryReadOnly) notifyLogin(await loginNotificationTenant(admin,loginAuditScope),'admin_failed_login',username,publicClientIp(req,trustedLoginProxies) || ip);
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    await auditLog(username, 'webui', 'Login attempt', 'success', 'Password validated', ip, loginAuditScope);

    const payload = { id: admin.id };

    if (req.pkiRecoveryReadOnly && (admin.require_password_change || (admin.two_factor_enabled && !admin.two_factor_setup_complete)))
        return res.status(403).json({error:'Use an established local recovery administrator to resume the pending restore.'});

    if (admin.require_password_change)
        return res.json({ status: 'needs_pwd_change', token: jwt.sign({ ...payload, step: 'pwd' }, JWT_SECRET, { expiresIn: '15m' }) });

    if (admin.two_factor_enabled && !admin.two_factor_setup_complete) {
        const secret = authenticator.generateSecret();
        await pool.query('UPDATE admins SET two_factor_secret = ? WHERE id = ?', [secret, admin.id]);
        const qrImage = await qrcode.toDataURL(authenticator.keyuri(admin.username, 'RadiusFullStack', secret));
        return res.json({ status: 'needs_2fa_setup', token: jwt.sign({ ...payload, step: '2fa_setup' }, JWT_SECRET, { expiresIn: '15m' }), qrImage, secret });
    }

    if (admin.two_factor_enabled && admin.two_factor_setup_complete)
        return res.json({ status: 'needs_2fa_verify', token: jwt.sign({ ...payload, step: '2fa_verify' }, JWT_SECRET, { expiresIn: '15m' }) });

    if (req.pkiRecoveryReadOnly) return res.json({status:'success',api_key:admin.api_key});
    await notifyNewLoginIfNeeded(req, admin, loginAuditScope, ip);
    if (await isSamlRecoveryAccount(admin)) await auditLog(admin.username, 'webui', 'Local SAML recovery login', 'success', '', ip, loginAuditScope);
    await auditLog(username, 'webui', 'Login completed', 'success', 'Granted API key', ip, loginAuditScope);
    await pool.query('UPDATE admins SET last_login_at = NOW(6) WHERE id = ?', [admin.id]);
    res.json({ status: 'success', api_key: admin.api_key });
});

app.post('/auth/verify-2fa', async (req, res) => {
    const { token, code } = req.body;
    const ip = publicClientIp(req, trustedLoginProxies) || req.connection.remoteAddress;
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const [admins] = await pool.query('SELECT * FROM admins WHERE id = ?', [decoded.id]);
        const admin = admins[0];

        if (!admin || !['2fa_setup', '2fa_verify'].includes(decoded.step) || await isSamlAdmin(pool, admin.id)) {
            return res.status(401).json({ error: 'Invalid session' });
        }
        const loginAuditScope = await resolveLoginAuditScope(pool, admin);
        if (!authenticator.check(code, admin.two_factor_secret)) {
            await auditLog(admin.username, 'webui', '2FA verification', 'failed', 'Invalid TOTP code', ip, loginAuditScope);
            if (!req.pkiRecoveryReadOnly) notifyLogin(await loginNotificationTenant(admin,loginAuditScope),'admin_failed_login',admin.username,publicClientIp(req,trustedLoginProxies) || ip);
            return res.status(401).json({ error: 'Invalid Code' });
        }

        await auditLog(admin.username, 'webui', '2FA verification', 'success', 'TOTP validated', ip, loginAuditScope);

        if (req.pkiRecoveryReadOnly) {
            if (decoded.step !== '2fa_verify' || !admin.two_factor_setup_complete || admin.require_password_change)
                return res.status(403).json({error:'Use an established local recovery administrator to resume the pending restore.'});
            return res.json({status:'success',api_key:admin.api_key});
        }
        if (decoded.step === '2fa_setup')
            await pool.query('UPDATE admins SET two_factor_setup_complete = true WHERE id = ?', [admin.id]);

        await notifyNewLoginIfNeeded(req, admin, loginAuditScope, ip);
        if (await isSamlRecoveryAccount(admin)) await auditLog(admin.username, 'webui', 'Local SAML recovery login', 'success', '', ip, loginAuditScope);
        await auditLog(admin.username, 'webui', 'Login completed', 'success', 'Granted API key', ip, loginAuditScope);
        await pool.query('UPDATE admins SET last_login_at = NOW(6) WHERE id = ?', [admin.id]);
        res.json({ status: 'success', api_key: admin.api_key });
    } catch (err) {
        await auditLog('unknown', 'webui', '2FA verification', 'failed', 'Invalid session token', ip);
        res.status(401).json({ error: 'Invalid session' });
    }
});

app.post('/auth/change-pwd', async (req, res) => {
    const { token, newPassword } = req.body;
    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.step !== 'pwd' || await isSamlAdmin(pool, decoded.id)) {
            return res.status(401).json({ error: 'Invalid session' });
        }
        const hash = await bcrypt.hash(newPassword, 10);
        await pool.query('UPDATE admins SET password_hash = ?, require_password_change = false WHERE id = ?', [hash, decoded.id]);

        const [admins] = await pool.query('SELECT * FROM admins WHERE id = ?', [decoded.id]);
        const admin = admins[0];

        await auditLog(admin.username, 'webui', 'Password changed', 'success', 'Forced password change completed', ip, await resolveLoginAuditScope(pool, admin));
        void Promise.resolve().then(async () => {
            const tenantId = await loginNotificationTenant(admin, await resolveLoginAuditScope(pool,admin));
            if (tenantId !== undefined) await sendNotification({tenantId,event:'admin_password_changed',title:'Administrator password changed',body:`Administrator ${admin.username} changed their password.`});
        }).catch(() => console.error('[Pushbullet] Password-change notification unavailable'));

        if (admin.two_factor_enabled && !admin.two_factor_setup_complete) {
            const secret = authenticator.generateSecret();
            await pool.query('UPDATE admins SET two_factor_secret = ? WHERE id = ?', [secret, admin.id]);
            const qrImage = await qrcode.toDataURL(authenticator.keyuri(admin.username, 'RadiusFullStack', secret));
            return res.json({ status: 'needs_2fa_setup', token: jwt.sign({ id: admin.id, step: '2fa_setup' }, JWT_SECRET, { expiresIn: '15m' }), qrImage });
        }
        if (admin.two_factor_enabled)
            return res.json({ status: 'needs_2fa_verify', token: jwt.sign({ id: admin.id, step: '2fa_verify' }, JWT_SECRET, { expiresIn: '15m' }) });

        res.json({ status: 'success', api_key: admin.api_key });
    } catch (err) {
        res.status(401).json({ error: 'Invalid session' });
    }
});

const requireApiAuth = (module, requiredLevel) => async (req, res, next) => {
    const apiKey = req.header('X-API-Key');
    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
    const origin = req.header('User-Agent')?.includes('Mozilla') ? 'webui' : 'api';

    if (!apiKey) {
        await auditLog('anonymous', origin, `Access attempt to ${module}`, 'denied', 'Missing API key', ip);
        return res.status(401).json({ error: 'API Key missing' });
    }

    const admin = apiKey === SAML_MARKER ? await samlPortal.authenticate(req) :
        (await pool.query('SELECT * FROM admins WHERE api_key = ?', [apiKey]))[0][0];
    if (!admin) {
        await auditLog('unknown', origin, `Access attempt to ${module}`, 'denied', 'Invalid API key', ip);
        return res.status(401).json({ error: 'Invalid API Key' });
    }
    if (blocksSamlGroupAccess(admin, req.method, req.path)) {
        await auditLog(admin.username, origin, `Access to ${module}`, 'denied', 'Local administrator sign-in required for this action', ip);
        return res.status(403).json({ error: 'Sign in as a local administrator to perform this action.' });
    }

    const perms = typeof admin.permissions === 'string'
        ? JSON.parse(admin.permissions || '{}')
        : (admin.permissions || {});

    if (!perms[module]) {
        await auditLog(admin.username, origin, `Access to ${module}`, 'denied', 'No permission for module', ip);
        return res.status(403).json({ error: `Forbidden: No access to ${module}` });
    }

    if (requiredLevel === 'read-write' && perms[module] !== 'read-write') {
        await auditLog(admin.username, origin, `Write attempt to ${module}`, 'denied', 'Read-only permission', ip);
        return res.status(403).json({ error: `Forbidden: Requires read-write access to ${module}` });
    }

    req.admin = admin;
    // Tenant MFA enforcement has a tenant-owned target; unlike tenant-list management,
    // it must resolve the selected tenant and the caller's memberships.
    const tenantMfaPath = /^\/api\/tenants\/[^/]+\/enforce-2fa\/?$/.test(req.path);
    if (req.path.startsWith('/api/tenants') && !tenantMfaPath) {
        req.tenantScope = { enabled: false, tenantId: null, superAdmin: Number(admin.is_super_admin) === 1 };
    } else {
        try { req.tenantScope = await loadTenantScope(pool, admin, req.header('X-Tenant-ID')); }
        catch (err) {
            await auditLog(admin.username,origin,'Tenant context access denied','denied',`Module: ${module}`,ip,{enabled:false});
            return res.status(403).json({ error: err.message });
        }
        const platformControls = ['/api/admins', '/api/settings', '/api/notifications', '/api/radius/stats', '/api/auth/self', '/api/system', '/api/certs'];
        const globalOperationalGetRoutes = new Set(['/api/reports/dashboard-overview', '/api/reports/live-stats', '/api/reports/dashboard-stats', '/api/reports/failed-auth', '/api/logs/auth', '/api/accounting', '/api/audit', '/api/sessions/active', '/api/sessions/stale', '/api/sessions/nas-options']);
        const isOperationalPath = ['/api/reports', '/api/logs/auth', '/api/accounting', '/api/audit', '/api/sessions'].some(prefix => req.path.startsWith(prefix));
        if (req.tenantScope.globalContext && !tenantMfaPath && ((!isOperationalPath && !platformControls.some(prefix => req.path.startsWith(prefix))) || (isOperationalPath && (req.method !== 'GET' || !globalOperationalGetRoutes.has(req.path))))) {
            await auditLog(admin.username,origin,'Global-context operation denied','denied',`Module: ${module}; method: ${req.method}`,ip,{enabled:false});
            return res.status(403).json({ error: 'Global context is limited to platform controls; select a tenant for operational data' });
        }
    }
    req.origin = origin;
    req.ip = ip;
    next();
};
const requireGlobalSuperAdmin = async (req, res, next) => {
    if (req.tenantScope.enabled || Number(req.admin.is_super_admin) !== 1) {
        await auditLog(req.admin.username,req.origin||'api','Global-only operation denied','denied','Global super-admin context required',req.ip,{enabled:false});
        return res.status(403).json({ error: 'Global super-admin context required' });
    }
    next();
};


function setApiDebugMode(enabled) {
    apiDebugEnabled = !!enabled;
    apiDebugLog('API Debug mode status changed via Settings');
}

const routeDependencies = {
    maintenance,
    logRetentionBlocked: () => !canConfigureLogRetention(haBase, process.env, global.haRole),
    logRetentionHa: () => haBase.enabled,
    databaseHealth,
    async configurationRestoreConnection() {
        const connection = await originalGetConnection.call(pool);
        return captureHa() ? captureConfigurationRestore(connection,captureHa) : connection;
    },
    bcrypt, jwt, crypto, exec, execFile, fs, qrcode, authenticator, upload, multer,
    JWT_SECRET, TOTP_ISSUER, generateEnrollmentCode, syncUserTotpToRadius, getRadiusCredential, snapshotUserPlanUsage,
    calculateRadiusStats, calculateTrendHourly, calculateTrendDaily,
    signTotpEnrollmentToken, verifyTotpEnrollmentToken,
    apiDebugLog, setApiDebugMode, requireGlobalSuperAdmin, notify: sendNotification,
    samlPortal, samlConfig: samlSettings.active, samlSettings, isSamlRecoveryAccount
};
registerSamlSettingsRoutes(app, { settings: samlSettings, requireApiAuth, auditLog });
registerEapTlsAdmin(app,{store:eapTlsStore,requireApiAuth,auditLog,role:eapTlsRole,replicationReady:eapTlsHaConfigured,
    replicationStatus:()=>({...eapTlsSyncStatus}),activation:eapTlsActivation});
registerSamlRoutes(app, { pool, auditLog, debugLog: message => apiDebugLog(`[SAML] ${message}`),
    getConfig: samlSettings.active,
    createPortalSession: (admin, req, res, binding) => samlPortal.createSession(admin, res, binding)
});
app.post('/auth/saml/logout', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!await samlPortal.logout(req, res)) return res.status(401).json({ error: 'No SAML session' });
    res.sendStatus(204);
});
require('./routes')(app, pool, requireApiAuth, auditLog, routeDependencies);
require('./routes/notifications')(app, pool, requireApiAuth, auditLog, {diagnose: options => pushbullet.diagnose(options)});
require('./routes/tenants')(app, pool, requireApiAuth, auditLog, routeDependencies);
require('./routes/downstream_proxy')(app, pool, requireApiAuth, auditLog, require('./radius_activation'));
require('./radsec').registerTenantRadsecRoutes(app, pool, requireApiAuth, auditLog);
{
    require('./routes/radsec_server_cert').registerRadsecServerCertificate(app, {
        requireApiAuth,requireGlobalSuperAdmin,multer,auditLog,drain:maintenance.drain,
        store:radsecCertificateStore
    });
}

async function calculateRadiusStats(pool, statType, startDate, endDate) {
    const params = [statType];
    let timeFilter = '';

    if (startDate && endDate) {
        timeFilter = ' AND collected_at >= (SELECT COALESCE((SELECT MAX(collected_at) FROM radius_stats WHERE stat_type = ? AND collected_at < ?), ?)) AND collected_at <= ?';
        params.push(statType, startDate, startDate, endDate);
    } else {
        const hours = 24;
        timeFilter = ' AND collected_at >= (SELECT COALESCE((SELECT MAX(collected_at) FROM radius_stats WHERE stat_type = ? AND collected_at < DATE_SUB(NOW(), INTERVAL ? HOUR)), DATE_SUB(NOW(), INTERVAL ? HOUR)))';
        params.push(statType, hours, hours);
    }

    const [rows] = await pool.query(
        `SELECT * FROM radius_stats WHERE stat_type = ? ${timeFilter} ORDER BY collected_at ASC`,
        params
    );

    if (rows.length === 0) return null;

    const fields = [
        'total_requests', 'total_accepts', 'total_rejects', 'total_challenges',
        'total_responses', 'dup_requests', 'malformed_requests', 'invalid_requests',
        'dropped_requests', 'unknown_types'
    ];

    const result = {};
    for (const f of fields) result[f] = 0;

    let prev = rows[0];
    let startIdx = 1;

    let winStart;
    if (startDate) {
        winStart = new Date(startDate.replace(' ', 'T') + 'Z').getTime();
    } else {
        winStart = Date.now() - (24 * 3600000);
    }

    const firstRowMs = new Date(rows[0].collected_at).getTime();
    if (firstRowMs >= winStart) {
        prev = {};
        for (const f of fields) prev[f] = 0;
        startIdx = 0;
    }

    for (let i = startIdx; i < rows.length; i++) {
        const row = rows[i];
        for (const f of fields) {
            const currVal = Number(row[f] || 0);
            const prevVal = Number(prev[f] || 0);
            if (currVal >= prevVal) {
                result[f] += (currVal - prevVal);
            } else {
                result[f] += currVal;
            }
        }
        prev = row;
    }

    result.server_start_time = rows[rows.length - 1].server_start_time;
    result.collected_at = rows[rows.length - 1].collected_at;

    return result;
}

async function calculateTrendDaily(pool, statType, days) {
    const [rows] = await pool.query(
        `SELECT collected_at, total_accepts, total_rejects 
         FROM radius_stats 
         WHERE stat_type = ? 
         AND collected_at >= (SELECT COALESCE((SELECT MAX(collected_at) FROM radius_stats WHERE stat_type = ? AND collected_at < DATE_SUB(CURDATE(), INTERVAL ? DAY)), DATE_SUB(CURDATE(), INTERVAL ? DAY)))
         ORDER BY collected_at ASC`, [statType, statType, days, days]
    );

    const map = {};
    for(let i=days-1; i>=0; i--) {
        const d = new Date(); d.setDate(d.getDate() - i);
        map[d.toISOString().split('T')[0]] = { accepts: 0, rejects: 0 };
    }

    if (rows.length === 0) return Object.keys(map).sort().map(day => ({ day, accepts: 0, rejects: 0 }));

    let prev = rows[0];
    let startIdx = 1;

    const winStartObj = new Date();
    winStartObj.setDate(winStartObj.getDate() - days);
    winStartObj.setHours(0,0,0,0);
    const winStartMs = winStartObj.getTime();

    if (new Date(rows[0].collected_at).getTime() >= winStartMs) {
        prev = { total_accepts: 0, total_rejects: 0 };
        startIdx = 0;
    }

    for (let i = startIdx; i < rows.length; i++) {
        const r = rows[i];
        const dayStr = new Date(r.collected_at).toISOString().split('T')[0];
        if (!map[dayStr]) map[dayStr] = { accepts: 0, rejects: 0 };

        const cA = Number(r.total_accepts || 0), pA = Number(prev.total_accepts || 0);
        const cR = Number(r.total_rejects || 0), pR = Number(prev.total_rejects || 0);

        map[dayStr].accepts += (cA >= pA) ? (cA - pA) : cA;
        map[dayStr].rejects += (cR >= pR) ? (cR - pR) : cR;
        prev = r;
    }
    return Object.keys(map).sort().map(day => ({ day, accepts: map[day].accepts, rejects: map[day].rejects }));
}

async function calculateTrendHourly(pool, statType, hours) {
    const [rows] = await pool.query(
        `SELECT collected_at, total_accepts, total_rejects 
         FROM radius_stats 
         WHERE stat_type = ? 
         AND collected_at >= (SELECT COALESCE((SELECT MAX(collected_at) FROM radius_stats WHERE stat_type = ? AND collected_at < DATE_SUB(NOW(), INTERVAL ? HOUR)), DATE_SUB(NOW(), INTERVAL ? HOUR)))
         ORDER BY collected_at ASC`, [statType, statType, hours, hours]
    );

    const arr = [];
    for(let i=hours-1; i>=0; i--) {
        const d = new Date(); d.setHours(d.getHours() - i);
        arr.push({ dateObj: d, hour_label: d.getHours().toString().padStart(2, '0') + ':00', accepts: 0, rejects: 0 });
    }

    if (rows.length === 0) return arr.map(({hour_label, accepts, rejects}) => ({hour_label, accepts, rejects}));

    let prev = rows[0];
    let startIdx = 1;

    const winStartMs = Date.now() - (hours * 3600000);
    if (new Date(rows[0].collected_at).getTime() >= winStartMs) {
        prev = { total_accepts: 0, total_rejects: 0 };
        startIdx = 0;
    }

    for (let i = startIdx; i < rows.length; i++) {
        const r = rows[i];
        const rd = new Date(r.collected_at);

        const bin = arr.find(b => b.dateObj.getHours() === rd.getHours() && b.dateObj.getDate() === rd.getDate());

        const cA = Number(r.total_accepts || 0), pA = Number(prev.total_accepts || 0);
        const cR = Number(r.total_rejects || 0), pR = Number(prev.total_rejects || 0);

        if (bin) {
            bin.accepts += (cA >= pA) ? (cA - pA) : cA;
            bin.rejects += (cR >= pR) ? (cR - pR) : cR;
        }
        prev = r;
    }
    return arr.map(({hour_label, accepts, rejects}) => ({hour_label, accepts, rejects}));
}

app.get('/api/radius/stats', requireApiAuth('reports', 'read-only'), requireGlobalSuperAdmin, async (req, res) => {
    try {
        const { start_date, end_date } = req.query;

        const auth = await calculateRadiusStats(pool, 'auth', start_date, end_date);
        const acct = await calculateRadiusStats(pool, 'acct', start_date, end_date);

        let uptimeSeconds = null;
        if (auth && auth.server_start_time > 0) {
            uptimeSeconds = Math.floor(Date.now() / 1000) - auth.server_start_time;
        }

        const totalReq = Number(auth?.total_requests || 0);
        const totalAcc = Number(auth?.total_accepts || 0);
        const acceptRate = totalReq > 0 ? parseFloat(((totalAcc / totalReq) * 100).toFixed(1)) : null;

        res.json({ auth, acct, uptimeSeconds, acceptRate });
    } catch (err) {
        console.error('[/api/radius/stats]', err);
        res.status(500).json({ error: err.message });
    }
});

const planCycleWorker = createPlanCycleWorker({pool,isPrimary:()=>global.haRole==='primary',auditLog});
async function recoverSecondaryReconcile(){
    if(!haTransport.enabled||global.haRole!=='secondary')return;
    try {await recoverMarkedSecondaryRadius();}catch(error){console.error('[HA Secondary RADIUS Recovery]',error.message);}
    try {await secondaryLogReconciler.reap();}catch(error){console.error('[HA Secondary Reconciliation Cleanup]',error.message);}
}
dbReady.then(()=>maintenance.run(recoverSecondaryReconcile)).then(()=>{
    if(haTransport.enabled)workerInterval(recoverSecondaryReconcile,15000);
    require('./utils/syslog').init(pool);
    const syslogAuthWorker = require('./workers/syslogAuthWorker');
    // A cursor records delivery by this node, not a replicated configuration write.
    const localSyslogPool={query:originalPoolQuery.bind(pool)};
    let syslogReady;
    workerInterval(async()=>{
        if (!syslogReady) syslogReady=syslogAuthWorker.init(localSyslogPool).catch(e=>{syslogReady=null;throw e;});
        await syslogReady;
        await syslogAuthWorker.poll();
    },5000);
    require('./routes/backup').startScheduler();
    // Singleton API worker: retry periodically, persisting at most one real sample per UTC day.
    const sampleDatabaseHealth = () => databaseHealth.sample().catch(() => console.error('[Database health] Snapshot unavailable'));
    workerTimeout(sampleDatabaseHealth, 1000);
    workerInterval(sampleDatabaseHealth, 5 * 60 * 1000);
    const refreshPlanCycles = () => planCycleWorker.process().catch(error => console.error('[Plan cycle] worker failed:',error));
    workerInterval(refreshPlanCycles, 30000);
    workerTimeout(refreshPlanCycles, 1000);
    const server = app.listen(3000, '0.0.0.0', () => {
        console.log('Radius UI Server listening on port 3000');
    });
    // Node's default five-minute request deadline otherwise cuts off slow uploads.
    // Header deadlines and the ordinary per-route body limits remain unchanged.
    server.requestTimeout = RESTORE_TIMEOUT_MS;
    return server;
}).catch(error=>{console.error('[Startup] Database or secondary Radius recovery failed:',error);process.exit(1);});


const maintenanceWorkers = createTenantMaintenanceWorkers({ pool, auditLog, apiDebugLog, notify: sendNotification });
workerInterval(() => maintenanceWorkers.processAutoCreateMacs(), 1000);
workerTimeout(() => maintenanceWorkers.backfillMacVendors(), 5000);
workerInterval(() => maintenanceWorkers.backfillMacVendors(), 60000);
workerTimeout(() => maintenanceWorkers.pruneDownstreamStats(), 30000);
workerInterval(() => maintenanceWorkers.pruneDownstreamStats(), 60 * 60 * 1000);
workerInterval(() => require('./mac_vendor').refreshRegistry().then(count => console.log(`[MAC Vendor] Refreshed ${count} manufacturer prefixes`)).catch(error => console.error('[MAC Vendor] Retaining bundled registry:', error.message)), 7 * 24 * 60 * 60 * 1000);

const planPodEnforcementWorker = createPlanPodEnforcementWorker({ pool });
const runPlanPodEnforcement = () => haSecondaryLogFence.runTask(async () => {
    await planCycleWorker.process(); // On the primary, refresh cycle baselines before PoD checks.
    return planPodEnforcementWorker.process();
}).catch(error => { if (!/Secondary log writes paused for reconciliation maintenance/.test(error.message)) console.error('[Plan PoD enforcement] worker failed:', error); });
workerInterval(runPlanPodEnforcement, 30000);
workerTimeout(runPlanPodEnforcement, 30000);

    apiDebugLog('Stale session worker initialized');
let lastStaleSessionRun = 0;

let lastAutoCreateMacRun = 0;

const authLogPurgeWorker = createAuthLogPurgeWorker({ pool, auditLog, isBlocked: isStandaloneLogRetentionBlocked });
const auditLogPurgeWorker = createAuditLogPurgeWorker({ pool, auditLog, isBlocked: isStandaloneLogRetentionBlocked });
const haLogPurgeWorker = createPrimaryLogRetention({
    query:(sql,values)=>originalPoolQuery.call(pool,sql,values,{isSync:true}),
    getConnection:()=>originalGetConnection.call(pool), role:()=>global.haRole,
    runProducer:produce=>haTransport.enabled && haPause.runProducer(produce), auditLog,
    send:createLogRetentionSender({transport:haTransport,encrypt:encryptHaPayload,decrypt:decryptHaPayload})
});
const {accountingPurgeBlocked, createAccountingPurgeWorker} = require('./workers/accountingPurgeWorker');
const accountingPurgeWorker = createAccountingPurgeWorker({ pool, auditLog,
    isBlocked: () => haTransport.enabled || accountingPurgeBlocked(process.env, global.haRole) });
const haAccountingPurgeWorker = createPrimaryRetention({
    query:(sql,values)=>originalPoolQuery.call(pool,sql,values,{isSync:true}),
    getConnection:()=>originalGetConnection.call(pool), role:()=>global.haRole,
    runProducer:produce=>haPause.runProducer(produce), auditLog,
    send:createRetentionSender({transport:haTransport,encrypt:encryptHaPayload,decrypt:decryptHaPayload})
});

async function processStaleSessions() {
    try {
        const [settings] = await pool.query("SELECT setting_key, setting_value FROM settings WHERE setting_key IN ('clear_stale_sessions', 'stale_session_threshold', 'stale_session_interval')");
        let clearEnabled = false;
        let thresholdDays = 3;
        let intervalMinutes = 10;
        settings.forEach(s => {
            if(s.setting_key === 'clear_stale_sessions') clearEnabled = (s.setting_value === 'true' || s.setting_value === '1');
            if(s.setting_key === 'stale_session_threshold') thresholdDays = parseInt(s.setting_value) || 3;
            if(s.setting_key === 'stale_session_interval') intervalMinutes = parseInt(s.setting_value) || 10;
        });

        if (!clearEnabled) { apiDebugLog('Stale session worker skipped: Disabled in settings'); return; }

        const now = Date.now();
        if (now - lastStaleSessionRun < intervalMinutes * 60 * 1000) { apiDebugLog('Stale session worker skipped: Throttled by interval'); return; }
        lastStaleSessionRun = now;

        const query = `
            SELECT radacctid, username, nasipaddress, framedipaddress, acctstarttime, acctupdatetime,
            TIMESTAMPDIFF(HOUR, acctstarttime, NOW()) as hours_old,
            TIMESTAMPDIFF(DAY, acctstarttime, NOW()) as days_old,
            TIMESTAMPDIFF(MINUTE, acctstarttime, acctupdatetime) as up_to_start_diff,
            TIMESTAMPDIFF(HOUR, acctupdatetime, NOW()) as up_to_now_diff_hr,
            TIMESTAMPDIFF(SECOND, acctstarttime, acctupdatetime) as up_to_start_sec_diff
            FROM radacct
            WHERE acctstoptime IS NULL
            HAVING 
              (hours_old >= 3 AND up_to_start_diff > 10 AND up_to_now_diff_hr >= 1)
              OR
              (days_old >= ? AND (acctupdatetime IS NULL OR up_to_start_sec_diff <= 30))
        `;
        const [staleSessions] = await pool.query(query, [thresholdDays]);

        if (staleSessions.length > 0) {
            const sessionIds = staleSessions.map(s => s.radacctid);
            const placeholders = sessionIds.map(() => '?').join(',');
            await pool.query(`UPDATE radacct SET acctstoptime = NOW() WHERE radacctid IN (${placeholders})`, sessionIds);

            await auditLog('system', 'system', `Cleared ${sessionIds.length} stale sessions`, 'success', 'Background process auto-clear', '127.0.0.1');
            console.log(`[Background Task] Auto-cleared ${sessionIds.length} stale sessions.`);
        }
    } catch (error) {
        console.error('[Background Task] Error auto-clearing stale sessions:', error);
    }
}
workerInterval(processStaleSessions, 60 * 1000);
let retentionSweepActive = false;
workerInterval(async()=>{
    if (!haBase.enabled) return Promise.all([accountingPurgeWorker.process(),authLogPurgeWorker.process(),auditLogPurgeWorker.process()]);
    if (retentionSweepActive) return;
    retentionSweepActive = true;
    try {
        // Serialize retention tasks across timer ticks even when an HA
        // coordinator releases the shared producer gate between batches.
        await haAccountingPurgeWorker.process();
        await haLogPurgeWorker.process();
    } finally { retentionSweepActive = false; }
}, 60 * 1000);
