'use strict';
const {createHash, X509Certificate} = require('node:crypto');
const {EapTlsError} = require('./eap_tls');

const VERSION = 1;
const MAX_ROOTS = 512;
const MAX_CERTIFICATES = 20000;
const MAX_PEM_BYTES = 8192;
const MAX_SNAPSHOT_BYTES = 6 * 1024 * 1024;
// Base64 of a maximum-sized snapshot plus the existing AES-GCM envelope and timestamp.
const MAX_ENVELOPE_BYTES = 4 * Math.ceil(MAX_SNAPSHOT_BYTES / 3) + 4096;
const MAX_GENERATION = 18446744073709551615n;
const DIGEST = /^[0-9a-f]{64}$/;
const SERIAL = /^[0-9a-f]{1,40}$/;
const PEM = /^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END CERTIFICATE-----\n$/;

class EapTlsHaError extends Error {
    constructor(code, message) { super(message); this.name = 'EapTlsHaError'; this.code = code; }
}
function invalid(message) { throw new EapTlsHaError('EAP_TLS_HA_INVALID', message); }
function exactKeys(value, keys) {
    return value && Object.getPrototypeOf(value) === Object.prototype && Object.keys(value).length === keys.length &&
        keys.every(key=>Object.hasOwn(value,key));
}
function integer(value, max) { return Number.isInteger(value) && value > 0 && value <= max; }
function hexDigest(value) { return typeof value === 'string' && value.length === 64 && DIGEST.test(value); }
function validUsername(value) {
    return typeof value === 'string' && value.length >= 1 && value.length <= 128 && [...value].length <= 64 &&
        Buffer.byteLength(value) <= 253 && !/[\x00-\x1f\x7f\uD800-\uDFFF]/u.test(value);
}
function validUtc(value) {
    if (typeof value !== 'string' || value.length !== 26 || !/^[1-9]\d{3}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6}$/.test(value)) return false;
    const seconds = value.slice(0,19).replace(' ','T');
    const time = new Date(`${seconds}Z`);
    return Number.isFinite(time.getTime()) && time.toISOString().slice(0,19) === seconds;
}
function validGeneration(value) {
    return typeof value === 'string' && value.length <= 20 && /^[1-9][0-9]{0,19}$/.test(value) &&
        !value.endsWith('\n') && BigInt(value) <= MAX_GENERATION;
}
function digest(json) { return createHash('sha256').update(json).digest('hex'); }
function jsonDigest(value) { return digest(JSON.stringify(value)); }
function rootKey(pem) {
    if (typeof pem !== 'string' || pem.length > MAX_PEM_BYTES || !PEM.test(pem)) invalid('Invalid public CA PEM');
    try {
        const ca = new X509Certificate(pem);
        if (ca.toString() === pem && ca.ca && ca.checkIssued(ca) && ca.verify(ca.publicKey)) {
            return digest(ca.publicKey.export({type:'spki',format:'der'}));
        }
    } catch { /* Invalid or noncanonical public certificate. */ }
    invalid('Invalid self-signed public CA');
}

// Only explicitly projected fields are serialized. Arrays have a single canonical ordering.
function encodeSnapshot(generation, tenants, certificates) {
    if (!validGeneration(generation)) invalid('Invalid EAP-TLS HA generation');
    if (!Array.isArray(tenants) || tenants.length > MAX_ROOTS || !Array.isArray(certificates) || certificates.length > MAX_CERTIFICATES) {
        invalid('EAP-TLS HA row limit exceeded');
    }
    const tenantIds = new Set(), keys = new Set(), serials = new Set();
    let lastId = 0, lastFingerprint = '';
    const roots = Array.from(tenants, row => {
        if (!exactKeys(row,['tenantId','caCertificate']) || !integer(row.tenantId,2147483647) || row.tenantId <= lastId) {
            invalid('Invalid or unordered EAP-TLS tenant');
        }
        const {tenantId,caCertificate} = row;
        const key = rootKey(caCertificate);
        if (keys.has(key)) invalid('EAP-TLS tenant CA key is not unique');
        lastId = tenantId;
        tenantIds.add(tenantId);
        keys.add(key);
        return {tenantId,caCertificate};
    });
    const bindings = Array.from(certificates, row => {
        if (!exactKeys(row,['tenantId','username','credentialId','fingerprintSha256','serial','expiresAt'])) {
            invalid('Invalid EAP-TLS certificate fields');
        }
        const {tenantId,username,credentialId,fingerprintSha256,serial,expiresAt} = row;
        if (!tenantIds.has(tenantId) || !validUsername(username) || !integer(credentialId,4294967295) ||
            !hexDigest(fingerprintSha256) || fingerprintSha256 <= lastFingerprint ||
            typeof serial !== 'string' || serial.length > 40 || !SERIAL.test(serial) || /\s/.test(serial) || !validUtc(expiresAt)) {
            invalid('Invalid or unordered EAP-TLS certificate binding');
        }
        const scopedSerial = `${tenantId}:${serial}`;
        if (serials.has(scopedSerial)) invalid('Duplicate EAP-TLS tenant serial');
        serials.add(scopedSerial);
        lastFingerprint = fingerprintSha256;
        return {tenantId,username,credentialId,fingerprintSha256,serial,expiresAt};
    });
    const payload = {version:VERSION,generation,tenants:roots,certificates:bindings};
    const json = JSON.stringify(payload);
    if (Buffer.byteLength(json) + 80 > MAX_SNAPSHOT_BYTES) invalid('EAP-TLS HA snapshot size exceeded');
    return {...payload,checksum:digest(json)};
}
function validateSnapshot(snapshot) {
    if (!exactKeys(snapshot,['version','generation','tenants','certificates','checksum']) ||
        snapshot.version !== VERSION || !hexDigest(snapshot.checksum)) invalid('Invalid EAP-TLS HA envelope');
    const canonical = encodeSnapshot(snapshot.generation,snapshot.tenants,snapshot.certificates);
    if (canonical.checksum !== snapshot.checksum) invalid('EAP-TLS HA checksum mismatch');
    return canonical;
}

const SELECT_STATE = `SELECT CAST(source_generation AS CHAR) AS source_generation, source_checksum,
    CAST(applied_generation AS CHAR) AS applied_generation, applied_checksum, roots_checksum, published_roots_checksum
    FROM eap_tls_ha_state WHERE id=1 FOR UPDATE`;
const SELECT_ROOTS = `SELECT t.tenant_id AS tenantId, t.ca_certificate AS caCertificate
    FROM eap_tls_tenants t JOIN tenants owner ON owner.id=t.tenant_id
    WHERE t.enabled=1 AND t.ca_certificate IS NOT NULL
    ORDER BY t.tenant_id LIMIT ${MAX_ROOTS+1}`;
const BINDING_FIELDS = `c.tenant_id AS tenantId, u.username, u.credential_id AS credentialId,
    c.fingerprint_sha256 AS fingerprintSha256, c.serial, DATE_FORMAT(c.expires_at,'%Y-%m-%d %H:%i:%s.%f') AS expiresAt`;
const BINDINGS = `
    FROM eap_tls_certificates c
    JOIN tenants owner ON owner.id=c.tenant_id
    JOIN eap_tls_tenants t ON t.tenant_id=c.tenant_id AND t.enabled=1 AND t.ca_certificate IS NOT NULL
    JOIN eap_tls_users u ON u.tenant_id=c.tenant_id AND u.username=c.username AND BINARY u.username=BINARY c.username AND u.enabled=1
    JOIN eap_tls_enrollments e ON e.id=c.enrollment_id AND e.tenant_id=c.tenant_id AND BINARY e.username=BINARY c.username
    JOIN radcheck anchor ON anchor.id=u.credential_id AND anchor.tenant_id=u.tenant_id
      AND BINARY anchor.username=BINARY u.username AND anchor.attribute='Cleartext-Password'
    WHERE c.revoked_at IS NULL AND c.expires_at>UTC_TIMESTAMP(6)
      AND NOT EXISTS (SELECT 1 FROM mac_auth_devices m WHERE m.tenant_id=u.tenant_id AND m.mac_address=anchor.username)`;
const rejectFilter = (except='') => `
      AND NOT EXISTS (SELECT 1 FROM radcheck r WHERE r.tenant_id=u.tenant_id AND r.username=anchor.username
        AND r.attribute='Auth-Type' AND r.value='Reject' ${except})`;
const selectBindings = (except) => `SELECT ${BINDING_FIELDS} ${BINDINGS} ${rejectFilter(except)}
    ORDER BY c.fingerprint_sha256 LIMIT ${MAX_CERTIFICATES+1}`;

function isEapTlsHaSource(env=process.env) {
    return env.HA_ENABLED === 'true' && env.HA_ROLE === 'primary';
}

// Call inside a transaction before the first consistent read and before any application row locks.
// The singleton serializes growth checks with each other and with snapshot builders until commit.
async function lockEapTlsHaState(db) {
    const [[state]] = await db.execute(SELECT_STATE);
    if (!state) throw new Error('EAP-TLS HA state missing; run migrations');
    return state;
}

async function readProjection(db, except, params) {
    const [tenants] = await db.execute(SELECT_ROOTS);
    const [certificates] = await db.execute(selectBindings(except),params);
    return {tenants,certificates};
}

async function assertCapacity(db,state,except,params) {
    const {tenants,certificates} = await readProjection(db,except,params);
    try {
        // Admit against the exact encoding of the next generation, including its checksum and
        // any extra digit. This does not advance the source cursor; only buildSnapshot does that.
        encodeSnapshot((BigInt(state.source_generation)+1n).toString(),tenants,certificates);
    } catch (error) {
        if (error?.code !== 'EAP_TLS_HA_INVALID') throw error;
        throw new EapTlsError(409,error.message);
    }
}

const assertEapTlsHaCapacity = (db,state) => assertCapacity(db,state);

async function countEapTlsHaUserBindings(db,tenantId,username) {
    const [[row]] = await db.execute(`SELECT COUNT(*) AS n ${BINDINGS} ${rejectFilter()}
        AND anchor.tenant_id=? AND anchor.username=?`,[tenantId,username]);
    return Number(row.n);
}

// Preflight an ordinary user re-enable before its SQL is captured by generic HA. Only simulate
// the Reject rows that the user route actually deletes, using radcheck's own username collation.
async function assertEapTlsHaUserReenableCapacity(db,state,tenantId,username) {
    const except = `AND NOT (r.tenant_id=? AND r.username=? AND r.op <=> ':=')`;
    const [[binding]] = await db.execute(`SELECT 1 ${BINDINGS} ${rejectFilter(except)}
        AND anchor.tenant_id=? AND anchor.username=?
        AND EXISTS (SELECT 1 FROM radcheck r WHERE r.tenant_id=anchor.tenant_id AND r.username=anchor.username
            AND r.attribute='Auth-Type' AND r.value='Reject' AND r.op=':=') LIMIT 1`,[tenantId,username,tenantId,username]);
    if (binding) await assertCapacity(db,state,except,[tenantId,username]);
}

async function transaction(getConnection, operation, repeatableRead = false) {
    const db = await getConnection();
    try {
        // The isolation applies to the next transaction only; never change the pooled session default.
        if (repeatableRead) await db.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await db.beginTransaction();
        const state = await lockEapTlsHaState(db);
        const result = await operation(db,state);
        await db.commit();
        return result;
    } catch (error) {
        try { await db.rollback(); } catch { db.destroy(); }
        throw error;
    } finally { db.release(); }
}

async function insertBindings(db, rows) {
    // Bound each server packet and the number of parameter markers in a statement.
    const page = 250;
    for (let i=0; i<rows.length; i+=page) {
        const batch = rows.slice(i,i+page);
        await db.execute(`INSERT INTO eap_tls_ha_replica_certificates
            (tenant_id,username,credential_id,fingerprint_sha256,serial,expires_at)
            VALUES ${batch.map(()=>'(?,?,?,?,?,?)').join(',')}`,
        batch.flatMap(row=>[row.tenantId,row.username,row.credentialId,row.fingerprintSha256,row.serial,row.expiresAt]));
    }
}

// Pass the original, non-capturing mysql2 getConnection. This is a fixed-source protocol;
// neither these tables nor API HA role toggles authorize an EAP-TLS writer transfer.
function createEapTlsHa({getConnection}) {
    return {
        buildSnapshot: () => transaction(getConnection, async (db,state) => {
            // Serialize builders before the first consistent read. SELECT ... FOR UPDATE is a current read;
            // the public-root and binding SELECTs that follow share the same committed MVCC view.
            const {tenants,certificates} = await readProjection(db);
            const old = state.source_generation;
            let snapshot = encodeSnapshot(old === '0' ? '1' : old, tenants, certificates);
            if (snapshot.checksum === state.source_checksum) return snapshot;
            if (old !== '0') {
                const next = (BigInt(old)+1n).toString();
                snapshot = encodeSnapshot(next, snapshot.tenants, snapshot.certificates);
            }
            await db.execute('UPDATE eap_tls_ha_state SET source_generation=?,source_checksum=? WHERE id=1',
                [snapshot.generation,snapshot.checksum]);
            return snapshot;
        },true),
        applySnapshot: async wire => {
            const snapshot = validateSnapshot(wire);
            const {generation,checksum,tenants,certificates} = snapshot;
            const rootsChecksum = jsonDigest(tenants);
            return transaction(getConnection, async (db,state) => {
                if (BigInt(generation) < BigInt(state.applied_generation)) {
                    throw new EapTlsHaError('EAP_TLS_HA_STALE','Older EAP-TLS HA generation');
                }
                const repeated = generation === state.applied_generation;
                if (repeated) {
                    if (checksum !== state.applied_checksum) {
                        throw new EapTlsHaError('EAP_TLS_HA_CONFLICT','Conflicting EAP-TLS HA generation');
                    }
                    return {generation,checksum,rootsChecksum,rootsChanged:state.published_roots_checksum !== rootsChecksum,repeated};
                }
                // Keep the roots pending until a successful reload. Invalidate any previous ACK on each root
                // transition, including A -> B -> A when B may have been loaded but not acknowledged.
                const rootsReplaced = rootsChecksum !== state.roots_checksum;
                const published = rootsReplaced
                    ? (state.applied_generation === '0' && tenants.length === 0 ? rootsChecksum : null)
                    : state.published_roots_checksum;
                await db.execute('DELETE FROM eap_tls_ha_replica_certificates');
                if (rootsReplaced) {
                    await db.execute('DELETE FROM eap_tls_ha_replica_tenants');
                    for (const row of tenants) {
                        await db.execute('INSERT INTO eap_tls_ha_replica_tenants (tenant_id,ca_certificate) VALUES (?,?)', [row.tenantId,row.caCertificate]);
                    }
                }
                await insertBindings(db,certificates);
                await db.execute(`UPDATE eap_tls_ha_state SET applied_generation=?,applied_checksum=?,roots_checksum=?,published_roots_checksum=? WHERE id=1`,
                    [generation,checksum,rootsChecksum,published]);
                return {generation,checksum,rootsChecksum,rootsChanged:rootsChecksum !== published,repeated};
            });
        },
        // Call only after RADIUS actually loads the SQL-derived roots. Serialize receiver apply/reload/ack
        // end to end (including competing reload paths); successful SQL commit alone is not positive ACK.
        acknowledgeRoots: async receipt => {
            const {generation,checksum,rootsChecksum} = receipt || {};
            if (!validGeneration(generation) || !hexDigest(checksum) || !hexDigest(rootsChecksum)) invalid('Invalid EAP-TLS HA receipt');
            return transaction(getConnection, async (db,state) => {
                if (generation !== state.applied_generation || checksum !== state.applied_checksum || rootsChecksum !== state.roots_checksum) return false;
                await db.execute('UPDATE eap_tls_ha_state SET published_roots_checksum=? WHERE id=1',[rootsChecksum]);
                return true;
            });
        }
    };
}

// `send(snapshot)` supplies authenticated, timeout-bounded delivery and returns the peer's
// authenticated {generation,checksum} ACK, only after commit and any pending root reload.
// Poll the full committed projection even after success to repair peer initialization/loss.
const EAP_TLS_HA_DEFERRED = Symbol('EAP-TLS projection deferred');
function createEapTlsHaPublisher({buildSnapshot,send,canSend=()=>true,onError=()=>{},onSuccess=()=>{},now=()=>performance.now()}) {
    let inFlight, retryAt=0, retryMs=0, reportAt=0;
    function runOnce() {
        if (inFlight) return inFlight;
        if (now() < retryAt) return Promise.resolve(null);
        inFlight = (async()=>{
            if (!await canSend()) return null;
            const snapshot = await buildSnapshot();
            const {generation,checksum} = snapshot;
            if (!await canSend()) return null;
            const ack = await send(snapshot);
            if (ack === EAP_TLS_HA_DEFERRED) return null;
            if (ack?.generation !== generation || ack?.checksum !== checksum) {
                throw new EapTlsHaError('EAP_TLS_HA_ACK','Missing or mismatched EAP-TLS HA acknowledgement');
            }
            return {generation,checksum};
        })().then(result=>{
            if (result) {
                // Resume the normal cadence, but keep the log ceiling across a flapping peer's recoveries.
                retryAt=retryMs=0;
                onSuccess(result);
            }
            return result;
        },error=>{
            const time=now();
            retryMs=retryMs ? Math.min(60000,retryMs*2) : 10000;
            retryAt=time+retryMs;
            const report=time>=reportAt;
            if (report) reportAt=time+300000;
            onError(error,{report});
            throw error;
        }).finally(()=>{inFlight=undefined;});
        return inFlight;
    }
    return {
        runOnce,
        async poll() {
            if (inFlight) return; // Do not accumulate maintenance waiters on a slow request.
            try { await runOnce(); } catch { /* onError owns status and rate-limited logs. */ }
        }
    };
}

module.exports = {createEapTlsHa,createEapTlsHaPublisher,EapTlsHaError,EAP_TLS_HA_DEFERRED,encodeSnapshot,validateSnapshot,MAX_ENVELOPE_BYTES,MAX_SNAPSHOT_BYTES,
    isEapTlsHaSource,lockEapTlsHaState,countEapTlsHaUserBindings,assertEapTlsHaCapacity,assertEapTlsHaUserReenableCapacity};
