'use strict';

const {constants, createReadStream} = require('node:fs');
const fs = require('node:fs/promises');
const {isIPv4} = require('node:net');
const path = require('node:path');
const {pipeline} = require('node:stream/promises');
const {parser} = require('stream-json');
const {MAX_BACKUP_BYTES} = require('./backup_upload');
const {protectReference, unprotectReference, referencePassphrase, MAX_ENV_BYTES} = require('./backup_pki_crypto');

const FIELD = 'deployment_env_reference';
const REFERENCE_FILE = '/run/radiusstack-backup.env';
const invalid = message => Object.assign(new Error(message),{code:'ENV_REFERENCE_INPUT'});
const unavailable = () => Object.assign(new Error('Deployment reference is unavailable. Ask the deployment administrator to check the opt-in read-only mount.'),{code:'ENV_REFERENCE_UNAVAILABLE'});
function isManagementPeer(req) {
    const expected = process.env.RADIUSSTACK_BACKUP_ENV_MANAGEMENT_PEER;
    // Never take the ingress identity from headers, even when normally set by a proxy.
    const actual = req.socket?.remoteAddress?.replace(/^::ffff:/,'');
    return typeof expected === 'string' && isIPv4(expected) && actual === expected;
}
function parseReferenceOptions(body, manual = true) {
    const include = body?.include_env_reference;
    const secret = body?.env_reference_passphrase;
    if (!manual && (include !== undefined || secret !== undefined)) throw invalid('Deployment reference is supported only for one-off downloads.');
    if (include !== undefined && typeof include !== 'boolean') throw invalid('Include deployment reference must be true or false.');
    if (!include && secret !== undefined) throw invalid('Select Include encrypted .env reference before entering its passphrase.');
    return include ? referencePassphrase(secret) : undefined;
}

async function isReadOnlyReferenceMount(handle) {
    const fdInfo = await fs.readFile(`/proc/self/fdinfo/${handle.fd}`,'utf8');
    const mountId = /^mnt_id:\s*(\d+)$/m.exec(fdInfo)?.[1];
    if (!mountId) return false;
    const mounts = await fs.readFile('/proc/self/mountinfo','utf8');
    for (const line of mounts.split('\n')) {
        const [id,,,,target,options] = line.split(' ',6);
        if (id === mountId) return target === REFERENCE_FILE && options?.split(',').includes('ro');
    }
    return false;
}

async function captureEnvReference(secret) {
    referencePassphrase(secret);
    if (process.env.RADIUSSTACK_ENABLE_ENV_REFERENCE_BACKUP !== 'true') throw unavailable();
    const plain = Buffer.alloc(MAX_ENV_BYTES + 1);
    try {
        let handle, length = 0;
        try {
            const initial = await fs.lstat(REFERENCE_FILE,{bigint:true});
            if (!initial.isFile() || (initial.mode & 0o037n) !== 0n) throw unavailable();
            handle = await fs.open(REFERENCE_FILE, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
            const before = await handle.stat({bigint:true});
            if (!before.isFile() || initial.dev !== before.dev || initial.ino !== before.ino || (before.mode & 0o037n) !== 0n) throw unavailable();
            if (!await isReadOnlyReferenceMount(handle)) throw unavailable();
            if (!before.size) throw unavailable();
            if (before.size > MAX_ENV_BYTES) throw Object.assign(new Error('Deployment reference exceeds the 256 KiB limit.'),{code:'ENV_REFERENCE_SIZE'});
            while (length < plain.length) {
                const {bytesRead} = await handle.read(plain,length,plain.length-length,length);
                if (!bytesRead) break;
                length += bytesRead;
            }
            const after = await handle.stat({bigint:true});
            if (after.size !== BigInt(length) || after.size !== before.size || after.mtimeNs !== before.mtimeNs || after.ctimeNs !== before.ctimeNs) throw unavailable();
        } catch(error) {
            // Never return filesystem error paths or details.
            throw error.code === 'ENV_REFERENCE_SIZE' ? error : unavailable();
        } finally { await handle?.close().catch(() => {}); }
        return await protectReference(plain.subarray(0,length),secret);
    } finally { plain.fill(0); }
}

// Offline only: walk the whole JSON grammar without assembling application data or logs.
// The reference has a flat versioned schema and a separate tight token budget.
async function readSection(handle) {
    const archive = handle.createReadStream({autoClose:false});
    return scanSection(archive);
}
async function scanSection(archive) {
    const tokens = parser({packValues:false, streamValues:true});
    let total = 0;
    const bounded = async function* (source) {
        for await (const chunk of source) {
            total += chunk.length;
            if (total > MAX_BACKUP_BYTES) throw Error('Backup exceeds the 700 MB limit.');
            yield chunk;
        }
    };
    const reading = pipeline(archive,bounded,tokens);
    reading.catch(() => {});
    const keys = new Set(['version','protection','salt','iv','tag','ciphertext']);
    const malformed = () => Error('Invalid or unsupported encrypted deployment reference.');
    const starts = new Set(['startObject','startArray','startString','startNumber','nullValue','trueValue','falseValue']);
    let root = false, depth = 0, candidate = null, section, current, scalar = '', bytes = 0, capture = false;
    try {
        for await (const {name,value} of tokens) {
            if (depth === 0 && !root) {
                if (name !== 'startObject') throw malformed();
                root = true;
            }
            if (depth === 1 && name === 'startKey') candidate = '';
            if (depth === 1 && name === 'stringChunk' && candidate !== null) {
                if (candidate.length + value.length > FIELD.length) candidate = null;
                else candidate += value;
            }
            if (depth === 1 && name === 'endKey' && candidate === FIELD) {
                if (section !== undefined) throw Error('Duplicate deployment reference.');
                capture = true;
            }
            if (capture && depth === 1 && starts.has(name)) {
                if (name !== 'startObject') throw malformed();
                section = Object.create(null);
            } else if (capture && depth === 2) {
                bytes += 24 + (typeof value === 'string' ? Buffer.byteLength(value) : 0);
                if (bytes > 512 * 1024) throw malformed();
                switch(name) {
                    case 'startKey': case 'startString': case 'startNumber': scalar = ''; break;
                    case 'stringChunk': case 'numberChunk': scalar += value; break;
                    case 'endKey':
                        if (!keys.has(scalar) || Object.hasOwn(section,scalar)) throw malformed();
                        current = scalar; break;
                    case 'endString':
                        if (current === 'version') throw malformed();
                        section[current] = scalar; break;
                    case 'endNumber':
                        if (current !== 'version' || scalar !== '1') throw malformed();
                        section.version = 1; break;
                    case 'endObject': capture = false; candidate = null; break;
                    default: throw malformed();
                }
            }
            if (name === 'startObject' || name === 'startArray') {
                if (++depth > 128) throw Error('Backup nesting exceeds the offline safety limit.');
            }
            else if (name === 'endObject' || name === 'endArray') depth--;
            if (depth === 1 && starts.has(name) && !capture) candidate = null;
        }
        await reading;
        if (!section) throw Error('Archive has no encrypted deployment reference.');
        return section;
    } finally {
        tokens.destroy(); archive.destroy();
        await reading.catch(() => {});
    }
}

async function extractReference(archive, output, secret) {
    referencePassphrase(secret);
    const handle = await fs.open(archive,constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes;
    try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size > MAX_BACKUP_BYTES) throw Error('Input must be a regular JSON archive, at most 700 MB.');
        bytes = await unprotectReference(await readSection(handle),secret);
    } finally { await handle.close(); }
    let temporary;
    try {
        const dest = path.resolve(output);
        temporary = await fs.mkdtemp(path.join(path.dirname(dest),'.radiusstack-recovery-'));
        const file = path.join(temporary,'reference');
        const out = await fs.open(file,'wx',0o600);
        try { await out.chmod(0o600); await out.writeFile(bytes); await out.sync(); }
        finally { await out.close(); }
        await fs.link(file,dest); // Atomic publication and no replacement (including symlinks).
    } finally {
        bytes.fill(0);
        if (temporary) await fs.rm(temporary,{recursive:true,force:true});
    }
}

module.exports = {captureEnvReference, isManagementPeer, parseReferenceOptions, protectReference, extractReference};
