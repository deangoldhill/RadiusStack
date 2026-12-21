'use strict';

const {constants, createReadStream} = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const {pipeline} = require('node:stream/promises');
const {parser} = require('stream-json');
const {MAX_BACKUP_BYTES} = require('./backup_upload');
const {protectReference, unprotectReference, referencePassphrase} = require('./backup_pki_crypto');

const FIELD = 'deployment_env_reference';
// Only supported RadiusStack API deployment settings. Keep this aligned with the
// API service in docker-compose.yml; do not enumerate process.env or add host-only settings.
const DEPLOYMENT_ENV_KEYS = Object.freeze([
    'DB_HOST', 'DB_USER', 'DB_PASS', 'DB_NAME', 'JWT_SECRET',
    'RADSEC_PASSPHRASE_ENCRYPTION_KEY', 'PUSHBULLET_ENCRYPTION_KEY',
    'SERVER_NAME', 'EAP_TLS_LOCAL_KEY', 'EAP_TLS_PREVIOUS_HA_TOKEN',
    'EAP_TLS_CA_ENCRYPTION_KEY', 'EAP_TLS_SERVER_NAME', 'RADSEC_SERVER_IP', 'RADSEC_SERVER_DNS',
    'TRUSTED_LOGIN_PROXY_IPS', 'RADIUSSTACK_SAML_ENABLED', 'RADIUSSTACK_SAML_PORTAL_ORIGIN',
    'RADIUSSTACK_SAML_IDP_ENTRY_POINT', 'RADIUSSTACK_SAML_IDP_ISSUER', 'RADIUSSTACK_SAML_IDP_CERTS',
    'RADIUSSTACK_SAML_SUBJECT_CLAIM', 'RADIUSSTACK_SAML_RECOVERY_USERNAME',
    'TOTP_ISSUER', 'HA_ENABLED', 'HA_ROLE', 'HA_PEER_IP', 'HA_API_TOKEN', 'TZ',
    // Supported API settings only if the deployment already injects them.
    'BACKUP_PASSPHRASE_ENCRYPTION_KEY', 'API_PORT',
]);
const invalid = message => Object.assign(new Error(message),{code:'ENV_REFERENCE_INPUT'});
function parseReferenceOptions(body, manual = true) {
    const include = body?.include_env_reference;
    const legacySecret = body?.env_reference_passphrase;
    if (!manual && (include !== undefined || legacySecret !== undefined)) throw invalid('Deployment environment variables are supported only for one-off downloads.');
    if (include !== undefined && typeof include !== 'boolean') throw invalid('Include deployment environment variables must be true or false.');
    if (legacySecret !== undefined) throw invalid('Use the shared backup passphrase (private_key_passphrase) for deployment environment variables.');
    return include ? referencePassphrase(body.private_key_passphrase) : undefined;
}

async function captureEnvReference(secret) {
    referencePassphrase(secret);
    const settings = Object.create(null);
    for (const key of DEPLOYMENT_ENV_KEYS) {
        if (Object.hasOwn(process.env,key)) settings[key] = process.env[key];
    }
    // Version 2 is a JSON object of exact API process strings, not dotenv text.
    const plain = Buffer.from(JSON.stringify(settings),'utf8');
    try { return await protectReference(plain,secret,2); }
    finally { plain.fill(0); }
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
                        if (current !== 'version' || !['1','2'].includes(scalar)) throw malformed();
                        section.version = Number(scalar); break;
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
    let bytes, section;
    try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size > MAX_BACKUP_BYTES) throw Error('Input must be a regular JSON archive, at most 700 MB.');
        section = await readSection(handle);
        bytes = await unprotectReference(section,secret);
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
        return section.version;
    } finally {
        bytes.fill(0);
        if (temporary) await fs.rm(temporary,{recursive:true,force:true});
    }
}

module.exports = {captureEnvReference, parseReferenceOptions, protectReference, extractReference};
