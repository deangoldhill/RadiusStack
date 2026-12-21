'use strict';

const {createCipheriv, createDecipheriv, randomBytes, scrypt} = require('node:crypto');
const {promisify} = require('node:util');
const derive = promisify(scrypt);
const MAX_PAYLOAD = 32 * 1024 * 1024;
const archiveAad = version => Buffer.from(`radiusstack.portal-pki.v${version}/scrypt-aes-256-gcm`);
const SCHEDULE_AAD = Buffer.from('radiusstack.portal-pki-job.v1');
const envAad = version => Buffer.from(`radiusstack.deployment-env-reference.v${version}/scrypt-aes-256-gcm`);
const MAX_ENV_BYTES = 256 * 1024;
// Separate the new affirmative consent from legacy NULL (which did not opt
// in to exporting readable issuer keys and NAS passphrases).
const SCHEDULE_PLAINTEXT = 'portable-plaintext-confirmed-v2';
const error = (code, message) => Object.assign(new Error(message), {code});
const scheduleError = () => error('PKI_SCHEDULE_KEY', 'Scheduled private-key backup requires its original deployment backup encryption key.');
const invalid = () => error('PKI_PASSPHRASE_INVALID', 'Incorrect passphrase or damaged private-key section.');
const formatError = () => error('PKI_FORMAT', 'Invalid or unsupported private-key section.');

function passphrase(value) {
    if (value === undefined || value === '') return '';
    if (typeof value !== 'string') throw error('PKI_INPUT', 'Passphrase must be text.');
    if ([...value].length < 4 || Buffer.byteLength(value) > 1024) {
        throw error('PKI_INPUT', 'Passphrase must contain at least 4 characters and no more than 1024 UTF-8 bytes.');
    }
    return value;
}

function decode(value, size, max = size) {
    if (typeof value !== 'string' || value.length > Math.ceil(max / 3) * 4) throw formatError();
    const bytes = Buffer.from(value, 'base64');
    if (bytes.length < size || bytes.length > max || bytes.toString('base64') !== value) throw formatError();
    return bytes;
}

function seal(key, plain, aad) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    return {iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64')};
}

function open(key, section, aad, max) {
    const decipher = createDecipheriv('aes-256-gcm', key, decode(section.iv, 12));
    decipher.setAAD(aad);
    decipher.setAuthTag(decode(section.tag, 16));
    return Buffer.concat([decipher.update(decode(section.ciphertext, 1, max)), decipher.final()]);
}

let deriving = false;
async function withArchiveKey(secret, salt, operation) {
    // Limit concurrent 128 MiB KDF allocations in the API process.
    if (deriving) throw error('PKI_BUSY', 'Private-key backup or restore is busy. Retry shortly.');
    let key;
    deriving = true;
    try {
        key = await derive(secret, salt, 32, {N: 131072, r: 8, p: 1, maxmem: 160 * 1024 * 1024});
        return operation(key);
    } finally {
        key?.fill(0);
        deriving = false;
    }
}

async function protect(payload, secret, version = 1) {
    secret = passphrase(secret);
    const plain = JSON.stringify(payload);
    if (Buffer.byteLength(plain) > MAX_PAYLOAD) throw error('PKI_TOO_LARGE', 'Private-key section exceeds the 32 MiB limit.');
    if (!secret) return {version, protection: 'none', payload};
    const salt = randomBytes(16);
    return withArchiveKey(secret, salt, key => ({version, protection: 'scrypt-aes-256-gcm',
        salt: salt.toString('base64'), ...seal(key, plain, archiveAad(version))}));
}

async function unprotect(section, secret) {
    if (!section || ![1,2].includes(section.version)) throw formatError();
    if (section.protection === 'none' && Object.keys(section).length === 3 && Object.hasOwn(section, 'payload')) return section.payload;
    if (section.protection !== 'scrypt-aes-256-gcm' || Object.keys(section).length !== 6) throw formatError();
    if (secret === undefined || secret === '') throw error('PKI_PASSPHRASE_REQUIRED', 'Enter the private-key backup passphrase.');
    try { passphrase(secret); } catch { throw invalid(); }
    const salt = decode(section.salt, 16);
    return withArchiveKey(secret, salt, key => {
        let plain;
        try {
            plain = open(key, section, archiveAad(section.version), MAX_PAYLOAD);
            return JSON.parse(plain.toString('utf8'));
        } catch { throw invalid(); }
        finally { plain?.fill(0); }
    });
}

function referencePassphrase(value) {
    try { if (passphrase(value)) return value; } catch { /* Use the reference-specific input error below. */ }
    throw error('ENV_REFERENCE_INPUT', 'A backup passphrase of at least 4 characters and no more than 1024 UTF-8 bytes is required for deployment environment variables.');
}

async function protectReference(bytes, secret, version = 1) {
    referencePassphrase(secret);
    if (![1,2].includes(version)) throw Error('Invalid or unsupported encrypted deployment reference.');
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > MAX_ENV_BYTES)
        throw error('ENV_REFERENCE_SIZE', 'Deployment environment attachment exceeds its size limit (256 KiB) or is empty.');
    const salt = randomBytes(16);
    return withArchiveKey(secret, salt, key => ({version, protection:'scrypt-aes-256-gcm',
        salt:salt.toString('base64'), ...seal(key, bytes, envAad(version))}));
}

async function unprotectReference(section, secret) {
    referencePassphrase(secret);
    if (![1,2].includes(section?.version) || section.protection !== 'scrypt-aes-256-gcm' || Object.keys(section).length !== 6)
        throw Error('Invalid or unsupported encrypted deployment reference.');
    let salt, iv, tag, ciphertext;
    try {
        salt = decode(section.salt, 16); iv = decode(section.iv, 12); tag = decode(section.tag, 16);
        ciphertext = decode(section.ciphertext, 1, MAX_ENV_BYTES);
    } catch { throw Error('Invalid or unsupported encrypted deployment reference.'); }
    return withArchiveKey(secret, salt, key => {
        const decipher = createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAAD(envAad(section.version));
        decipher.setAuthTag(tag);
        const bytes = decipher.update(ciphertext);
        // GCM update produces unauthenticated bytes. Do not publish any until final succeeds.
        try { decipher.final(); return bytes; }
        catch { bytes.fill(0); throw Error('Incorrect passphrase or damaged encrypted deployment reference.'); }
    });
}

function deploymentKey(raw) {
    if (typeof raw !== 'string' || !/^[a-f0-9]{64}$/i.test(raw)) throw scheduleError();
    return Buffer.from(raw, 'hex');
}

function sealScheduled(secret, rawKey = process.env.BACKUP_PASSPHRASE_ENCRYPTION_KEY) {
    if (!passphrase(secret)) return null;
    const key = deploymentKey(rawKey);
    try { return JSON.stringify(seal(key, secret, SCHEDULE_AAD)); }
    finally { key.fill(0); }
}

function openScheduled(stored, rawKey = process.env.BACKUP_PASSPHRASE_ENCRYPTION_KEY) {
    if (stored === SCHEDULE_PLAINTEXT) return '';
    if (stored == null) throw error('PKI_SCHEDULE_CONSENT','Edit the backup job and confirm unencrypted portable backups or set a passphrase.');
    const key = deploymentKey(rawKey);
    let plain;
    try {
        plain = open(key, JSON.parse(stored), SCHEDULE_AAD, 1024);
        return passphrase(plain.toString('utf8'));
    } catch { throw scheduleError(); }
    finally { key.fill(0); plain?.fill(0); }
}

module.exports = {protect, unprotect, sealScheduled, openScheduled, passphrase, MAX_PAYLOAD, SCHEDULE_PLAINTEXT,
    protectReference, unprotectReference, referencePassphrase, MAX_ENV_BYTES};
