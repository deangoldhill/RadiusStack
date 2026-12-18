'use strict';
const {execFile} = require('node:child_process');
const {createCipheriv, createDecipheriv, randomBytes, createHash, X509Certificate} = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');

const CLIENT_DAYS = 365;
// Node 18 exposes certificate validity as OpenSSL date strings only.
const certificateTime = (cert, field) => cert[`${field}Date`]?.getTime() ?? Date.parse(cert[field]);
const serial = () => '01' + randomBytes(19).toString('hex');
const keyArgs = ['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-noenc'];

function openssl(args, input) {
    return new Promise((resolve, reject) => {
        const child = execFile('openssl', args, {encoding:'buffer', timeout:10000, maxBuffer:64 * 1024}, errorCallback);
        function errorCallback(error, stdout) {
            // OpenSSL output/argv must never enter the application logs or client response.
            if (error) reject(new Error('Certificate operation failed'));
            else resolve(stdout);
        }
        child.stdin.on('error', () => {});
        child.stdin.end(input);
    });
}
async function temporary(operation) {
    // Production Linux containers use memory-backed /dev/shm. TMPDIR is the
    // explicit workspace override for local test runners; do not use /tmp by default.
    const scratch = process.env.EAP_TLS_TMP_DIR || process.env.TMPDIR || '/dev/shm';
    const dir = await fs.mkdtemp(path.join(scratch, 'radiusstack-eap-tls-'));
    try { return await operation(file => path.join(dir, file)); }
    finally { await fs.rm(dir, {recursive:true, force:true}); }
}
async function generateCa(tenantId) {
    if (!Number.isSafeInteger(tenantId) || tenantId < 1) throw new Error('Invalid tenant');
    return temporary(async file => {
        await openssl(['req','-new','-x509',...keyArgs,'-days','3650','-sha256','-set_serial',`0x${serial()}`,
            '-subj',`/CN=RadiusStack EAP-TLS Tenant ${tenantId} Client CA`,
            '-addext','basicConstraints=critical,CA:TRUE,pathlen:0', '-addext','keyUsage=critical,keyCertSign,cRLSign',
            '-addext','subjectKeyIdentifier=hash','-keyout',file('ca.key'),'-out',file('ca.pem')]);
        return {certificate:await fs.readFile(file('ca.pem'),'utf8'), key:await fs.readFile(file('ca.key'))};
    });
}
function validPassword(password,minimum=12) {
    return typeof password === 'string' && !/[\x00-\x1f\x7f]/.test(password) &&
        [...password].length >= minimum && Buffer.byteLength(password) <= 128;
}
async function issueClient(certificate, caKey, username, password,minimum=12) {
    if (typeof username !== 'string' || !username.length || [...username].length > 64 || /[\x00-\x1f\x7f]/.test(username) || !validPassword(password,minimum)) {
        throw new Error('Invalid certificate identity or password');
    }
    const ca = new X509Certificate(certificate);
    const now = Date.now();
    if (!ca.ca || !(certificateTime(ca, 'validFrom') <= now) || !(certificateTime(ca, 'validTo') > now + CLIENT_DAYS * 86400000)) {
        throw new Error('Tenant CA cannot issue a certificate for the requested validity');
    }
    return temporary(async file => {
        await Promise.all([
            fs.writeFile(file('ca.pem'),certificate,{mode:0o600}),
            fs.writeFile(file('ca.key'),caKey,{mode:0o600}),
            fs.writeFile(file('extensions.cnf'),['basicConstraints=critical,CA:FALSE','keyUsage=critical,digitalSignature',
                'extendedKeyUsage=critical,clientAuth','subjectKeyIdentifier=hash','authorityKeyIdentifier=keyid:always'].join('\n'),{mode:0o600})
        ]);
        const subject = '/CN=' + username.replace(/[\\/+]/g, ch => '\\' + ch);
        await openssl(['req','-new',...keyArgs,'-utf8','-subj',subject,'-keyout',file('client.key'),'-out',file('client.csr')]);
        await openssl(['x509','-req','-in',file('client.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),
            '-set_serial',`0x${serial()}`,'-sha256','-days',String(CLIENT_DAYS),'-extfile',file('extensions.cnf'),'-out',file('client.pem')]);
        const cert = new X509Certificate(await fs.readFile(file('client.pem')));
        const bundle = await openssl(['pkcs12','-export','-inkey',file('client.key'),'-in',file('client.pem'),
            '-name','RadiusStack EAP-TLS','-iter','100000','-passout','stdin'], Buffer.from(password+'\n','utf8'));
        return {bundle, serial:cert.serialNumber.toLowerCase(),
            fingerprint:cert.fingerprint256.replaceAll(':','').toLowerCase(), expiresAt:new Date(certificateTime(cert, 'validTo')).toISOString()};
    });
}
const aad = (version, tenantId, certificate) => Buffer.from(`radiusstack:eap-tls-ca:${version}:${tenantId}:${createHash('sha256').update(certificate).digest('hex')}`);
function sealKey(key, tenantId, certificate, pemKey, version='v1') {
    if (version !== 'v1' && version !== 'v2') throw new Error('Invalid tenant CA key envelope version');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad(version, tenantId, certificate));
    const ciphertext = Buffer.concat([cipher.update(pemKey), cipher.final()]);
    return [version, iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ciphertext.toString('base64url')].join('.');
}
function openKey(key, tenantId, certificate, envelope, version='v1') {
    if ((version !== 'v1' && version !== 'v2') || typeof envelope !== 'string' || !envelope.startsWith(`${version}.`) ||
        !/^v[12]\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]+$/.test(envelope)) {
        throw new Error('Invalid tenant CA key envelope');
    }
    const [,iv,tag,body] = envelope.split('.');
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv,'base64url'));
    decipher.setAAD(aad(version, tenantId, certificate));
    decipher.setAuthTag(Buffer.from(tag,'base64url'));
    const plaintext=decipher.update(Buffer.from(body,'base64url'));
    try { return Buffer.concat([plaintext,decipher.final()]); }
    finally { plaintext.fill(0); }
}
module.exports = {generateCa, issueClient, sealKey, openKey, validPassword, openssl, temporary};
