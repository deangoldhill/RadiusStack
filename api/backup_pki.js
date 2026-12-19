'use strict';
const {createHash, createDecipheriv, createPrivateKey, X509Certificate, randomUUID} = require('node:crypto');
const {captureFiles, validateFiles, CLIENT_PEM} = require('./backup_pki_files');
const {protect, unprotect, passphrase, MAX_PAYLOAD} = require('./backup_pki_crypto');
const {openIssuer} = require('./eap_tls_keys');
const {readSamlEnvironment,validateSamlConfig} = require('./saml');
const {NO_LOCAL_PASSWORD} = require('./saml_portal');
const SQL = [
    'radsec_credential_sets','radsec_clients','radsec_credential_set_nas','radsec_nas_passphrases','radsec_proxy_enrollments',
    'eap_tls_tenants','eap_tls_users','eap_tls_enrollments','eap_tls_certificates','admin_saml','saml_configuration'
];
const BINARY = {admin_saml:{issuer:512,subject:512},eap_tls_enrollments:{token_hash:32}};
const EMPTY = ['nas','downstream_radius_destinations','profile_downstream_routes','radcheck','radreply','radgroupcheck','radgroupreply','radusergroup',
    'plans','mac_auth_devices','user_totp','user_plans','user_plan_usage','admin_tenants','tenant_settings','radacct','radpostauth'];
const object = val => val && typeof val === 'object' && !Array.isArray(val);
const error = (code,message) => Object.assign(new Error(message),{code});
const invalid = () => error('PKI_FORMAT','Invalid or incomplete private-key package.');
const occupied = () => error('PKI_TARGET','Private-key restore requires a fresh recovery database with no operational or PKI data.');
const keyError = () => error('PKI_SOURCE_KEYS','Original EAP-TLS wrapping input and/or RadSec encryption key are required in the target deployment.');
const keysOf = (object, keys) => Object.keys(object).length === keys.length && keys.every(k => Object.hasOwn(object,k));
const hash = val => createHash('sha256').update(val).digest('hex');
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
function encoded(value, encoding, min, max=min) {
    if (typeof value !== 'string') throw invalid();
    const bytes=Buffer.from(value,encoding);
    if (bytes.length<min || bytes.length>max || bytes.toString(encoding)!==value) throw invalid();
    return bytes;
}
function unavailableKeys(tables, keys, env, isolatedRestore) {
    const unavailable=[];
    const eap=keys.eap===null ? [] : Array.isArray(keys.eap) ? keys.eap : [keys.eap];
    const issuers=tables.eap_tls_tenants.filter(row=>row.encrypted_ca_key!=null);
    if ((Array.isArray(keys.eap) && eap.length<2) || eap.some((id,i)=>!digest(id) || (i>0 && eap[i-1]>=id)) ||
        Boolean(issuers.length)!==Boolean(eap.length) || eap.length>issuers.length) throw invalid();
    const used=new Set();
    let unopened=0;
    for (const row of issuers) {
        const parts=typeof row.encrypted_ca_key==='string' ? row.encrypted_ca_key.split('.') : [];
        if (parts.length!==4 || !['v1','v2'].includes(parts[0])) throw invalid();
        encoded(parts[1],'base64url',12);
        encoded(parts[2],'base64url',16);
        encoded(parts[3],'base64url',1,MAX_PAYLOAD);
        const {pem,keyId,candidates,invalid:bad}=openIssuer(env,row.tenant_id,row.ca_certificate,row.encrypted_ca_key,{isolatedRestore,inspect:true});
        pem?.fill(0);
        if (bad || (keyId && !eap.includes(keyId))) throw invalid();
        if (keyId) used.add(keyId);
        else {
            // V1 packages identify the set of source keys, not which row used
            // each one. Do not turn authentication failure with a plausible
            // original key into consent to discard the subsystem.
            if (candidates.some(id=>eap.includes(id))) throw invalid();
            unopened++;
        }
    }
    if (eap.length-used.size>unopened || (unopened && eap.length===used.size)) throw invalid();
    if (unopened) unavailable.push('eap_tls');

    const passphrases=tables.radsec_nas_passphrases;
    if (passphrases.length ? !digest(keys.radsec) : keys.radsec!==null) throw invalid();
    if (passphrases.length) {
        const key=Buffer.from(env.RADSEC_PASSPHRASE_ENCRYPTION_KEY || '', 'base64');
        try {
            const matches=key.length===32 && hash(key)===keys.radsec;
            for (const row of passphrases) {
                if (Number(row.key_version)!==1) throw invalid();
                const iv=encoded(row.iv,'base64',12);
                const tag=encoded(row.auth_tag,'base64',16);
                const ciphertext=encoded(row.ciphertext,'base64',1,MAX_PAYLOAD);
                if (key.length!==32) continue;
                let plain, authenticated=false;
                try {
                    const decipher=createDecipheriv('aes-256-gcm',key,iv,{authTagLength:16});
                    decipher.setAAD(Buffer.from(`radsec-nas-passphrase:${row.tenant_id}:${row.nas_id}`));
                    decipher.setAuthTag(tag);
                    plain=decipher.update(ciphertext);
                    decipher.final().fill(0);
                    authenticated=true;
                } catch {} finally { plain?.fill(0); }
                if (authenticated!==matches) throw invalid();
            }
            if (!matches) unavailable.push('radsec');
        } finally { key.fill(0); }
    }
    return unavailable;
}
function baseDigest(data) {
    const ordinary = Object.fromEntries(Object.entries(data).filter(([key])=>!['radacct','radpostauth','admin_audit_log'].includes(key)));
    return hash(JSON.stringify(ordinary));
}
function parseOptions(input, updating = false) {
    const include = input?.include_certificates;
    if (include !== undefined && typeof include !== 'boolean') throw error('PKI_INPUT','Include certificates and private keys must be true or false.');
    const secret = input?.private_key_passphrase;
    if (!include && secret !== undefined && secret !== '') throw error('PKI_INPUT','Select Include certificates and private keys before specifying a passphrase.');
    return {include: !!include, secret: updating && include && secret === undefined ? undefined : passphrase(secret)};
}
function deployment(data, env, isolatedRestore) {
    const ids=new Set();
    let radsec = null;
    for (const row of data.eap_tls_tenants) {
        if (row.encrypted_ca_key == null) continue;
        try {
            const {pem,keyId}=openIssuer(env,row.tenant_id,row.ca_certificate,row.encrypted_ca_key,{isolatedRestore});
            pem.fill(0);
            ids.add(keyId);
        } catch { throw keyError(); }
    }
    if (data.radsec_nas_passphrases.length) {
        const key = Buffer.from(env.RADSEC_PASSPHRASE_ENCRYPTION_KEY || '', 'base64');
        try { if (key.length !== 32) throw keyError(); radsec = hash(key); } finally { key.fill(0); }
    }
    const keys=[...ids].sort();
    return {eap:keys.length>1 ? keys : keys[0] ?? null,radsec};
}
async function capturePki(connection, base, secret, roots, env = process.env) {
    const before = await captureFiles(roots);
    const tables = {};
    for (const table of SQL) {
        const [rows] = await connection.query({sql:`SELECT * FROM \`${table}\``,supportBigNumbers:true,bigNumberStrings:true,dateStrings:true});
        tables[table] = rows.map(row => {
            const out = {...row};
            if (table === 'saml_configuration' && object(row.payload)) out.payload = JSON.stringify(row.payload);
            for (const column of Object.keys(BINARY[table] || {})) {
                if (!Buffer.isBuffer(row[column])) throw invalid();
                out[column] = row[column].toString('hex');
            }
            return out;
        });
    }
    if (tables.saml_configuration.length !== 1) throw invalid();
    if (tables.saml_configuration[0].payload == null) tables.saml_configuration[0].payload = JSON.stringify({...readSamlEnvironment(),revision:'environment'});
    if (JSON.stringify(before) !== JSON.stringify(await captureFiles(roots))) throw error('PKI_BUSY','Certificate files changed during backup. Retry once PKI operations are idle.');
    const data = {base:baseDigest(base),files:before,tables,keys:deployment(tables,env),
        listener:{eapName:env.SERVER_NAME||env.EAP_TLS_SERVER_NAME||'',radsecName:env.SERVER_NAME||env.RADSEC_SERVER_DNS||'radiusstack-radsec',radsecIp:env.RADSEC_SERVER_IP||''}};
    checkPackage(data,base,env);
    return protect(data, secret);
}
function checkPackage(pki, data, env, isolatedRestore=false) {
    if (!object(pki) || !keysOf(pki,['base','files','tables','keys','listener']) || pki.base !== baseDigest(data) ||
        !object(pki.tables) || !keysOf(pki.tables,SQL) || !object(pki.keys) || !keysOf(pki.keys,['eap','radsec']) ||
        !object(pki.listener) || !keysOf(pki.listener,['eapName','radsecName','radsecIp']) ||
        Object.values(pki.listener).some(v=>typeof v !== 'string' || v.length>253 || /[^a-zA-Z0-9.:_-]/.test(v)) ||
        Buffer.byteLength(JSON.stringify(pki)) > MAX_PAYLOAD) throw invalid();
    const tables = pki.tables;
    for (const table of SQL) {
        if (!Array.isArray(tables[table]) || tables[table].some(row=>!object(row) || !Object.keys(row).length ||
            Object.entries(row).some(([key,value])=>!/^[a-z][a-z0-9_]*$/.test(key) || (value !== null && !['string','number','boolean'].includes(typeof value))))) throw invalid();
        for (const row of tables[table]) for (const [column,length] of Object.entries(BINARY[table] || {})) {
            if (typeof row[column] !== 'string' || !/^(?:[a-f0-9]{2})+$/.test(row[column]) || row[column].length > length*2 ||
                (column === 'token_hash' && row[column].length !== 64)) throw invalid();
        }
    }
    const files = validateFiles(pki.files);
    const byPath = new Map(files.map(f=>[`${f.root}/${f.path}`,f.content]));

    try {
        const pems = /^\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+$/;
        for (const file of files) if (file.path.endsWith('.pem')) {
            const text = file.content.toString('ascii');
            if (!pems.test(text)) throw invalid();
            for (const match of text.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)) new X509Certificate(match[0]);
        }
        function pair(certPath,keyPath,requirePrivate = true) {
            const cert=byPath.get(certPath), key=byPath.get(keyPath);
            if ((!key && requirePrivate && cert) || (key && !cert)) throw invalid();
            if (key && !new X509Certificate(cert).checkPrivateKey(createPrivateKey(key))) throw invalid();
        }
        pair('server/server.pem','server/server.key');
        pair('server/ca.pem','server/ca.key',false);
        pair('radsec/listener/server.pem','radsec/listener/server.key');
        pair('radsec/listener/server-ca.pem','radsec/listener/server-ca.key');
        for (const file of files) if (file.root==='radsec' && /^tenant-[0-9]+\/ca\.(pem|key)$/.test(file.path)) {
            const dir = file.path.split('/')[0]; pair(`radsec/${dir}/ca.pem`,`radsec/${dir}/ca.key`);
        }
        for (const file of files) if (file.root==='radsec' && file.path.includes('/clients/') && file.path.endsWith('.key')) {
            pair(`radsec/${file.path.slice(0,-4)}.pem`,`radsec/${file.path}`);
        }
        const eapTenants = new Map(tables.eap_tls_tenants.map(t=>[t.tenant_id,t]));
        for (const file of files) if (file.root==='eap' && !eapTenants.has(Number(file.path.match(/[0-9]+/)[0]))) throw invalid();
        for (const row of tables.eap_tls_tenants) {
            const published = byPath.get(`eap/tenant-${row.tenant_id}.pem`);
            if (row.ca_certificate != null) {
                if (!published || published.toString('ascii') !== row.ca_certificate || row.encrypted_ca_key == null) throw invalid();
            } else if (published || row.encrypted_ca_key != null || row.enabled) throw invalid();
        }
        for (const setting of data.tenant_settings || []) if (setting.setting_key === 'radsec_enabled' && ['true','1'].includes(setting.setting_value) &&
            !byPath.has(`radsec/tenant-${setting.tenant_id}/ca.pem`)) throw invalid();
        for (const row of [...tables.radsec_clients,...tables.radsec_credential_sets]) {
            if (typeof row.certificate_path !== 'string' || !row.certificate_path.startsWith(`/certs_radsec/tenant-${row.tenant_id}/`) ||
                !CLIENT_PEM.test(row.certificate_path.slice('/certs_radsec/'.length))) throw invalid();
        }
        if (tables.saml_configuration.length !== 1 || tables.saml_configuration[0].id !== 1) throw invalid();
        const saml = JSON.parse(tables.saml_configuration[0].payload);
        if (!object(saml) || typeof saml.enabled !== 'boolean' || !object(saml.config)) throw invalid();
        if (saml.enabled) validateSamlConfig(saml.config);
        const bound = new Set(tables.admin_saml.map(row=>row.admin_id));
        const recovery = (data.admins || []).find(admin=>!bound.has(admin.id) && Number(admin.is_super_admin) === 1 && admin.api_key &&
            admin.password_hash && admin.password_hash !== NO_LOCAL_PASSWORD && (!saml.enabled || admin.username.toLowerCase() === saml.config.recoveryUsername.toLowerCase()));
        const perms = typeof recovery?.permissions === 'string' ? JSON.parse(recovery.permissions) : recovery?.permissions;
        if (perms?.settings !== 'read-write') throw error('PKI_SAML_RECOVERY','The archive must contain a local Global recovery administrator with Settings write access.');
        for (const row of tables.admin_saml) if (!(data.admins || []).some(admin=>admin.id === row.admin_id)) throw invalid();
    } catch (e) { if (e.code === 'PKI_SAML_RECOVERY') throw e; throw invalid(); }
    return {files,tables,listener:pki.listener,unavailable:unavailableKeys(tables,pki.keys,env,isolatedRestore)};
}
async function preparePki(section, data, secret, env = process.env, {isolatedRestore=false,deferUnavailable=false}={}) {
    const material=checkPackage(await unprotect(section,secret),data,env,isolatedRestore);
    if (material.unavailable.length) {
        if (section.protection==='none') throw error('PKI_SOURCE_KEYS','Original deployment keys are required for this unencrypted archive. Its private section cannot authenticate key fingerprints for a partial restore.');
        if (!deferUnavailable) throw keyError();
    }
    return material;
}
async function lockEmptyTarget(connection, admin) {
    // Full-index range locks at REPEATABLE READ protect even tables with no rows.
    for (const table of [...SQL.filter(t=>t!=='saml_configuration'),...EMPTY]) {
        const [rows] = await connection.query(`SELECT 1 FROM \`${table}\` LIMIT 1 FOR UPDATE`);
        if (rows.length) throw occupied();
    }
    const [[saml]] = await connection.query('SELECT payload FROM saml_configuration WHERE id=1 FOR UPDATE');
    if (!saml || saml.payload != null) throw occupied();
    const [admins] = await connection.query('SELECT id FROM admins FOR UPDATE');
    if (admins.length !== 1 || admins[0].id !== admin.id) throw occupied();
    const [tenants] = await connection.query('SELECT id,name,description FROM tenants FOR UPDATE');
    if (tenants.length > 1 || tenants.some(t=>t.name !== 'Default' || t.description !== 'Default operational tenant')) throw occupied();
}
async function insertPki(connection, tables, chunkInsert) {
    for (const table of SQL) {
        const rows = tables[table];
        if (table === 'saml_configuration') {
            const config = JSON.parse(rows[0].payload);
            config.revision = randomUUID();
            await connection.query('UPDATE saml_configuration SET payload = ? WHERE id = 1',[JSON.stringify(config)]);
        } else {
            const binary = Object.keys(BINARY[table] || {});
            await chunkInsert(connection,table,rows.map(row=>({...row,...Object.fromEntries(binary.map(k=>[k,Buffer.from(row[k],'hex')]))})),50,false);
        }
    }
}
module.exports = {SQL,parseOptions,capturePki,preparePki,lockEmptyTarget,insertPki};
