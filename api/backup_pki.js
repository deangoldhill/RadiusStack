'use strict';
const {createHash, createDecipheriv, createPrivateKey, X509Certificate, randomUUID} = require('node:crypto');
const {captureFiles, validateFiles, CLIENT_PEM} = require('./backup_pki_files');
const {repairLegacyRadsecRows} = require('./radsec_archive_compat');
const {customFile,verifyPair,coversIdentity} = require('./radsec_listener_identity');
const {protect, unprotect, passphrase, MAX_PAYLOAD} = require('./backup_pki_crypto');
const {openIssuer,wrapIssuer} = require('./eap_tls_keys');
const {decryptNasPassphrase,encryptNasPassphrase} = require('./radsec');
const {TABLE:CLIENT_EXPORTS,openExport,sealExport,verifyExport}=require('./radsec_client_exports');
const {PURGED,isPurged,excludedPurgeFiles}=require('./radsec_credential_purge');
const {openssl,temporary} = require('./eap_tls_pki');
const {writeFile} = require('node:fs/promises');
const {validateSamlConfig} = require('./saml');
const {emptySamlSettings} = require('./saml_settings');
const {NO_LOCAL_PASSWORD} = require('./saml_portal');
const {validatePushbullet,wrapPushbullet} = require('./backup_pushbullet');
const SQL = [
    'radsec_credential_sets',CLIENT_EXPORTS,'radsec_clients','radsec_credential_set_nas','radsec_nas_passphrases','radsec_proxy_enrollments',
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
const CLIENT_SECRET=/^tenant-([1-9][0-9]{0,9})\/clients\/([1-9][0-9]{0,9})-[a-f0-9]{32}\.(key|p12)$/;
const CLIENT_PEM_KEY=/^\s*-----BEGIN ((?:ENCRYPTED |RSA |EC )?PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----\s*$/;
// Public RadSec example value, not a deployment input or archive claim.
const EXAMPLE_RADSEC_KEY_SHA='c6ba96467033ad9166bacc9131a269c42c370374e2be4a60d06afcb659f00cf8';
const DEPLOYMENT_SETTING_KEYS=Object.freeze(['ha_api_token','jwt_secret','eap_tls_local_key','eap_tls_ca_encryption_key',
    'eap_tls_previous_ha_token','radsec_passphrase_encryption_key','backup_passphrase_encryption_key','pushbullet_encryption_key']);
const isTargetSetting=row=>DEPLOYMENT_SETTING_KEYS.includes(String(row?.setting_key).toLowerCase().trim());
const RADSEC_IDENTITY_WARNING='The RadSec listener certificate does not cover the configured DNS name or IP address. Clients may reject it; verify the endpoint identity before sending traffic.';
const listenerIdentity=env=>({eapName:env.SERVER_NAME||'',radsecName:env.SERVER_NAME||env.RADSEC_SERVER_DNS||'radiusstack-radsec',radsecIp:env.RADSEC_SERVER_IP||''});
function listenerIdentityMismatch(leaf,{radsecName,radsecIp}) {
    // Endpoint identity is an operational advisory, not an archive integrity check.
    return !coversIdentity(leaf,{dns:radsecName,ip:radsecIp});
}
function encoded(value, encoding, min, max=min) {
    if (typeof value !== 'string') throw invalid();
    const bytes=Buffer.from(value,encoding);
    if (bytes.length<min || bytes.length>max || bytes.toString(encoding)!==value) throw invalid();
    return bytes;
}
function unavailableKeys(tables, keys, env, isolatedRestore, {trustIds, discard}) {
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
        if (discard) continue;
        const {pem,keyId,candidates,invalid:bad}=openIssuer(env,row.tenant_id,row.ca_certificate,row.encrypted_ca_key,{isolatedRestore,inspect:true});
        pem?.fill(0);
        if (bad || (trustIds && keyId && !eap.includes(keyId))) throw invalid();
        if (keyId) used.add(keyId);
        else {
            // V1 packages identify the set of source keys, not which row used
            // each one. Do not turn authentication failure with a plausible
            // original key into consent to discard the subsystem.
            if (trustIds && candidates.some(id=>eap.includes(id))) throw invalid();
            unopened++;
        }
    }
    if (trustIds && (eap.length-used.size>unopened || (unopened && eap.length===used.size))) throw invalid();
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
                if (discard || key.length!==32) continue;
                let plain, authenticated=false;
                try {
                    const decipher=createDecipheriv('aes-256-gcm',key,iv,{authTagLength:16});
                    decipher.setAAD(Buffer.from(`radsec-nas-passphrase:${row.tenant_id}:${row.nas_id}`));
                    decipher.setAuthTag(tag);
                    plain=decipher.update(ciphertext);
                    decipher.final().fill(0);
                    authenticated=true;
                } catch {} finally { plain?.fill(0); }
                if (trustIds && authenticated!==matches) throw invalid();
                if (!trustIds && !authenticated && !unavailable.includes('radsec')) unavailable.push('radsec');
            }
            if ((trustIds ? !matches : key.length!==32) && !unavailable.includes('radsec')) unavailable.push('radsec');
        } finally { key.fill(0); }
    }
    return discard ? ['eap_tls','radsec'] : unavailable;
}
function baseDigest(data) {
    const ordinary = Object.fromEntries(Object.entries(data).filter(([key])=>!['radacct','radpostauth','admin_audit_log'].includes(key)));
    return hash(JSON.stringify(ordinary));
}
async function checkClientArtifacts({files,tables}) {
    const passwords=new Map(tables.radsec_nas_passphrases.map(row=>[`${row.tenant_id}:${row.nas_id}`,row.nas_passphrase]));
    const contents=new Map(files.filter(f=>f.root==='radsec').map(f=>[f.path,f.content]));
    const expires=Date.now()+20000;
    for (const [path,content] of contents) {
        const match=CLIENT_SECRET.exec(path);
        if (!match) continue;
        let decoded, passwordBytes;
        try {
            const [,tenant,nas,format]=match;
            const cert=new X509Certificate(contents.get(path.replace(/\.(key|p12)$/,'.pem')));
            const password=passwords.get(`${tenant}:${nas}`);
            if (Date.now()>expires) throw new Error();
            if (format==='key') {
                if (!CLIENT_PEM_KEY.test(content.toString('ascii')) || !cert.checkPrivateKey(createPrivateKey({key:content,passphrase:password}))) throw new Error();
            } else {
                if (!password || content[0]!==0x30) throw new Error();
                passwordBytes=Buffer.from(password+'\n');
                decoded=await temporary(async file=>{
                    const bundle=file('client.p12');
                    await writeFile(bundle,content,{mode:0o600});
                    return openssl(['pkcs12','-in',bundle,'-passin','stdin','-noenc'],passwordBytes);
                });
                const text=decoded.toString('ascii');
                const key=text.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g);
                const leaf=text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
                if (key?.length!==1 || !leaf || new X509Certificate(leaf[0]).fingerprint256!==cert.fingerprint256 ||
                    !cert.checkPrivateKey(createPrivateKey(key[0]))) throw new Error();
            }
        } catch {
            throw error('PKI_RADSEC_ARTIFACT','Cannot verify a stored RadSec client key or PKCS#12 against its certificate and saved NAS passphrase. Verify the client artifact and matching passphrase before backup or restore.');
        } finally { decoded?.fill(0);passwordBytes?.fill(0); }
    }
}
function parseOptions(input, updating = false, allowSharedPassphrase = false) {
    const include = input?.include_certificates;
    if (include !== undefined && typeof include !== 'boolean') throw error('PKI_INPUT','Include certificates and private keys must be true or false.');
    const secret = input?.private_key_passphrase;
    if (!include && !allowSharedPassphrase && secret !== undefined && secret !== '')
        throw error('PKI_INPUT','Select Include certificates and private keys before specifying a passphrase.');
    const selected = updating && include && secret === undefined ? undefined : passphrase(secret);
    if (include && selected === '' && input.confirm_unencrypted_private_material !== true)
        throw error('PKI_INPUT','Confirm that the unencrypted backup will contain critically sensitive private keys and credentials.');
    return {include: !!include, secret:selected};
}
async function capturePki(connection, base, secret, roots, env = process.env, warnings = []) {
    if (env.HA_ENABLED==='true' && env.HA_ROLE!=='primary') throw error('PKI_PRIMARY','Only the configured and current primary can export private-key recovery data.');
    const tables = {};
    for (const table of SQL) {
        const query=table===CLIENT_EXPORTS
            // Older HA receivers can replay parent deletes with FK checks off.
            // A former primary must never export an unowned local envelope.
            ? `SELECT x.* FROM \`${CLIENT_EXPORTS}\` x JOIN radsec_credential_sets s ON s.id=x.credential_set_id WHERE s.private_material_available<>${PURGED}`
            : `SELECT * FROM \`${table}\``;
        const [rows] = await connection.query({sql:query,supportBigNumbers:true,bigNumberStrings:true,dateStrings:true});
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
    if (tables.saml_configuration[0].payload == null) tables.saml_configuration[0].payload = JSON.stringify(emptySamlSettings());
    // EAP CA files are a public projection of the database. Deleted tenants
    // can leave files behind; exclude them from the archive, not the volume.
    const includeEapCa = new Set(tables.eap_tls_tenants.map(row=>`tenant-${row.tenant_id}.pem`));
    const captureOptions={includeEapCa,excludeRadsecFiles:excludedPurgeFiles(tables.radsec_credential_sets)};
    const before = await captureFiles(roots,captureOptions);
    if (JSON.stringify(before) !== JSON.stringify(await captureFiles(roots,captureOptions))) throw error('PKI_BUSY','Certificate files changed during backup. Retry once PKI operations are idle.');
    tables.eap_tls_tenants=tables.eap_tls_tenants.map(({encrypted_ca_key,...row})=>{
        let pem;
        try {
            if (encrypted_ca_key!=null) ({pem}=openIssuer(env,row.tenant_id,row.ca_certificate,encrypted_ca_key));
            return {...row,issuer_private_key:pem?.toString('ascii')??null};
        } catch { throw error('PKI_SOURCE_KEYS','The source cannot open an EAP-TLS issuer. Configure its original issuer wrapping input before exporting.'); }
        finally { pem?.fill(0); }
    });
    tables.radsec_nas_passphrases=tables.radsec_nas_passphrases.map(({ciphertext,iv,auth_tag,key_version,...row})=>{
        const nas_passphrase=decryptNasPassphrase(row.tenant_id,row.nas_id,{ciphertext,iv,auth_tag,key_version},env);
        if (!nas_passphrase) throw error('PKI_SOURCE_KEYS','The source cannot open a RadSec credential. Configure its original RADSEC_PASSPHRASE_ENCRYPTION_KEY before exporting.');
        return {...row,nas_passphrase};
    });
    if (tables[CLIENT_EXPORTS].length) {
        const sets=new Map(tables.radsec_credential_sets.map(row=>[String(row.id),row]));
        tables[CLIENT_EXPORTS]=tables[CLIENT_EXPORTS].map(({credential_set_id,envelope})=>{
            try { return {credential_set_id,...openExport(sets.get(String(credential_set_id)),envelope,env)}; }
            catch { throw error('PKI_SOURCE_KEYS','Cannot open a stored tenant RadSec client export. Verify the source RADSEC_PASSPHRASE_ENCRYPTION_KEY and the saved export.'); }
        });
    } else delete tables[CLIENT_EXPORTS]; // Keep older archives/targets compatible when no new exports exist.
    const data = {base:baseDigest(base),files:before,tables,listener:listenerIdentity(env)};
    const material=await checkPackage(data,base,true,false,Boolean(secret));
    await checkClientArtifacts(material);
    if (material.radsecIdentityMismatch) warnings.push(RADSEC_IDENTITY_WARNING);
    return protect(data, secret, 2);
}
async function checkPackage(pki, data, portable, discard=false, encrypted=false, identity=pki?.listener) {
    const fields=['base','files','tables','listener'];
    const hasPushbullet=object(pki) && portable && Object.hasOwn(pki,'pushbullet');
    if (hasPushbullet) fields.push('pushbullet');
    if (!portable) fields.push('keys');
    const hasClientExports=object(pki?.tables) && Object.hasOwn(pki.tables,CLIENT_EXPORTS);
    // Only v2 is portable; its private section may be encrypted or explicitly exported without a passphrase.
    if (hasClientExports && !portable) throw invalid();
    if (!object(pki) || !keysOf(pki,fields) || pki.base !== baseDigest(data) ||
        !object(pki.tables) || !keysOf(pki.tables,hasClientExports?SQL:SQL.filter(t=>t!==CLIENT_EXPORTS)) || (!portable && (!object(pki.keys) || !keysOf(pki.keys,['eap','radsec']))) ||
        !object(pki.listener) || !keysOf(pki.listener,['eapName','radsecName','radsecIp']) ||
        Object.values(pki.listener).some(v=>typeof v !== 'string' || v.length>253 || /[^a-zA-Z0-9.:_-]/.test(v)) ||
        Buffer.byteLength(JSON.stringify(pki)) > MAX_PAYLOAD) throw invalid();
    const tables = {...pki.tables,[CLIENT_EXPORTS]:hasClientExports?pki.tables[CLIENT_EXPORTS]:[]};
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
    let radsecIdentityMismatch=false;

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
            if (discard) { if (!CLIENT_PEM_KEY.test(file.content.toString('ascii'))) throw invalid(); }
            else if (!portable) pair(`radsec/${file.path.slice(0,-4)}.pem`,`radsec/${file.path}`);
        }
        const eapTenants = new Map(tables.eap_tls_tenants.map(t=>[t.tenant_id,t]));
        for (const file of files) if (file.root==='eap' && !eapTenants.has(Number(file.path.match(/[0-9]+/)[0]))) throw invalid();
        for (const row of tables.eap_tls_tenants) {
            const published = byPath.get(`eap/tenant-${row.tenant_id}.pem`);
            const key = portable ? row.issuer_private_key : row.encrypted_ca_key;
            if (portable && (!Object.hasOwn(row,'issuer_private_key') || Object.hasOwn(row,'encrypted_ca_key'))) throw invalid();
            if (row.ca_certificate != null) {
                if (!published || published.toString('ascii') !== row.ca_certificate || key == null) throw invalid();
                if (portable && (typeof key!=='string' || key.length>65536 || !new X509Certificate(row.ca_certificate).checkPrivateKey(createPrivateKey(key)))) throw invalid();
            } else if (published || key != null || row.enabled) throw invalid();
        }
        if (portable && tables.radsec_nas_passphrases.some(row=>typeof row.nas_passphrase!=='string' ||
            !row.nas_passphrase || Buffer.byteLength(row.nas_passphrase)>4096 || /[\x00-\x1f\x7f]/.test(row.nas_passphrase) ||
            ['ciphertext','iv','auth_tag','key_version'].some(k=>Object.hasOwn(row,k)))) throw invalid();
        const enabledRadsec=(data.tenant_settings || []).filter(row=>String(row.setting_key).toLowerCase()==='radsec_enabled' && ['true','1'].includes(String(row.setting_value).toLowerCase().trim()));
        for (const row of enabledRadsec) if (!byPath.has(`radsec/tenant-${row.tenant_id}/ca.pem`)) throw invalid();
        const leafPem=byPath.get('radsec/listener/server.pem');
        const custom=byPath.get(`radsec/listener/${customFile}`);
        if (!discard && (custom || (portable && enabledRadsec.length))) {
            try {
                const ca=custom?null:new X509Certificate(byPath.get('radsec/listener/server-ca.pem'));
                await verifyPair({pem:leafPem,key:byPath.get('radsec/listener/server.key'),custom},ca);
            } catch { throw error('PKI_RADSEC_LISTENER','The saved RadSec listener certificate, private key or issuing chain is not usable. Verify the listener identity before retrying.'); }
        }
        if (enabledRadsec.length && leafPem && !discard) radsecIdentityMismatch=listenerIdentityMismatch(new X509Certificate(leafPem),identity);
        for (const row of [...tables.radsec_clients,...tables.radsec_credential_sets]) {
            if (typeof row.certificate_path !== 'string' || !row.certificate_path.startsWith(`/certs_radsec/tenant-${row.tenant_id}/`) ||
                !CLIENT_PEM.test(row.certificate_path.slice('/certs_radsec/'.length))) throw invalid();
        }
        const sets=new Map(tables.radsec_credential_sets.map(row=>[String(row.id),row]));
        const purged=Array.from(sets.values()).filter(isPurged);
        if(purged.length) {
            const purgedIds=new Set(purged.map(row=>String(row.id)));
            const purgedBySerial=new Map(purged.map(row=>[`${row.tenant_id}:${String(row.serial).toLowerCase()}`,row]));
            const purgedFiles=excludedPurgeFiles(Array.from(sets.values()));
            const purgedClients=new Set();
            for(const client of tables.radsec_clients) {
                const owner=purgedBySerial.get(`${client.tenant_id}:${String(client.serial).toLowerCase()}`);
                if(owner || purgedIds.has(String(client.credential_set_id))) {
                    if(!owner || !client.revoked_at || String(client.credential_set_id)!==String(owner.id)) throw invalid();
                    purgedClients.add(String(client.id));
                }
            }
            if(purged.some(row=>!row.revoked_at) || files.some(file=>file.root==='radsec'&&purgedFiles.has(file.path)) ||
                tables.radsec_credential_set_nas.some(row=>purgedIds.has(String(row.credential_set_id))) ||
                tables.radsec_proxy_enrollments.some(row=>purgedClients.has(String(row.radsec_client_id))&&!row.revoked_at)) throw invalid();
        }
        const exported=new Set();
        for (const {credential_set_id,...value} of tables[CLIENT_EXPORTS]) {
            const id=String(credential_set_id),set=sets.get(id);
            if (!/^[1-9][0-9]*$/.test(id) || !set || isPurged(set) || exported.has(id)) throw invalid();
            exported.add(id);
            try { await verifyExport(set,value,byPath.get(`radsec/${set.certificate_path.slice('/certs_radsec/'.length)}`)); }
            catch { throw error('PKI_RADSEC_ARTIFACT','A retained tenant RadSec private export does not match its saved certificate, original issuing CA or passphrase.'); }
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
    } catch (e) { if (['PKI_SAML_RECOVERY','PKI_RADSEC_LISTENER','PKI_RADSEC_ARTIFACT'].includes(e.code)) throw e; throw invalid(); }
    const pushbullet=hasPushbullet ? validatePushbullet(pki.pushbullet,data.tenants,encrypted) : undefined;
    return {files,tables,listener:pki.listener,pushbullet,radsecIdentityMismatch,hasClientExports};
}
async function preparePki(section, data, secret, env = process.env, {isolatedRestore=false,deferUnavailable=false,legacyRecoverable=false}={}) {
    const archive=await unprotect(section,secret);
    const portable=section.version===2;
    const legacyCleartext=!portable && section.protection==='none';
    if (legacyRecoverable && !legacyCleartext) throw error('PKI_INPUT','This recovery mode is only for older unencrypted certificate backups.');
    const material=await checkPackage(archive,data,portable,legacyRecoverable,section.protection!=='none',listenerIdentity(env));
    if (!legacyRecoverable) {
        try { repairLegacyRadsecRows(material.tables,data.nas || []); }
        catch { throw invalid(); }
    }
    if (portable) {
        await checkClientArtifacts(material);
        const sets=new Map(material.tables.radsec_credential_sets.map(row=>[String(row.id),row]));
        material.tables={...material.tables,
            [CLIENT_EXPORTS]:material.tables[CLIENT_EXPORTS].map(({credential_set_id,...value})=>{
                try { return {credential_set_id,envelope:sealExport(sets.get(String(credential_set_id)),value,env)}; }
                catch { throw error('PKI_TARGET_KEYS','Configure an independently generated target RADSEC_PASSPHRASE_ENCRYPTION_KEY before restoring tenant RadSec downloads.'); }
            }),
            eap_tls_tenants:material.tables.eap_tls_tenants.map(({issuer_private_key,...row})=>{
                try { return {...row,encrypted_ca_key:issuer_private_key===null ? null : wrapIssuer(env,row.tenant_id,row.ca_certificate,issuer_private_key)}; }
                catch { throw error('PKI_TARGET_KEYS','Configure the target’s EAP-TLS issuer key (standalone EAP_TLS_LOCAL_KEY or primary HA_API_TOKEN) before restoring.'); }
            }),
            radsec_nas_passphrases:material.tables.radsec_nas_passphrases.map(({nas_passphrase,...row})=>{
                let key;
                try {
                    key=encoded(env.RADSEC_PASSPHRASE_ENCRYPTION_KEY,'base64',32);
                    if (hash(key)===EXAMPLE_RADSEC_KEY_SHA) throw new Error();
                    const {ciphertext,iv,authTag}=encryptNasPassphrase(row.tenant_id,row.nas_id,nas_passphrase,env);
                    return {...row,ciphertext,iv,auth_tag:authTag,key_version:1};
                } catch { throw error('PKI_TARGET_KEYS','Configure an independently generated target RADSEC_PASSPHRASE_ENCRYPTION_KEY before restoring. Do not use the example value.'); }
                finally {key?.fill(0);}
            })};
        if (material.pushbullet !== undefined) material.pushbullet=wrapPushbullet(material.pushbullet,env);
        return {...material,unavailable:[]};
    }
    material.unavailable=unavailableKeys(material.tables,archive.keys,env,isolatedRestore,{trustIds:!legacyCleartext,discard:legacyRecoverable});
    if (legacyRecoverable) return {...material,legacyRecoverable:true};
    if (material.unavailable.length) {
        if (legacyCleartext) throw error('PKI_SOURCE_KEYS','Cannot open this older unencrypted archive’s certificate data. Supply the original keys or explicitly restore only recoverable data.');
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
module.exports = {SQL,parseOptions,capturePki,preparePki,lockEmptyTarget,insertPki,isTargetSetting,DEPLOYMENT_SETTING_KEYS,RADSEC_IDENTITY_WARNING};
