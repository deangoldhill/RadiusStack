'use strict';
const {createCipheriv,createDecipheriv,createHash,createPrivateKey,hkdfSync,randomBytes,X509Certificate}=require('node:crypto');
const fs=require('node:fs/promises');
const {constants}=require('node:fs');
const path=require('node:path');
const {openssl,temporary}=require('./eap_tls_pki');
const {CLIENT_PEM}=require('./backup_pki_files');

const TABLE='radsec_client_exports';
const ROOT='/certs_radsec';
const MAX_ARTIFACT=65536;
const MAX_ENVELOPE=200000;
const PURPOSE='RadiusStack RadSec client export v1';
const EXAMPLE_KEY_SHA='c6ba96467033ad9166bacc9131a269c42c370374e2be4a60d06afcb659f00cf8';
const PASSWORD=/^[A-Za-z0-9_-]{32}$/;
const SERIAL=/^[a-f0-9]{1,64}$/i;
const CERTIFICATE=/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
const ENCRYPTED_KEY=/^\s*-----BEGIN ENCRYPTED PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END ENCRYPTED PRIVATE KEY-----\s*$/;
const cleanSerial=serial=>String(serial).toLowerCase().replace(/^0+(?=[a-f0-9])/,'');
const error=(code,message)=>Object.assign(new Error(message),{code});
const bad=()=>error('RADSEC_EXPORT_INTEGRITY','The saved RadSec client export could not be verified.');

function key(env=process.env) {
    const input=Buffer.from(env.RADSEC_PASSPHRASE_ENCRYPTION_KEY || '', 'base64');
    try {
        if(input.length!==32 || createHash('sha256').update(input).digest('hex')===EXAMPLE_KEY_SHA)
            throw error('RADSEC_EXPORT_KEY','Configure an independently generated RADSEC_PASSPHRASE_ENCRYPTION_KEY to store or recover RadSec client exports.');
        return Buffer.from(hkdfSync('sha256',input,Buffer.alloc(0),PURPOSE,32));
    } finally { input.fill(0); }
}
function ensureKey(env) { key(env).fill(0); }
function binding(set) {
    // The serial is the immutable, randomly generated credential identity.
    // Bind the SQL ID as well so a ciphertext cannot be moved to another row.
    if(!/^[1-9][0-9]*$/.test(String(set.tenant_id)) || !/^[1-9][0-9]*$/.test(String(set.id)) || !SERIAL.test(set.serial)) throw bad();
    return Buffer.from(`${PURPOSE}:${set.tenant_id}:${set.id}:${cleanSerial(set.serial)}`);
}
function b64(text,max,expected) {
    if(typeof text!=='string' || text.length>4*Math.ceil(max/3)) throw bad();
    const bytes=Buffer.from(text,'base64');
    if(!bytes.length || bytes.length>max || (expected && bytes.length!==expected) || bytes.toString('base64')!==text) throw bad();
    return bytes;
}
function unpack(value) {
    if(!value || Object.keys(value).length!==4 || !['p12','pem'].includes(value.format) ||
        typeof value.passphrase!=='string' || !PASSWORD.test(value.passphrase)) throw bad();
    const chain=b64(value.certificate_chain,MAX_ARTIFACT);
    const artifact=b64(value.private_artifact,MAX_ARTIFACT);
    return {format:value.format,passphrase:value.passphrase,chain,artifact};
}
function sealExport(set,value,env) {
    unpack(value);
    const aad=binding(set), iv=randomBytes(12), k=key(env), plain=Buffer.from(JSON.stringify(value));
    try {
        const cipher=createCipheriv('aes-256-gcm',k,iv).setAAD(aad);
        const ct=Buffer.concat([cipher.update(plain),cipher.final()]);
        return ['v1',iv.toString('base64'),cipher.getAuthTag().toString('base64'),ct.toString('base64')].join('.');
    } finally { k.fill(0);plain.fill(0); }
}
function openExport(set,envelope,env) {
    const aad=binding(set);
    if(typeof envelope!=='string' || envelope.length>4*Math.ceil(MAX_ENVELOPE/3)+45) throw bad();
    const parts=envelope.split('.');
    if(parts.length!==4 || parts[0]!=='v1') throw bad();
    const k=key(env); let plain,tail;
    try {
        const cipher=createDecipheriv('aes-256-gcm',k,b64(parts[1],12,12)).setAAD(aad).setAuthTag(b64(parts[2],16,16));
        plain=cipher.update(b64(parts[3],MAX_ENVELOPE));tail=cipher.final();
        const value=JSON.parse(plain.toString('utf8'));
        unpack(value);
        return value;
    } catch { throw bad(); }
    finally { k.fill(0);plain?.fill(0);tail?.fill(0); }
}
function certificateMatches(set,pem) {
    if(!SERIAL.test(set.serial)) throw bad();
    const leaf=new X509Certificate(pem);
    if(leaf.ca || cleanSerial(leaf.serialNumber)!==cleanSerial(set.serial)) throw bad();
    return leaf;
}
function certificatePath(set,root=ROOT) {
    const relative=typeof set.certificate_path==='string' && set.certificate_path.slice(ROOT.length+1);
    if (!relative || !CLIENT_PEM.test(relative) || !relative.startsWith(`tenant-${set.tenant_id}/`) || set.certificate_path!==`${ROOT}/${relative}`) return null;
    return path.join(root,relative);
}
async function readArtifact(file) {
    if(await fs.realpath(path.dirname(file))!==path.dirname(file)) throw bad();
    const handle=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try {
        const info=await handle.stat();
        if(!info.isFile() || info.nlink!==1 || info.size<1 || info.size>MAX_ARTIFACT) throw bad();
        const data=Buffer.alloc(info.size);
        const {bytesRead}=await handle.read(data,0,info.size,0);
        if(bytesRead!==info.size) throw bad();
        return data;
    } finally { await handle.close(); }
}
async function readCertificate(set,root=ROOT) {
    const file=certificatePath(set,root);
    if(!file) return null;
    try {
        const pem=await readArtifact(file);
        return {file,pem,leaf:certificateMatches(set,pem)};
    } catch (e) {
        if (['ENOENT','ELOOP','RADSEC_EXPORT_INTEGRITY'].includes(e.code) || e.code?.startsWith('ERR_OSSL_')) return null;
        throw e;
    }
}
async function verifyPrivate(format,artifact,passphrase,leaf,issuer) {
    if(format==='pem') {
        if(!ENCRYPTED_KEY.test(artifact.toString('ascii')) || !leaf.checkPrivateKey(createPrivateKey({key:artifact,passphrase}))) throw bad();
        return;
    }
    if(format!=='p12' || artifact[0]!==0x30 || typeof passphrase!=='string' || /[\x00-\x1f\x7f]/.test(passphrase)) throw bad();
    let decoded;
    const password=Buffer.from(`${passphrase}\n`);
    try {
        decoded=await temporary(async file=>{
            const bundle=file('client.p12');
            await fs.writeFile(bundle,artifact,{mode:0o600});
            return openssl(['pkcs12','-in',bundle,'-passin','stdin','-noenc'],password);
        });
        const text=decoded.toString('ascii');
        const keys=text.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g);
        const certs=text.match(CERTIFICATE)?.map(pem=>new X509Certificate(pem)) || [];
        if(keys?.length!==1 || certs[0]?.fingerprint256!==leaf.fingerprint256 || !leaf.checkPrivateKey(createPrivateKey(keys[0])) ||
            (issuer && (certs.length!==2 || certs[1].fingerprint256!==issuer.fingerprint256))) throw bad();
    } finally { decoded?.fill(0);password.fill(0); }
}
async function convertPrivateArtifact(material,kind,publicCertificate) {
    const {format,artifact,passphrase,chain}=material;
    if ((format==='p12' && kind==='p12') || (format==='pem' && kind==='private-key')) return artifact;
    const password=Buffer.from(`${passphrase}\n`);
    try {
        if (/[\x00-\x1f\x7f]/.test(passphrase)) throw bad();
        return await temporary(async file=>{
            const input=file('client.input'), pass=file('passphrase');
            await fs.writeFile(input,artifact,{mode:0o600});
            await fs.writeFile(pass,password,{mode:0o600});
            const passout=`file:${pass}`;
            if(kind==='private-key' && format==='p12') {
                const result=await openssl(['pkcs12','-in',input,'-nocerts','-passin','stdin','-passout',passout],password);
                try {
                    const keys=result.toString('ascii').match(/-----BEGIN ENCRYPTED PRIVATE KEY-----[\s\S]*?-----END ENCRYPTED PRIVATE KEY-----/g);
                    if(keys?.length!==1) throw bad();
                    const leaf=publicCertificate?.leaf ?? new X509Certificate(chain);
                    if(!leaf.checkPrivateKey(createPrivateKey({key:keys[0],passphrase}))) throw bad();
                    return Buffer.from(`${keys[0]}\n`);
                } finally { result.fill(0); }
            }
            if(kind==='p12' && format==='pem') {
                const certs=chain ? chain.toString('ascii').match(CERTIFICATE) : [publicCertificate?.pem];
                if(!certs?.[0]) throw bad();
                const leaf=new X509Certificate(certs[0]);
                if(!leaf.checkPrivateKey(createPrivateKey({key:artifact,passphrase}))) throw bad();
                if(publicCertificate && publicCertificate.leaf.fingerprint256!==leaf.fingerprint256) throw bad();
                await fs.writeFile(file('leaf.pem'),certs[0],{mode:0o600});
                const args=['pkcs12','-export','-inkey',input,'-in',file('leaf.pem'),'-passin','stdin','-passout',passout];
                if(certs.length>1) {
                    await fs.writeFile(file('issuer.pem'),certs.slice(1).join('\n'),{mode:0o600});
                    args.push('-certfile',file('issuer.pem'));
                }
                return openssl(args,password);
            }
            throw bad();
        });
    } catch { throw bad(); }
    finally { password.fill(0); }
}
async function verifyExport(set,value,publicPem) {
    const {format,passphrase,chain,artifact}=unpack(value);
    const certs=chain.toString('ascii').match(CERTIFICATE);
    if(certs?.length!==2) throw bad();
    const [leaf,issuer]=certs.map(pem=>new X509Certificate(pem));
    if(leaf.fingerprint256!==certificateMatches(set,publicPem).fingerprint256 || !issuer.ca ||
        !leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) throw bad();
    await verifyPrivate(format,artifact,passphrase,leaf,issuer);
}

function retainedCertificate(set,chain) {
    try {
        const certs=chain.toString('ascii').match(CERTIFICATE);
        if(certs?.length!==2) throw bad();
        const leaf=certificateMatches(set,certs[0]),issuer=new X509Certificate(certs[1]);
        if(!issuer.ca || !leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) throw bad();
        return {leaf,pem:Buffer.from(leaf.toString())};
    } catch { throw bad(); }
}

async function legacyChain(cert) {
    // This sibling was saved when the leaf was issued. The tenant's current
    // CA is not evidence of the exact original issuer, even after key reuse.
    try {
        const chain=await readArtifact(cert.file.slice(0,-4)+'.fullchain.pem');
        const certs=chain.toString('ascii').match(CERTIFICATE);
        if(certs?.length!==2) return null;
        const [leaf,issuer]=certs.map(pem=>new X509Certificate(pem));
        if(leaf.fingerprint256===cert.leaf.fingerprint256 && issuer.ca && leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey)) return chain;
    } catch { /* Bundle only the verified leaf when the original issuer is unavailable. */ }
    return null;
}

// The NAS-era passphrase is keyed to the NAS, not to the leaf. Only offer it
// if a retained artifact under the exact linked certificate pathname can be
// opened and its key/embedded leaf match this certificate. Never try a proxy
// enrollment or infer the password from a NAS assignment.
async function legacyExport(pool,set,cert,decryptNasPassphrase) {
    const nasId=path.basename(cert.file).match(/^([1-9][0-9]*)-[a-f0-9]{32}\.pem$/)?.[1];
    if(!nasId) return null;
    const [[record]]=await pool.query(`SELECT p.ciphertext,p.iv,p.auth_tag,p.key_version FROM radsec_clients c
        JOIN radsec_nas_passphrases p ON p.tenant_id=c.tenant_id AND p.nas_id=c.nas_id
        WHERE c.tenant_id=? AND c.credential_set_id=? AND c.nas_id=? AND c.serial=? AND c.certificate_path=?
        AND NOT EXISTS (SELECT 1 FROM radsec_proxy_enrollments e WHERE e.tenant_id=c.tenant_id AND e.radsec_client_id=c.id)
        LIMIT 1`,[set.tenant_id,set.id,nasId,set.serial,set.certificate_path]);
    if(!record) return null;
    const passphrase=decryptNasPassphrase(set.tenant_id,nasId,record);
    if(!passphrase) return null;
    for(const [format,extension] of [['p12','.p12'],['pem','.key']]) {
        try {
            const artifact=await readArtifact(cert.file.slice(0,-4)+extension);
            await verifyPrivate(format,artifact,passphrase,cert.leaf);
            return {format,passphrase,artifact,chain:format==='pem'?await legacyChain(cert):null};
        } catch { /* Missing, stale or unrelated; none is safe to disclose. */ }
    }
    return null;
}

module.exports={TABLE,ensureKey,sealExport,openExport,unpack,verifyExport,readCertificate,legacyExport,convertPrivateArtifact,retainedCertificate};
