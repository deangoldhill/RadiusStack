'use strict';
const fs = require('node:fs/promises');
const {constants} = require('node:fs');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {X509Certificate, createHash, createPrivateKey, randomBytes, randomUUID} = require('node:crypto');
const {isIP} = require('node:net');
const {join} = require('node:path');
const {temporary} = require('./eap_tls_pki');
const {syncDir, trustedDir} = require('./backup_pki_files');
const exec = promisify(execFile);
const openssl = (...args) => exec('openssl', args, {timeout:12000,maxBuffer:131072});
const limit = 65536;
const historyFile = '.radsec-widget-previous.json';
const pemBlock = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
const keyBlock = /^\s*-----BEGIN ((?:ENCRYPTED |RSA |EC )?PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----\s*$/;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const hash = value => createHash('sha256').update(value).digest('hex');
const error = (status,message,code) => Object.assign(new Error(message),{status,code});
const stale = () => error(409,'The saved certificate or issuer changed. Refresh before continuing.');
const invalidLeaf = () => error(400,'Provide a valid RadSec server leaf and matching PEM key, signed by this node’s current issuer, with the configured DNS and IP SANs.');
const noIssuer = () => error(409,'The existing RadSec server issuer is not usable. Use the supported certificate backup/recovery workflow; this action will not replace the issuer.');
const usable = cert => Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo);
const sameIdentity = (leaf,identity) => matchesDns(leaf,identity.dns) && (!identity.ip || !!leaf.checkIP(identity.ip));
function matchesDns(leaf,dns) {
    return dns && !!leaf.checkHost(dns,{subject:'never',wildcards:false});
}
const identityOk = ({dns,ip}) => typeof dns === 'string' && dns.length <= 253 && !isIP(dns) && dns.split('.').every(s=>dnsLabel.test(s)) && (!ip || !!isIP(ip));
const certInfo = cert => ({subject:cert.subject,issuer:cert.issuer,serial:cert.serialNumber,subjectAltName:cert.subjectAltName||'',
    validFrom:cert.validFrom,validTo:cert.validTo,fingerprint:cert.fingerprint256});
const pairDigest = pair => ({pem:hash(pair.pem),key:hash(pair.key)});
const jsonPair = pair => ({pem:pair.pem.toString('base64'),key:pair.key.toString('base64')});
const decodePair = pair => ({pem:Buffer.from(pair.pem,'base64'),key:Buffer.from(pair.key,'base64')});

function localIdentity(env=process.env) {
    return {dns:env.SERVER_NAME || env.RADSEC_SERVER_DNS || 'radiusstack-radsec', ip:env.RADSEC_SERVER_IP || ''};
}

function createStore({dir='/certs_radsec/listener', identity=localIdentity(), enabled, restart, servedFingerprint, waitMs=12000}) {
    let pending, busy=false;
    const at=name=>join(dir,name);
    function candidate() {
        if (pending?.expires <= Date.now()) { pending.pair.key.fill(0); pending=undefined; }
        return pending;
    }
    async function read(name,max=limit,required=false) {
        let f;
        try { f=await fs.open(at(name), constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK); }
        catch(e) { if(!required && e.code==='ENOENT') return null; throw e; }
        try {
            const s=await f.stat();
            if (!s.isFile() || s.nlink!==1 || s.size<1 || s.size>max) throw Error('Invalid local RadSec artifact');
            const data=Buffer.alloc(s.size);
            const {bytesRead}=await f.read(data,0,data.length,0);
            if(bytesRead!==data.length) throw Error('Changed local RadSec artifact');
            return data;
        } finally { await f.close(); }
    }
    async function snapshot() {
        const [pem,key]=await Promise.all([read('server.pem'),read('server.key')]);
        if (!pem || !key) throw error(409,'A provisioned RadSec listener leaf and key are required to stage a replacement.');
        return {pem,key};
    }
    async function write(name,data,mode) {
        // The temporary filename must not end in .pem or .key: older HA peers
        // accept any basename with those suffixes other than the fixed local leaf paths.
        const tmp=at(`.radsec-widget-${randomUUID()}.tmp`);
        const f=await fs.open(tmp,'wx',mode);
        try {
            try { await f.writeFile(data); await f.sync(); } finally { await f.close(); }
            await fs.rename(tmp,at(name));
            await syncDir(dir);
        } finally { await fs.rm(tmp,{force:true}); }
    }
    async function issuer() {
        let key;
        try {
            await trustedDir(dir,noIssuer);
            const pem=await read('server-ca.pem',limit,true);
            key=await read('server-ca.key',limit,true);
            const ca=new X509Certificate(pem);
            if (!ca.ca || !usable(ca) || !ca.checkIssued(ca) || !ca.verify(ca.publicKey) || !ca.checkPrivateKey(createPrivateKey(key))) throw noIssuer();
            await openssl('verify','-CAfile',at('server-ca.pem'),at('server-ca.pem'));
            return {ca,pem};
        } catch { throw noIssuer(); }
        finally { key?.fill(0); }
    }
    async function verify(pair,ca,{historical=false}={}) {
        try {
            const leaf=new X509Certificate(pair.pem);
            const key=createPrivateKey(pair.key);
            // A historical leaf is the exact locally saved fallback. It may have
            // the old name after a hostname change; a newly staged leaf may not.
            if (leaf.ca || !usable(leaf) || (!historical && (Date.parse(leaf.validTo)>Date.parse(ca.validTo) || !sameIdentity(leaf,identity))) ||
                !leaf.checkIssued(ca) || !leaf.verify(ca.publicKey) || !leaf.checkPrivateKey(key) || !leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.1')) throw invalidLeaf();
            if (!(key.asymmetricKeyType==='rsa' && key.asymmetricKeyDetails.modulusLength>=2048 && key.asymmetricKeyDetails.modulusLength<=8192) &&
                !(key.asymmetricKeyType==='ec' && ['prime256v1','secp384r1','secp521r1'].includes(key.asymmetricKeyDetails.namedCurve))) throw invalidLeaf();
            await temporary(async work=>{
                const leafPath=work('leaf.pem'), caPath=work('ca.pem');
                await Promise.all([fs.writeFile(leafPath,leaf.toString()),fs.writeFile(caPath,ca.toString())]);
                const {stdout}=await openssl('x509','-in',leafPath,'-noout','-ext','basicConstraints');
                if (!stdout.includes('CA:FALSE')) throw invalidLeaf();
                await openssl('verify','-purpose','sslserver','-CAfile',caPath,leafPath);
            });
            return leaf;
        } catch { throw invalidLeaf(); }
    }
    async function requireEnabled() {
        if (!identityOk(identity)) throw error(409,'Correct the configured RadSec DNS name and optional IP before making changes.');
        if (!(await enabled())) throw error(409,'Enable RadSec for a tenant and provision the listener before making changes.');
    }
    async function exclusively(fn) {
        if(busy) throw error(409,'Another RadSec certificate operation is in progress.');
        busy=true;
        try {return await fn();} finally {busy=false;}
    }
    async function prepare(make, activateNow) {
        return exclusively(async()=>{
            await requireEnabled();
            const {ca}=await issuer();
            const before=pairDigest(await snapshot());
            const pair=await make(ca);
            let leaf;
            try {
                leaf=await verify(pair,ca);
                if(hash(pair.pem)===before.pem && hash(pair.key)===before.key) throw error(409,'This certificate and key are already saved.');
            } catch (e) { pair.key.fill(0); throw e; }
            if(pending) pending.pair.key.fill(0);
            const expires=Date.now()+10*60000;
            const item={id:randomUUID(),expires,certificate:certInfo(leaf)};
            pending={...item,pair,before,issuer:ca.fingerprint256};
            if (activateNow) {
                try { return await activatePending(item.id); }
                finally { if (pending?.id === item.id) { pending.pair.key.fill(0); pending=undefined; } }
            }
            // Discard the decrypted candidate if abandoned, without waiting for another request.
            const timer=setTimeout(()=>candidate(),expires-Date.now()+5); timer.unref();
            return item;
        });
    }
    async function generate(fields={}, activateNow=false) {
        if (!identityOk(identity)) await requireEnabled();
        const cn = typeof fields.cn === 'string' ? fields.cn.trim() : '';
        if (!/^[a-z0-9][a-z0-9 .,_-]{0,63}$/i.test(cn)) throw error(400,'Enter a Common Name of up to 64 characters.');
        const subject=Object.entries({C:fields.c,ST:fields.st,L:fields.l,O:fields.o}).filter(([,v])=>v!==undefined&&v!=='');
        if(subject.some(([k,v])=>typeof v!=='string'||!(k==='C'?/^[a-z]{2}$/i:/^[a-z0-9 .,_-]{1,128}$/i).test(v))) throw error(400,'Invalid certificate subject.');
        return prepare(ca=>temporary(async work=>{
            const csr=work('req'), key=work('key'), pem=work('leaf'), ext=work('extensions');
            const days=Math.min(3650,Math.floor((Date.parse(ca.validTo)-Date.now()-60000)/86400000));
            if(days<1) throw noIssuer();
            const subj=subject.map(([k,v])=>`/${k}=${v}`).join('')+`/CN=${cn}`;
            const san=`DNS:${identity.dns}${identity.ip?',IP:'+identity.ip:''}`;
            await fs.writeFile(ext,`basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`);
            await openssl('req','-new','-newkey','rsa:3072','-nodes','-sha256','-subj',subj,'-keyout',key,'-out',csr);
            await openssl('x509','-req','-sha256','-days',String(days),'-in',csr,'-CA',at('server-ca.pem'),'-CAkey',at('server-ca.key'),
                '-set_serial','0x'+randomBytes(16).toString('hex'),'-extfile',ext,'-out',pem);
            return {pem:await fs.readFile(pem),key:await fs.readFile(key)};
        }),activateNow);
    }
    function upload(cert,key,password='',activateNow=false) {
        if (!Buffer.isBuffer(cert)||!Buffer.isBuffer(key)||cert.length>limit||key.length>limit||
            typeof password!=='string'||Buffer.byteLength(password)>1024) throw invalidLeaf();
        return prepare(async ca=>{
            try {
                const text=cert.toString('utf8'), pems=text.match(pemBlock);
                if(!pems?.length||pems.length>2||text.replace(pemBlock,'').trim()||
                    (pems[1]&&new X509Certificate(pems[1]).fingerprint256!==ca.fingerprint256)||!keyBlock.test(key.toString('utf8'))) throw invalidLeaf();
                const parsed=createPrivateKey({key,passphrase:password});
                return {pem:Buffer.from(new X509Certificate(pems[0]).toString()),key:Buffer.from(parsed.export({format:'pem',type:'pkcs8'}))};
            } catch { throw invalidLeaf(); }
        },activateNow);
    }
    async function currentFingerprint() {
        try { return await servedFingerprint(); } catch { return null; }
    }
    async function confirmLive(leaf) {
        const end=Date.now()+waitMs;
        do {
            if(await currentFingerprint()===leaf.fingerprint256) return true;
            if(Date.now()>=end) return false;
            await new Promise(resolve=>setTimeout(resolve,500));
        } while (Date.now()<end);
        return false;
    }
    async function publish(pair,caPem) {
        await write('server.key',pair.key,0o600);
        await write('server.pem',pair.pem,0o644);
        await write('server-fullchain.pem',Buffer.concat([pair.pem,Buffer.from('\n'),caPem]),0o644);
    }
    async function getHistory() {
        const data=await read(historyFile,limit*3);
        return data?JSON.parse(data):null;
    }
    const activate = id => exclusively(() => activatePending(id));
    async function activatePending(id) {
            const item=candidate();
            if (!item || item.id!==id) throw error(409,'The staged certificate is no longer available. Stage it again.');
            await requireEnabled();
            const prior=await snapshot(), digest=pairDigest(prior), {ca,pem:caPem}=await issuer(), previousHistory=await getHistory();
            if (previousHistory && !previousHistory.complete) throw error(409,'An earlier activation needs recovery. Use Roll Back and check activation before retrying.');
            if (item.issuer!==ca.fingerprint256 || item.before.pem!==digest.pem || item.before.key!==digest.key) throw stale();
            const leaf=await verify(item.pair,ca);
            const previousLeaf=await verify(prior,ca,{historical:true}).catch(()=>null);
            const history={issuer:item.issuer,prior:jsonPair(prior),next:pairDigest(item.pair),complete:false};
            await write(historyFile,JSON.stringify(history),0o600);
            pending=undefined;
            try {
                await publish(item.pair,caPem);
                await restart();
                if(!await confirmLive(leaf)) throw Error('RadSec certificate did not load');
                await write(historyFile,JSON.stringify({...history,complete:true}),0o600);
                return {activation:'active',certificate:certInfo(leaf),rollbackAvailable:!!previousLeaf};
            } catch {
                try {
                    await publish(prior,caPem);
                    if(previousLeaf) {
                        await restart();
                        if (await confirmLive(previousLeaf)) {
                            if (previousHistory) await write(historyFile,JSON.stringify(previousHistory),0o600);
                            else { await fs.unlink(at(historyFile)); await syncDir(dir); }
                            throw error(503,'Activation failed. The previous certificate is confirmed active.','ROLLED_BACK');
                        }
                    }
                } catch (e) { if(e.code==='ROLLED_BACK') throw e; }
                throw error(503,'Activation failed and the previous certificate could not be confirmed active. Follow RadSec certificate recovery guidance.','RECOVERY_REQUIRED');
            } finally { item.pair.key.fill(0); }
    }
    async function rollback() {
        return exclusively(async()=>{
            await requireEnabled();
            const history=await getHistory();
            if (!history) throw error(409,'There is no local previous certificate to restore.');
            const {ca,pem}=await issuer(), prior=decodePair(history.prior), before=pairDigest(prior), saved=pairDigest(await snapshot());
            if(history.issuer!==ca.fingerprint256 || ![history.next.pem,before.pem].includes(saved.pem) || ![history.next.key,before.key].includes(saved.key)) throw stale();
            const leaf=await verify(prior,ca,{historical:true}).catch(()=>{throw error(409,'The previous certificate and key are no longer usable. Use the supported certificate backup/recovery workflow.');});
            if(history.complete) await write(historyFile,JSON.stringify({...history,complete:false}),0o600);
            try {
                await publish(prior,pem);
                await restart();
                if (!await confirmLive(leaf)) throw Error('RadSec certificate did not load');
                await fs.unlink(at(historyFile)); await syncDir(dir);
                return {activation:'active',certificate:certInfo(leaf),rollbackAvailable:false};
            } catch { throw error(503,'Rollback could not be confirmed active. Use Roll Back to retry or follow the recovery guidance.','RECOVERY_REQUIRED'); }
        });
    }
    async function details() {
        const isEnabled=await enabled();
        const current=candidate();
        const result={identity,activation:isEnabled?'unverified':'disabled',certificate:null,details:'No readable RadSec listener certificate was found.',
            staged:current?{id:current.id,expires:current.expires,certificate:current.certificate}:null,rollbackAvailable:false,recoveryRequired:false};
        const pem=await read('server.pem');
        const readCert=bytes=>{ try { return new X509Certificate(bytes); } catch { return null; } };
        const leaf=readCert(pem);
        const caPem=await read('server-ca.pem');
        const ca=readCert(caPem);
        result.issuer=ca?certInfo(ca):null;
        if(leaf) {
            result.certificate={...certInfo(leaf),identityMatches:identityOk(identity)&&sameIdentity(leaf,identity),withinValidity:usable(leaf),
                issuerMatches:!!(ca?.ca&&usable(ca)&&leaf.checkIssued(ca)&&leaf.verify(ca.publicKey))};
            result.details=(await openssl('x509','-in',at('server.pem'),'-noout','-text')).stdout.trim();
            if(isEnabled&&!busy) {
                const fp=await currentFingerprint();
                if(fp) result.activation=fp===leaf.fingerprint256?'active':'different';
            }
        }
        const history=await getHistory();
        if(history&&ca?.fingerprint256===history.issuer) {
            result.recoveryRequired=!history.complete;
            try {
                const prior=decodePair(history.prior), before=pairDigest(prior), saved=pairDigest(await snapshot());
                result.rollbackAvailable=[history.next.pem,before.pem].includes(saved.pem) && [history.next.key,before.key].includes(saved.key) &&
                    !!(await verify(prior,ca,{historical:true}));
            } catch { /* stale or expired previous identity */ }
        }
        return result;
    }
    const files={'ca-pem':'server-ca.pem','server-pem':'server.pem','server-key':'server.key'};
    async function download(type) {
        if (!Object.hasOwn(files,type)) return null;
        const bytes=await read(files[type]);
        if (!bytes) return null;
        if (type!=='server-key') return Buffer.from(new X509Certificate(bytes).toString());
        const pem=await read('server.pem');
        if (!pem || !keyBlock.test(bytes.toString('utf8')) || !new X509Certificate(pem).checkPrivateKey(createPrivateKey(bytes))) return null;
        return bytes;
    }
    return {generate,upload,activate,rollback,details,download};
}

// The FreeRADIUS TLS 1.2 server sends its leaf before requiring a client
// certificate. s_client normally exits nonzero here; the observed leaf is
// evidence of the current listener identity only, never of NAS authorization.
async function readServedFingerprint(execFileAsync=exec, container='radius_server') {
    const opts={timeout:3500,maxBuffer:65536};
    let out;
    try { ({stdout:out}=await execFileAsync('docker',['exec',container,'openssl','s_client','-connect','127.0.0.1:2083','-tls1_2','-showcerts'],opts)); }
    catch(e) { out=e.stdout; }
    const pem=typeof out==='string'&&out.match(pemBlock)?.[0];
    return pem?new X509Certificate(pem).fingerprint256:null;
}
module.exports = {createStore,localIdentity,readServedFingerprint,limit};
