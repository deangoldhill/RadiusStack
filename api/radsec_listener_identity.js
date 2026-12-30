'use strict';
const fs = require('node:fs/promises');
const {X509Certificate,createPrivateKey} = require('node:crypto');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {temporary} = require('./eap_tls_pki');
const exec = promisify(execFile);
const limit = 65536;
const customFile = 'server-custom.pem';
const pemBlock = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
const usable = cert => Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo);
const issuedBy = (leaf,ca) => !!(ca?.ca && leaf.checkIssued(ca) && leaf.verify(ca.publicKey));
const selfIssued = cert => cert.subject === cert.issuer;
const invalid = () => new Error('Invalid RadSec server certificate or chain');
const openssl = (...args) => exec('openssl',args,{timeout:12000,maxBuffer:131072});
function coversIdentity(leaf,{dns,ip}) {
    try { return !!leaf.checkHost(dns,{subject:'never',partialWildcards:false}) && (!ip || !!leaf.checkIP(ip)); }
    catch { return false; }
}

function parseChain(pem) {
    if (!Buffer.isBuffer(pem) || pem.length > limit) throw invalid();
    const text=pem.toString('utf8'), pems=text.match(pemBlock);
    if (!pems?.length || pems.length>16 || text.replace(pemBlock,'').trim()) throw invalid();
    return pems.map(pem=>new X509Certificate(pem));
}

async function verifyPair({pem,key,custom},ca) {
    const saved=parseChain(pem), chain=custom?parseChain(custom):saved.slice(), leaf=chain[0];
    const privateKey=createPrivateKey(key);
    if (saved.length!==1 || !leaf.raw.equals(saved[0].raw) || leaf.ca || !leaf.checkPrivateKey(privateKey)) throw invalid();
    if (!(privateKey.asymmetricKeyType==='rsa' && privateKey.asymmetricKeyDetails.modulusLength>=2048 && privateKey.asymmetricKeyDetails.modulusLength<=8192) &&
        !(privateKey.asymmetricKeyType==='ec' && ['prime256v1','secp384r1','secp521r1'].includes(privateKey.asymmetricKeyDetails.namedCurve))) throw invalid();
    if (!custom) {
        if (!ca || !issuedBy(leaf,ca) || !leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.1')) throw invalid();
        chain.push(ca);
    }
    if (new Set(chain.map(cert=>cert.fingerprint256)).size!==chain.length || chain.some(cert=>!usable(cert))) throw invalid();
    for (let i=1;i<chain.length;i++) if (!issuedBy(chain[i-1],chain[i])) throw invalid();
    const last=chain.at(-1);
    if (selfIssued(last) && !last.verify(last.publicKey)) throw invalid();
    await temporary(async work=>{
        const leafPath=work('leaf.pem'), anchor=work('top.pem'), untrusted=work('intermediates.pem');
        await Promise.all([fs.writeFile(leafPath,leaf.toString()),fs.writeFile(anchor,last.toString()),
            fs.writeFile(untrusted,chain.slice(1,-1).map(cert=>cert.toString()).join(''))]);
        // This checks server usage and the supplied path only. An omitted issuer can be
        // valid (e.g. clients already trust the direct root); client trust is separate.
        await openssl('verify','-auth_level','2','-purpose','sslserver','-partial_chain','-trusted',anchor,
            ...(chain.length>2?['-untrusted',untrusted]:[]),leafPath);
    });
    return leaf;
}

module.exports={limit,customFile,pemBlock,parseChain,usable,issuedBy,selfIssued,verifyPair,coversIdentity};
