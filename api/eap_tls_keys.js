'use strict';
const {createHash,createPrivateKey,hkdfSync,X509Certificate}=require('node:crypto');
const {openKey,sealKey}=require('./eap_tls_pki');
const {EapTlsError}=require('./eap_tls');
const unavailable=()=>new EapTlsError(503,
    'Cannot open the existing EAP-TLS CA. Restore the original wrapping input or the matching backup. Do not replace the CA.',
    undefined,'EAP_TLS_ISSUER_UNREADABLE');
const invalidWrappingInput=env=>env.HA_ENABLED === 'true' ? new EapTlsError(503,
    'The HA primary needs a valid, shared HA_API_TOKEN to wrap a new EAP-TLS CA.',undefined,'EAP_TLS_HA_TOKEN_INVALID') :
    new EapTlsError(503,'No valid EAP-TLS wrapping key is configured. For a new issuer, set EAP_TLS_LOCAL_KEY using openssl rand -hex 32.',
        undefined,'EAP_TLS_LOCAL_KEY_INVALID');
const rawKey=value=>typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value) ? Buffer.from(value,'hex') : null;
const strongInput=value=>typeof value === 'string' && /^[\x21-\x7e]{32,1024}$/.test(value) && new Set(value).size>=12;
const derived=value=>strongInput(value) ? Buffer.from(hkdfSync('sha256',value,
    'radiusstack:eap-tls:issuer-wrap:v2','aes-256-gcm:tenant-ca-private-key',32)) : null;
const hash=key=>createHash('sha256').update(key).digest('hex');
function current(env) {
    if (env.HA_ENABLED === 'true') {
        if (env.HA_ROLE !== 'primary') throw unavailable();
        return {version:'v2',key:derived(env.HA_API_TOKEN)};
    }
    const local=env.EAP_TLS_LOCAL_KEY;
    return {version:'v1',key:strongInput(local) ? rawKey(local) : null};
}
function wrapIssuer(env,tenant,certificate,pem) {
    const {key,version}=current(env);
    if (!key) throw invalidWrappingInput(env);
    try {return sealKey(key,tenant,certificate,pem,version);}
    finally {key.fill(0);}
}
function openIssuer(env,tenant,certificate,envelope,{isolatedRestore=false,inspect=false,upgradeRecovery}={}) {
    const active=current(env);
    const recovery=isolatedRestore && env.HA_ENABLED !== 'true';
    if (!active.key && !recovery && !upgradeRecovery) {
        if (inspect) return {candidates:[]};
        throw unavailable();
    }
    const version=typeof envelope==='string' ? envelope.split('.',1)[0] : null;
    const candidates=[];
    try {
        if (active.key && version === active.version) candidates.push({key:active.key,needsRewrap:false});
        const recovered=version === 'v2' && recovery ? derived(env.HA_API_TOKEN) : null;
        if (recovered) candidates.push({key:recovered,needsRewrap:true});
        // Only the offline, one-shot deployment upgrader supplies previous wrapping material.
        if (upgradeRecovery) {
            const previous=version === 'v1' ? [rawKey(upgradeRecovery.local),rawKey(upgradeRecovery.raw)] :
                version === 'v2' ? [derived(upgradeRecovery.ha),derived(upgradeRecovery.previousHa)] : [];
            for (const key of previous) if (key) candidates.push({key,needsRewrap:true});
        }
        const fingerprints=inspect ? candidates.map(({key})=>hash(key)) : undefined;
        for (const {key,needsRewrap} of candidates) {
            let pem;
            try {
                pem=openKey(key,tenant,certificate,envelope,version);
                if (!new X509Certificate(certificate).checkPrivateKey(createPrivateKey(pem))) throw unavailable();
                return {pem,keyId:hash(key),needsRewrap};
            } catch {
                // Authenticated bytes that are not the certified key are corrupt,
                // not an unavailable deployment key. Keep the live caller contract.
                if (pem) { pem.fill(0); if (inspect) return {invalid:true}; }
            }
        }
        if (inspect) return {candidates:fingerprints};
    } finally {
        active.key?.fill(0);
        for (const {key} of candidates) key.fill(0);
    }
    throw unavailable();
}
module.exports={openIssuer,wrapIssuer};
