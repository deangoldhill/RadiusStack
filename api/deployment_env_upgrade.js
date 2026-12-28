'use strict';
// Invoked only by the deployment updater with a private stdin snapshot. The
// normal API/environment, ordinary backup and HA protocols never read it.
const {randomUUID}=require('node:crypto');
const {validateSamlConfig}=require('./saml');
const {emptySamlSettings}=require('./saml_settings');
const {openIssuer,wrapIssuer}=require('./eap_tls_keys');
const {openApiKey,wrapApiKey}=require('./routes/notifications');

const refusal=message=>Object.assign(new Error(message),{safe:true});
const pauseError=()=>refusal('Pause HA on the primary after draining pending Pushbullet changes; do not change notification settings or Full Sync until both nodes have been upgraded.');
const apiKey='pushbullet_api_key', oldKey='pushbullet_access_token';
const disabled=env=>env.HA_ENABLED!=='true';
const serviceName=(env,type)=>env.SERVER_NAME || (type==='eap' ? env.EAP_TLS_SERVER_NAME||'' : env.RADSEC_SERVER_DNS||'radiusstack-radsec');
function samlPayload(previous) {
    const state=emptySamlSettings();
    const get=key=>previous[`RADIUSSTACK_SAML_${key}`]||'';
    state.enabled=get('ENABLED')==='true';
    state.config={origin:get('PORTAL_ORIGIN'),entryPoint:get('IDP_ENTRY_POINT'),issuer:get('IDP_ISSUER'),
        certificates:get('IDP_CERTS').replace(/\\r\\n|\\n|\r\n/g,'\n'),subjectClaim:get('SUBJECT_CLAIM'),
        recoveryUsername:get('RECOVERY_USERNAME')||'admin'};
    if (state.enabled) {
        try { validateSamlConfig(state.config); }
        catch { throw refusal('Cannot import enabled legacy SAML settings. Verify the active configuration or save it in the old portal before upgrading.'); }
    }
    state.revision=randomUUID();
    return JSON.stringify(state);
}
function checkNames(previous,next) {
    const before=serviceName(previous,'eap');
    if (before && before!==serviceName(next,'eap')) {
        throw refusal('EAP server name would change. Set SERVER_NAME to the verified existing EAP name before upgrading.');
    }
    if (Object.keys(previous).length && serviceName(previous,'radsec')!==serviceName(next,'radsec')) {
        throw refusal('RadSec server name would change. If legacy EAP and RadSec names differ, align and test both server identities with the old release before upgrading.');
    }
}
async function pushbullet(db,previous,env) {
    let converted=0;
    for (const table of ['settings','tenant_settings']) {
        const tenant=table==='tenant_settings';
        const [rows]=await db.query(`SELECT ${tenant?'tenant_id, ':''}setting_key, setting_value FROM ${table} WHERE setting_key IN (?,?) FOR UPDATE`,[apiKey,oldKey]);
        const groups=new Map();
        for (const row of rows) {
            const group=groups.get(row.tenant_id)||{};
            group[row.setting_key.toLowerCase()]=row.setting_value;
            groups.set(row.tenant_id,group);
        }
        for (const [id,group] of groups) {
            const existing=group[apiKey], legacy=group[oldKey];
            let token, wrapped;
            if (!existing && !legacy?.trim()) continue;
            const where=tenant?'tenant_id=? AND ':'';
            const params=tenant?[id]:[];
            try {
                if (existing) {
                    try { token=openApiKey(existing,{},env); wrapped=existing; }
                    catch { token=openApiKey(existing,{encryptionKey:previous.PUSHBULLET_ENCRYPTION_KEY},env); }
                } else token=legacy;
                if (!token?.trim()) throw Error('invalid token');
                wrapped ||= wrapApiKey(token,{},env);
                if (openApiKey(wrapped,{},env)!==token) throw Error('cannot confirm wrapped token');
            } catch { throw refusal('Cannot open a saved Pushbullet token. Restore the original wrapping key in the private legacy snapshot before retrying.'); }
            if (legacy?.trim() && legacy!==token) {
                throw refusal('A scope has different legacy and current Pushbullet tokens. Reconcile them on the old release; no changes were committed.');
            }
            if (wrapped!==existing) {
                await db.execute(`INSERT INTO ${table} (${tenant?'tenant_id, ':''}setting_key,setting_value) VALUES (${tenant?'?,':''}?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)`,[...params,apiKey,wrapped]);
                converted++;
            }
            if (legacy!=null) await db.execute(`DELETE FROM ${table} WHERE ${where}setting_key=?`,[...params,oldKey]);
        }
    }
    return converted;
}
async function convert(db,snapshot,targetRadius,env) {
    const previous=snapshot.api;
    if (!previous || !snapshot.radius || !targetRadius || !Object.keys(previous).length) {
        throw refusal('Missing the old API/RADIUS deployment inputs. Provide a verified private snapshot from this node.');
    }
    await db.beginTransaction();
    try {
        const [[ready]]=await db.query('SELECT id FROM deployment_env_state WHERE id=1 FOR UPDATE');
        if (ready) { await db.commit(); return {alreadyMigrated:true}; }
        checkNames(previous,env);
        checkNames(snapshot.radius,targetRadius);
        if (previous.RADSEC_PASSPHRASE_ENCRYPTION_KEY && previous.RADSEC_PASSPHRASE_ENCRYPTION_KEY!==env.RADSEC_PASSPHRASE_ENCRYPTION_KEY) {
            throw refusal('RadSec key would change. Restore its previous value before upgrading.');
        }
        if (disabled(previous)!==disabled(env) || !disabled(env) &&
            (previous.HA_ROLE!==env.HA_ROLE || previous.HA_API_TOKEN!==env.HA_API_TOKEN)) {
            throw refusal('HA topology or current token would change. Separate role/token changes from this upgrade.');
        }
        // Replicated writes may serialize either whole settings snapshots or individual tokens.
        // Old queue data must not overwrite the independently rewrapped peer rows after resume.
        const rotated=Boolean(previous.PUSHBULLET_ENCRYPTION_KEY && previous.PUSHBULLET_ENCRYPTION_KEY!==env.RADSEC_PASSPHRASE_ENCRYPTION_KEY);
        if (!disabled(env) && env.HA_ROLE==='primary' && rotated) {
            const [[control]]=await db.query('SELECT paused FROM ha_control_state WHERE id=1 FOR UPDATE');
            const [[queued]]=await db.query(`SELECT id FROM ha_queue WHERE superseded_by_restore_id IS NULL
                AND (LOCATE('pushbullet_api_key',LOWER(query))>0 OR LOCATE('pushbullet_api_key',LOWER(values_json))>0
                  OR LOCATE('pushbullet_access_token',LOWER(query))>0 OR LOCATE('pushbullet_access_token',LOWER(values_json))>0) LIMIT 1`);
            if (Number(control?.paused)!==1 || queued) throw pauseError();
        }
        const [[saml]]=await db.query('SELECT payload FROM saml_configuration WHERE id=1 FOR UPDATE');
        if (!saml) throw refusal('Missing SAML configuration row. Verify the application schema before proceeding.');
        if (saml.payload==null) await db.execute('UPDATE saml_configuration SET payload=? WHERE id=1',[samlPayload(previous)]);
        const [issuers]=await db.query('SELECT tenant_id,ca_certificate,encrypted_ca_key FROM eap_tls_tenants WHERE encrypted_ca_key IS NOT NULL FOR UPDATE');
        let rewrapped=0;
        if (issuers.length && !disabled(env) && env.HA_ROLE!=='primary') {
            throw refusal('The HA standby contains signing keys. Preserve its database and reconcile its prior issuer ownership before upgrading; no keys were removed.');
        }
        for (const row of issuers) {
            const {tenant_id:id,ca_certificate:cert,encrypted_ca_key:sealed}=row;
            let pem, check;
            try {
                const result=openIssuer(env,id,cert,sealed,{upgradeRecovery:{local:previous.EAP_TLS_LOCAL_KEY,raw:previous.EAP_TLS_CA_ENCRYPTION_KEY,
                    ha:previous.HA_API_TOKEN,previousHa:previous.EAP_TLS_PREVIOUS_HA_TOKEN}});
                pem=result.pem;
                if (result.needsRewrap) {
                    const wrapped=wrapIssuer(env,id,cert,pem);
                    check=openIssuer(env,id,cert,wrapped).pem;
                    if (!check.equals(pem)) throw Error('issuer rewrap verification failed');
                    await db.execute('UPDATE eap_tls_tenants SET encrypted_ca_key=? WHERE tenant_id=?',[wrapped,id]);
                    rewrapped++;
                }
            } catch { throw refusal('Cannot preserve an existing EAP-TLS issuer. Supply its original wrapping input in the private legacy snapshot and a valid destination key; do not replace the CA.'); }
            finally { pem?.fill(0); check?.fill(0); }
        }
        const tokens=await pushbullet(db,previous,env);
        await db.execute('INSERT INTO deployment_env_state(id) VALUES (1)');
        await db.commit();
        return {samlImported:saml.payload==null,issuersRewrapped:rewrapped,tokensRewrapped:tokens};
    } catch (error) { await db.rollback(); throw error; }
}

if (require.main===module) (async()=>{
    const mysql=require('mysql2/promise');
    const {json}=require('node:stream/consumers');
    const [snapshot,radius]=await json(process.stdin);
    const db=await mysql.createConnection({host:process.env.DB_HOST,user:process.env.DB_USER,
        password:process.env.DB_PASS,database:process.env.DB_NAME});
    try { console.log('Deployment state migration verified:',JSON.stringify(await convert(db,snapshot,radius,process.env))); }
    finally { await db.end(); }
})().catch(error=>{
    console.error(error?.safe ? error.message : 'Deployment state migration failed. No SQL or deployment values are logged. Check database connectivity, the schema and the private snapshot.');
    process.exitCode=1;
});
module.exports={convert};
