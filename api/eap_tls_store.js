'use strict';
const fs = require('node:fs/promises');
const path = require('node:path');
const {randomBytes, createHash, X509Certificate} = require('node:crypto');
const {EapTlsError,invalidCode,TENANT_POLICY} = require('./eap_tls');
const {generateCa,issueClient,openssl,validPassword,temporary} = require('./eap_tls_pki');
const {isEapTlsHaSource,lockEapTlsHaState,countEapTlsHaUserBindings,assertEapTlsHaCapacity} = require('./ha_eap_tls');
const {openIssuer,wrapIssuer} = require('./eap_tls_keys');
const missingUser=()=>new EapTlsError(404,'User not found in selected tenant');
const hashCode=code=>createHash('sha256').update(code,'ascii').digest();
const asDate=value=>value ? new Date(value instanceof Date ? value : String(value).replace(' ','T')+'Z').toISOString() : null;
const one=async (db,sql,values)=> (await db.execute(sql,values))[0][0];
const tenantState=(db,tenant,lock=false)=>one(db,`SELECT enabled,ca_certificate,encrypted_ca_key,enroll_ttl_minutes,min_bundle_password_length
    FROM eap_tls_tenants WHERE tenant_id=?${lock?' FOR UPDATE':''}`,[tenant]);
const tenantPolicy=row=>({enrollTtlMinutes:row?.enroll_ttl_minutes ?? TENANT_POLICY.enrollTtlMinutes,
    minBundlePasswordLength:row?.min_bundle_password_length ?? TENANT_POLICY.minBundlePasswordLength});

async function transaction(pool, operation, admitGrowth=false) {
    const db=await pool.getConnection();
    try {
        if (admitGrowth) await db.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await db.beginTransaction();
        const haState=admitGrowth ? await lockEapTlsHaState(db) : null;
        const result=await operation(db,haState);
        await db.commit();
        return result;
    } catch (error) {
        try {await db.rollback();} catch {db.destroy();}
        throw error;
    } finally {db.release();}
}
async function publishCa(publicDir, target, certificate) {
    // A public-only volume: both the temporary file and the final file contain only one public PEM.
    const staging=path.join(publicDir,`.ca-${randomBytes(16).toString('hex')}.tmp`);
    let created=false;
    try {
        const handle=await fs.open(staging,'wx',0o644);
        created=true;
        try {await handle.writeFile(certificate,'ascii'); await handle.chmod(0o644); await handle.sync();}
        finally {await handle.close();}
        await fs.rename(staging,target);
        const dir=await fs.open(publicDir,'r');
        try { await dir.sync(); } finally { await dir.close(); }
    } finally { if(created) await fs.rm(staging,{force:true}); }
}
async function verifiedServerCa(serverCertFile,serverCaFile,name) {
    try {
        const [server,trust]=await Promise.all([fs.readFile(serverCertFile,'utf8'),fs.readFile(serverCaFile,'utf8')]);
        const pem=/-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g;
        const anchors=trust.match(pem);
        const chain=server.match(pem);
        if (!chain?.length || !anchors?.length || trust.replace(pem,'').trim() ||
            (name && !new X509Certificate(chain[0]).checkHost(name,{wildcards:false}))) return null;
        const certificates=anchors.map(anchor=>new X509Certificate(anchor));
        if (certificates.some(anchor=>!anchor.ca)) return null;
        const certificate=certificates.map(anchor=>anchor.toString()).join('');
        // Verify the exact public PEM we can return, not a later read after certificate rotation.
        await temporary(async file=>{
            const ca=file('ca.pem'), untrusted=file('server.pem');
            await Promise.all([fs.writeFile(ca,certificate),fs.writeFile(untrusted,chain.join('\n')+'\n')]);
            await openssl(['verify','-purpose','sslserver','-no-CAfile','-no-CApath','-no-CAstore','-trusted',ca,
                '-untrusted',untrusted,...(name ? ['-verify_hostname',name] : []),untrusted]);
        });
        return certificate;
    } catch {return null;}
}
async function trustInfo(env,serverCertFile,serverCaFile) {
    const name=env.SERVER_NAME || env.EAP_TLS_SERVER_NAME;
    const dns=/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
    if (typeof name !== 'string' || !dns.test(name)) return {};
    const certificate=await verifiedServerCa(serverCertFile,serverCaFile,name);
    return certificate ? {serverName:name,serverTrustCertificate:certificate} : {};
}
function createStore({pool,env=process.env,publicDir='/certs_eap_tls',serverCertFile='/certs_shared/server.pem',serverCaFile='/certs_shared/ca.pem'}) {
    const haSource=isEapTlsHaSource(env);
    const standby=env.HA_ENABLED === 'true' && env.HA_ROLE === 'secondary';
    const caPath=tenant=>path.join(publicDir,`tenant-${tenant}.pem`);
    const materialStaged=async (tenant,row)=>Boolean(row?.ca_certificate) &&
        await fs.readFile(caPath(tenant),'ascii').then(pem=>pem===row.ca_certificate,()=>false);
    const lockTenant=(db,id)=>one(db,'SELECT id FROM tenants WHERE id=? FOR UPDATE',[id]);
    // Only growth paths take the HA admission lock. Disable and revoke must work even after an oversized restore.
    const scopedMutation=(tenant,operation,mayGrow=false)=>transaction(pool,async (db,haState)=>{
        if (!await lockTenant(db,tenant)) throw new EapTlsError(404,'Selected tenant not found');
        return operation(db,haState);
    },haSource && mayGrow);
    async function credential(db,tenant,username,lock=false) {
        if (typeof username !== 'string' || !username.length || [...username].length>64 || /[\x00-\x1f\x7f]/.test(username)) return null;
        return one(db,`SELECT c.id,c.username FROM radcheck c
            WHERE c.tenant_id=? AND c.username=? AND BINARY c.username=BINARY ? AND c.attribute='Cleartext-Password'
            AND NOT EXISTS (SELECT 1 FROM mac_auth_devices m WHERE m.tenant_id=c.tenant_id AND m.mac_address=c.username)
            LIMIT 1${lock?' FOR UPDATE':''}`,[tenant,username,username]);
    }
    const userState=(db,tenant,anchor)=>one(db,'SELECT enabled FROM eap_tls_users WHERE tenant_id=? AND BINARY username=BINARY ? AND credential_id=?',
        [tenant,anchor.username,anchor.id]);
    const disabled=(db,tenant,username)=>one(db,`SELECT id FROM radcheck WHERE tenant_id=? AND username=? AND attribute='Auth-Type' AND value='Reject' LIMIT 1 FOR UPDATE`,[tenant,username]);
    async function userResult(db,tenant,anchor) {
        const state=await userState(db,tenant,anchor);
        if (!state) return {enabled:false,certificates:[]};
        const [rows]=await db.execute(`SELECT CAST(id AS CHAR) AS id,fingerprint_sha256,serial,label,expires_at,revoked_at
            FROM eap_tls_certificates WHERE tenant_id=? AND username=? AND BINARY username=BINARY ? ORDER BY id DESC`,
            [tenant,anchor.username,anchor.username]);
        return {enabled:Boolean(state.enabled),certificates:rows.map(row=>({id:row.id,fingerprintSha256:row.fingerprint_sha256,
            serial:row.serial,label:row.label,expiresAt:asDate(row.expires_at),revokedAt:asDate(row.revoked_at)}))};
    }
    async function tenantResult(tenant,row) {
        const caProvisioned=await materialStaged(tenant,row);
        return {enabled:Boolean(row?.enabled), caProvisioned, activationRequiresRadiusReload:caProvisioned,
            ...tenantPolicy(row),
            serverName:null,serverTrustCertificate:null,...await trustInfo(env,serverCertFile,serverCaFile)};
    }
    async function withEligibleEnrollment(code,operation,mayGrow=false) {
        const digest=hashCode(code);
        const lookup=await one(pool,'SELECT tenant_id,username FROM eap_tls_enrollments WHERE token_hash=? AND consumed_at IS NULL AND expires_at>UTC_TIMESTAMP(6)',[digest]);
        if (!lookup) throw invalidCode();
        return transaction(pool,async (db,haState)=>{
            const tenant=lookup.tenant_id;
            // Same tenant lock as settings writes. Recheck the target and take the current policy within the lock.
            if (!await lockTenant(db,tenant)) throw invalidCode();
            const anchor=await credential(db,tenant,lookup.username,true);
            const state=await tenantState(db,tenant,true);
            if (!anchor || !state?.enabled || !(await userState(db,tenant,anchor))?.enabled || await disabled(db,tenant,anchor.username) ||
                !await materialStaged(tenant,state)) throw invalidCode();
            const row=await one(db,`SELECT CAST(id AS CHAR) AS id,label FROM eap_tls_enrollments WHERE token_hash=? AND tenant_id=?
                AND BINARY username=BINARY ? AND consumed_at IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`,[digest,tenant,anchor.username]);
            if (!row) throw invalidCode();
            return operation({db,tenant,anchor,state,row,haState});
        },haSource && mayGrow);
    }
    async function issuer(db,tenant,row,rewrap=true) {
        const {pem,needsRewrap}=openIssuer(env,tenant,row.ca_certificate,row.encrypted_ca_key);
        try {
            if (rewrap && needsRewrap) {
                await db.execute('UPDATE eap_tls_tenants SET encrypted_ca_key=? WHERE tenant_id=?',
                    [wrapIssuer(env,tenant,row.ca_certificate,pem),tenant]);
            }
            return pem;
        } catch (error) {pem.fill(0);throw error;}
    }
    let publicCaVerification;
    return {
        async serverCa() {
            // Coalesce simultaneous public requests; do not cache validation across file changes.
            publicCaVerification ??= verifiedServerCa(serverCertFile,serverCaFile).finally(()=>{publicCaVerification=undefined;});
            const certificate=await publicCaVerification;
            if (!certificate) throw new EapTlsError(503,'RADIUS server CA is unavailable');
            return certificate;
        },
        async settings(tenant) {
            if (standby) {
                const row=await one(pool,`SELECT t.id,r.ca_certificate FROM tenants t
                    LEFT JOIN eap_tls_ha_replica_tenants r ON r.tenant_id=t.id WHERE t.id=?`,[tenant]);
                if (!row) throw new EapTlsError(404,'Selected tenant not found');
                return {readOnly:true,enabled:Boolean(row.ca_certificate),caProvisioned:Boolean(row.ca_certificate),
                    activationRequiresRadiusReload:false,enrollTtlMinutes:null,minBundlePasswordLength:null,
                    serverName:null,serverTrustCertificate:null,...await trustInfo(env,serverCertFile,serverCaFile)};
            }
            const row=await one(pool,`SELECT t.id,e.enabled,e.ca_certificate,e.enroll_ttl_minutes,e.min_bundle_password_length FROM tenants t
                LEFT JOIN eap_tls_tenants e ON e.tenant_id=t.id WHERE t.id=?`,[tenant]);
            if (!row) throw new EapTlsError(404,'Selected tenant not found');
            return tenantResult(tenant,row);
        },
        async setTenant(tenant,{enabled,enrollTtlMinutes,minBundlePasswordLength}) {
            const row=await scopedMutation(tenant,async (db,haState)=>{
                const before=await tenantState(db,tenant);
                if (enabled === true) {
                    if (!await materialStaged(tenant,before)) throw new EapTlsError(409,'Publish the tenant client CA before enabling EAP-TLS');
                    (await issuer(db,tenant,before)).fill(0);
                }
                await db.execute(`INSERT INTO eap_tls_tenants (tenant_id,enabled) VALUES (?,FALSE)
                    ON DUPLICATE KEY UPDATE tenant_id=VALUES(tenant_id)`,[tenant]);
                await db.execute(`UPDATE eap_tls_tenants SET enabled=COALESCE(?,enabled),enroll_ttl_minutes=COALESCE(?,enroll_ttl_minutes),
                    min_bundle_password_length=COALESCE(?,min_bundle_password_length) WHERE tenant_id=?`,
                    [enabled === undefined ? null : Number(enabled),enrollTtlMinutes ?? null,minBundlePasswordLength ?? null,tenant]);
                if (enabled === false) await db.execute('DELETE FROM eap_tls_enrollments WHERE tenant_id=? AND consumed_at IS NULL',[tenant]);
                if (haState && Number(before?.enabled) !== 1) await assertEapTlsHaCapacity(db,haState);
                return tenantState(db,tenant);
            },enabled === true);
            return tenantResult(tenant,row);
        },
        async provisionCa(tenant) {
            const result=await scopedMutation(tenant,async (db,haState)=>{
                const existing=await tenantState(db,tenant);
                let secret;
                try {
                    if (existing?.ca_certificate || existing?.encrypted_ca_key) {
                        secret=await issuer(db,tenant,existing);
                        await publishCa(publicDir,caPath(tenant),existing.ca_certificate);
                        return {...existing,created:false};
                    }
                    const ca=await generateCa(tenant);
                    secret=ca.key;
                    const encrypted=wrapIssuer(env,tenant,ca.certificate,secret);
                    // SQL is the commit point: a leftover file after rollback is not trusted by RADIUS.
                    await publishCa(publicDir,caPath(tenant),ca.certificate);
                    await db.execute(`INSERT INTO eap_tls_tenants (tenant_id,ca_certificate,encrypted_ca_key) VALUES (?,?,?)
                        ON DUPLICATE KEY UPDATE ca_certificate=VALUES(ca_certificate),encrypted_ca_key=VALUES(encrypted_ca_key)`,[tenant,ca.certificate,encrypted]);
                    if (haState && Number(existing?.enabled) === 1) await assertEapTlsHaCapacity(db,haState);
                    return {...existing,ca_certificate:ca.certificate,created:true};
                } finally {if(secret) secret.fill(0);}
            },true);
            return {...await tenantResult(tenant,result),created:result.created};
        },
        async user(tenant,username) {
            return transaction(pool,async db=>{
                const anchor=await credential(db,tenant,username);
                if (!anchor) throw missingUser();
                if (standby) {
                    const [rows]=await db.execute(`SELECT p.fingerprint_sha256,p.serial,p.expires_at
                        FROM eap_tls_ha_replica_certificates p
                        JOIN eap_tls_ha_replica_tenants t ON t.tenant_id=p.tenant_id
                        WHERE p.tenant_id=? AND p.credential_id=? AND BINARY p.username=BINARY ? AND p.expires_at>UTC_TIMESTAMP(6)
                        AND NOT EXISTS (SELECT 1 FROM radcheck r WHERE r.tenant_id=p.tenant_id AND r.username=?
                            AND r.attribute='Auth-Type' AND r.value='Reject') ORDER BY p.fingerprint_sha256`,
                        [tenant,anchor.id,anchor.username,anchor.username]);
                    return {readOnly:true,enabled:rows.length>0,certificates:rows.map(row=>({
                        fingerprintSha256:row.fingerprint_sha256,serial:row.serial,expiresAt:asDate(row.expires_at)}))};
                }
                return userResult(db,tenant,anchor);
            });
        },
        async setUser(tenant,username,enabled) {
            return scopedMutation(tenant,async (db,haState)=>{
                const anchor=await credential(db,tenant,username,true);
                if (!anchor) throw missingUser();
                const before=haState && await countEapTlsHaUserBindings(db,tenant,anchor.username);
                await db.execute('INSERT IGNORE INTO eap_tls_tenants (tenant_id) VALUES (?)',[tenant]);
                await db.execute(`INSERT INTO eap_tls_users (tenant_id,username,credential_id,enabled) VALUES (?,?,?,?)
                    ON DUPLICATE KEY UPDATE enabled=VALUES(enabled)`,[tenant,anchor.username,anchor.id,Number(enabled)]);
                if(!enabled) await db.execute('DELETE FROM eap_tls_enrollments WHERE tenant_id=? AND username=? AND consumed_at IS NULL',[tenant,anchor.username]);
                if (haState && (await countEapTlsHaUserBindings(db,tenant,anchor.username)) > before) await assertEapTlsHaCapacity(db,haState);
                return userResult(db,tenant,anchor);
            },enabled === true);
        },
        async createEnrollment(tenant,username,label) {
            return scopedMutation(tenant,async db=>{
                const anchor=await credential(db,tenant,username,true);
                if (!anchor) throw missingUser();
                const state=await tenantState(db,tenant);
                if (!state?.enabled || !await materialStaged(tenant,state) || !(await userState(db,tenant,anchor))?.enabled || await disabled(db,tenant,anchor.username)) {
                    throw new EapTlsError(409,'EAP-TLS is not available for this user');
                }
                (await issuer(db,tenant,state)).fill(0);
                await db.execute(`DELETE FROM eap_tls_enrollments WHERE tenant_id=? AND username=? AND consumed_at IS NULL AND expires_at<=UTC_TIMESTAMP(6)`,[tenant,anchor.username]);
                const code=randomBytes(32).toString('base64url');
                const digest=hashCode(code);
                await db.execute(`INSERT INTO eap_tls_enrollments (tenant_id,username,token_hash,label,expires_at)
                    VALUES (?,?,?,?,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL ? MINUTE))`,[tenant,anchor.username,digest,label,state.enroll_ttl_minutes]);
                const row=await one(db,'SELECT expires_at FROM eap_tls_enrollments WHERE token_hash=?',[digest]);
                return {code,expiresAt:asDate(row.expires_at)};
            });
        },
        async enrollmentPolicy(code) {
            return withEligibleEnrollment(code,async ({db,tenant,state})=>{
                (await issuer(db,tenant,state,false)).fill(0);
                return {minBundlePasswordLength:state.min_bundle_password_length};
            });
        },
        async redeem(code,password) {
            return withEligibleEnrollment(code,async ({db,tenant,anchor,state,row,haState})=>{
                const min=state.min_bundle_password_length;
                if (!validPassword(password,min)) throw new EapTlsError(400,`Bundle password must have at least ${min} characters (up to 128 bytes, no control characters)`,min);
                let secret;
                try {
                    secret=await issuer(db,tenant,state);
                    const issued=await issueClient(state.ca_certificate,secret,anchor.username,password,min);
                    const [update]=await db.execute('UPDATE eap_tls_enrollments SET consumed_at=UTC_TIMESTAMP(6) WHERE id=? AND consumed_at IS NULL AND expires_at>UTC_TIMESTAMP(6)',[row.id]);
                    if (update.affectedRows!==1) throw invalidCode();
                    await db.execute(`INSERT INTO eap_tls_certificates (tenant_id,username,enrollment_id,fingerprint_sha256,serial,label,expires_at)
                        VALUES (?,?,?,?,?,?,?)`,[tenant,anchor.username,row.id,issued.fingerprint,issued.serial,row.label,issued.expiresAt.slice(0,19).replace('T',' ')]);
                    if (haState) await assertEapTlsHaCapacity(db,haState);
                    return issued.bundle;
                } finally {if(secret) secret.fill(0);}
            },true);
        },
        async revoke(tenant,username,id) {
            return scopedMutation(tenant,async db=>{
                const anchor=await credential(db,tenant,username,true);
                if(!anchor) throw missingUser();
                const row=await one(db,`SELECT id FROM eap_tls_certificates WHERE id=? AND tenant_id=? AND BINARY username=BINARY ? FOR UPDATE`,[id,tenant,anchor.username]);
                if(!row) throw new EapTlsError(404,'Certificate not found');
                await db.execute('UPDATE eap_tls_certificates SET revoked_at=COALESCE(revoked_at,UTC_TIMESTAMP(6)) WHERE id=? AND tenant_id=?',[id,tenant]);
            });
        }
    };
}
module.exports={createStore};
