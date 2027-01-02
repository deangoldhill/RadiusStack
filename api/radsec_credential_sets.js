'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {ensureKey,sealExport,openExport,unpack,verifyExport,readCertificate,legacyExport,convertPrivateArtifact,retainedCertificate}=require('./radsec_client_exports');
const {syncDir}=require('./backup_pki_files');
const {PURGED,purgeRevoked,cleanupPurgeFiles}=require('./radsec_credential_purge');
const run = promisify(execFile);
const PKI = '/certs_radsec';
const MAX_ASSIGNMENTS = 256;
const base = '/api/radsec/credential-sets';
const positive = value => /^[1-9][0-9]{0,18}$/.test(String(value)) && BigInt(value) <= 9223372036854775807n;
const tenantOf = req => req.tenantScope?.enabled && positive(req.tenantScope.tenantId) ? Number(req.tenantScope.tenantId) : null;
const abort = (status, message) => Object.assign(new Error(message), {status});
const formats = new Set(['p12','pem']);
function requestedNas(ids) {
    if (!Array.isArray(ids) || ids.length > MAX_ASSIGNMENTS || ids.some(id => !positive(id))) throw abort(400, 'Invalid NAS selection');
    return [...new Set(ids.map(String))].sort();
}
function issueInput(body) {
    const label = typeof body?.label === 'string' ? body.label.trim() : '';
    if (!label || label.length > 128 || /[\x00-\x1f\x7f]/.test(label)) throw abort(400, 'Enter a credential label of up to 128 characters');
    if (body.format!==undefined && !formats.has(body.format)) throw abort(400, 'Invalid client delivery format');
    return label;
}

async function issueArtifacts(tenantId) {
    const dir = path.join(PKI, `tenant-${tenantId}`);
    const ca = path.join(dir, 'ca.pem'), caKey = path.join(dir, 'ca.key');
    for (const source of [ca, caKey]) {
        if (!await fs.lstat(source).then(s=>s.isFile(),error=>{if(error.code==='ENOENT')return false;throw error;}))
            throw abort(409, 'Provision the tenant RadSec CA first');
    }
    const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'radiusstack-radsec-client-'));
    const secret = crypto.randomBytes(24).toString('base64url');
    const nonce = crypto.randomBytes(16).toString('hex');
    const name = `nas-0-${nonce}`; // Compatible leaf namespace; no owning NAS.
    const serial = crypto.randomBytes(20); serial[0] = (serial[0] & 0x3f) | 0x40;
    const serialHex = serial.toString('hex');
    const o = args=>run('openssl',args,{cwd:temp,env:{...process.env,RADSEC_DOWNLOAD_PASSWORD:secret},maxBuffer:1024*1024});
    const password = 'env:RADSEC_DOWNLOAD_PASSWORD';
    try {
        await o(['genpkey','-algorithm','RSA','-aes-256-cbc','-pass',password,'-pkeyopt','rsa_keygen_bits:2048','-out','key.pem']);
        await o(['req','-new','-key','key.pem','-passin',password,'-subj',`/O=RadiusStack Tenant ${tenantId}/CN=${name}`,'-out','client.csr']);
        await fs.writeFile(path.join(temp,'leaf.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n',{mode:0o600});
        await o(['x509','-req','-sha256','-days','3650','-in','client.csr','-CA',ca,'-CAkey',caKey,'-set_serial',`0x${serialHex}`,'-extfile','leaf.ext','-out','leaf.pem']);
        const pem = await fs.readFile(path.join(temp,'leaf.pem'));
        const chain=Buffer.concat([pem,await fs.readFile(ca)]);
        await o(['pkcs12','-export','-out','client.p12','-inkey','key.pem','-passin',password,'-in','leaf.pem','-certfile',ca,'-passout',password]);
        const privateArtifact=await fs.readFile(path.join(temp,'client.p12'));
        const material={format:'p12',passphrase:secret,certificate_chain:chain.toString('base64'),private_artifact:privateArtifact.toString('base64')};
        privateArtifact.fill(0);
        await verifyExport({serial:serialHex},material,pem);
        const clients = path.join(dir,'clients');
        await fs.mkdir(clients,{mode:0o700,recursive:true});
        const certificatePath = path.join(clients,`0-${nonce}.pem`);
        const handle=await fs.open(certificatePath,'wx',0o644);
        try {
            try { await handle.writeFile(pem); await handle.sync(); }
            finally { await handle.close(); }
            await syncDir(clients);
            await syncDir(dir);
        } catch (error) {
            await fs.rm(certificatePath,{force:true}).catch(()=>{});
            throw error;
        }
        return {serial:serialHex,name,material,certificatePath};
    } finally { await fs.rm(temp,{recursive:true,force:true}); }
}

function registerCredentialSetRoutes(app, pool, requireApiAuth, auditLog, decryptNasPassphrase, invalidateNasArtifacts) {
    const wrap = (handler,read=false) => [(req,res,next)=>{res.set('Cache-Control','no-store');next();},requireApiAuth('settings',read?'read-only':'read-write'),async (req,res)=>{
        const tenantId=tenantOf(req);
        if (!tenantId) return res.status(403).json({error:'Select a tenant to manage RadSec client credentials'});
        try { return await handler(req,res,tenantId); }
        catch (error) {
            if (error.status) return res.status(error.status).json({error:error.message});
            if (['RADSEC_EXPORT_KEY','RADSEC_EXPORT_INTEGRITY'].includes(error.code)) return res.status(503).json({error:error.message});
            if (error.code==='ER_DUP_ENTRY') return res.status(409).json({error:'Use a label not already used in this tenant'});
            console.error('RadSec credential operation failed', error.code || 'unknown');
            return res.status(500).json({error:'RadSec credential operation failed'});
        }
    }];
    async function transact(tenantId, action, lockHa=false) {
        const conn=await pool.getConnection();
        try {
            await conn.beginTransaction();
            if(lockHa) {
                const [[control]]=await conn.query('SELECT id FROM ha_control_state WHERE id=1 FOR UPDATE');
                if(!control) throw abort(503,'HA control state is unavailable');
            }
            const [[tenant]]=await conn.query('SELECT id FROM tenants WHERE id=? FOR UPDATE',[tenantId]);
            if (!tenant) throw abort(404,'Tenant no longer exists');
            const result=await action(conn);
            await conn.commit();
            return result;
        } catch(error) { await conn.rollback().catch(()=>{}); throw error; }
        finally { conn.release(); }
    }
    async function log(req, text) {
        // A committed change must not be reported as rolled back if audit storage fails.
        try { await auditLog(req.admin.username,req.origin,text,'success','',req.ip,req.tenantScope); }
        catch { console.error('Failed to write RadSec credential audit event'); }
    }
    async function getSet(conn,id,tenantId,live=true) {
        if (!positive(id)) throw abort(400,'Invalid credential ID');
        const [[set]]=await conn.query(`SELECT CAST(id AS CHAR) AS id,label,DATE_FORMAT(revoked_at,'%Y-%m-%d %H:%i:%s') AS revoked_at,
            revoked_reason,serial,common_name,certificate_path,private_material_available FROM radsec_credential_sets WHERE id=? AND tenant_id=?
            ${live?`AND revoked_at IS NULL AND private_material_available<>${PURGED}`:''} FOR UPDATE`,[id,tenantId]);
        if (!set) throw abort(404,'Credential not found or already revoked');
        return set;
    }
    const nasFields='n.id,n.nasname,n.shortname,n.radsec_enabled';
    async function assignments(conn, id, tenantId) {
        const [rows]=await conn.query(`SELECT ${nasFields} FROM radsec_credential_set_nas a JOIN nas n ON n.id=a.nas_id AND n.tenant_id=? WHERE a.credential_set_id=? ORDER BY n.id FOR UPDATE`,[tenantId,id]);
        return rows;
    }
    async function selectedNas(conn, ids, tenantId) {
        if (!ids.length) return [];
        const [rows]=await conn.query(`SELECT ${nasFields} FROM nas n WHERE n.id IN (?) AND n.tenant_id=? AND n.radsec_enabled=1 ORDER BY n.id FOR UPDATE`,[ids,tenantId]);
        if (rows.length!==ids.length) throw abort(404,'A selected NAS is not RadSec-enabled in this tenant');
        return rows;
    }
    async function attach(conn, setId, nasId, username) {
        await conn.query('INSERT IGNORE INTO radsec_credential_set_nas (credential_set_id,nas_id,assigned_by) VALUES (?,?,?)',[setId,nasId,username]);
    }
    async function mint(req,res,tenantId,originalId) {
        const label=issueInput(req.body);
        ensureKey();
        let artifacts, committed=false;
        try {
            const outcome=await transact(tenantId,async conn=>{
                const [[setting]]=await conn.query("SELECT setting_value FROM tenant_settings WHERE tenant_id=? AND setting_key='radsec_enabled' FOR UPDATE",[tenantId]);
                if (!['true','1'].includes(setting?.setting_value)) throw abort(409,'Enable RadSec for this tenant first');
                const old=originalId&&await getSet(conn,originalId,tenantId);
                const assigned=old?await assignments(conn,old.id,tenantId):await selectedNas(conn,requestedNas(req.body.nas_ids ?? []),tenantId);
                artifacts=await issueArtifacts(tenantId);
                const create='INSERT INTO radsec_credential_sets (tenant_id,label,serial,common_name,certificate_path,private_material_available) VALUES (?,?,?,?,?,1)';
                const values=[tenantId,label,artifacts.serial,artifacts.name,artifacts.certificatePath];
                await conn.query(create,values,{isSync:true});
                const [[{id}]]=await conn.query('SELECT CAST(LAST_INSERT_ID() AS CHAR) AS id');
                const envelope=sealExport({id,tenant_id:tenantId,serial:artifacts.serial},artifacts.material);
                await conn.execute('INSERT INTO radsec_client_exports (credential_set_id,envelope) VALUES (?,?)',[id,envelope]);
                // Queue only public metadata, and only if mint commits.
                const replicated=process.env.HA_ENABLED==='true' && global.haRole==='primary';
                const queue=(sql,params,insertId=null)=>conn.query('INSERT INTO ha_queue (query,values_json,insert_id) VALUES (?,?,?)',[sql,JSON.stringify(params),insertId]);
                if (replicated) await queue(create,values,id);
                for (const row of assigned) {
                    const sql='INSERT IGNORE INTO radsec_credential_set_nas (credential_set_id,nas_id,assigned_by) VALUES (?,?,?)';
                    const params=[id,row.id,req.admin.username];
                    await conn.query(sql,params,{isSync:true});
                    if (replicated) await queue(sql,params);
                }
                return {id,assigned};
            });
            committed=true;
            await log(req,originalId?`Issued RadSec credential ${outcome.id} to overlap ${originalId}`:`Issued RadSec credential ${outcome.id}`);
            return res.status(201).json({id:outcome.id,label,assigned_nas:outcome.assigned,...available('p12',true)});
        } finally {
            if (!committed && artifacts) {
                // The DB may have committed if an ACK was lost. An unreferenced
                // public leaf is harmless; never remove one a committed row needs.
                try {
                    const [[saved]]=await pool.query('SELECT id FROM radsec_credential_sets WHERE tenant_id=? AND serial=?',[tenantId,artifacts.serial]);
                    if (!saved) await fs.rm(artifacts.certificatePath,{force:true});
                } catch { console.error('Could not check an unreferenced RadSec public certificate'); }
            }
        }
    }
    const names={certificate:'radsec-client-certificate.pem',p12:'radsec-client.p12','private-key':'radsec-client-private-key.pem'};
    function available(format,stored,hasCertificate=true) {
        const files=format?['p12','private-key']:[];
        if(hasCertificate) files.splice(format?1:0,0,'certificate');
        return {downloads:files.map(artifact=>({artifact,name:names[artifact]})),passphrase_available:!!format,
            private_status:stored?'stored':format?'verified-legacy':hasCertificate?'public-only':'unavailable'};
    }
    async function downloadSet(req,tenantId,includePrivate=false) {
        if (!positive(req.params.id)) throw abort(400,'Invalid credential ID');
        const [[set]]=await pool.query(`SELECT CAST(s.id AS CHAR) AS id,s.tenant_id,s.serial,s.certificate_path,s.revoked_at,s.common_name,s.private_material_available
            ${includePrivate?',x.envelope':''} FROM radsec_credential_sets s
            ${includePrivate?'LEFT JOIN radsec_client_exports x ON x.credential_set_id=s.id':''}
            WHERE s.id=? AND s.tenant_id=? AND s.private_material_available<>${PURGED}`,[req.params.id,tenantId]);
        if(!set) throw abort(404,'Credential not found');
        return set;
    }
    async function privateExport(set,cert) {
        if(set.envelope) {
            const material=unpack(openExport(set,set.envelope));
            return {...material,stored:true,certificate:retainedCertificate(set,material.chain)};
        }
        return cert ? legacyExport(pool,set,cert,decryptNasPassphrase) : null;
    }
    function sendArtifact(res,name,content) {
        const clear=()=>content.fill(0);
        res.once('finish',clear); res.once('close',clear);
        return res.attachment(name).type('application/octet-stream').send(content);
    }
    app.get(base,...wrap(async (req,res,tenantId)=>{
        const [rows]=await pool.query(`SELECT CAST(s.id AS CHAR) id,s.label,s.serial,s.common_name,s.created_at,s.revoked_at,s.revoked_reason,s.private_material_available,
            n.id AS nas_id,n.nasname,n.shortname,n.radsec_enabled
            FROM radsec_credential_sets s LEFT JOIN radsec_credential_set_nas a ON a.credential_set_id=s.id
            LEFT JOIN nas n ON n.id=a.nas_id AND n.tenant_id=s.tenant_id WHERE s.tenant_id=? AND s.private_material_available<>${PURGED} ORDER BY s.id DESC,n.id`,[tenantId]);
        const sets=new Map();
        for (const {nas_id,nasname,shortname,radsec_enabled,...set} of rows) {
            if (!sets.has(set.id)) sets.set(set.id,{...set,assigned_nas:[]});
            if (nas_id!=null) sets.get(set.id).assigned_nas.push({id:nas_id,nasname,shortname,radsec_enabled});
        }
        const [nas]=await pool.query(`SELECT ${nasFields} FROM nas n WHERE n.tenant_id=? ORDER BY n.shortname,n.id`,[tenantId]);
        return res.json({credential_sets:[...sets.values()],nas,writable:!(process.env.HA_ENABLED==='true'&&global.haRole==='secondary')});
    },true));
    app.post(base,...wrap((req,res,tenantId)=>mint(req,res,tenantId)));
    app.post(base+'/:id/rotate',...wrap((req,res,tenantId)=>mint(req,res,tenantId,req.params.id)));
    app.post(base+'/:id/assign-nas',...wrap(async (req,res,tenantId)=>{
        const ids=requestedNas(req.body?.nas_ids ?? [req.body?.nas_id]);
        if (!ids.length) throw abort(400,'Select at least one NAS');
        const affected=await transact(tenantId,async conn=>{
            const set=await getSet(conn,req.params.id,tenantId);
            const selected=await selectedNas(conn,ids,tenantId);
            const old=await assignments(conn,set.id,tenantId);
            if (new Set([...old.map(n=>String(n.id)),...ids]).size>MAX_ASSIGNMENTS) throw abort(409,'This credential already has the maximum number of NAS assignments');
            for (const row of selected) await attach(conn,set.id,row.id,req.admin.username);
            return selected;
        });
        await log(req,`Assigned RadSec credential ${req.params.id} to NAS ${ids.join(',')}`);
        return res.json({success:true,affected_nas:affected});
    }));
    app.delete(base+'/:id/assign-nas/:nasId',...wrap(async (req,res,tenantId)=>{
        const {id,nasId}=req.params;
        if (!positive(nasId)) throw abort(400,'Invalid NAS ID');
        await transact(tenantId,async conn=>{
            const set=await getSet(conn,id,tenantId);
            if (!(await assignments(conn,set.id,tenantId)).some(row=>String(row.id)===nasId)) throw abort(404,'NAS assignment not found');
            await conn.query('DELETE FROM radsec_credential_set_nas WHERE credential_set_id=? AND nas_id=?',[set.id,nasId]);
        });
        await log(req,`Unassigned RadSec credential ${id} from NAS ${nasId}`);
        return res.json({success:true});
    }));
    app.delete(base+'/:id',...wrap(async (req,res,tenantId)=>{
        const expected=requestedNas(req.body?.expected_nas_ids);
        const affected=await transact(tenantId,async conn=>{
            const set=await getSet(conn,req.params.id,tenantId);
            const rows=await assignments(conn,set.id,tenantId);
            if (JSON.stringify(expected)!==JSON.stringify(rows.map(row=>String(row.id)).sort())) throw abort(409,'NAS assignments changed. Refresh before confirming revocation');
            await conn.query("UPDATE radsec_credential_sets SET revoked_at=NOW(),revoked_reason='Revoked via Settings' WHERE id=? AND tenant_id=?",[set.id,tenantId]);
            await conn.query('UPDATE radsec_clients SET revoked_at=COALESCE(revoked_at,NOW()) WHERE tenant_id=? AND serial=?',[tenantId,set.serial]);
            await conn.query("UPDATE radsec_proxy_enrollments SET revoked_at=NOW(),revoked_reason='Credential revoked via Settings' WHERE tenant_id=? AND revoked_at IS NULL AND radsec_client_id IN (SELECT id FROM radsec_clients WHERE tenant_id=? AND serial=?)",[tenantId,tenantId,set.serial]);
            return rows;
        });
        await log(req,`Revoked RadSec credential ${req.params.id}`);
        return res.json({success:true,affected_nas:affected});
    }));
    app.delete(base+'/:id/purge',...wrap(async (req,res,tenantId)=>{
        if(req.body?.confirm!=='DELETE_REVOKED') throw abort(400,'Type DELETE_REVOKED to confirm permanent removal');
        const replicate=process.env.HA_ENABLED==='true'&&global.haRole==='primary';
        const identity=await transact(tenantId,async conn=>{
            const set=await getSet(conn,req.params.id,tenantId,false);
            if(!set.revoked_at) throw abort(409,'Revoke the credential before permanently removing it');
            await purgeRevoked(conn,set,tenantId,req,replicate);
            return {tenant_id:tenantId,certificate_path:set.certificate_path};
        },replicate);
        try { await cleanupPurgeFiles(pool.query.bind(pool),identity,invalidateNasArtifacts); }
        catch {
            console.error('Revoked RadSec credential was removed but local file cleanup needs retry');
            return res.json({success:true,cleanup_pending:true});
        }
        return res.json({success:true});
    }));
    app.get(base+'/:id/artifacts',...wrap(async (req,res,tenantId)=>{
        const set=await downloadSet(req,tenantId,true), cert=await readCertificate(set);
        try {
            const material=await privateExport(set,cert);
            const result=available(material?.format,material?.stored,!!(cert||material?.certificate));
            if (!material && set.private_material_available && /^nas-0-[a-f0-9]{32}$/.test(set.common_name)) result.private_status='not-on-node';
            return res.json({...result,revoked:!!set.revoked_at});
        } catch (error) {
            if (!['RADSEC_EXPORT_KEY','RADSEC_EXPORT_INTEGRITY'].includes(error.code)) throw error;
            return res.json({...available(null,false,!!cert),revoked:!!set.revoked_at,private_status:'storage-error'});
        }
    }));
    app.get(base+'/:id/download/certificate',...wrap(async (req,res,tenantId)=>{
        let cert=await readCertificate(await downloadSet(req,tenantId));
        if(!cert) {
            const set=await downloadSet(req,tenantId,true);
            if(set.envelope) cert=(await privateExport(set,null))?.certificate;
        }
        if(!cert) throw abort(404,'Public certificate is not stored on this node');
        return sendArtifact(res,names.certificate,Buffer.from(cert.leaf.toString()));
    },true));
    app.get(base+'/:id/download/:artifact',...wrap(async (req,res,tenantId)=>{
        const artifact=req.params.artifact;
        if(!['p12','private-key'].includes(artifact)) throw abort(404,'Unknown RadSec client artifact');
        const set=await downloadSet(req,tenantId,true);
        const cert=await readCertificate(set);
        const material=await privateExport(set,cert);
        if(!material) throw abort(404,'This artifact is not available on this node');
        const content=await convertPrivateArtifact(material,artifact,material.certificate||cert);
        await log(req,`Downloaded RadSec client artifact ${artifact} for credential ${set.id}`);
        return sendArtifact(res,names[artifact],content);
    }));
    app.get(base+'/:id/passphrase',...wrap(async (req,res,tenantId)=>{
        const set=await downloadSet(req,tenantId,true);
        const material=await privateExport(set,set.envelope?null:await readCertificate(set));
        if(!material) throw abort(404,'No verified passphrase is stored for this credential on this node');
        await log(req,`Disclosed RadSec client passphrase for credential ${set.id}`);
        return res.json({passphrase:material.passphrase});
    }));
}
module.exports={registerCredentialSetRoutes};
