'use strict';
const fs=require('node:fs/promises');
const path=require('node:path');
const {randomUUID}=require('node:crypto');
const {CLIENT_PEM,syncDir}=require('./backup_pki_files');
const {projection}=require('./ha_log_retention_rows');

const ROOT='/certs_radsec';
// A signed TINYINT holding only 0/1 on existing rows. A tombstone preserves
// the immutable serial, original revocation, and legacy client/proxy links.
const PURGED=-1;
const isPurged=row=>Number(row?.private_material_available)===PURGED;
const marker=' /* radsec-credential-purge-v1 */';
const mark=`UPDATE radsec_credential_sets SET private_material_available=${PURGED},revoked_at=COALESCE(revoked_at,?),revoked_reason=COALESCE(revoked_reason,?),label=? WHERE id=? AND tenant_id=? AND serial=? AND certificate_path=?${marker}`;
const isPurgeWrite=sql=>typeof sql==='string' && sql.endsWith(marker);
const isPurgeMarker=sql=>sql===mark;
function purgeMarkerIdentity(values) {
    const [,,,id,tenant_id,serial,certificate_path]=values;
    return {id,tenant_id,serial,certificate_path};
}
const abort=(status,message)=>Object.assign(new Error(message),{status});

function relativeArtifacts(row) {
    const leaf=typeof row.certificate_path==='string' && row.certificate_path.slice(ROOT.length+1);
    if(!leaf || row.certificate_path!==`${ROOT}/${leaf}` || !leaf.startsWith(`tenant-${row.tenant_id}/`) || !CLIENT_PEM.test(leaf)) return [];
    const stem=leaf.slice(0,-4);
    return [leaf,...['.key','.p12','.fullchain.pem'].map(ext=>stem+ext)];
}
function excludedPurgeFiles(sets) {
    const stillOwned=new Set(sets.filter(row=>!isPurged(row)).map(row=>row.certificate_path));
    return new Set(sets.filter(row=>isPurged(row)&&!stillOwned.has(row.certificate_path)).flatMap(relativeArtifacts));
}
function assertPurgeContinuity(current,incoming) {
    const identity=row=>JSON.stringify([String(row.id),String(row.tenant_id),row.serial,row.certificate_path]);
    const retained=new Set(incoming.filter(row=>isPurged(row)&&row.revoked_at).map(identity));
    if(current.some(row=>isPurged(row)&&!retained.has(identity(row))))
        throw Object.assign(new Error('The backup predates a permanent RadSec credential removal. Use a newer certificate-inclusive backup for in-place restore.'),{code:'PKI_RADSEC_PURGE',status:409});
}
async function cleanupPurgeFiles(query,identity,invalidate=()=>{}) {
    const [rows]=await query('SELECT tenant_id,certificate_path,private_material_available FROM radsec_credential_sets WHERE certificate_path=?',[identity.certificate_path]);
    if(!rows.length || rows.some(row=>!isPurged(row))) return;
    const files=relativeArtifacts(identity).map(name=>path.join(ROOT,name));
    if(!files.length) return;
    invalidate(files);
    const dir=path.dirname(files[0]);
    try { if(await fs.realpath(dir)!==dir) throw new Error('Untrusted RadSec artifact directory'); }
    catch(error) { if(error.code==='ENOENT')return; throw error; }
    for(const file of files) {
        try { await fs.unlink(file); }
        catch(error) { if(error.code!=='ENOENT') throw error; }
    }
    await syncDir(dir);
}

async function purgeRevoked(conn,set,tenantId,req,replicate) {
    const scoped=[set.id,tenantId,set.serial,set.certificate_path];
    const [legacy]=await conn.query('SELECT credential_set_id,serial,common_name,certificate_path FROM radsec_clients WHERE tenant_id=? AND (credential_set_id=? OR serial=?) FOR UPDATE',[tenantId,set.id,set.serial]);
    if(legacy.some(row=>row.serial!==set.serial || row.common_name!==set.common_name || row.certificate_path!==set.certificate_path ||
        (row.credential_set_id!=null&&String(row.credential_set_id)!==String(set.id))))
        throw abort(409,'The revoked credential has inconsistent legacy links; no material was removed');
    if(!relativeArtifacts({...set,tenant_id:tenantId}).length) throw abort(409,'The revoked credential has an invalid certificate path');
    const [[shared]]=await conn.query(`SELECT id FROM radsec_credential_sets WHERE certificate_path=? AND id<>? AND private_material_available<>${PURGED} LIMIT 1`,[set.certificate_path,set.id]);
    if(shared) throw abort(409,'The revoked credential shares a certificate path; no material was removed');
    const replay=(sql,values)=>conn.query('INSERT INTO ha_queue (query,values_json,insert_id) VALUES (?,?,NULL)',[sql,JSON.stringify(values)]);
    const publicWrite=async(sql,values)=>{
        await conn.query(sql,values,{isSync:true});
        if(replicate) await replay(sql,values);
    };
    // The envelope is local only, including on a formerly active primary.
    await conn.execute('DELETE FROM radsec_client_exports WHERE credential_set_id=?',[set.id]);
    if(isPurged(set)) return;
    // Keep the old label in the audit event, not in the tenant's unique label slot.
    await publicWrite(mark,[set.revoked_at,set.revoked_reason,`Removed ${set.id} ${randomUUID()}`,...scoped]);
    await publicWrite(`UPDATE radsec_clients c JOIN radsec_credential_sets s ON s.tenant_id=c.tenant_id AND s.serial=c.serial AND s.certificate_path=c.certificate_path
        SET c.revoked_at=COALESCE(c.revoked_at,s.revoked_at),c.credential_set_id=s.id
        WHERE s.id=? AND s.tenant_id=? AND s.serial=? AND s.certificate_path=? AND s.private_material_available=${PURGED}${marker}`,scoped);
    await publicWrite(`UPDATE radsec_proxy_enrollments e JOIN radsec_clients c ON c.id=e.radsec_client_id AND c.tenant_id=e.tenant_id
        JOIN radsec_credential_sets s ON s.id=c.credential_set_id AND s.tenant_id=c.tenant_id AND s.serial=c.serial
        SET e.revoked_at=COALESCE(e.revoked_at,s.revoked_at),e.revoked_reason=COALESCE(e.revoked_reason,'Credential permanently removed after revocation')
        WHERE s.id=? AND s.tenant_id=? AND s.serial=? AND s.certificate_path=? AND s.private_material_available=${PURGED}${marker}`,scoped);
    await publicWrite(`DELETE a FROM radsec_credential_set_nas a JOIN radsec_credential_sets s ON s.id=a.credential_set_id
        WHERE s.id=? AND s.tenant_id=? AND s.serial=? AND s.certificate_path=? AND s.private_material_available=${PURGED}${marker}`,scoped);
    // The legacy table stores only the most recently generated credential's
    // passphrase per NAS. Do not touch it if a successor NAS leaf exists.
    await publicWrite(`DELETE p FROM radsec_nas_passphrases p JOIN radsec_clients c ON c.tenant_id=p.tenant_id AND c.nas_id=p.nas_id
        JOIN radsec_credential_sets s ON s.id=c.credential_set_id AND s.tenant_id=c.tenant_id AND s.serial=c.serial
        LEFT JOIN radsec_clients newer ON newer.tenant_id=c.tenant_id AND newer.nas_id=c.nas_id AND newer.id>c.id
        WHERE s.id=? AND s.tenant_id=? AND s.serial=? AND s.certificate_path=? AND s.private_material_available=${PURGED} AND newer.id IS NULL${marker}`,scoped);
    const {auditInsert}=require('./ha_write_capture');
    await conn.query(auditInsert,[req.admin.username,req.origin,`Permanently removed revoked RadSec credential ${set.id}`,'success',
        JSON.stringify({label:set.label,serial:set.serial}),String(req.ip||'').slice(0,50),tenantId],{isSync:true});
    if(replicate) {
        const [[entry]]=await conn.query(`SELECT ${projection('admin_audit_log')} FROM admin_audit_log WHERE id=LAST_INSERT_ID()`);
        const keys=Object.keys(entry);
        await replay(`INSERT INTO admin_audit_log (${keys.join(', ')}) VALUES (${keys.map(()=>'?').join(', ')})`,Object.values(entry));
    }
}
async function removePeerPurgeEnvelope(conn,values) {
    const {id,tenant_id,serial,certificate_path}=purgeMarkerIdentity(values);
    // No envelope is transmitted, and a mixed-version standby may not have
    // the local-only table at all. Public SQL still replays there.
    try {
        await conn.query(`DELETE x FROM radsec_client_exports x JOIN radsec_credential_sets s ON s.id=x.credential_set_id
            WHERE s.id=? AND s.tenant_id=? AND s.serial=? AND s.certificate_path=? AND s.private_material_available=${PURGED}`,[id,tenant_id,serial,certificate_path]);
    } catch (error) { if(error.code!=='ER_NO_SUCH_TABLE')throw error; }
}
async function staleFullSyncRow(conn,sql,values) {
    // Match only the existing Full Sync sender's upsert shape, not ordinary
    // RadSec CRUD replay. A snapshot queued concurrently with purge can be stale.
    const match=/^INSERT INTO (radsec_credential_sets|radsec_credential_set_nas|radsec_clients|radsec_proxy_enrollments|radsec_nas_passphrases) \(([a-z_, ]+)\) VALUES \([?, ]+\) ON DUPLICATE KEY UPDATE (.+)$/.exec(sql);
    if(!match) return false;
    const [,table,columns,updates]=match, names=columns.split(', ');
    if(names.length!==values.length || updates!==names.map(key=>`${key}=VALUES(${key})`).join(', ')) return false;
    const row=Object.fromEntries(names.map((key,i)=>[key,values[i]]));
    let lookup,params;
    if(table==='radsec_credential_sets') {
        lookup='SELECT private_material_available FROM radsec_credential_sets WHERE id=? OR serial=?';
        params=[row.id,row.serial];
    } else if(table==='radsec_credential_set_nas') {
        lookup='SELECT private_material_available FROM radsec_credential_sets WHERE id=?'; params=[row.credential_set_id];
    } else if(table==='radsec_clients') {
        lookup='SELECT private_material_available FROM radsec_credential_sets WHERE id=? OR (tenant_id=? AND serial=?)';
        params=[row.credential_set_id,row.tenant_id,row.serial];
    } else if(table==='radsec_proxy_enrollments') {
        lookup='SELECT s.private_material_available FROM radsec_credential_sets s JOIN radsec_clients c ON c.credential_set_id=s.id AND c.tenant_id=s.tenant_id WHERE c.id=? AND c.tenant_id=?';
        params=[row.radsec_client_id,row.tenant_id];
    } else {
        lookup=`SELECT s.private_material_available FROM radsec_clients c LEFT JOIN radsec_credential_sets s ON c.credential_set_id=s.id AND c.tenant_id=s.tenant_id
            WHERE c.tenant_id=? AND c.nas_id=? ORDER BY c.id DESC LIMIT 1`;
        params=[row.tenant_id,row.nas_id];
    }
    const [found]=await conn.query(lookup,params);
    return found.some(isPurged);
}
module.exports={PURGED,PURGE_SQL_TAG:marker,isPurged,isPurgeWrite,isPurgeMarker,purgeMarkerIdentity,purgeRevoked,excludedPurgeFiles,cleanupPurgeFiles,removePeerPurgeEnvelope,assertPurgeContinuity,staleFullSyncRow};
