'use strict';
const {createHash} = require('node:crypto');
const PREFIX='HA_CONFIG_SYNC_V1:';
const RUN=/^[a-f0-9]{32}$/;
const marker=/^HA_CONFIG_SYNC_V1:([a-f0-9]{32}):([a-z_]+)$/;
const MAX_ITEMS=100, MAX_BYTES=512*1024;
const spec=(table,columns,key,identity,extra={})=>({table,columns:columns.split(' '),key:key.split(' '),identity:identity.split(' '),...extra});
const nasProtected=`(nas.radsec_enabled<>0 OR nas.downstream_destination_id IS NOT NULL OR ${
  ['radsec_clients','radsec_credential_set_nas','radsec_proxy_enrollments','radsec_nas_passphrases']
    .map(table=>`EXISTS (SELECT 1 FROM ${table} r WHERE r.nas_id=nas.id)`).join(' OR ')})`;
// Dependency order. Names/scopes on alternate IDs are identity guards, not
// mutable columns. Additions to the schema are NOT automatically projected.
const projection=[
  spec('tenants','id name description created_at','id','id name'),
  spec('plans','id tenant_id name data_limit_mb time_limit_seconds reset_period auto_pod_on_data_depleted auto_pod_on_time_depleted','id','id tenant_id name'),
  spec('radgroupcheck','id tenant_id groupname attribute op value','id','id tenant_id groupname attribute value'),
  spec('radgroupreply','id tenant_id groupname attribute op value','id','id tenant_id groupname attribute'),
  spec('mac_auth_devices','mac_address tenant_id mac_id vendor_name created_at updated_at','mac_address','mac_address tenant_id'),
  spec('radcheck','id tenant_id username attribute op value','id','id tenant_id username attribute'),
  spec('radreply','id tenant_id username attribute op value','id','id tenant_id username attribute',{user:true}),
  spec('radusergroup','id tenant_id username groupname priority','id','id tenant_id username groupname priority',{user:true,profile:'groupname'}),
  spec('user_plans','username tenant_id plan_id','username','username tenant_id',{user:true,plan:'plan_id'}),
  // Enrolled user authentication config only; no live setup tokens or pending secrets.
  spec('user_totp','username tenant_id enabled secret enrolled_at','username','username tenant_id',{user:true}),
  spec('nas','id tenant_id nasname shortname type ports secret server community description dynamic_auth_attributes','id','id tenant_id nasname'),
  spec('settings','setting_key setting_value','setting_key','setting_key',{settings:['ui_theme','totp_enrollment_hours']}),
  spec('tenant_settings','tenant_id setting_key setting_value','tenant_id setting_key','tenant_id setting_key',{settings:[
    'enforce_2fa','mask_user_passwords','show_mac_auth_vendor_names','custom_reply_attributes'
  ]})
];
const byTable=new Map(projection.map(p=>[p.table,p]));
const q=k=>'`'+k+'`';
const ref=(alias,k)=>`${alias}.${q(k)}`;
const where=(keys,alias)=>keys.map(k=>`${alias?ref(alias,k):q(k)} <=> ?`).join(' AND ');
const hasTenant=p=>p.columns.includes('tenant_id');
const names=(p,row)=>p.columns.map(k=>row[k]);
const scalar=v=>v===null||typeof v==='string'||Number.isSafeInteger(v);
const positive=v=>Number.isSafeInteger(v)&&v>0;
const opaqueId=v=>typeof v==='string'&&v.length>0;
function makeEntry(run,table,row) {
  const p=byTable.get(table);
  if(!RUN.test(run)||!p)throw Error('Invalid configuration sync projection');
  const values=names(p,row);
  const metadata=[row._tenant??null,row._credential??null,row._plan??null,row._mac??null];
  validate(p,values,metadata);
  return {query:`${PREFIX}${run}:${table}`,values:[values,metadata]};
}
function validate(p,values,metadata) {
  if(!Array.isArray(values)||values.length!==p.columns.length||!values.every(scalar)||
    !Array.isArray(metadata)||metadata.length!==4||!metadata.every(scalar))throw Error('Invalid configuration sync entry');
  const row=Object.fromEntries(p.columns.map((k,i)=>[k,values[i]]));
  for(const k of p.key)if(['id','tenant_id'].includes(k)?!positive(row[k]):!opaqueId(row[k]))throw Error('Invalid configuration key');
  if(hasTenant(p)&&!positive(row.tenant_id))throw Error('Invalid tenant key');
  if(p.settings&&!p.settings.includes(row.setting_key))throw Error('Setting is not supported by configuration sync');
  return row;
}
function isConfigQueueRow(row) {return typeof row?.query==='string'&&row.query.startsWith(PREFIX);}
function decodeEntry({id,query,values_json}) {
  const match=marker.exec(query), n=Number(id);
  if(!match||!positive(n)||String(n)!==String(id))throw Error('Invalid configuration queue row');
  const p=byTable.get(match[2]);
  if(!p)throw Error('Unsupported configuration table');
  let pair;
  try { pair=JSON.parse(values_json); } catch { throw Error('Invalid configuration queue contents'); }
  if(!Array.isArray(pair)||pair.length!==2)throw Error('Invalid configuration queue contents');
  const [values,metadata]=pair;
  validate(p,values,metadata);
  return {id:n,run:match[1],table:p.table,values,metadata};
}
function validateBatch(run, entries) {
  if(!RUN.test(run)||!Array.isArray(entries)||!entries.length||entries.length>MAX_ITEMS||
    Buffer.byteLength(JSON.stringify(entries))>MAX_BYTES)throw Error('Invalid configuration batch bounds');
  let last=0;
  for(const {id,run:entryRun,table,values,metadata} of entries){
    const p=byTable.get(table);
    if(!positive(id)||id<=last||entryRun!==run||!p)throw Error('Invalid configuration batch entry');
    validate(p,values,metadata);
    last=id;
  }
}
function describeAck(ack,run,nonce,entries) {
  if(ack?.run!==run||ack?.nonce!==nonce||!Array.isArray(ack.outcomes)||ack.outcomes.length!==entries.length)
    throw Error('Peer did not confirm the configuration batch');
  let applied=0,conflicts=0;
  for(const [i,outcome] of ack.outcomes.entries()){
    if(!Array.isArray(outcome)||outcome.length!==2||outcome[0]!==entries[i].id)throw Error('Configuration acknowledgement ID mismatch');
    if(outcome[1]==='applied')applied++;
    else if(outcome[1]==='conflict')conflicts++;
    else throw Error('Unsupported configuration acknowledgement');
  }
  return {applied,conflicts};
}
function activeStatus({phase,total,applied,conflicts,pending}) {
  if(phase!=='queued')return phase;
  if(total<1)return 'failed';
  if(applied+conflicts===total)return conflicts?'partial':'applied';
  return applied+conflicts+pending!==total?'interrupted':'queued';
}
async function exists(conn,sql,args) {return (await conn.query(sql,args))[0].length>0;}
async function mergeEntry(conn,entry){
  const p=byTable.get(entry.table);
  const row=validate(p,entry.values,entry.metadata);
  const [tenant,credential,plan,sourceMac]=entry.metadata;
  // No FK shortcuts: verify ownership of logical (and physical) parents even
  // on tables whose legacy schema does not declare those foreign keys.
  if(hasTenant(p)&&(!opaqueId(tenant)||!await exists(conn,'SELECT 1 FROM tenants WHERE id=? AND BINARY name=BINARY ? FOR UPDATE',[row.tenant_id,tenant])))return false;
  if(p.user&&(!positive(credential)||!await exists(conn,"SELECT 1 FROM radcheck WHERE id=? AND tenant_id=? AND BINARY username=BINARY ? AND attribute='Cleartext-Password' FOR UPDATE",[credential,row.tenant_id,row.username])))return false;
  if(p.profile&&!await exists(conn,'SELECT 1 FROM radgroupcheck WHERE tenant_id=? AND groupname=? LIMIT 1 FOR UPDATE',[row.tenant_id,row[p.profile]])&&
    !await exists(conn,'SELECT 1 FROM radgroupreply WHERE tenant_id=? AND groupname=? LIMIT 1 FOR UPDATE',[row.tenant_id,row[p.profile]]))return false;
  if(p.plan&&row[p.plan]!=null&&(!opaqueId(plan)||!await exists(conn,'SELECT 1 FROM plans WHERE id=? AND tenant_id=? AND BINARY name=BINARY ? FOR UPDATE',[row[p.plan],row.tenant_id,plan])))return false;
  // Parent rows can have a secondary-only credential or NAS dependent. Never
  // reassign their ID, identity or scope. For tables without a unique natural
  // key, refuse another key with the same identity rather than duplicate it.
  const keys=p.key.map(k=>row[k]);
  const fields=p.identity;
  const [[current]]=await conn.query(`SELECT ${fields.map(q).join(',')} FROM ${q(p.table)} WHERE ${where(p.key)} FOR UPDATE`,keys);
  if(current&&fields.some(k=>current[k]!==row[k]))return false;
  if(p.table==='nas'&&current&&await exists(conn,`SELECT 1 FROM nas WHERE id=? AND ${nasProtected} FOR UPDATE`,keys))return false;
  // A MAC catalogue row changes the kind of a RADIUS identity. Refuse a
  // different existing credential even when both rows have the same tenant.
  if(p.table==='mac_auth_devices'){
    if(await exists(conn,'SELECT 1 FROM radcheck WHERE username=? AND tenant_id<>? LIMIT 1 FOR UPDATE',[row.mac_address,row.tenant_id]))return false;
    if(!current&&await exists(conn,"SELECT 1 FROM radcheck WHERE username=? AND attribute='Cleartext-Password' AND NOT (id <=> ?) LIMIT 1 FOR UPDATE",[row.mac_address,credential]))return false;
  }
  if(p.table==='radcheck'){
    if(await exists(conn,'SELECT 1 FROM radcheck WHERE username=? AND tenant_id<>? LIMIT 1 FOR UPDATE',[row.username,row.tenant_id]))return false;
    const [[mac]]=await conn.query('SELECT tenant_id FROM mac_auth_devices WHERE mac_address=? FOR UPDATE',[row.username]);
    if((mac&&mac.tenant_id!==row.tenant_id)||Boolean(mac)!==Boolean(Number(sourceMac)))return false;
  }
  if(p.table==='user_totp'){
    const [[radiusTotp]]=await conn.query("SELECT value FROM radcheck WHERE username=? AND tenant_id=? AND attribute='TOTP-Secret' FOR UPDATE",[row.username,row.tenant_id]);
    const expected=Number(row.enabled)===1&&row.secret?row.secret:null;
    if((radiusTotp?.value??null)!==expected)return false;
  }
  if(!current){
    if(['radreply','radusergroup'].includes(p.table)) {
      const natural=fields.filter(k=>k!=='id');
      if(await exists(conn,`SELECT 1 FROM ${q(p.table)} WHERE ${where(natural)} LIMIT 1 FOR UPDATE`,natural.map(k=>row[k])))return false;
    }
    await conn.query(`INSERT INTO ${q(p.table)} (${p.columns.map(q).join(',')}) VALUES (${p.columns.map(()=>'?')})`,entry.values);
  }else{
    const update=p.columns.filter(k=>!fields.includes(k));
    if(update.length)await conn.query(`UPDATE ${q(p.table)} SET ${update.map(k=>`${q(k)}=?`).join(',')} WHERE ${where(p.key)}`,[...update.map(k=>row[k]),...keys]);
  }
  return true;
}
async function applyBatch({conn, peer, run, entries, canApply}){
  validateBatch(run,entries);
  const digest=createHash('sha256').update(JSON.stringify(entries)).digest('hex');
  const first=entries[0].id,last=entries.at(-1).id;
  await conn.beginTransaction();
  try{
    const [[receipt]]=await conn.query('SELECT run_id, CAST(last_id AS CHAR) AS last_id, digest, outcomes FROM ha_config_sync_receipt WHERE source_peer=? FOR UPDATE',[peer]);
    if(!canApply())throw Error('Standby role changed');
    if(receipt&&BigInt(receipt.last_id)>=BigInt(first)){
      if(receipt.run_id!==run||receipt.digest!==digest)throw Error('Stale configuration sync batch');
      await conn.commit();
      return typeof receipt.outcomes==='string'?JSON.parse(receipt.outcomes):receipt.outcomes;
    }
    // Read only: a later ordinary batch must not be overwritten. Neither the
    // ordinary replay cursor nor any log cursor is advanced for config rows.
    const [[ordinary]]=await conn.query('SELECT CAST(last_queue_id AS CHAR) AS last_queue_id FROM ha_replay_state WHERE source_peer=?',[peer]);
    if(ordinary&&BigInt(ordinary.last_queue_id)>=BigInt(first))throw Error('Ordinary replay advanced past configuration batch');
    const outcomes=[];
    for(const entry of entries){
      if(!canApply())throw Error('Standby role changed');
      await conn.query('SAVEPOINT config_row');
      try {outcomes.push([entry.id,await mergeEntry(conn,entry)?'applied':'conflict']);}
      catch(e){
        if(!['ER_DUP_ENTRY','ER_NO_REFERENCED_ROW_2'].includes(e.code))throw e;
        await conn.query('ROLLBACK TO SAVEPOINT config_row');
        outcomes.push([entry.id,'conflict']);
      }
    }
    await conn.query(`INSERT INTO ha_config_sync_receipt (source_peer,run_id,last_id,digest,outcomes) VALUES (?,?,?,?,?)
        ON DUPLICATE KEY UPDATE run_id=VALUES(run_id),last_id=VALUES(last_id),digest=VALUES(digest),outcomes=VALUES(outcomes)`,
    [peer,run,last,digest,JSON.stringify(outcomes)]);
    if(!canApply())throw Error('Standby role changed');
    await conn.commit();
    return outcomes;
  }catch(e){await conn.rollback();throw e;}
}
const snapshotQuery=(sql)=>`SET STATEMENT max_statement_time=5, innodb_lock_wait_timeout=3 FOR ${sql}`;
async function queueSnapshot(conn,run,check,finish){
  await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
  await conn.beginTransaction();
  try {
    const [[control]]=await conn.query(snapshotQuery('SELECT paused FROM ha_control_state WHERE id=1 FOR UPDATE'));
    if(!control||Number(control.paused)!==0||!check())throw Error('Configuration sync admission ended');
    let total=0;
    const [[limit]]=await conn.query('SELECT CAST(COALESCE(MAX(id),0) AS CHAR) AS id FROM ha_queue');
    const after=limit.id;
    for(const p of projection){
      let cursor=null;
      const filter=p.settings?['BINARY t.setting_key IN (?)']:p.table==='nas'?['NOT '+nasProtected.replaceAll('nas.','t.')]:[];
      const proof=[hasTenant(p)?'(SELECT name FROM tenants WHERE id=t.tenant_id) AS _tenant':'NULL AS _tenant'];
      if(p.user||p.table==='mac_auth_devices'){
        const identity=p.table==='mac_auth_devices'?'mac_address':'username';
        proof.push(`(SELECT id FROM radcheck WHERE username=t.${identity} AND tenant_id=t.tenant_id AND attribute='Cleartext-Password') AS _credential`);
      }
      if(p.table==='radcheck')proof.push('EXISTS (SELECT 1 FROM mac_auth_devices WHERE mac_address=t.username AND tenant_id=t.tenant_id) AS _mac');
      if(p.plan)proof.push('(SELECT name FROM plans WHERE id=t.plan_id AND tenant_id=t.tenant_id) AS _plan');
      for(;;){
        if(!check())throw Error('Configuration snapshot time budget exceeded');
        const params=p.settings?[p.settings]:[];
        const keys=p.key.map(k=>ref('t',k)).join(',');
        const whereList=[...filter];
        if(cursor){whereList.push(p.key.length===1?`${keys}>?`:`(${keys})>(${p.key.map(()=>'?')})`);params.push(...cursor);}
        const [rows]=await conn.query(snapshotQuery(`SELECT ${p.columns.map(k=>ref('t',k)).join(',')},${proof.join(',')} FROM ${q(p.table)} t${whereList.length?' WHERE '+whereList.join(' AND '):''} ORDER BY ${keys} LIMIT 100`),params);
        if(!rows.length)break;
        const input=rows.map(row=>{const entry=makeEntry(run,p.table,row);return [entry.query,JSON.stringify(entry.values)];});
        await conn.query(snapshotQuery('INSERT INTO ha_queue (`query`,values_json) VALUES ?'),[input]);
        total+=rows.length;
        cursor=p.key.map(k=>rows.at(-1)[k]);
      }
    }
    const [[end]]=await conn.query('SELECT CAST(COALESCE(MAX(id),0) AS CHAR) AS id FROM ha_queue');
    if(!check()||!total||!Number.isSafeInteger(Number(end.id)))throw Error('Configuration snapshot could not be queued');
    await finish({after,through:end.id,total});
    if(!check())throw Error('Configuration snapshot admission ended before commit');
    await conn.commit();
  }catch(e){await conn.rollback();throw e;}
}
module.exports={PREFIX,RUN,MAX_ITEMS,MAX_BYTES,projection,isConfigQueueRow,makeEntry,decodeEntry,describeAck,activeStatus,applyBatch,queueSnapshot};
