'use strict';
const {isRetentionSql} = require('./ha_accounting_retention');
const {normalizeAuthLogUpsert}=require('./auth_log');
const {isLogRetentionSql,isLegacyLogPurge,filterLogReplay}=require('./ha_log_retention_rows');
const {isPurgeMarker,purgeMarkerIdentity,cleanupPurgeFiles,removePeerPurgeEnvelope,staleFullSyncRow}=require('./radsec_credential_purge');
// The queue carries BIGINT IDs as decimal text so JavaScript never rounds them.
async function setHaReplayInsertId(conn,id) {
  if (id===undefined || id===null || id===0 || id==='0') return;
  if ((typeof id!=='string' && !(typeof id==='number' && Number.isSafeInteger(id))) ||
      !/^[1-9]\d{0,18}$/.test(String(id)) || BigInt(id)>9223372036854775807n) {
    throw new Error('Invalid HA insert ID');
  }
  await conn.query('SET SESSION auto_increment_increment = 1');
  await conn.query('SET insert_id = CAST(? AS UNSIGNED)',[String(id)]);
}
const MAX_BATCH_ITEMS=200;
const MAX_BATCH_BYTES=1024*1024;
const EXCLUDED_FULL_SYNC_TABLES=new Set(['ha_queue','ha_sync_state','ha_replay_state','ha_control_state','ha_log_reconcile_state','ha_config_sync_job','ha_config_sync_receipt','radius_stats','schema_migrations','syslog_auth_checkpoint','local_backups','saml_configuration','deployment_env_state','admin_saml','portal_pki_restore_receipts']);
function isEapTlsReplicationSql(query){return /\beap_tls_[a-z0-9_]+\b/i.test(query)}
function isNasClientWrite(query){return /^\s*(?:INSERT(?:\s+IGNORE)?\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+`?nas`?(?:\s|\(|$)/i.test(query)}
function isRadsecExportSql(sql){return /\bradsec_client_exports\b/i.test(sql);}
function shouldFullSyncTable(name){return !isRadsecExportSql(name) && !EXCLUDED_FULL_SYNC_TABLES.has(name) && !name.startsWith('ha_backup_') && !name.startsWith('ha_stage_') && !isEapTlsReplicationSql(name) && !isRetentionSql(name) && !isLogRetentionSql(name)}
function canProduceHaSync(enabled,role){return enabled===true && role==='primary'}
function buildHaBatch(rows) {
  const entries=[];
  for (const row of rows) {
    if (entries.length>=MAX_BATCH_ITEMS) break;
    const entry={id:Number(row.id),query:row.query,values:JSON.parse(row.values_json||'[]'),insertId:row.insert_id||null};
    if (!Number.isSafeInteger(entry.id)||entry.id<=0||typeof entry.query!=='string'||!Array.isArray(entry.values)) throw new Error('Invalid HA queue entry');
    Object.assign(entry, normalizeAuthLogUpsert(entry.query, entry.values));
    const candidate={entries:[...entries,entry]};
    if (Buffer.byteLength(JSON.stringify(candidate))>MAX_BATCH_BYTES) {
      if (!entries.length) throw new Error('HA queue entry too large for batch');
      break;
    }
    entries.push(entry);
  }
  return {entries};
}
async function applyHaBatch({entries,sourcePeer,getConnection,restart,ready,beforeEntry,shouldSkipEntry,reloadNasClients=false}) {
  if (!Array.isArray(entries)||!entries.length||entries.length>MAX_BATCH_ITEMS||
      Buffer.byteLength(JSON.stringify({entries}))>MAX_BATCH_BYTES||!sourcePeer) throw new Error('Invalid HA batch bounds');
  let previous=0;
  for (const entry of entries) {
    if (!Number.isSafeInteger(entry?.id)||entry.id<=previous||typeof entry.query!=='string'||!Array.isArray(entry.values)) throw new Error('Invalid HA batch order or contents');
    if (isRadsecExportSql(entry.query)) throw new Error('Private RadSec client exports are node-local');
    if (isEapTlsReplicationSql(entry.query)) throw new Error('EAP-TLS requires dedicated replication');
    if (isRetentionSql(entry.query)) throw new Error('Accounting retention requires dedicated coordination');
    if (isLogRetentionSql(entry.query)) throw new Error('Log retention requires dedicated coordination');
    previous=entry.id;
  }
  const conn=await getConnection();
  let committed=false,applied=0,ignored=0,restartPending=0;
  const ackId=entries.at(-1).id;
  try {
    await conn.query('SET FOREIGN_KEY_CHECKS=0');
    await conn.beginTransaction();
    await conn.query('INSERT IGNORE INTO ha_replay_state (source_peer) VALUES (?)',[sourcePeer]);
    const [stateRows]=await conn.query('SELECT last_queue_id,radsec_restart_pending FROM ha_replay_state WHERE source_peer=? FOR UPDATE',[sourcePeer]);
    const cursor=Number(stateRows[0].last_queue_id);
    // Legacy column name: the durable bit now covers both RadSec and downstream destination restarts.
    restartPending=Number(stateRows[0].radsec_restart_pending);
    const {normalizeHaSqlValues}=require('./ha_admin_json');
    const {needsRadiusRestart}=require('./ha_radsec_sync');
    for(const entry of entries){
      if(entry.id<=cursor)continue;
      const replay=normalizeAuthLogUpsert(entry.query,entry.values);
      // radcheck has no date columns. A value or username that looks like
      // ISO time is still opaque credential data and must replay exactly.
      const radcheck = /^\s*(?:UPDATE|(?:INSERT(?:\s+IGNORE)?|REPLACE)\s+INTO)\s+`?radcheck`?(?=\s|\(|$)/i.test(replay.query);
      const values=normalizeHaSqlValues(replay.query,radcheck ? replay.values : replay.values.map(value=>
        typeof value==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/.test(value)?value.replace('T',' ').replace('Z',''):value));
      await conn.query('SAVEPOINT ha_row');
      try {
        const filtered=await filterLogReplay(conn,{...entry,query:replay.query},replay.values);
        if(filtered.skip){ignored++;continue;}
        if(shouldSkipEntry && await shouldSkipEntry(conn,{...entry,query:replay.query},values)){ignored++;continue;}
        if(await staleFullSyncRow(conn,replay.query,values)){ignored++;continue;}
        if(beforeEntry)await beforeEntry(conn,{...entry,query:replay.query},values);
        await setHaReplayInsertId(conn,entry.insertId);
        await conn.query(filtered.query,filtered.log ? filtered.values : values);
        if(isPurgeMarker(replay.query)) await removePeerPurgeEnvelope(conn,values);
        applied++;
      } catch(error){
        if(error.code!=='ER_DUP_ENTRY')throw error;
        await conn.query('ROLLBACK TO SAVEPOINT ha_row');
        ignored++;
      }
      if(needsRadiusRestart(entry.query,values) || (reloadNasClients && isNasClientWrite(entry.query)))restartPending=1;
    }
    await conn.query('UPDATE ha_replay_state SET last_queue_id=?,radsec_restart_pending=? WHERE source_peer=?',[Math.max(cursor,ackId),restartPending,sourcePeer]);
    await conn.commit();committed=true;
    // The commit removes access even if unlink fails. Retry the same batch on
    // a lost ACK or filesystem failure, including when the SQL cursor advanced.
    for(const entry of entries) if(isPurgeMarker(entry.query))
      await cleanupPurgeFiles(conn.query.bind(conn),purgeMarkerIdentity(entry.values));
    if(restartPending){
      await restart();
      if(ready){let healthy=false;for(let n=0;n<10;n++){if(await ready()){healthy=true;break;}if(n<9)await new Promise(resolve=>setTimeout(resolve,500));}if(!healthy)throw new Error('Secondary Radius not ready after HA batch');}
      await conn.query('UPDATE ha_replay_state SET radsec_restart_pending=0 WHERE source_peer=? AND last_queue_id=?',[sourcePeer,Math.max(cursor,ackId)]);
    }
    return {ackId,applied,ignored};
  }catch(error){if(!committed)await conn.rollback();throw error;}
  finally {try{await conn.query('SET FOREIGN_KEY_CHECKS=1')}finally{conn.release()}}
}
async function deliverHaBatch({rows,post,deleteRows}) {
  // Never send pre-upgrade EAP records via generic SQL. The dedicated sender
  // reconstructs their public projection from committed authoritative state.
  // Existing queues may contain checkpoint writes captured by older releases.
  // Match only the worker's two statements; never drop actual auth-log rows.
  const localSyslogWrite=sql=>typeof sql==='string' && (
    /^UPDATE syslog_auth_checkpoint SET last_id=\? WHERE id=1 AND last_id < \?$/i.test(sql.trim()) ||
    /^INSERT IGNORE INTO syslog_auth_checkpoint \(id, last_id\) SELECT 1, COALESCE\(MAX\(id\),0\) FROM radpostauth$/i.test(sql.trim()));
  const excludedWrite=row=>isEapTlsReplicationSql(row.query)||isLegacyLogPurge(row.query)||localSyslogWrite(row.query);
  const excluded=rows.filter(excludedWrite).map(row=>Number(row.id));
  if (excluded.some(id=>!Number.isSafeInteger(id)||id<=0)) throw new Error('Invalid excluded HA queue entry');
  if (excluded.length) await deleteRows(excluded);
  const batch=buildHaBatch(rows.filter(row=>!excludedWrite(row)));
  if (!batch.entries.length) return excluded.length ? {ackId:null,count:0,excluded:excluded.length} : null;
  const ack=await post(batch);
  const ackId=batch.entries.at(-1).id;
  if (!ack || ack.ackId!==ackId) throw new Error('HA batch acknowledgement mismatch');
  await deleteRows(batch.entries.map(entry=>entry.id));
  return {ackId,count:batch.entries.length,...(excluded.length ? {excluded:excluded.length} : {})};
}
module.exports={setHaReplayInsertId,MAX_BATCH_ITEMS,MAX_BATCH_BYTES,buildHaBatch,applyHaBatch,deliverHaBatch,shouldFullSyncTable,canProduceHaSync,isEapTlsReplicationSql,isNasClientWrite,isRadsecExportSql};
