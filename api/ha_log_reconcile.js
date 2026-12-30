'use strict';
const {randomBytes}=require('node:crypto');
const {logTables,markerTable,version}=require('./ha_log_retention_rows');
const {snapshotDigest}=require('./ha_accounting_retention');

const TABLES=Object.freeze({radacct:'radacctid',radpostauth:'id',admin_audit_log:'id',plan_pod_enforcements:'radacctid'});
const order=Object.keys(TABLES);
const MAX_ROWS=200, MAX_BYTES=1024*1024, IDLE_MS=120000, CUTOVER_MS=20000;
const REVERSE_QUEUE="(`query` LIKE 'INSERT INTO radacct (%' OR `query` LIKE 'INSERT INTO radpostauth (%')";
const validId=id=>typeof id==='string' && /^[0-9a-f]{32}$/.test(id);
const q=name=>`\`${name}\``;
function tableNames(table,runId){
  if(!Object.hasOwn(TABLES,table)||!validId(runId)) throw Error('Invalid reconciliation table or run ID');
  return {stage:`ha_stage_${table}_${runId}`,backup:`ha_backup_${table}_${runId}`};
}
const stageName=(table,id)=>q(tableNames(table,id).stage);
const countValue=value=>{
  const n=Number(value);
  if(!/^[0-9]+$/.test(String(value))||!Number.isSafeInteger(n))throw Error('Invalid reconciliation count');
  return n;
};
const STATEMENT_SECONDS=12;
const bounded=(conn,sql,args)=>conn.query(`SET STATEMENT max_statement_time=${STATEMENT_SECONDS}, lock_wait_timeout=3, innodb_lock_wait_timeout=3 FOR ${sql}`,args);

function createHaLogReconciler({getConnection,role,withCutoverFence=fn=>fn(),now=Date.now}){
  let ticket=null, busy=null, producers=0, closedThrough=0;
  async function guard(){if(await role()!=='secondary')throw Error('Reconciliation is secondary-only');}
  // One standby API owns the receiver and ordinary replay. Do not queue HTTP
  // requests behind maintenance: clients retry without consuming an ack.
  function enter(kind='reconcile'){
    if(busy)throw Object.assign(Error('Secondary HA replay or reconciliation is busy'),{code:'HA_RECONCILE_BUSY'});
    busy=kind;
    return ()=>{busy=null;};
  }
  async function using(fn){const conn=await getConnection();try{return await fn(conn);}finally{conn.release();}}
  async function state(conn){
    const [[s]]=await bounded(conn,'SELECT * FROM ha_log_reconcile_state WHERE id=1');
    if(!s)throw Error('Missing secondary reconciliation singleton');
    return s;
  }
  async function verifySchema(conn){
    const [engines]=await bounded(conn,'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (?)',[order]);
    const [triggers]=await bounded(conn,'SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN (?)',[order]);
    const [fks]=await bounded(conn,`SELECT k.TABLE_NAME AS child,k.COLUMN_NAME AS col,k.REFERENCED_TABLE_SCHEMA AS parent_schema,
      k.REFERENCED_TABLE_NAME AS parent,k.REFERENCED_COLUMN_NAME AS parent_col,r.DELETE_RULE AS del,r.UPDATE_RULE AS upd,
      k.REFERENCED_TABLE_SCHEMA=DATABASE() AS same_schema
      FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
      ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.TABLE_NAME=k.TABLE_NAME AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME
      WHERE k.REFERENCED_TABLE_NAME IS NOT NULL AND ((k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME IN (?)) OR
        (k.REFERENCED_TABLE_SCHEMA=DATABASE() AND k.REFERENCED_TABLE_NAME IN (?)))`,[order,order]);
    const f=fks[0];
    if(engines.length!==order.length || engines.some(r=>r.ENGINE!=='InnoDB') || triggers.length || fks.length!==1 ||
       f.child!=='plan_pod_enforcements'||f.col!=='radacctid'||!Number(f.same_schema)||f.parent!=='radacct'||f.parent_col!=='radacctid'||f.del!=='CASCADE'||!['RESTRICT','NO ACTION'].includes(f.upd))
      throw Error('Standby log table schema has unsupported engines, triggers or foreign keys');
  }
  async function dropTables(conn,id){
    if(!validId(id)) return;
    for(const table of [...order].reverse()){
      const {stage,backup}=tableNames(table,id);
      await bounded(conn,`DROP TABLE IF EXISTS ${q(stage)}, ${q(backup)}`);
    }
  }
  // RENAME commits implicitly. After a restart, the deterministic backup names
  // distinguish a committed atomic swap from an interrupted intent. Delete only
  // reverse-log entries at or below the saved fence. Batches are retryable;
  // unrelated outbox entries and reverse logs past the fence are untouched.
  async function settleSwap(conn,s){
    if(s.status!=='swapping')return s.status;
    const backups=order.map(t=>tableNames(t,s.run_id).backup);
    const [found]=await bounded(conn,'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (?)',[backups]);
    let status='idle';
    if(found.length===backups.length){
      if(!/^[0-9]+$/.test(s.detail||''))throw Error('Invalid reconciliation queue fence');
      const [deleted]=await bounded(conn,`DELETE FROM ha_queue WHERE superseded_by_restore_id IS NULL
        AND id<=CAST(? AS SIGNED) AND ${REVERSE_QUEUE} ORDER BY id LIMIT 2000`,[s.detail]);
      if(deleted.affectedRows===2000)return 'swapping';
      status='finalized';
    }else if(found.length!==0)throw Error('Reconciliation swap metadata is inconsistent');
    await bounded(conn,'UPDATE ha_log_reconcile_state SET status=?,detail=NULL WHERE id=1 AND status=\'swapping\'',[status]);
    return status;
  }
  async function retire(conn,s,{replay=false}={}){
    // A legacy marker is cleared only by the existing Radius recovery code.
    if(s.error==='secondary-radius-maintenance'){
      if(replay)return; // The new code never runs the old destructive finalizer.
      throw Error('Legacy secondary RADIUS recovery is pending');
    }
    if(await settleSwap(conn,s)==='swapping')throw Error('Finishing standby reverse-log queue fence; retry shortly');
    ticket=null;
    // Clear the gate before table disposal. DDL cleanup can be retried without
    // preventing replay (the reaper uses the persistent run ID).
    if(s.status!=='idle'||s.detail||s.error) await bounded(conn,"UPDATE ha_log_reconcile_state SET status='idle',detail=NULL,error=NULL WHERE id=1");
  }
  async function reap(){
    await guard();
    if(busy||ticket&&now()-ticket.touched<IDLE_MS)return;
    const leave=enter();
    try{await using(async conn=>{
      const s=await state(conn);
      await retire(conn,s);
      if(s.run_id){
        await dropTables(conn,s.run_id);
        await bounded(conn,'UPDATE ha_log_reconcile_state SET run_id=NULL WHERE id=1');
      }
    });}finally{leave();}
  }
  async function beginReplay({ts,runId}){
    const leave=enter('replay');
    try{
      await using(async conn=>{
        const s=await state(conn);
        // Catch-up from the same primary job must not invalidate its cleanup.
        if(runId&&ticket?.runId===runId&&s.run_id===runId&&s.status==='finalized')return;
        if(ticket&&ts<ticket.opened)throw Error('Replay predates standby reconciliation');
        await retire(conn,s,{replay:true});
        if(Number.isSafeInteger(ts))closedThrough=Math.max(closedThrough,ts);
      });
      return leave;
    }catch(error){leave();throw error;}
  }
  async function runReplay(context,fn){
    const leave=await beginReplay(context);
    try{return await fn();}finally{leave();}
  }
  async function runConfigurationReplay(fn){
    const leave=enter('replay');
    try{
      await guard();
      const s=await using(state);
      // Check only: never settle, retire or modify the reconciliation gate.
      if((ticket&&!ticket.cleaned)||!['idle','finalized','cleaned'].includes(s.status)||s.error)
        throw Error('Standby reconciliation maintenance is active');
      return await fn();
    }finally{leave();}
  }
  async function runProducer(fn){
    if(busy==='reconcile'||ticket&&!ticket.cleaned)return;
    producers++;
    try{
      if(await using(async conn=>(await state(conn)).status)==='swapping')return;
      return await fn();
    }finally{producers--;}
  }
  async function prepare(conn,id){
    await verifySchema(conn);
    for(const table of order)await bounded(conn,`CREATE TABLE ${stageName(table,id)} LIKE ${q(table)}`);
    await bounded(conn,`ALTER TABLE ${stageName('plan_pod_enforcements',id)} ADD CONSTRAINT ${q(`ha_fk_${id}`)}
      FOREIGN KEY (radacctid) REFERENCES ${stageName('radacct',id)} (radacctid) ON DELETE CASCADE`);
    await bounded(conn,"UPDATE ha_log_reconcile_state SET status='staging' WHERE id=1 AND run_id=? AND status='new'",[id]);
    return {runId:id,status:'staging'};
  }
  async function checkTombstones(conn,table,rows){
    const accounting=table==='radacct';
    const pk=TABLES[table];
    // Compare versions only when a tombstone exists for one of this batch's
    // indexed IDs. One lookup per chunk, no row-by-row SQL round trips.
    const idCol=accounting?'radacctid':'log_id';
    const digestCol=table==='radpostauth'?'legacy_digest':'digest';
    const ids=rows.map(row=>String(row[pk]));
    if(ids.some((id,i)=>!/^[1-9][0-9]{0,18}$/.test(id)||BigInt(id)>9223372036854775807n||
      typeof rows[i][pk]==='number'&&!Number.isSafeInteger(rows[i][pk])))throw Error('Invalid snapshot row ID');
    const kind=accounting?'':'log_table=? AND ';
    const [markers]=await bounded(conn,`SELECT CAST(${idCol} AS CHAR) AS id,LOWER(HEX(${digestCol})) AS digest FROM ${accounting?'ha_accounting_retention_tombstones':markerTable}
      WHERE ${kind}${idCol} IN (${ids.map(()=> 'CAST(? AS SIGNED)').join(',')})`,accounting?ids:[table,...ids]);
    if(!markers.length)return;
    const byId=new Map(rows.map(row=>[String(row[pk]),row]));
    for(const {id,digest} of markers){
      const row=byId.get(id);
      const v=accounting?null:version(table,row);
      if(digest===(accounting?snapshotDigest(row):table==='radpostauth'?v?.legacyDigest:v?.digest))
        throw Error('Primary snapshot contains a row already retired on standby; replacement not applied');
    }
  }
  async function stageChunk(conn,{runId,table,rows}){
    const stage=stageName(table,runId);
    if(!Array.isArray(rows)||!rows.length||rows.length>MAX_ROWS||Buffer.byteLength(JSON.stringify(rows))>MAX_BYTES)throw Error('Invalid reconciliation chunk bounds');
    let names=ticket.columns.get(table);
    if(!names){
      const [columns]=await bounded(conn,`SHOW COLUMNS FROM ${stage}`);
      names=columns.map(r=>r.Field);
      ticket.columns.set(table,names);
    }
    if(!names.length||names.some(n=>!/^[a-z][a-z0-9_]*$/.test(n))||rows.some(row=>!row||Object.keys(row).length!==names.length||!names.every(n=>Object.hasOwn(row,n))))throw Error('Invalid reconciliation column set');
    if(table==='radacct'||Object.hasOwn(logTables,table))await checkTombstones(conn,table,rows);
    const [r]=await bounded(conn,`INSERT INTO ${stage} (${names.map(q).join(',')}) VALUES ${rows.map(()=>`(${names.map(()=>'?').join(',')})`).join(',')}`,
      rows.flatMap(row=>names.map(n=>table==='radpostauth'&&n==='pass'?'':row[n])));
    if(r.affectedRows!==rows.length||r.warningStatus)throw Error('Standby snapshot insert was incomplete or generated SQL warnings');
    ticket.counts[table]+=rows.length;
    return {accepted:rows.length};
  }
  async function seal(conn,{runId,table,expectedCount}){
    tableNames(table,runId);
    if(!Number.isSafeInteger(expectedCount)||expectedCount<0||ticket.counts[table]!==expectedCount)throw Error('Incomplete staged transfer count');
    ticket.sealed.add(table);
    await bounded(conn,`UPDATE ha_log_reconcile_state SET expected_${table}=?,status=? WHERE id=1 AND run_id=?`,
      [expectedCount,ticket.sealed.size===order.length?'ready':'staging',runId]);
    return {table,expectedCount};
  }
  async function replace(conn,{runId,leaseUntil,_ts},s){
    const finish=async()=>({runId,status:'finalized',counts:Object.fromEntries(order.map(t=>[t,countValue(s[`expected_${t}`])]))});
    if(s.status==='finalized')return finish();
    if(s.status==='swapping'){
      if(await settleSwap(conn,s)==='finalized')return finish();
      return {runId,status:'settling'};
    }
    if(s.status!=='ready'||ticket.sealed.size!==order.length)throw Error('Snapshot not ready for cutover');
    const checkLease=(reserve=0)=>{
      if(!Number.isSafeInteger(leaseUntil)||leaseUntil!==_ts+CUTOVER_MS||now()+reserve>=leaseUntil)throw Error('Cutover authorization expired or too short');
    };
    let fenceId, intentWritten=false;
    try{
      checkLease();
      await verifySchema(conn);
      const [floors]=await bounded(conn,'SELECT TABLE_NAME,CAST(AUTO_INCREMENT AS CHAR) AS next_id FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (?)',[order]);
      for(const {TABLE_NAME:table,next_id:id} of floors){
        if(id===null) continue;
        if(!/^[0-9]+$/.test(id))throw Error('Invalid live log ID high-water mark');
        await bounded(conn,`ALTER TABLE ${stageName(table,runId)} AUTO_INCREMENT=${id}, ALGORITHM=INPLACE, LOCK=NONE`);
      }
      const [[fence]]=await bounded(conn,'SELECT CAST(COALESCE(MAX(id),0) AS CHAR) AS id FROM ha_queue');
      fenceId=fence.id;
      checkLease(STATEMENT_SECONDS*1000);
      const [intent]=await bounded(conn,"UPDATE ha_log_reconcile_state SET status='swapping',detail=? WHERE id=1 AND run_id=? AND status='ready'",[fenceId,runId]);
      if(intent.affectedRows!==1)throw Error('Standby cutover state changed');
      intentWritten=true;
      await guard(); checkLease(STATEMENT_SECONDS*1000);
      // MariaDB 10.6.1+ atomic multi-table InnoDB rename. The staged FK points
      // to the staged parent and follows it by table identity through the rename.
      // Old tables become the local backup; no DELETE/INSERT or diff of live data.
      const moves=order.map(t=>`${q(t)} TO ${q(tableNames(t,runId).backup)}`).concat(order.map(t=>`${stageName(t,runId)} TO ${q(t)}`));
      await bounded(conn,`RENAME TABLE ${moves.join(', ')}`);
    }catch(error){
      // Only a definite server lock timeout before commit is retryable. Leave
      // unknown rename outcomes and post-rename queue fencing to settleSwap.
      if(error.code!=='ER_LOCK_WAIT_TIMEOUT')throw error;
      if(intentWritten){
        const [reset]=await bounded(conn,"UPDATE ha_log_reconcile_state SET status='ready',detail=NULL WHERE id=1 AND run_id=? AND status='swapping'",[runId]);
        if(reset.affectedRows!==1)throw Error('Standby cutover state changed after lock timeout');
      }
      return {runId,status:'retry-lock-wait'};
    }
    return await settleSwap(conn,{...s,status:'swapping',detail:fenceId})==='finalized'?finish():{runId,status:'settling'};
  }
  async function dispatch(payload){
    await guard();
    const {action,runId,_ts}=payload;
    if(!validId(runId))throw Error('Invalid reconciliation run ID');
    if(action==='open'&&producers)throw Object.assign(Error('Waiting for secondary log producer'),{code:'HA_RECONCILE_BUSY'});
    const leave=enter();
    try{
      if(action!=='open'&&action!=='release'&&(!ticket||ticket.runId!==runId||ticket.key!==payload.ticket||now()-ticket.touched>=IDLE_MS))throw Error('Missing or stale standby reconciliation ticket');
      return await using(async conn=>{
        const s=await state(conn);
        if(action==='open'){
          if(!Number.isSafeInteger(_ts)||_ts<closedThrough||ticket&&_ts<=ticket.opened)throw Error('Stale reconciliation open');
          await retire(conn,s);
          await dropTables(conn,s.run_id);
          const key=randomBytes(16).toString('hex');
          await bounded(conn,`UPDATE ha_log_reconcile_state SET run_id=?,status='new',detail=NULL,error=NULL,
            expected_radacct=NULL,expected_radpostauth=NULL,expected_admin_audit_log=NULL,expected_plan_pod_enforcements=NULL WHERE id=1`,[runId]);
          ticket={runId,key,opened:_ts,touched:now(),counts:Object.fromEntries(order.map(t=>[t,0])),sealed:new Set(),columns:new Map()};
          return {runId,ticket:key,status:'new',serverTime:now()};
        }
        if(action==='release'){
          if(s.run_id===runId&&(!ticket||_ts>=ticket.opened)){
            await retire(conn,s);
            closedThrough=Math.max(closedThrough,_ts);
          }
          return {runId,status:'released'};
        }
        if(s.run_id!==runId)throw Error('Standby reconciliation state changed');
        ticket.touched=now();
        if(action==='prepare'&&s.status==='new')return prepare(conn,runId);
        if(action==='stage'&&s.status==='staging'&&!ticket.sealed.has(payload.table))return stageChunk(conn,payload);
        if(action==='seal'&&s.status==='staging'&&!ticket.sealed.has(payload.table))return seal(conn,payload);
        if(action==='replace')return s.status==='ready'?withCutoverFence(()=>replace(conn,payload,s)):replace(conn,payload,s);
        if(action==='cleanup'&&['finalized','cleaned'].includes(s.status)){
          await dropTables(conn,runId);
          await bounded(conn,"UPDATE ha_log_reconcile_state SET status='cleaned' WHERE id=1 AND run_id=?",[runId]);
          ticket.cleaned=true;
          return {runId,status:'cleaned'};
        }
        throw Error('Reconciliation action is invalid for this phase');
      });
    }finally{leave();}
  }
  return {dispatch,reap,runProducer,runReplay,beginReplay,runConfigurationReplay};
}
module.exports={createHaLogReconciler,tableNames,TABLES,MAX_ROWS,MAX_BYTES,CUTOVER_MS};
