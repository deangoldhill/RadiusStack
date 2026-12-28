'use strict';
const {randomBytes}=require('node:crypto');
const {setTimeout:delay}=require('node:timers/promises');
const {TABLES,MAX_ROWS,MAX_BYTES}=require('./ha_log_reconcile');
const PREFIX='/api/sync/log-reconcile';
const CUTOVER_RETRY_MS=[250,500];
function encodeValue(value){
  if(value===null||typeof value==='string'||typeof value==='boolean')return value;
  if(typeof value==='bigint')return value.toString();
  if(typeof value==='number'&&Number.isFinite(value))return value;
  // Preserve wall-clock timestamps and fractional precision via dateStrings.
  throw Error('Unsupported snapshot value; use dateStrings and non-binary columns');
}
function cursorValue(value){
  if(!/^[1-9][0-9]*$/.test(String(value)))throw Error('Invalid snapshot primary key');
  return BigInt(value);
}
function createPrimaryHaLogReconciler({post,getConnection,pauseStatus,queueDrainable,queueFence,drainQueue,onProgress=()=>{}}){
  if([post,getConnection,pauseStatus,queueDrainable,queueFence,drainQueue,onProgress].some(fn=>typeof fn!=='function'))throw TypeError('Invalid reconciliation callbacks');
  let active=false;
  async function run({runId=randomBytes(16).toString('hex'),signal}={}){
    if(active)throw Error('Reconciliation already running');
    active=true;
    let conn,ticket,transactionOpen=false;
    const counts={};
    const check=async()=>{
      signal?.throwIfAborted();
      const p=await pauseStatus();
      if(p?.paused!==true)throw Error('Primary HA delivery must remain paused');
      if(await queueDrainable()!==true)throw Error('Primary HA delivery unavailable');
      signal?.throwIfAborted();
    };
    const progress=async(status,detail={})=>onProgress({runId,status,...detail});
    const request=async(action,payload,verify)=>{
      await check();
      const reply=await post(PREFIX,{action,runId,...(ticket?{ticket}:{}),...payload},signal);
      if(!reply||!verify(reply))throw Error(`Invalid reconciliation ${action} acknowledgement`);
      return reply;
    };
    const drain=async(phase,id)=>{
      const fence=await queueFence();
      if(!Number.isSafeInteger(fence)||fence<0)throw Error('Invalid HA queue fence');
      await progress(phase,{queueFence:fence});
      if(fence&&(await drainQueue(fence,id,signal))?.drained!==true)throw Error(`HA queue ${phase} incomplete; undelivered entries are retained`);
    };
    try{
      await check();
      await drain('pre-draining',null);
      await progress('preparing');
      const opened=await request('open',{},r=>r.runId===runId&&r.status==='new'&&/^[0-9a-f]{32}$/.test(r.ticket||''));
      if(!Number.isSafeInteger(opened.serverTime)||Math.abs(Date.now()-opened.serverTime)>5000)throw Error('Standby reconciliation requires synchronized clocks');
      ticket=opened.ticket;
      await request('prepare',{},r=>r.runId===runId&&r.status==='staging');
      conn=await getConnection();
      await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      await conn.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
      transactionOpen=true;
      for(const [table,pk] of Object.entries(TABLES)){
        const composite=table==='plan_pod_enforcements';
        const exact=table==='radacct'?[pk,'acctinputoctets','acctoutputoctets']:table==='radpostauth'?[]:[pk];
        const projection=exact.map(k=>`, CAST(t.\`${k}\` AS CHAR) AS \`${k}\``).join('');
        let cursor=null,reasonCursor='',sent=0,pending=[],bytes=2;
        const send=async()=>{
          if(!pending.length)return;
          const rows=pending;
          await request('stage',{table,rows},r=>r.accepted===rows.length);
          sent+=rows.length;
          await progress('staging',{table,sent});
          pending=[];bytes=2;
        };
        for(;;){
          signal?.throwIfAborted();
          const select='SET STATEMENT max_statement_time=12, lock_wait_timeout=3 FOR SELECT t.*';
          const where=cursor===null?'':composite
            ?'WHERE (radacctid > CAST(? AS SIGNED) OR (radacctid = CAST(? AS SIGNED) AND reason > ?))'
            :`WHERE t.\`${pk}\` > CAST(? AS SIGNED)`;
          const args=cursor===null?[]:composite?[cursor.toString(),cursor.toString(),reasonCursor]:[cursor.toString()];
          const [page]=await conn.query(`${select}${projection} FROM \`${table}\` t ${where} ORDER BY t.\`${pk}\`${composite?', reason':''} LIMIT ${MAX_ROWS}`,args);
          if(!Array.isArray(page)||page.length>MAX_ROWS)throw Error('Invalid snapshot page');
          for(const raw of page){
            const row=Object.fromEntries(Object.entries(raw).map(([k,v])=>[k,encodeValue(table==='radpostauth'&&k==='pass'?'':v)]));
            const id=cursorValue(row[pk]);
            if(cursor!==null&&(id<cursor||(id===cursor&&(!composite||row.reason<=reasonCursor))))throw Error('Snapshot primary keys are not strictly increasing');
            cursor=id;
            if(composite){if(!['data','time'].includes(row.reason))throw Error('Invalid enforcement reason');reasonCursor=row.reason;}
            const size=Buffer.byteLength(JSON.stringify(row));
            if(size+2>MAX_BYTES)throw Error('Snapshot row exceeds reconciliation chunk limit');
            if(pending.length===MAX_ROWS||bytes+size+(pending.length?1:0)>MAX_BYTES)await send();
            pending.push(row);bytes+=size+(pending.length>1?1:0);
          }
          if(page.length<MAX_ROWS)break;
        }
        await send();
        await request('seal',{table,expectedCount:sent},r=>r.table===table&&r.expectedCount===sent);
        counts[table]=sent;
        await progress('sealed',{table,sent});
      }
      await conn.commit();transactionOpen=false;conn.release();conn=null;
      await progress('finalizing');
      let replaced,retries=0;
      do {
        // Each request rechecks pause/abort and obtains a fresh, persisted
        // cutover lease through the same transport used by the first attempt.
        replaced=await request('replace',{},r=>r.runId===runId&&(r.status==='retry-lock-wait'||r.status==='settling'||r.status==='finalized'&&Object.keys(TABLES).every(t=>r.counts?.[t]===counts[t])));
        if(replaced.status==='retry-lock-wait'){
          if(retries===CUTOVER_RETRY_MS.length)throw Error('Standby cutover lock wait persisted after three attempts');
          await delay(CUTOVER_RETRY_MS[retries++],undefined,{signal});
        }
      }while(replaced.status!=='finalized');
      await drain('catching-up',runId);
      const cleaned=r=>r.runId===runId&&r.status==='cleaned';
      try{await request('cleanup',{},cleaned);}catch{await request('cleanup',{},cleaned);}
      await check();
      const result={runId,status:'completed',counts,secondary:replaced.counts};
      await onProgress(result);
      return result;
    }catch(error){
      if(transactionOpen){try{await conn.rollback();}catch{conn.destroy();}}
      try{await progress('failed',{error:error.message});}catch{ /* Resume already revoked the job. */ }
      throw error;
    }finally{
      if(conn)conn.release();
      active=false;
    }
  }
  return {run,running:()=>active};
}
module.exports={createPrimaryHaLogReconciler};
