'use strict';
const {randomBytes}=require('node:crypto');
const {setTimeout:sleep}=require('node:timers/promises');
const {PREFIX,RUN,MAX_ITEMS,MAX_BYTES,decodeEntry,isConfigQueueRow,describeAck,activeStatus,applyBatch,queueSnapshot}=require('./ha_config_sync');
const token=()=>randomBytes(16).toString('hex');
const bounded=sql=>`SET STATEMENT max_statement_time=5, innodb_lock_wait_timeout=3 FOR ${sql}`;

// Some application transactions use pooled connections with legacy outbox
// capture on a second connection. Snapshot only between those transactions;
// singleton row locking separately orders writes captured by pool.query/execute.
function createSnapshotFence(){
  let active=0, snapshotDone=null;
  async function enter(){
    while(snapshotDone)await snapshotDone;
    active++;
    let released=false;
    return ()=>{if(!released){released=true;active--;}};
  }
  async function snapshot(work){
    if(active||snapshotDone)return false;
    let done;
    snapshotDone=new Promise(resolve=>{done=resolve;});
    try{await work();return true;}
    finally{snapshotDone=null;done();}
  }
  return {enter,snapshot};
}
function createConfigurationSync({query,getConnection,role,transport,pause,maintenance,reconcileIsRunning,encrypt,decrypt,fence}){
  let epoch=token(), starting=false, roleChanged=false;
  const allowed=()=>transport.enabled&&role()==='primary';
  const invalidate=()=>{epoch=token();roleChanged=true;};
  const using=async(fn)=>{const conn=await getConnection();try{return await fn(conn);}finally{conn.release();}};
  async function currentJob(){
    const [[job]]=await query(bounded(`SELECT j.run_id,j.epoch,j.peer,j.receiver_epoch,j.phase,j.total,j.applied,j.conflicts,j.error,
      (SELECT COUNT(*) FROM ha_queue q WHERE q.id>j.after_id AND q.id<=j.through_id AND q.superseded_by_restore_id IS NULL
        AND LEFT(q.query,${PREFIX.length+33})=BINARY CONCAT('${PREFIX}',j.run_id,':')) AS pending
      FROM ha_config_sync_job j WHERE j.id=1`));
    return job;
  }
  const counts=job=>({total:Number(job.total),applied:Number(job.applied),conflicts:Number(job.conflicts),pending:Number(job.pending)});
  async function status(){
    if(!allowed())return {phase:'unavailable'};
    const job=await currentJob();
    if(!job)return {phase:'idle'};
    const {total,applied,conflicts,pending}=counts(job);
    const invalid=job.peer!==transport.peer||(job.epoch!==epoch&&(roleChanged||['queueing','queued'].includes(job.phase)));
    const phase=invalid?'interrupted':activeStatus({phase:job.phase,total,applied,conflicts,pending});
    const error=phase==='interrupted'?(invalid?'The API restarted or the HA role or peer changed. Start a new configuration sync.':
      (job.error||'Some queued entries no longer have standby confirmation. Start a new configuration sync.')):
      phase==='partial'?'The standby preserved conflicting records; review the affected configuration before retrying.':job.error;
    return {runId:job.run_id,phase,total,applied,conflicts,pending,error};
  }
  async function post(message,signal){
    const nonce=token();
    const response=await fetch(transport.peerURL('/api/sync/configuration'),{
      method:'POST',headers:{'Content-Type':'application/json'},
      signal:signal?AbortSignal.any([signal,AbortSignal.timeout(15000)]):AbortSignal.timeout(15000),
      body:JSON.stringify(encrypt({...message,nonce,_ts:Date.now()}))
    });
    if(!response.ok){
      await response.body?.cancel();
      throw Object.assign(Error('Standby did not accept configuration sync'),{unsupported:[404,405].includes(response.status)});
    }
    const reply=decrypt(await response.json());
    if(reply.nonce!==nonce)throw Error('Standby response did not match configuration request');
    return [reply,nonce];
  }
  const idle=async()=>{
    if(!allowed()||reconcileIsRunning())return false;
    const [[state]]=await query(bounded('SELECT paused FROM ha_control_state WHERE id=1'));
    return Boolean(state)&&Number(state.paused)===0;
  };
  async function fail(runId,generation,phase,error){
    await query(bounded("UPDATE ha_config_sync_job SET phase=?,error=? WHERE id=1 AND run_id=? AND epoch=? AND phase='queueing'"),[phase,error,runId,generation]);
  }
  async function build(runId,generation){
    let message='The standby is unreachable, busy, or does not support configuration sync. Retry after both nodes are ready.';
    try{
      const [reply]=await post({action:'probe'});
      if(reply.version!==1||!RUN.test(reply.receiverEpoch))throw Error('Unsupported peer');
      message='Could not safely snapshot configuration. Retry when HA and local configuration writes are idle.';
      const admission=Date.now()+12000;
      while(Date.now()<admission&&epoch===generation&&await idle()){
        let built=false;
        const ran=await pause.runProducer(async()=>{
          built=await fence.snapshot(()=>using(conn=>{
            const deadline=Date.now()+25000;
            return queueSnapshot(conn,runId,()=>allowed()&&epoch===generation&&Date.now()<deadline,
              async ({after,through,total})=>{
                const [updated]=await conn.query(bounded("UPDATE ha_config_sync_job SET phase='queued',total=?,after_id=?,through_id=?,receiver_epoch=?,error=NULL WHERE id=1 AND run_id=? AND epoch=? AND phase='queueing'"),
                  [total,after,through,reply.receiverEpoch,runId,generation]);
                if(updated.affectedRows!==1)throw Error('Configuration job changed during snapshot');
              });
          }));
        });
        if(ran&&built)return;
        await sleep(200);
      }
      await fail(runId,generation,'interrupted',message);
    }catch{
      await fail(runId,generation,'failed',message);
    }
  }
  async function start(){
    if(starting)return {error:'A configuration sync is already being admitted'};
    starting=true;
    try{
      const generation=epoch;
      if(!await idle())return {error:'Resume HA delivery and finish any reconciliation before starting a configuration sync'};
      const previous=await status();
      if(['queueing','queued'].includes(previous.phase))return {error:'A configuration sync is already running'};
      if(!allowed()||epoch!==generation)return {error:'The HA role changed; check status before retrying'};
      const runId=token();
      await query(bounded(`INSERT INTO ha_config_sync_job (id,run_id,epoch,peer,phase) VALUES (1,?,?,?,'queueing')
        ON DUPLICATE KEY UPDATE run_id=VALUES(run_id),epoch=VALUES(epoch),peer=VALUES(peer),receiver_epoch=NULL,phase='queueing',total=0,applied=0,conflicts=0,after_id=0,through_id=0,error=NULL`),
        [runId,generation,transport.peer]);
      setImmediate(()=>{
        // A certificate-restore drain may start after admission and before
        // this callback. Never start a snapshot outside that maintenance gate.
        Promise.resolve(maintenance.run(async()=>{await build(runId,generation);return true;})).then(result=>{
          if(result===undefined)return fail(runId,generation,'interrupted','Configuration queueing was interrupted. Start a new sync after maintenance.');
        }).catch(()=>console.error('[HA Configuration] Could not record background queueing status'));
      });
      return {runId};
    }finally{starting=false;}
  }
  async function receive(payload,runGuard){
    const {action,nonce,_ts}=payload;
    if(!RUN.test(nonce)||!Number.isSafeInteger(_ts)||Date.now()-_ts>30000||_ts>Date.now()+5000)throw Error('Invalid configuration request');
    const generation=epoch;
    return runGuard(()=>using(async conn=>{
      const canApply=()=>transport.enabled&&role()==='secondary'&&generation===epoch;
      if(!canApply())throw Error('Standby is unavailable');
      if(action==='probe'){
        await conn.query('SELECT id FROM ha_config_sync_job LIMIT 0');
        await conn.query('SELECT last_id FROM ha_config_sync_receipt LIMIT 0');
        return {version:1,nonce,receiverEpoch:generation};
      }
      if(action!=='apply')throw Error('Unsupported configuration sync action');
      if(payload.receiverEpoch!==generation)return {stale:true,nonce};
      const outcomes=await applyBatch({conn,peer:transport.peer,run:payload.run,entries:payload.entries,canApply});
      if(!canApply())throw Error('Standby role changed before acknowledgement');
      return {run:payload.run,nonce,outcomes};
    }));
  }
  async function deliver(rows,{reconciliation=false,signal}={}){
    const entries=[];
    for(const row of rows){
      if(entries.length>=MAX_ITEMS||!isConfigQueueRow(row))break;
      const entry=decodeEntry(row);
      if(entries.length&&entry.run!==entries[0].run)break;
      if(Buffer.byteLength(JSON.stringify([...entries,entry]))>MAX_BYTES){
        if(!entries.length)throw Error('Configuration queue entry too large');
        break;
      }
      entries.push(entry);
    }
    const run=entries[0].run;
    const ids=entries.map(e=>e.id);
    const generation=epoch;
    const job=await currentJob();
    const current=job?.run_id===run&&job.epoch===generation&&job.peer===transport.peer&&job.phase==='queued'&&
      activeStatus({phase:job.phase,...counts(job)})==='queued';
    const deleteSelected=conn=>conn.query(bounded(`DELETE FROM ha_queue WHERE id IN (?) AND LEFT(\`query\`,?)=BINARY ? AND superseded_by_restore_id IS NULL`),[ids,PREFIX.length+33,`${PREFIX}${run}:`]);
    if(reconciliation||!current){
      // No standby success can be inferred from an interrupted/discarded run.
      // Only retire exact tagged entries from this job, never ordinary writes.
      await using(async conn=>{
        await conn.beginTransaction();
        try{
          await conn.query(bounded("UPDATE ha_config_sync_job SET phase='interrupted',error=? WHERE id=1 AND run_id=? AND phase='queued'"),
            [reconciliation?'Explicit log reconciliation interrupted this run; start a new configuration sync after resuming.':'An incomplete run was interrupted. Start a new configuration sync.',run]);
          await deleteSelected(conn);
          await conn.commit();
        }catch(e){await conn.rollback();throw e;}
      });
      return {count:0};
    }
    if(!allowed()||epoch!==generation)throw Error('Configuration delivery role changed');
    try{
      const [reply,nonce]=await post({action:'apply',run,entries,receiverEpoch:job.receiver_epoch},signal);
      if(reply.stale===true)throw Object.assign(Error('Standby generation changed'),{unsupported:true});
      const ack=describeAck(reply,run,nonce,entries);
      await using(async conn=>{
        await conn.beginTransaction();
        try{
          if(!allowed()||epoch!==generation)throw Error('Configuration delivery role changed');
          const [removed]=await deleteSelected(conn);
          if(removed.affectedRows!==ids.length)throw Error('Configuration range changed before acknowledgement');
          const [written]=await conn.query(bounded(`UPDATE ha_config_sync_job SET phase=CASE WHEN applied+conflicts+?=total THEN IF(conflicts+?>0,'partial','applied') ELSE 'queued' END,
            applied=applied+?,conflicts=conflicts+?,error=NULL WHERE id=1 AND run_id=? AND epoch=? AND phase='queued'`),
            [ids.length,ack.conflicts,ack.applied,ack.conflicts,run,generation]);
          if(written.affectedRows!==1||!allowed()||epoch!==generation)throw Error('Configuration job changed before acknowledgement');
          await conn.commit();
        }catch(e){await conn.rollback();throw e;}
      });
      return {count:ack.applied};
    }catch(error){
      if(error.unsupported){
        await query(bounded("UPDATE ha_config_sync_job SET phase='interrupted',error=? WHERE id=1 AND run_id=? AND epoch=? AND phase='queued'"),
          ['Standby was restarted, changed roles, or no longer supports this run. Start a new configuration sync when both nodes are ready.',run,generation]);
        return {count:0};
      }
      await query(bounded("UPDATE ha_config_sync_job SET error=? WHERE id=1 AND run_id=? AND epoch=? AND phase='queued'"),
        ['Standby has not confirmed the current batch. HA automatically retries queued changes when the peer is ready.',run,generation]);
      throw Error('Configuration sync delivery is unconfirmed');
    }
  }
  return {invalidate,status,start,receive,deliver};
}
module.exports={createSnapshotFence,createConfigurationSync};
