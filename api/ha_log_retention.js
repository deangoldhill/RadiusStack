'use strict';
const {randomBytes}=require('node:crypto');
const {transaction}=require('./ha_accounting_retention');
const {logTables,markerTable,validId,eventTime,projection,version}=require('./ha_log_retention_rows');
const {policyKeys,normalizeValue}=require('./utils/logRetentionPolicy');
const {logRetentionBlocked}=require('./workers/logPurgeWorker');
const {cooldownMs}=require('./utils/retentionSchedule');
const PATH='/api/sync/log-retention', TYPE='radiusstack-log-retention/v1';
const PAGE=10, MAX_CANDIDATES=2*PAGE, WINDOW=5000, MAX_FRAME=16*1024;
const CANDIDATES_PER_RUN={radpostauth:10_000,admin_audit_log:5_000};
const exact=(v,keys)=>v && typeof v==='object' && Object.keys(v).length===keys.length && keys.every(k=>Object.hasOwn(v,k));
const hex=(v,n)=>typeof v==='string' && v.length===n && /^[a-f0-9]+$/.test(v);
const stamp=v=>typeof v==='string' && eventTime(v)===v;
const validCursor=c=>c===null || (exact(c,['id','stamp']) && validId(c.id) && stamp(c.stamp));
const validItem=i=>exact(i,['id','stamp','digest','legacyDigest']) && validId(i.id) && stamp(i.stamp) && hex(i.digest,64) && hex(i.legacyDigest,64);
const compare=(a,b)=>a.stamp===b.stamp ? (BigInt(a.id)>BigInt(b.id)?1:a.id===b.id?0:-1) : a.stamp>b.stamp?1:-1;
const key=i=>`${i.id}/${i.digest}`;
const compareLock=(a,b)=>BigInt(a.id)<BigInt(b.id)?-1:a.id===b.id?a.digest.localeCompare(b.digest):1;
const validItems=(items,max)=>Array.isArray(items) && items.length<=max && items.every(validItem) && new Set(items.map(key)).size===items.length;
function validate(req,now=Date.now()) {
  const scan=req?.op==='scan';
  if (!exact(req,['type','op','nonce','_ts','table','days','interval',scan?'cursor':'items']) || req.type!==TYPE ||
      !Object.hasOwn(logTables,req.table) || !hex(req.nonce,32) || !Number.isSafeInteger(req._ts) || Math.abs(now-req._ts)>WINDOW ||
      !Number.isSafeInteger(req.days) || req.days<1 || req.days>36500 || !Number.isSafeInteger(req.interval) || req.interval<1 || req.interval>525600 ||
      !(scan ? validCursor(req.cursor) : req.op==='apply' && validItems(req.items,MAX_CANDIDATES) && req.items.length))
    throw Error('Invalid log retention request');
  return req;
}
const same=(a,b)=>a && a.days===b.days && a.interval===b.interval;
function keys(table) { return policyKeys[table==='radpostauth'?0:1]; }
async function policy(conn,table,lock=false) {
  const names=keys(table);
  const [rows]=await conn.query(`SELECT setting_key,setting_value FROM settings WHERE setting_key IN (?)${lock?' LOCK IN SHARE MODE NOWAIT':''}`,[names]);
  const value=Object.fromEntries(rows.map(r=>[r.setting_key,r.setting_value]));
  if (value[names[0]]==='true' && names.every(k=>typeof value[k]==='string' && normalizeValue(k,value[k])!==null))
    return {days:Number(value[names[1]]),interval:Number(value[names[2]])};
  return null;
}
async function guard(conn,table,expected) {
  const names=[table,markerTable,'settings','ha_log_reconcile_state'];
  const [engines]=await conn.query('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND ENGINE=\'InnoDB\' AND TABLE_NAME IN (?)',[names]);
  if (engines.length!==names.length) throw Error('Log retention requires migrated InnoDB tables');
  if (!same(await policy(conn,table,true),expected)) throw Error('Log retention policy unavailable or different on this node');
  const [[state]]=await conn.query('SELECT status,error FROM ha_log_reconcile_state WHERE id=1 LOCK IN SHARE MODE NOWAIT');
  if (!state || state.error || !['idle','cleaned','finalized','completed','partial','failed-pre-drain'].includes(state.status))
    throw Error('Log retention suspended during reconciliation or recovery');
}
const cutoff=column=>`${column} < DATE_SUB(NOW(6), INTERVAL ? DAY)`;
async function scan(conn,table,days,cursor) {
  // Qualify id: projection aliases CAST(id AS CHAR) to id for safe wire encoding.
  const {time,index}=logTables[table], c=`\`${time}\``;
  const [rows]=await conn.query(`SELECT ${projection(table)} FROM ${table} FORCE INDEX (${index}) WHERE ${cutoff(c)}
    ${cursor?`AND (${c}>? OR (${c}=? AND id>CAST(? AS SIGNED)))`:''} ORDER BY ${c},${table}.id LIMIT ${PAGE}`,
    [days,...(cursor?[cursor.stamp,cursor.stamp,cursor.id]:[])]);
  return rows.map(row=>{
    const item=version(table,row);
    if (!item) throw Error('Unsupported log retention row');
    return item;
  });
}
async function pending(conn,table,days) {
  const [rows]=await conn.query(`SELECT CAST(log_id AS CHAR) AS id,CAST(event_time AS CHAR) AS stamp,LOWER(HEX(digest)) AS digest,LOWER(HEX(legacy_digest)) AS legacyDigest
    FROM ${markerTable} WHERE log_table=? AND pending=1 AND ${cutoff('event_time')} ORDER BY event_time,log_id,digest LIMIT ${MAX_CANDIDATES}`,[table,days]);
  return rows;
}
async function mark(conn,table,item,days,prepare) {
  const time=`\`${logTables[table].time}\``;
  const [[clock]]=await conn.query(`SELECT ${cutoff('CAST(? AS DATETIME(6))')} AS expired`,[item.stamp,days]);
  if (!clock.expired) return {ok:false,removed:0};
  // Lock the actual row (or gap) before its marker, in the same order as
  // replay. Absence or a different live version does not authorize a DELETE.
  const [[row]]=await conn.query(`SELECT ${projection(table)}, (${cutoff(time)}) AS expired FROM ${table} WHERE id=CAST(? AS SIGNED) FOR UPDATE NOWAIT`,[days,item.id]);
  const current=row && version(table,row);
  const match=current?.digest===item.digest;
  if (match && (!row.expired || current.legacyDigest!==item.legacyDigest)) return {ok:false,removed:0};
  await conn.query(`INSERT INTO ${markerTable} (log_table,log_id,digest,legacy_digest,event_time,pending)
    VALUES (?,CAST(? AS SIGNED),UNHEX(?),UNHEX(?),?,?) ON DUPLICATE KEY UPDATE pending=VALUES(pending)`,
    [table,item.id,item.digest,item.legacyDigest,item.stamp,Number(prepare)]);
  if (prepare || !match) return {ok:true,removed:0};
  const [r]=await conn.query(`DELETE FROM ${table} WHERE id=CAST(? AS SIGNED)`,[item.id]);
  if (r.affectedRows!==1) throw Error('Lost locked log retention row');
  return {ok:true,removed:1};
}
const isPrivate=ip=>{ const [a,b]=String(ip||'').split('.').map(Number); return a===10 || a===172&&b>=16&&b<=31 || a===192&&b===168; };
const canConfigureLogRetention=(transport,env,role)=>transport.enabled ? role==='primary' && isPrivate(transport.peer) : !logRetentionBlocked(env,role);
function registerLogRetentionPeer(app,{json,transport,encrypt,decrypt,getConnection,role,logger=console}) {
  const allowed=req=>transport.enabled && isPrivate(transport.peer) && transport.allowIncoming(req) && role()==='secondary';
  const parse=json({limit:MAX_FRAME,inflate:false});
  app.post(PATH,(req,res,next)=>allowed(req)?next():res.status(403).json({error:'Configured HA standby required'}),
    (req,res,next)=>parse(req,res,error=>error
      ? res.status([413,415].includes(error.status)?error.status:400).json({error:'Invalid log retention request body'})
      : next()),async(req,res)=>{
    let payload;
    try {payload=validate(decrypt(req.body));} catch {return res.status(401).json({error:'Invalid log retention frame'});}
    try {
      const response=await transaction(getConnection,async conn=>{
        const {table,days,nonce,op}=payload;
        await guard(conn,table,payload);
        if (!allowed(req)) throw Error('Log retention standby unavailable');
        let result;
        if (op==='scan') result={items:await scan(conn,table,days,payload.cursor)};
        else {
          const matched=[];
          let removed=0;
          for (const item of [...payload.items].sort(compareLock)) {
            const output=await mark(conn,table,item,days,false);
            if (output.ok) matched.push(item);
            removed+=output.removed;
          }
          result={items:matched,removed};
        }
        validate(payload);
        if (!allowed(req)) throw Error('Log retention standby changed');
        return {type:TYPE,nonce,op,...result};
      });
      res.json(encrypt(response));
    } catch(error) {
      logger.error('[HA log retention peer]',error.code||error.message);
      res.status(409).json({error:'Log retention peer unavailable'});
    }
  });
}
function createLogRetentionSender({transport,encrypt,decrypt,fetchPeer=fetch}) {
  return async req=>{
    if (!transport.enabled || !isPrivate(transport.peer)) throw Error('Private HA log retention peer required');
    const response=await fetchPeer(transport.peerURL(PATH),{method:'POST',headers:{'Content-Type':'application/json'},redirect:'error',
      body:JSON.stringify(encrypt(req)),signal:AbortSignal.timeout(WINDOW)});
    if (!response.ok) throw Error(`Log retention peer rejected request (${response.status})`);
    const size=Number(response.headers.get('content-length'));
    if (!Number.isSafeInteger(size) || size<1 || size>MAX_FRAME || !response.body || response.headers.has('content-encoding')) {
      await response.body?.cancel();
      throw Error('Invalid log retention response size');
    }
    const reader=response.body.getReader(), chunks=[];
    let received=0;
    try {
      for (;;) {
        const {done,value}=await reader.read();
        if (done) break;
        received+=value.byteLength;
        if (received>size) throw Error('Invalid log retention response size');
        chunks.push(value);
      }
      if (received!==size) throw Error('Invalid log retention response size');
    } finally {
      try { await reader.cancel(); } finally { reader.releaseLock(); }
    }
    return decrypt(JSON.parse(Buffer.concat(chunks,received).toString('utf8')));
  };
}
function validateAck(req,ack) {
  const base=['type','nonce','op','items'];
  if (!exact(ack,req.op==='scan'?base:[...base,'removed']) || ack.type!==TYPE || ack.nonce!==req.nonce || ack.op!==req.op ||
      !validItems(ack.items,req.op==='scan'?PAGE:MAX_CANDIDATES)) throw Error('Invalid log retention acknowledgement');
  if (req.op==='scan') {
    if (ack.items.some((item,i)=>{const prior=ack.items[i-1]||req.cursor;return prior && compare(item,prior)<=0;})) throw Error('Invalid log retention scan order');
  } else {
    const items=new Map(req.items.map(i=>[key(i),i]));
    if (!Number.isSafeInteger(ack.removed) || ack.removed<0 || ack.removed>ack.items.length || ack.items.some(i=>{
      const prior=items.get(key(i)); return !prior || prior.stamp!==i.stamp || prior.legacyDigest!==i.legacyDigest;
    })) throw Error('Invalid log retention matches');
  }
  return ack;
}
// A chronological prefix of the deduplicated union is also a prefix of
// each input page. Budget the prefix, not two physical deletes of a mirror.
function selectCandidates(local,remote,remaining) {
  const items=[...new Map([...local,...remote].map(item=>[key(item),item])).values()];
  if (items.length>remaining) {
    items.sort((a,b)=>compare(a,b)||compareLock(a,b));
    items.length=remaining;
  }
  return items;
}
function advanceCursor(page,selected,cursor) {
  const taken=page.filter(item=>selected.has(key(item)));
  if (taken.length===page.length && page.length<PAGE) return null;
  const last=taken.at(-1);
  return last?{id:last.id,stamp:last.stamp}:cursor;
}
function createPrimaryLogRetention({getConnection,query,role,send,runProducer,auditLog=async()=>{},logger=console,
  now=Date.now,clock=()=>performance.now()}) {
  const states=new Map();
  let active;
  const primary=()=>role()==='primary';
  async function work(table) {
    if (!primary()) return;
    const current=await policy({query},table);
    let s=states.get(table);
    if (!s) { s={policy:null,finishedAt:null,local:null,remote:null}; states.set(table,s); }
    if (!current || !same(s.policy,current)) s.local=s.remote=null;
    s.policy=current;
    if (!current || (s.finishedAt!==null && clock()-s.finishedAt<cooldownMs(current.interval))) return;
    const rpc=async(op,data)=>{
      if (!primary()) throw Error('Log retention primary changed');
      const request=validate({type:TYPE,op,nonce:randomBytes(16).toString('hex'),_ts:now(),table,...current,...data},now());
      const ack=validateAck(request,await send(request));
      validate(request,now());
      if (!primary()) throw Error('Log retention primary changed');
      return ack;
    };
    let remaining=CANDIDATES_PER_RUN[table], localRemoved=0, peerRemoved=0, started=false, failed=false;
    try {
      while (remaining && primary()) {
        let more=false;
        const ran=await runProducer(async()=>{
          started=true;
          // The scan confirms peer role, policy and readiness even when an old
          // intent takes this batch's budget. Never advance the ignored page.
          const remote=(await rpc('scan',{cursor:s.remote})).items;
          const prepared=await transaction(getConnection,async conn=>{
            await guard(conn,table,current);
            if (!primary()) throw Error('Log retention primary changed');
            const unfinished=await pending(conn,table,current.days);
            if (unfinished.length) {
              const items=unfinished.slice(0,remaining);
              return {items,selected:items,retry:true};
            }
            const local=await scan(conn,table,current.days,s.local);
            const selected=selectCandidates(local,remote,remaining);
            const items=[];
            for (const item of [...selected].sort(compareLock)) {
              if ((await mark(conn,table,item,current.days,true)).ok) items.push(item);
            }
            if (!primary()) throw Error('Log retention primary changed');
            return {items,selected,local,retry:false};
          });
          remaining-=prepared.selected.length;
          if (prepared.items.length) {
            const counts=await transaction(getConnection,async conn=>{
              await guard(conn,table,current);
              // Hold the local policy lock across the peer operation. Local
              // physical removal follows only a validated encrypted reply.
              const ack=await rpc('apply',{items:prepared.items});
              let removed=0;
              for (const item of [...ack.items].sort(compareLock)) removed+=(await mark(conn,table,item,current.days,false)).removed;
              if (!primary()) throw Error('Log retention primary changed');
              return {removed,peer:ack.removed,complete:ack.items.length===prepared.items.length};
            });
            localRemoved+=counts.removed; peerRemoved+=counts.peer;
            if (!counts.complete) return;
          }
          if (prepared.retry) { more=true; return; }
          const selected=new Set(prepared.selected.map(key));
          s.local=advanceCursor(prepared.local,selected,s.local);
          s.remote=advanceCursor(remote,selected,s.remote);
          more=Boolean(s.local || s.remote);
        });
        if (!ran || !more) break;
      }
    } catch (error) {
      failed=true;
      logger.error(`[HA log retention ${table}]`,error.code||error.message);
    } finally {
      try {
        if (localRemoved || peerRemoved) await auditLog('system','system',
          `Auto-purged ${localRemoved} primary and ${peerRemoved} peer ${table==='radpostauth'?'auth':'audit'} log entries older than ${current.days} days`,
          failed?'failed':'success','HA global log retention','127.0.0.1',{enabled:false});
      } finally { if (started) s.finishedAt=clock(); }
    }
  }
  return {process() {
    if (active) return active;
    active=(async()=>{
      for (const table of Object.keys(logTables)) {
        try {await work(table);} catch(error) {logger.error(`[HA log retention ${table}]`,error.code||error.message);}
      }
    })().finally(()=>{active=null;});
    return active;
  }};
}
module.exports={registerLogRetentionPeer,createLogRetentionSender,createPrimaryLogRetention,canConfigureLogRetention,PATH,TYPE};
