'use strict';
const TYPE = 'radiusstack-accounting-retention/v1';
const MAX_ROWS = 20;
const MAX_BATCHES_PER_RUN = 250; // 5,000 candidates, including proof slots, in existing v1 frames.
const WINDOW_MS = 5000;
const keysEqual = (value, keys) => value && typeof value === 'object' &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));
const hex = (value, length) => typeof value === 'string' && value.length === length && !/[^0-9a-f]/.test(value);
const validId = id => typeof id === 'string' && /^[1-9][0-9]{0,18}$/.test(id) && BigInt(id) <= 9223372036854775807n;
function validateRequest(payload, now = Date.now()) {
  if (!keysEqual(payload,['type','_ts','nonce','days','candidates']) || payload.type !== TYPE ||
      !hex(payload.nonce,32) || !Number.isSafeInteger(payload._ts) || Math.abs(now-payload._ts) > WINDOW_MS ||
      !Number.isSafeInteger(payload.days) || payload.days<1 || payload.days>36500 ||
      !Array.isArray(payload.candidates) || !payload.candidates.length || payload.candidates.length>MAX_ROWS ||
      payload.candidates.some(c => !keysEqual(c,['id','digest']) || !validId(c.id) || !hex(c.digest,64)) ||
      new Set(payload.candidates.map(c=>c.id)).size !== payload.candidates.length) throw Error('Invalid accounting retention request');
  return payload;
}
const {createHash} = require('node:crypto');
const COLUMNS = `radacctid acctsessionid acctuniqueid username realm nasipaddress nasportid nasporttype
  acctstarttime acctupdatetime acctstoptime acctinterval acctsessiontime acctauthentic connectinfo_start
  connectinfo_stop acctinputoctets acctoutputoctets calledstationid callingstationid acctterminatecause
  servicetype framedprotocol framedipaddress framedipv6address framedipv6prefix framedinterfaceid delegatedipv6prefix
  tenant_id nasidentifier`.split(/\s+/);
const BIG = new Set(['radacctid','acctinputoctets','acctoutputoctets']);
const projection = COLUMNS.map(c => BIG.has(c) ? `CAST(${c} AS CHAR) AS ${c}` : c).join(', ');
const time = value => value instanceof Date ? value.toISOString().slice(0,19).replace('T',' ') : String(value);
function snapshotDigest(row) {
  if (!validId(String(row.radacctid)) || !row.acctuniqueid || !row.acctstoptime ||
      COLUMNS.some(c=>!Object.hasOwn(row,c) || row[c] === undefined || (BIG.has(c) &&
        typeof row[c] === 'number' && !Number.isSafeInteger(row[c])))) return null;
  return createHash('sha256').update(JSON.stringify(COLUMNS.map(c=>row[c] === null ? null : time(row[c])))).digest('hex');
}
function snapshotFromReplay(query, values) {
  const match = /^INSERT INTO radacct \(([a-z0-9_, ]+)\) VALUES \(/.exec(query);
  if (!match) return null;
  const fields = match[1].split(', ');
  if (new Set(fields).size!==fields.length || fields.length!==values.length ||
      fields.some(c=>!COLUMNS.includes(c) && c!=='ha_updated_at')) return null;
  const expected = `INSERT INTO radacct (${fields.join(', ')}) VALUES (${fields.map(()=>'?').join(', ')}) ON DUPLICATE KEY UPDATE ${fields.map(c=>`${c}=VALUES(${c})`).join(', ')}`;
  if (query!==expected) return null;
  const row = Object.fromEntries(fields.map((c,i)=>[c,values[i]]));
  const digest = snapshotDigest(row);
  return digest ? {id:String(row.radacctid),digest} : null;
}
const OLD = 'acctstoptime < DATE_SUB(NOW(), INTERVAL ? DAY)';
const POLICY_SQL = 'SELECT setting_key,setting_value FROM settings WHERE setting_key IN (?)';
const {keys,readPolicy} = require('./utils/accountingRetentionPolicy');
const {cooldownMs} = require('./utils/retentionSchedule');
const {randomBytes} = require('node:crypto');
const PATH = '/api/sync/accounting-retention';
const pk = 'radacctid=CAST(? AS SIGNED)';
const samePolicy = (a,b) => a && a.days===b.days && a.interval===b.interval;
const idle = status => ['idle','finalized','cleaned','completed','partial','failed-pre-drain'].includes(status);
async function verifyEngines(conn) {
  const [rows] = await conn.query(`SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
    AND TABLE_NAME IN ('settings','radacct','user_plans','ha_accounting_retention_tombstones','ha_log_reconcile_state') AND ENGINE='InnoDB'`);
  if (rows.length!==5) throw Error('Accounting retention requires migrated InnoDB tables');
}

async function transaction(getConnection, work) {
  const conn = await getConnection();
  try {
    await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    await conn.beginTransaction();
    const output = await work(conn);
    await conn.commit();
    return output;
  } catch(error) {
    try { await conn.rollback(); } catch { conn.destroy(); }
    throw error;
  } finally { conn.release(); }
}

async function eligible(conn, id, days) {
  const [[row]] = await conn.query(`SELECT ${projection}, (${OLD}) AS old_enough FROM radacct FORCE INDEX(PRIMARY)
    WHERE ${pk} FOR UPDATE NOWAIT`,[days,id]);
  return row;
}
async function hasPlan(conn,{username,tenant_id}) {
  const [[plan]] = await conn.query(`SELECT (tenant_id <=> ?) AND plan_id IS NOT NULL AS protected
    FROM user_plans FORCE INDEX(PRIMARY) WHERE username=? FOR UPDATE NOWAIT`,[tenant_id,username]);
  return Boolean(plan?.protected);
}
async function tombstone(conn,{id,digest},row,pending) {
  await conn.query(`INSERT INTO ha_accounting_retention_tombstones (radacctid,digest,acctuniqueid,username,tenant_id,acctstoptime,pending)
    VALUES (CAST(? AS SIGNED),UNHEX(?),?,?,?,?,?) ON DUPLICATE KEY UPDATE pending=VALUES(pending)`,
    [id,digest,row.acctuniqueid,row.username,row.tenant_id,row.acctstoptime,pending]);
  const [result] = await conn.query(`DELETE FROM radacct WHERE ${pk}`, [id]);
  if (result.affectedRows!==1) throw Error('Accounting retention lost its locked row');
}
async function readTombstone(conn,{id,digest}, nowait = '') {
  const [[proof]] = await conn.query(`SELECT acctuniqueid,username,tenant_id FROM ha_accounting_retention_tombstones
    WHERE ${pk} AND digest=UNHEX(?) FOR UPDATE ${nowait}`,[id,digest]);
  return proof;
}
async function confirmAbsentProof(conn,item) {
  const proof=await readTombstone(conn,item,'NOWAIT');
  if (!proof) return false;
  // A reopened or remapped session under a different DB primary key is
  // still a live identity, not a successful prior removal.
  const [live]=await conn.query('SELECT radacctid FROM radacct FORCE INDEX(acctuniqueid) WHERE acctuniqueid=? FOR UPDATE NOWAIT',[proof.acctuniqueid]);
  return live.length===0 && !await hasPlan(conn,proof);
}
async function shouldSkipReplay(conn,{query},values) {
  const candidate = snapshotFromReplay(query,values);
  if (!candidate) return false;
  // Same lock order as retention. No callback is allowed to make the stale
  // decision outside the replay transaction (including its durable ack cursor).
  await conn.query(`SELECT radacctid FROM radacct FORCE INDEX(PRIMARY) WHERE ${pk} FOR UPDATE`,[candidate.id]);
  try { return Boolean(await readTombstone(conn,candidate)); }
  catch(error) { if (error.code==='ER_NO_SUCH_TABLE') return false; throw error; }
}
async function acknowledgeRetention({getConnection, role, peerAllowed, payload, now=Date.now}) {
  const request = validateRequest(payload,now());
  return transaction(getConnection,async conn=>{
    if (role()!=='secondary' || !peerAllowed()) throw Error('Accounting retention standby unavailable');
    const [[state]] = await conn.query('SELECT status FROM ha_log_reconcile_state WHERE id=1 LOCK IN SHARE MODE NOWAIT');
    if (!idle(state?.status)) throw Error('Accounting retention suspended during reconciliation');
    await verifyEngines(conn);
    const matched=[];
    for (const item of request.candidates) {
      const row = await eligible(conn,item.id,request.days);
      if (!row) {
        // A durable exact-version proof repairs a lost reply or role reversal;
        // a missing row alone never authorizes removing its remaining copy.
        if (await confirmAbsentProof(conn,item)) matched.push(item);
      } else if (row.old_enough && snapshotDigest(row)===item.digest && !await hasPlan(conn,row)) {
        await tombstone(conn,item,row,1);
        matched.push(item);
      }
    }
    validateRequest(request,now());
    if (role()!=='secondary' || !peerAllowed()) throw Error('Accounting retention standby changed');
    return {type:TYPE,nonce:request.nonce,matched};
  });
}
function validateAck(ack, request) {
  if (!keysEqual(ack,['type','nonce','matched']) || ack.type!==TYPE || ack.nonce!==request.nonce ||
      !Array.isArray(ack.matched) || ack.matched.length>request.candidates.length ||
      new Set(ack.matched.map(c=>c?.id)).size!==ack.matched.length ||
      ack.matched.some(c=>!keysEqual(c,['id','digest']) || !request.candidates.some(x=>x.id===c.id && x.digest===c.digest)))
    throw Error('Invalid accounting retention acknowledgement');
  return ack.matched;
}
function createPrimaryRetention({query,getConnection,role,send,runProducer,now=Date.now,logger=console,auditLog=async()=>{},
  clock=()=>performance.now(),scanSize=MAX_ROWS,maxBatches=MAX_BATCHES_PER_RUN}) {
  let finishedAt=null, cursor=null, proofCursor=null, signature=null, inFlight=null;
  async function work() {
    if (role()!=='primary') return 0;
    const [settings] = await query(POLICY_SQL,[keys]);
    const policy = readPolicy(settings);
    if (!policy) { cursor=proofCursor=signature=null; return 0; }
    const version = `${policy.days}/${policy.interval}`;
    if (version!==signature) { cursor=proofCursor=null; signature=version; }
    if (finishedAt!==null && clock()-finishedAt<cooldownMs(policy.interval)) return 0;
    let removed=0, started=false, failed=false;
    try {
      for (let i=0;i<Math.min(maxBatches,MAX_BATCHES_PER_RUN) && role()==='primary';i++) {
        let result;
        const ran=await runProducer(async()=>{
          if (!started) {
            started=true;
            await verifyEngines({query});
          }
          result = await transaction(getConnection,async conn=>{
            const [stored] = await conn.query(`${POLICY_SQL} LOCK IN SHARE MODE NOWAIT`,[keys]);
            if (!samePolicy(readPolicy(stored),policy) || role()!=='primary') return null;
            const [[state]] = await conn.query('SELECT status FROM ha_log_reconcile_state WHERE id=1 LOCK IN SHARE MODE NOWAIT');
            if (!idle(state?.status)) return null;
            // Retain enough proof for the standby to finish after it is promoted.
            const [proofs] = await conn.query(`SELECT CAST(radacctid AS CHAR) AS id, LOWER(HEX(digest)) AS digest, CAST(acctstoptime AS CHAR) AS stopped
              FROM ha_accounting_retention_tombstones FORCE INDEX(accounting_pending) WHERE pending=1 AND ${OLD}
              ${proofCursor?'AND (acctstoptime>? OR (acctstoptime=? AND (radacctid>CAST(? AS SIGNED) OR (radacctid=CAST(? AS SIGNED) AND digest>UNHEX(?)))))':''}
              ORDER BY acctstoptime,radacctid,digest LIMIT 10`,[policy.days,...(proofCursor?[proofCursor.stopped,proofCursor.stopped,proofCursor.id,proofCursor.id,proofCursor.digest]:[])]);
            const cap=Math.min(scanSize,MAX_ROWS-proofs.length);
            const [scan] = await conn.query(`SELECT CAST(radacctid AS CHAR) AS id, CAST(acctstoptime AS CHAR) AS stopped
              FROM radacct FORCE INDEX(acctstoptime) WHERE ${OLD}
              ${cursor?'AND (acctstoptime > ? OR (acctstoptime = ? AND radacctid > CAST(? AS SIGNED)))':''}
              ORDER BY acctstoptime,radacctid LIMIT ?`,[policy.days,...(cursor?[cursor.stopped,cursor.stopped,cursor.id]:[]),cap]);
            const rows = new Map(), candidates=[];
            for (const {id} of scan) {
              const row=await eligible(conn,id,policy.days);
              if (!row?.old_enough) continue;
              const digest=snapshotDigest(row);
              if (digest && !await hasPlan(conn,row)) { rows.set(id,row); candidates.push({id,digest}); }
            }
            for (const item of proofs) {
              if (candidates.some(c=>c.id===item.id) || await eligible(conn,item.id,policy.days)) continue;
              if (await confirmAbsentProof(conn,item)) candidates.push({id:item.id,digest:item.digest});
            }
            let count=0;
            if (candidates.length && role()==='primary') {
              const request = validateRequest({type:TYPE,_ts:now(),nonce:randomBytes(16).toString('hex'),days:policy.days,candidates},now());
              const matched=validateAck(await send(request),request);
              if (role()!=='primary') return null;
              for (const item of matched) {
                if (rows.has(item.id)) { await tombstone(conn,item,rows.get(item.id),0); count++; }
                else await conn.query(`UPDATE ha_accounting_retention_tombstones SET pending=0 WHERE ${pk} AND digest=UNHEX(?)`,[item.id,item.digest]);
              }
            }
            return {count,next:scan.length===cap?scan.at(-1):null,nextProof:proofs.length===10?proofs.at(-1):null};
          });
        });
        if (!ran || !result) break;
        removed+=result.count;
        cursor=result.next;
        proofCursor=result.nextProof;
        if (!cursor && !proofCursor) break;
      }
    } catch(error) {
      failed=true;
      logger.error('[HA accounting retention]',error.message);
    } finally {
      try {
        if (removed) await auditLog('system','system',`Auto-purged ${removed} paired closed accounting sessions older than ${policy.days} days`,
          failed?'failed':'success','HA global accounting retention','127.0.0.1',{enabled:false});
      } catch(error) { logger.error('[HA accounting retention] Audit unavailable:',error.message); }
      finally { if (started) finishedAt=clock(); }
    }
    return removed;
  }
  return {process() {
    if (inFlight) return inFlight;
    inFlight=work().catch(error=>{ logger.error('[HA accounting retention]',error.message); return 0; })
      .finally(()=>{ inFlight=null; });
    return inFlight;
  }};
}
const isRetentionSql = query => /\bha_accounting_retention_tombstones\b/i.test(query);
function isPrivatePeer(ip) {
  const [a,b] = ip.split('.').map(Number);
  return a===10 || (a===172 && b>=16 && b<=31) || (a===192 && b===168);
}
function registerRetentionPeer(app,{json,transport,encrypt,decrypt,getConnection,role,logger=console}) {
  const allowed = req => transport.enabled && isPrivatePeer(transport.peer) && transport.allowIncoming(req);
  app.post(PATH,(req,res,next)=>allowed(req) && role()==='secondary' ? next() : res.status(403).json({error:'Configured HA standby required'}),
    json({limit:'16kb',inflate:false}),async(req,res)=>{
      let payload;
      try { payload=validateRequest(decrypt(req.body)); }
      catch { return res.status(401).json({error:'Invalid accounting retention frame'}); }
      try {
        const response=await acknowledgeRetention({getConnection,role,peerAllowed:()=>allowed(req),payload});
        res.json(encrypt(response));
      } catch(error) {
        logger.error('[HA accounting retention peer]',error.code || error.message);
        res.status(409).json({error:'Accounting retention peer unavailable'});
      }
    });
}
function createRetentionSender({transport,encrypt,decrypt,fetchPeer=fetch}) {
  return async request=>{
    if (!transport.enabled || !isPrivatePeer(transport.peer)) throw Error('Private HA accounting peer required');
    const response=await fetchPeer(transport.peerURL(PATH),{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(encrypt(request)),signal:AbortSignal.timeout(WINDOW_MS*2)});
    if (!response.ok) throw Error(`Accounting retention peer rejected request (${response.status})`);
    const size=Number(response.headers.get('content-length'));
    if (!Number.isSafeInteger(size) || size<1 || size>16*1024) throw Error('Invalid accounting retention response size');
    return decrypt(await response.json());
  };
}
module.exports = {TYPE,PATH,MAX_ROWS,WINDOW_MS,validateRequest,validateAck,COLUMNS,BIG,projection,snapshotDigest,
  snapshotFromReplay,shouldSkipReplay,acknowledgeRetention,createPrimaryRetention,transaction,isRetentionSql,
  registerRetentionPeer,createRetentionSender};
