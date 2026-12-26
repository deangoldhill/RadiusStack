'use strict';
const {createHash} = require('node:crypto');
const {publicAuthLogColumns} = require('./auth_log');

const logTables = Object.freeze({
  radpostauth: {time:'authdate', index:'idx_radpostauth_authdate', fields:publicAuthLogColumns.replaceAll('p.', '').split(', ')},
  admin_audit_log: {time:'timestamp', index:'idx_timestamp', fields:['id','admin_username','timestamp','origin','action','result','details','ip_address','tenant_id']}
});
const validId = id => typeof id==='string' && /^[1-9]\d{0,18}$/.test(id) && BigInt(id)<=9223372036854775807n;
const fingerprint = values => createHash('sha256').update(JSON.stringify(values)).digest('hex');
const int = value => typeof value !== 'number' || Number.isSafeInteger(value);
function eventTime(value) {
  if (value instanceof Date) value=value.toISOString();
  if (typeof value!=='string') return null;
  const m=/^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z?$/.exec(value);
  return m ? `${m[1]} ${m[2]}.${(m[3]||'').padEnd(6,'0')}` : null;
}
function version(table, row, legacy = false) {
  const {time,fields}=logTables[table];
  const id=String(row.id), stamp=eventTime(row[time]);
  if (!validId(id) || !int(row.id) || (!stamp && !legacy)) return null;
  const defaults = table==='radpostauth' ? {tenant_id:null,origin_node:null,auth_method:null,calledstationid:''} : {tenant_id:null};
  const business = fields.filter(c=>c!==time && !(table==='radpostauth' && c==='auth_method'));
  const value = key => Object.hasOwn(row,key) ? row[key] : defaults[key];
  if (business.some(key=>value(key)===undefined || !int(value(key)))) return null;
  const body=business.map(key=>value(key)===null ? null : String(value(key)));
  // Legacy audit outbox rows lacked a timestamp. Older auth snapshots omitted
  // the observed method. Weak keys are for replay only, never for deleting.
  const legacyDigest=fingerprint([table,...body,...(table==='radpostauth'?[stamp]:[])]);
  if (!stamp) return {id,legacyDigest};
  return {id,stamp,legacyDigest,digest:fingerprint([table,...body,stamp,...(table==='radpostauth'?[value('auth_method')]:[])])};
}
function projection(table) {
  return logTables[table].fields.map(c=>c==='id' ? 'CAST(id AS CHAR) AS id' : `\`${c}\``).join(', ');
}
const markerTable = 'ha_log_retention_tombstones';
const isLogRetentionSql = sql => /\bha_log_retention_tombstones\b/i.test(sql);
const isLegacyLogPurge = sql => /^DELETE FROM (?:radpostauth WHERE authdate|admin_audit_log WHERE `?timestamp`?|radpostauth WHERE `authdate`) < DATE_SUB\(NOW(?:\(6\)|\(\)), INTERVAL \? DAY\)(?: AND |$)/.test(sql);

async function retired(conn,table,row,{lock=true,legacy=false}={}) {
  // Rounded JS numbers must not fall through to SQL and evade exact markers
  // or apply to the wrong BIGINT row. Omitted IDs on local archive inserts
  // remain server-generated; any supplied identity must be addressable.
  if (Object.hasOwn(row,'id') && (!int(row.id) || !validId(String(row.id)))) throw Error('Invalid log replay identity');
  const item=version(table,row,legacy);
  const weak=table==='radpostauth' || (legacy && !Object.hasOwn(row,'timestamp'));
  if (!item || (!weak && !item.digest)) return false;
  if (lock) await conn.query(`SELECT id FROM ${table} WHERE id=CAST(? AS SIGNED) FOR UPDATE`,[item.id]);
  // auth_method is optional enrichment, not event identity. A backfilled or
  // older method must not resurrect the same auth event after retirement.
  const [proof]=await conn.query(`SELECT 1 FROM ${markerTable} WHERE log_table=? AND log_id=CAST(? AS SIGNED)
    AND ${weak?'legacy_digest':'digest'}=UNHEX(?) LIMIT 1 FOR UPDATE`,[table,item.id,weak?item.legacyDigest:item.digest]);
  return proof.length!==0;
}

// All emitted HA insert shapes: scanner/full-sync upserts, single audit
// inserts (including pre-upgrade insert_id), and quoted JSON-restore tuples.
function replayShape(sql,values,insertId) {
  const match=/^INSERT( IGNORE)? INTO (`?)(radpostauth|admin_audit_log)\2 \(([a-z0-9_, `]+)\) VALUES (.+)$/.exec(sql);
  if (!match) return null;
  const [,ignore,quote,table,columns,body]=match;
  const fields=columns.split(quote?',':', ').map(x=>x.replaceAll('`',''));
  if (new Set(fields).size!==fields.length || fields.some(c=>!logTables[table].fields.includes(c) && !(table==='radpostauth' && c==='pass'))) return null;
  const tuple=`(${fields.map(()=>'?').join(quote?',':', ')})`;
  const rowsCount=values.length/fields.length;
  if (!Number.isSafeInteger(rowsCount) || rowsCount<1) return null;
  const suffix=` ON DUPLICATE KEY UPDATE ${fields.map(c=>`${c}=VALUES(${c})`).join(', ')}`;
  const upsert=!quote && !ignore && rowsCount===1 && body===tuple+suffix;
  if (!upsert && body!==Array(rowsCount).fill(tuple).join(',')) return null;
  const rows=Array.from({length:rowsCount},(_,i)=>{
    const row=Object.fromEntries(fields.map((key,j)=>[key,values[i*fields.length+j]]));
    if (!Object.hasOwn(row,'id') && rowsCount===1 && insertId) row.id=insertId;
    return row;
  });
  return {table,rows,fields,build:kept=>({query:sql.slice(0,sql.length-body.length)+kept.map(()=>tuple).join(',')+(upsert?suffix:''),values:kept.flatMap(row=>fields.map(c=>row[c]))})};
}
async function filterLogReplay(conn,entry,values) {
  if (isLegacyLogPurge(entry.query)) return {skip:true};
  const shape=replayShape(entry.query,values,entry.insertId);
  if (!shape) return {query:entry.query,values};
  const keep=[];
  for (const row of shape.rows) if (!await retired(conn,shape.table,row,{legacy:true})) keep.push(row);
  if (!keep.length) return {skip:true};
  for (const row of keep) {
    const field=logTables[shape.table].time;
    if (Object.hasOwn(row,field) && eventTime(row[field])) row[field]=eventTime(row[field]);
  }
  return {log:true,...shape.build(keep)};
}
const isLogReplay = (sql,values,insertId) => isLegacyLogPurge(sql) || Boolean(replayShape(sql,values,insertId));
module.exports={logTables,markerTable,isLogRetentionSql,isLegacyLogPurge,validId,eventTime,projection,version,retired,filterLogReplay,isLogReplay};
