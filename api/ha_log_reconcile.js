'use strict';
const {logTables,markerTable,retired}=require('./ha_log_retention_rows');

// Database contract: ha_log_reconcile_state singleton id=1, run_id CHAR(32),
// status ('new','staging','ready','finalized'), and nullable BIGINT
// expected_radacct, expected_radpostauth, expected_admin_audit_log.
// Caller authenticates the peer. A short secondary writer fence is required
// for replaceAll; staged transfer and inspection remain online.
const TABLES = Object.freeze({radacct: 'radacctid', radpostauth: 'id', admin_audit_log: 'id', plan_pod_enforcements: 'radacctid'});
const MAX_ROWS = 200;
const MAX_BYTES = 1024 * 1024;
function tableNames(table, runId) {
  if (!Object.hasOwn(TABLES, table) || !/^[0-9a-f]{32}$/.test(runId)) throw new Error('Invalid reconciliation table or run ID');
  return {stage: `ha_stage_${table}_${runId}`, backup: `ha_backup_${table}_${runId}`};
}
const quote = s => `\`${s}\``;
function countValue(rows) {
  const n = Number(rows[0]?.n);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('Invalid reconciliation count');
  return n;
}
async function count(conn, table) {
  const [rows] = await conn.query(`SELECT COUNT(*) AS n FROM ${quote(table)}`);
  return countValue(rows);
}
function createHaLogReconciler({getConnection, role}) {
  if (![getConnection, role].every(f => typeof f === 'function')) throw new TypeError('Reconciliation requires getConnection and role');
  async function guard() {
    if (await role() !== 'secondary') throw new Error('Reconciliation is secondary-only');
  }
  async function state(conn, runId, lock = false) {
    const [rows] = await conn.query(`SELECT run_id, status, detail, expected_radacct, expected_radpostauth, expected_admin_audit_log, expected_plan_pod_enforcements FROM ha_log_reconcile_state WHERE id=1${lock ? ' FOR UPDATE' : ''}`);
    if (rows.length !== 1 || rows[0].run_id !== runId) throw new Error('Missing or mismatched reconciliation singleton');
    return rows[0];
  }
  async function columns(conn, table) {
    const [rows] = await conn.query(`SHOW COLUMNS FROM ${quote(table)}`);
    const names = rows.map(r => r.Field);
    if (!names.length || !names.every(n => /^[a-z][a-z0-9_]*$/.test(n)) || !names.includes(TABLES[table])) throw new Error('Unsupported reconciliation schema');
    return names;
  }
  async function transaction(conn, fn) {
    await conn.beginTransaction();
    try { const result = await fn(); await guard(); await conn.commit(); return result; }
    catch (e) { await conn.rollback(); throw e; }
  }
  // DDL commits implicitly. Create tables before beginning the nonlocking RC copy.
  // Each INSERT SELECT is one statement snapshot; a retry after partial DDL requires operator review.
  async function prepare({runId}) {
    tableNames('radacct', runId); await guard();
    const conn = await getConnection();
    try {
      const s = await state(conn, runId);
      if (s.status !== 'new') throw new Error('Reconciliation run is not new');
      for (const table of Object.keys(TABLES)) {
        await guard();
        const {stage, backup} = tableNames(table, runId), pk = TABLES[table];
        await conn.query(`CREATE TABLE ${quote(backup)} LIKE ${quote(table)}`);
        await conn.query(`CREATE TABLE ${quote(stage)} LIKE ${quote(table)}`);
      }
      await conn.query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
      await conn.beginTransaction();
      try {
        for (const table of Object.keys(TABLES)) {
          await guard();
          const {backup} = tableNames(table, runId);
          const [copied] = await conn.query(`INSERT INTO ${quote(backup)} SELECT * FROM ${quote(table)}`);
          if (await count(conn, backup) !== copied.affectedRows) throw new Error('Incomplete local backup copy');
        }
        await conn.commit();
      } catch (e) { await conn.rollback(); throw e; }
      await guard();
      const [r] = await conn.query("UPDATE ha_log_reconcile_state SET status='staging' WHERE id=1 AND run_id=? AND status='new'", [runId]);
      if (r.affectedRows !== 1) throw new Error('Reconciliation state changed during backup');
      return {runId, status: 'staging'};
    } finally { conn.release(); }
  }
  async function stageChunk({runId, table, rows}) {
    const {stage} = tableNames(table, runId);
    if (!Array.isArray(rows) || !rows.length || rows.length > MAX_ROWS || Buffer.byteLength(JSON.stringify(rows)) > MAX_BYTES) throw new Error('Invalid reconciliation chunk bounds');
    await guard();
    const conn = await getConnection();
    try {
      return await transaction(conn, async () => {
        if ((await state(conn, runId, true)).status !== 'staging') throw new Error('Reconciliation staging is closed');
        const names = await columns(conn, table);
        const provided = Object.keys(rows[0]);
        if (provided.length !== names.length || !names.every(n => provided.includes(n)) || rows.some(row => !row || Object.keys(row).length !== names.length || !names.every(n => Object.hasOwn(row, n)))) throw new Error('Invalid reconciliation column set');
        if (Object.hasOwn(logTables,table)) for (const row of rows) {
          if (await retired(conn,table,row,{lock:false})) throw new Error('Reconciliation contains a retired log version');
        }
        const sql = `INSERT INTO ${quote(stage)} (${names.map(quote).join(',')}) VALUES ${rows.map(() => `(${names.map(() => '?').join(',')})`).join(',')}`;
        const [r] = await conn.query(sql, rows.flatMap(row => names.map(n => table === 'radpostauth' && n === 'pass' ? '' : row[n])));
        if (r.affectedRows !== rows.length) throw new Error('Incomplete reconciliation chunk');
        return {accepted: rows.length};
      });
    } finally { conn.release(); }
  }
  async function sealTable({runId, table, expectedCount}) {
    const {stage} = tableNames(table, runId);
    if (!Number.isSafeInteger(expectedCount) || expectedCount < 0) throw new Error('Invalid expected count');
    await guard(); const conn = await getConnection();
    try {
      return await transaction(conn, async () => {
        const s = await state(conn, runId, true);
        if (s.status !== 'staging' || s[`expected_${table}`] !== null) throw new Error('Reconciliation table already sealed or staging closed');
        if (await count(conn, stage) !== expectedCount) throw new Error('Incomplete staged transfer count');
        const [r] = await conn.query(`UPDATE ha_log_reconcile_state SET expected_${table}=?, status=? WHERE id=1 AND run_id=? AND status='staging'`, [expectedCount, Object.keys(TABLES).filter(t => t !== table).every(t => s[`expected_${t}`] !== null) ? 'ready' : 'staging', runId]);
        if (r.affectedRows !== 1) throw new Error('Reconciliation state changed');
        return {table, expectedCount};
      });
    } finally { conn.release(); }
  }
  const order = Object.keys(TABLES);
  const initial = () => ({table: order[0], phase: 'backup', pk: null});
  function progress(s) {
    if (!s.detail) return initial();
    let value;
    try { value = JSON.parse(s.detail); } catch { throw new Error('Invalid durable reconciliation progress'); }
    if (!value || !['backup', 'stage', 'done'].includes(value.phase) ||
        (value.table !== null && !order.includes(value.table)) ||
        (value.pk !== null && !/^-?[0-9]+$/.test(String(value.pk)))) throw new Error('Invalid durable reconciliation progress');
    return value;
  }
  function requestedCursor(cursor) {
    if (cursor === null) return {phase: 'backup', pk: null};
    if (!cursor || !['backup', 'stage'].includes(cursor.phase) ||
        (cursor.pk !== null && !/^-?[0-9]+$/.test(String(cursor.pk)))) throw new Error('Invalid reconciliation cursor');
    return {phase: cursor.phase, pk: cursor.pk === null ? null : String(cursor.pk)};
  }
  async function validateStages(conn, s, runId) {
    for (const table of order) {
      const expected = Number(s[`expected_${table}`]);
      if (s[`expected_${table}`] === null || !Number.isSafeInteger(expected) || expected < 0 ||
          await count(conn, tableNames(table, runId).stage) !== expected) throw new Error('Staged transfer count mismatch');
    }
  }
  // A page locks the singleton only for <=200 PKs, never locks a live table.
  // The checkpoint and its CAS writes commit together; retry after a lost reply is safe.
  async function finalizeStep({runId, table, cursor}) {
    const {stage, backup} = tableNames(table, runId);
    const wanted = requestedCursor(cursor);
    await guard(); const conn = await getConnection();
    try {
      await conn.query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
      return await transaction(conn, async () => {
        const s = await state(conn, runId, true);
        if (s.status !== 'ready') throw new Error('Reconciliation transfer not ready');
        const p = progress(s);
        if (p.last && p.last.table === table && p.last.phase === wanted.phase && p.last.pk === wanted.pk)
          return {nextCursor: p.table === table ? {phase: p.phase, pk: p.pk} : null, done: p.table !== table};
        if (p.table !== table || p.phase !== wanted.phase || p.pk !== wanted.pk) throw new Error('Stale or out-of-order reconciliation cursor');
        if (!s.detail) await validateStages(conn, s, runId);
        const pk = TABLES[table], source = p.phase === 'backup' ? backup : stage;
        const names = await columns(conn, table);
        const auditId=table==='admin_audit_log'?'CAST(id AS CHAR) AS id':null;
        const pkParam=auditId?'CAST(? AS SIGNED)':'?';
        const rowMatch=names.map(n=>`${quote(n)} <=> ${n===pk?pkParam:'?'}`).join(' AND ');
        const [rows] = await conn.query(`SELECT *${auditId?', '+auditId:''} FROM ${quote(source)} t ${p.pk === null ? '' : `WHERE t.${quote(pk)} > ${pkParam} `}ORDER BY t.${quote(pk)} LIMIT ${MAX_ROWS}`, p.pk === null ? [] : [p.pk]);
        if (rows.length > MAX_ROWS) throw new Error('Reconciliation page exceeded bound');
        if (rows.length) {
          const ids = rows.map(row => row[pk]);
          const other = p.phase === 'backup' ? stage : backup;
          const [otherRows] = await conn.query(`SELECT ${p.phase==='backup'?auditId||quote(pk):auditId?'*, '+auditId:'*'} FROM ${quote(other)} WHERE ${quote(pk)} IN (${ids.map(() => pkParam).join(',')})`, ids);
          const lookup = new Map(otherRows.map(row => [String(row[pk]), row]));
          for (const row of rows) {
            const id = row[pk], counterpart = lookup.get(String(id));
            if (p.phase === 'backup') {
              if (counterpart || (table === 'radacct' && row.acctstoptime === null)) continue;
              const [r] = await conn.query(`DELETE FROM ${quote(table)} WHERE ${quote(pk)}=${pkParam} AND ${rowMatch}`, [id, ...names.map(n => row[n])]);
              if (r.affectedRows > 1) throw new Error('Unbounded reconciliation delete');
            } else {
              if (Object.hasOwn(logTables,table) && await retired(conn,table,row,{lock:false})) throw new Error('Reconciliation contains a retired log version');
              if (counterpart) {
                const writable = names.filter(n => n !== pk);
                try {
                  const [r] = await conn.query(`UPDATE ${quote(table)} SET ${writable.map(n => `${quote(n)}=?`).join(',')} WHERE ${quote(pk)}=${pkParam} AND ${rowMatch}${table === 'radacct' ? ' AND `acctuniqueid` <=> ?' : ''}`, [...writable.map(n => row[n]), id, ...names.map(n => counterpart[n]), ...(table === 'radacct' ? [row.acctuniqueid] : [])]);
                  if (r.affectedRows > 1) throw new Error('Unbounded reconciliation update');
                } catch (e) { if (e.code !== 'ER_DUP_ENTRY') throw e; }
              }
              // Insert only absent PKs; a concurrent PK/unique-ID winner is preserved.
              // An existing changed secondary row is never replaced.
              const [live] = await conn.query(`SELECT ${quote(pk)} FROM ${quote(table)} WHERE ${quote(pk)}=${pkParam} LIMIT 1`, [id]);
              if (live.length) continue;
              try {
                await conn.query(`INSERT INTO ${quote(table)} (${names.map(quote).join(',')}) VALUES (${names.map(() => '?').join(',')})`, names.map(n => row[n]));
              } catch (e) { if (e.code !== 'ER_DUP_ENTRY') throw e; }
            }
          }
        }
        const exhausted = rows.length < MAX_ROWS;
        let next;
        if (!exhausted) next = {table, phase: p.phase, pk: String(rows[rows.length - 1][pk])};
        else if (p.phase === 'backup') next = {table, phase: 'stage', pk: null};
        else next = {table: order[order.indexOf(table) + 1] || null, phase: order.indexOf(table) === order.length - 1 ? 'done' : 'backup', pk: null};
        next.last = {table, phase: p.phase, pk: p.pk};
        const [r] = await conn.query("UPDATE ha_log_reconcile_state SET detail=? WHERE id=1 AND run_id=? AND status='ready'", [JSON.stringify(next), runId]);
        if (r.affectedRows !== 1) throw new Error('Reconciliation state changed');
        return {nextCursor: next.table === table ? {phase: next.phase, pk: next.pk} : null, done: next.table !== table};
      });
    } finally { conn.release(); }
  }
  async function finalize({runId}) {
    tableNames('radacct', runId); await guard(); const conn = await getConnection();
    try {
      const s = await state(conn, runId);
      if (s.status !== 'ready') throw new Error('Reconciliation transfer not ready');
      if (progress(s).phase !== 'done') throw new Error('Reconciliation steps incomplete');
      await validateStages(conn, s, runId);
      // No live mutations or long transaction here. A failure remains unverified.
      const outcome = await inspect(conn, runId);
      const [r] = await conn.query("UPDATE ha_log_reconcile_state SET status='finalized' WHERE id=1 AND run_id=? AND status='ready' AND detail=?", [runId, s.detail]);
      if (r.affectedRows !== 1) throw new Error('Reconciliation state changed');
      return {runId, status: 'finalized', ...outcome};
    } finally { conn.release(); }
  }
  // Atomic primary-authoritative replacement includes linked enforcement rows.
  // Child records are cleared before parents and restored after all parents.
  async function replaceAll({runId}) {
    tableNames('radacct', runId); await guard();
    const conn = await getConnection();
    try {
      await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      return await transaction(conn, async () => {
        const s = await state(conn, runId, true);
        if (s.status !== 'ready' || s.detail) throw new Error('Reconciliation transfer not ready for replacement');
        await validateStages(conn, s, runId);
        await conn.query('DELETE FROM plan_pod_enforcements');
        for (const table of ['radacct','radpostauth','admin_audit_log']) {
          await guard();
          if (Object.hasOwn(logTables,table)) {
            // A staged table may predate the API upgrade. Recheck before an
            // atomic replacement; reject rather than misstate exact counts.
            const stage=quote(tableNames(table,runId).stage);
            let cursor='0';
            for (;;) {
              const [possible]=await conn.query(`SELECT s.*,CAST(s.id AS CHAR) AS id FROM ${stage} s
                WHERE s.id>CAST(? AS SIGNED) AND EXISTS (SELECT 1 FROM ${markerTable} t WHERE t.log_table=? AND t.log_id=s.id)
                ORDER BY s.id LIMIT ${MAX_ROWS}`,[cursor,table]);
              for (const row of possible) if (await retired(conn,table,row,{lock:false})) throw new Error('Reconciliation contains a retired log version');
              if (possible.length<MAX_ROWS) break;
              cursor=possible.at(-1).id;
            }
          }
          await conn.query(`DELETE FROM ${quote(table)}`);
          const expected = Number(s[`expected_${table}`]);
          const [inserted] = await conn.query(`INSERT INTO ${quote(table)} SELECT * FROM ${quote(tableNames(table, runId).stage)}`);
          if (inserted.affectedRows !== expected || await count(conn, table) !== expected)
            throw new Error('Incomplete primary log replacement');
        }
        const [children] = await conn.query(`INSERT INTO plan_pod_enforcements SELECT * FROM ${quote(tableNames('plan_pod_enforcements', runId).stage)}`);
        if (children.affectedRows !== Number(s.expected_plan_pod_enforcements) || await count(conn, 'plan_pod_enforcements') !== Number(s.expected_plan_pod_enforcements))
          throw new Error('Incomplete primary enforcement replacement');
        const verification=await inspectExact(conn,runId);
        if(verification.reconciliation!=='applied' || Object.keys(TABLES).some(t=>verification[t]!==Number(s[`expected_${t}`])))
          throw new Error('Primary log replacement failed exact-content verification');
        const [updated] = await conn.query("UPDATE ha_log_reconcile_state SET status='finalized',detail=? WHERE id=1 AND run_id=? AND status='ready' AND detail IS NULL", [JSON.stringify({table:null,phase:'done',pk:null}),runId]);
        if (updated.affectedRows !== 1) throw new Error('Reconciliation state changed');
        return {runId,status:'finalized',verification};
      });
    } finally { conn.release(); }
  }
  async function inspect(conn, runId) {
    const result = {reconciliation: 'applied', conflicts: {}, preserved: {}};
    for (const table of Object.keys(TABLES)) {
      const {stage, backup} = tableNames(table, runId), pk = TABLES[table];
      const names = await columns(conn, table);
      const matching = names.map(n => `live.${quote(n)}<=>stage.${quote(n)}`).join(' AND ');
      const unchanged = names.map(n => `live.${quote(n)}<=>backup.${quote(n)}`).join(' AND ');
      result[table] = await count(conn, table);
      const [stageDiff] = await conn.query(`SELECT COUNT(*) AS conflict_count FROM ${quote(stage)} stage LEFT JOIN ${quote(table)} live ON live.${quote(pk)}=stage.${quote(pk)} WHERE live.${quote(pk)} IS NULL OR NOT (${matching})`);
      const [backupDiff] = await conn.query(`SELECT COUNT(*) AS conflict_count FROM ${quote(backup)} backup JOIN ${quote(table)} live ON live.${quote(pk)}=backup.${quote(pk)} LEFT JOIN ${quote(stage)} stage ON stage.${quote(pk)}=backup.${quote(pk)} WHERE stage.${quote(pk)} IS NULL AND ${table === 'radacct' ? 'backup.`acctstoptime` IS NOT NULL AND ' : ''}NOT (${unchanged})`);
      const a = countValue(stageDiff.map(r => ({n: r.conflict_count})));
      const b = countValue(backupDiff.map(r => ({n: r.conflict_count})));
      result.conflicts[table] = a + b;
      // Preserved rows include secondary-only active/new rows and local changes.
      const [preserved] = await conn.query(`SELECT COUNT(*) AS n FROM ${quote(table)} live LEFT JOIN ${quote(stage)} stage ON live.${quote(pk)}=stage.${quote(pk)} WHERE stage.${quote(pk)} IS NULL`);
      result.preserved[table] = countValue(preserved);
      if (result.conflicts[table]) result.reconciliation = 'conflict';
      else if (result.preserved[table] && result.reconciliation === 'applied') result.reconciliation = 'preserved';
    }
    return result;
  }
  async function inspectExact(conn, runId) {
    const result={reconciliation:'applied', conflicts:{}, preserved:{}};
    for (const table of Object.keys(TABLES)) {
      const {stage}=tableNames(table,runId), pk=TABLES[table];
      const names=await columns(conn,table);
      const keys=table==='plan_pod_enforcements'?[pk,'reason']:[pk];
      const join=keys.map(k=>`live.${quote(k)}=stage.${quote(k)}`).join(' AND ');
      const match=names.map(n=>`live.${quote(n)}<=>stage.${quote(n)}`).join(' AND ');
      const [missing]=await conn.query(`SELECT COUNT(*) AS n FROM ${quote(stage)} stage LEFT JOIN ${quote(table)} live ON ${join} WHERE live.${quote(pk)} IS NULL OR NOT (${match})`);
      const [extra]=await conn.query(`SELECT COUNT(*) AS n FROM ${quote(table)} live LEFT JOIN ${quote(stage)} stage ON ${join} WHERE stage.${quote(pk)} IS NULL`);
      const differences=countValue(missing)+countValue(extra);
      result[table]=await count(conn,table);
      result.conflicts[table]=differences;
      result.preserved[table]=countValue(extra);
      if(differences)result.reconciliation='conflict';
    }
    return result;
  }
  async function verify({runId}) {
    tableNames('radacct', runId); await guard(); const conn = await getConnection();
    try {
      const s = await state(conn, runId);
      if (s.status !== 'finalized') throw new Error('Reconciliation not finalized');
      // A live read can race writers: this is a point-in-time observation, not
      // a guarantee that the replica still equals the source after return.
      for (const table of Object.keys(TABLES)) {
        const {stage} = tableNames(table, runId);
        const expected = Number(s[`expected_${table}`]);
        if (s[`expected_${table}`] === null || !Number.isSafeInteger(expected) || expected < 0 || await count(conn, stage) !== expected) throw new Error('Staged transfer count mismatch');
      }
      return {runId, status: 'finalized', ...await (progress(s).phase === 'done' ? inspectExact(conn, runId) : inspect(conn, runId))};
    } finally { conn.release(); }
  }
  // DDL auto-commits. Persist a retryable state before dropping only this run's
  // tables; never use a prefix wildcard or touch an in-progress snapshot.
  async function cleanup({runId}) {
    tableNames('radacct', runId); await guard();
    const conn = await getConnection();
    try {
      const s = await state(conn, runId);
      if (s.status === 'cleaned') return {runId, status: 'cleaned'};
      if (s.status === 'finalized') {
        const [changed] = await conn.query("UPDATE ha_log_reconcile_state SET status='cleaning' WHERE id=1 AND run_id=? AND status='finalized'", [runId]);
        if (changed.affectedRows !== 1) throw new Error('Reconciliation cleanup state changed');
      } else if (s.status !== 'cleaning') throw new Error('Reconciliation must be finalized before cleanup');
      for (const table of Object.keys(TABLES)) {
        const {stage, backup} = tableNames(table, runId);
        await conn.query(`DROP TABLE IF EXISTS ${quote(backup)}`);
        await conn.query(`DROP TABLE IF EXISTS ${quote(stage)}`);
      }
      const [done] = await conn.query("UPDATE ha_log_reconcile_state SET status='cleaned' WHERE id=1 AND run_id=? AND status='cleaning'", [runId]);
      if (done.affectedRows !== 1) throw new Error('Reconciliation cleanup state changed');
      return {runId, status: 'cleaned'};
    } finally { conn.release(); }
  }
  return {prepare, stageChunk, sealTable, finalizeStep, finalize, replaceAll, verify, cleanup};
}
module.exports = {createHaLogReconciler, tableNames, MAX_ROWS, MAX_BYTES};
