'use strict';

const { keys, readPolicy } = require('../utils/accountingRetentionPolicy');
const { cooldownMs } = require('../utils/retentionSchedule');

const SELECT_POLICY = 'SELECT setting_key, setting_value FROM settings WHERE setting_key IN (?)';
const OLD_STOP = 'acctstoptime < DATE_SUB(NOW(), INTERVAL ? DAY)';

function accountingPurgeBlocked(env, role) {
  return ![undefined, '', 'false'].includes(env.HA_ENABLED) || Boolean(env.HA_PEER_IP) ||
    (env.HA_ROLE || 'primary') !== 'primary' || role !== 'primary';
}

function createAccountingPurgeWorker({ pool, isBlocked, auditLog = async () => {}, logger = console,
  now = () => performance.now(), batchSize = 200, maxBatches = 50 }) {
  let inFlight, finishedAt = null, policySignature = null, cursor = null;

  async function purgeBatch(policy) {
    const conn = await pool.getConnection();
    try {
      // REPEATABLE READ is required for the missing-plan key/gap locks below.
      await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      await conn.beginTransaction();
      const [stored] = await conn.query(`${SELECT_POLICY} LOCK IN SHARE MODE NOWAIT`, [keys]);
      const current = readPolicy(stored);
      if (!current || current.days !== policy.days || current.interval !== policy.interval || isBlocked()) {
        await conn.rollback();
        return null;
      }

      // InnoDB appends the primary key to the acctstoptime index. Count inspected
      // rows, not deleted rows, so an arbitrarily long protected prefix is bounded.
      const [candidates] = await conn.query(`SELECT CAST(radacctid AS CHAR) AS id, CAST(acctstoptime AS CHAR) AS stopped_at
        FROM radacct FORCE INDEX (acctstoptime) WHERE ${OLD_STOP}
        ${cursor ? 'AND (acctstoptime > ? OR (acctstoptime = ? AND radacctid > CAST(? AS SIGNED)))' : ''}
        ORDER BY acctstoptime, radacctid LIMIT ?`, [policy.days, ...(cursor ? [cursor.stopped_at, cursor.stopped_at, cursor.id] : []), batchSize]);
      let count = 0;
      if (candidates.length) {
        const ids = candidates.map(row => row.id);
        const idList = ids.map(() => 'CAST(? AS SIGNED)').join(', ');
        // Lock actual session rows by PK (including current username), not a stop-time
        // range, then lock existing and missing assignment PKs. Username is the
        // global PK in user_plans; SQL uses the same collation as the usage queries.
        const [locked] = await conn.query(`SELECT username FROM radacct FORCE INDEX (PRIMARY)
          WHERE radacctid IN (${idList}) FOR UPDATE NOWAIT`, ids);
        if (locked.length) {
          await conn.query(`SELECT username FROM user_plans FORCE INDEX (PRIMARY)
            WHERE username IN (?) FOR UPDATE NOWAIT`, [[...new Set(locked.map(row => row.username))]]);
          if (isBlocked()) {
            await conn.rollback();
            return null;
          }
          // Re-test stop time and ownership at DELETE time. An assignment that wins
          // the lock is protected; a new assignment after commit starts from the
          // surviving history, not a snapshot contaminated by a concurrent purge.
          const [result] = await conn.query(`DELETE FROM radacct WHERE radacctid IN (${idList}) AND ${OLD_STOP}
            AND NOT EXISTS (SELECT 1 FROM user_plans p WHERE p.username = radacct.username
              AND p.tenant_id <=> radacct.tenant_id AND p.plan_id IS NOT NULL)`, [...ids, policy.days]);
          count = result.affectedRows;
        }
      }
      await conn.commit();
      return { count, next: candidates.length === batchSize ? candidates.at(-1) : null };
    } catch (error) {
      try { await conn.rollback(); } catch { conn.destroy(); }
      throw error;
    } finally {
      conn.release();
    }
  }

  async function run() {
    let removed = 0, policy, started = false;
    try {
      const [rows] = await pool.query(SELECT_POLICY, [keys]);
      policy = readPolicy(rows);
      if (!policy) {
        policySignature = cursor = null;
        return 0;
      }
      const signature = `${policy.days}/${policy.interval}`;
      if (policySignature !== signature) cursor = null;
      policySignature = signature;
      if (isBlocked() || (finishedAt !== null && now() - finishedAt < cooldownMs(policy.interval))) return 0;
      started = true;
      // Non-InnoDB tables cannot provide the necessary locking semantics.
      const [tables] = await pool.query(`SELECT TABLE_NAME AS name FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('settings', 'radacct', 'user_plans') AND ENGINE = 'InnoDB'`);
      if (tables.length !== 3) throw Error('Accounting retention requires InnoDB settings, radacct and user_plans tables');
      for (let batch = 0; batch < maxBatches && !isBlocked(); batch++) {
        const result = await purgeBatch(policy);
        if (result === null) break;
        removed += result.count;
        cursor = result.next;
        if (cursor === null) break;
      }
    } catch (error) {
      logger.error('[Accounting retention] Purge aborted:', error.message);
    } finally {
      try {
        if (removed) await auditLog('system', 'system', `Auto-purged ${removed} closed accounting sessions older than ${policy.days} days`,
          'success', 'Standalone global accounting retention', '127.0.0.1', { enabled: false });
      } catch (error) { logger.error('[Accounting retention] Audit unavailable:', error.message); }
      finally { if (started) finishedAt = now(); }
    }
    return removed;
  }

  function process() {
    // No replicated DELETE or unilateral erasure of HA-owned accounting. Peer
    // health or an enqueue cursor does not prove receive/apply or fence replay.
    if (isBlocked()) return Promise.resolve(0);
    if (inFlight) return inFlight;
    inFlight = run().finally(() => { inFlight = null; });
    return inFlight;
  }
  return { process };
}

module.exports = { accountingPurgeBlocked, createAccountingPurgeWorker };
