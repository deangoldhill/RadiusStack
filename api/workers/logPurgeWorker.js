'use strict';

const { policyKeys, normalizeValue } = require('../utils/logRetentionPolicy');
const batchSize = 1000;
const maxBatches = 10;

function logRetentionBlocked(env, role) {
  // Reachability is not a safety signal: both nodes can have in-flight replay.
  return role !== 'primary' || Boolean(env.HA_PEER_IP) || ![undefined, '', 'false'].includes(env.HA_ENABLED);
}

function createLogPurgeWorker({ pool, auditLog, isBlocked = () => true, now = Date.now, logger = console }, { keys, label, table, time }) {
  let lastRun = null;
  let inFlight = false;
  const select = 'SELECT setting_key, setting_value FROM settings WHERE setting_key IN (?, ?, ?)';
  // Recheck the complete policy in each DELETE. A concurrent disable, change or
  // removal must not leave the rest of a batch loop acting on stale settings.
  const stillCurrent = keys.map(() => 'EXISTS (SELECT 1 FROM settings WHERE setting_key = ? AND BINARY setting_value = ?)').join(' AND ');
  const remove = `DELETE FROM ${table} WHERE \`${time}\` < DATE_SUB(NOW(6), INTERVAL ? DAY) AND ${stillCurrent} ORDER BY \`${time}\`, id LIMIT ?`;

  async function process() {
    if (inFlight || isBlocked()) return;
    inFlight = true;
    let affected = 0;
    let days;
    let failed = false;
    try {
      const [rows] = await pool.query(select, keys);
      const values = Object.fromEntries(rows.map(row => [row.setting_key, row.setting_value]));
      if (values[keys[0]] !== 'true' || !keys.every(key => typeof values[key] === 'string' && normalizeValue(key, values[key]) !== null)) return;
      days = Number(values[keys[1]]);
      const interval = Number(values[keys[2]]) * 60_000;
      const started = now();
      if (lastRun !== null && started - lastRun < interval) return;
      const args = [days, ...keys.flatMap(key => [key, values[key]]), batchSize];
      for (let batch = 0; batch < maxBatches && !isBlocked(); batch++) {
        const [result] = await pool.query(remove, args);
        affected += result.affectedRows;
        if (result.affectedRows < batchSize) break;
      }
      lastRun = started;
    } catch (error) {
      failed = true;
      logger.error(`[Background Task] Error auto-purging ${label} logs:`, error);
    } finally {
      try {
        if (affected) await auditLog('system', 'system', `Auto-purged ${affected} ${label} log entries older than ${days} days`, failed ? 'failed' : 'success', 'Global scheduled cleanup across all tenants', '127.0.0.1');
      } finally {
        inFlight = false;
      }
    }
  }
  return { process };
}

function createAuthLogPurgeWorker(options) {
  return createLogPurgeWorker(options, { keys: policyKeys[0], label: 'auth', table: 'radpostauth', time: 'authdate' });
}

function createAuditLogPurgeWorker(options) {
  return createLogPurgeWorker(options, { keys: policyKeys[1], label: 'audit', table: 'admin_audit_log', time: 'timestamp' });
}

module.exports = { createAuthLogPurgeWorker, createAuditLogPurgeWorker, logRetentionBlocked };
