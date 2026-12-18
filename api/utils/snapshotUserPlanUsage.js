'use strict';

async function snapshotUserPlanUsage(db, username, tenantId) {
  const tenantWhere = tenantId === null || tenantId === undefined ? 'tenant_id IS NULL' : 'tenant_id = ?';
  const tenantParams = tenantId === null || tenantId === undefined ? [username] : [username, tenantId];
  // A user edit/import may already have opened a REPEATABLE READ snapshot before
  // taking the assignment lock. Read current accounting after that lock, or a
  // purge that won the race could be counted in a stale baseline forever.
  const [rows] = await db.query(`
    SELECT COALESCE(SUM(acctinputoctets), 0) AS input_octets,
           COALESCE(SUM(acctoutputoctets), 0) AS output_octets,
           COALESCE(SUM(acctsessiontime), 0) AS session_seconds
    FROM radacct WHERE username = ? AND ${tenantWhere} LOCK IN SHARE MODE
  `, tenantParams);
  const totals = rows[0] || { input_octets: 0, output_octets: 0, session_seconds: 0 };
  await db.query(`
    INSERT INTO user_plan_usage
      (username, tenant_id, cycle_started_at, base_input_octets, base_output_octets, base_session_seconds)
    VALUES (?, ?, NOW(), ?, ?, ?)
    ON DUPLICATE KEY UPDATE
      tenant_id = VALUES(tenant_id), cycle_started_at = VALUES(cycle_started_at),
      base_input_octets = VALUES(base_input_octets), base_output_octets = VALUES(base_output_octets),
      base_session_seconds = VALUES(base_session_seconds)
  `, [username, tenantId, totals.input_octets, totals.output_octets, totals.session_seconds]);
}

module.exports = { snapshotUserPlanUsage };
