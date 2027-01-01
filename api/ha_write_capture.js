'use strict';
const {projection}=require('./ha_log_retention_rows');
const {isRadsecExportSql}=require('./ha_batch');
const auditInsert='INSERT INTO admin_audit_log (admin_username, origin, action, result, details, ip_address, tenant_id) VALUES (?, ?, ?, ?, ?, ?, ?)';

// These tables hold node-local trust and identity bindings. Admin rows and
// audit events still replicate, but SAML table writes never enter HA delivery.
function isLocalSamlWrite(sql) {
    return /^\s*(?:UPDATE|DELETE\s+FROM|(?:INSERT(?:\s+IGNORE)?|REPLACE)\s+INTO)\s+`?(?:admin_saml|saml_configuration|deployment_env_state)`?(?=\s|\(|$)/i.test(sql || '');
}

// Standalone pool writes only. The captured getConnection must return raw mysql2
// connections; never use a connection whose query/execute is HA-wrapped.
function createHaWriteCapture({ pool, getConnection, query, execute, isPrimary }) {
    async function write(method, args) {
        const [sql, values] = args;
        const sqlUpper = sql ? sql.toString().trim().toUpperCase() : '';
        const isWrite = /^(INSERT|UPDATE|DELETE|REPLACE)\b/.test(sqlUpper);
        const exempt = isRadsecExportSql(sql) || args[2]?.isSync === true || isLocalSamlWrite(sql) || sqlUpper.includes('HA_QUEUE') ||
            sqlUpper.includes('HA_SYNC_STATE') ||
            (sqlUpper.includes('INTO RADIUS_STATS') || sqlUpper.includes('UPDATE RADIUS_STATS') || sqlUpper.includes('FROM RADIUS_STATS'));
        if (!isPrimary() || !isWrite || exempt) {
            return (method === 'query' ? query : execute).apply(pool, args);
        }

        const connection = await getConnection.call(pool);
        let transactionStarted = false;
        try {
            await connection.beginTransaction();
            transactionStarted = true;
            const [control] = await connection.query('SELECT id FROM ha_control_state WHERE id=1 FOR UPDATE');
            if (control.length !== 1) throw new Error('HA control row missing; apply database migrations');
            const result = await connection[method](sql, values);
            let insertId = result?.[0]?.insertId || null, replaySql=sql, replayValues=values;
            if (sql===auditInsert) {
                // Preserve the database's microsecond timestamp across HA. Old
                // queued audit inserts otherwise obtain a new timestamp on replay.
                const [[row]]=await connection.query(`SELECT ${projection('admin_audit_log')} FROM admin_audit_log WHERE id=LAST_INSERT_ID()`);
                if (!row) throw Error('Audit row missing from HA write transaction');
                const fields=Object.keys(row);
                replaySql=`INSERT INTO admin_audit_log (${fields.join(', ')}) VALUES (${fields.map(()=>'?').join(', ')})`;
                replayValues=Object.values(row);
                insertId=null;
            }
            await connection.query('INSERT INTO ha_queue (query, values_json, insert_id) VALUES (?, ?, ?)',
                [replaySql, JSON.stringify(replayValues || []), insertId]);
            await connection.commit();
            return result;
        } catch (error) {
            if (transactionStarted) {
                try { await connection.rollback(); } catch (rollbackError) { error.rollbackError = rollbackError; }
            }
            throw error;
        } finally {
            connection.release();
        }
    }
    return {
        query(...args) { return write('query', args); },
        execute(...args) { return write('execute', args); }
    };
}

// Ordinary JSON restore is a multi-statement transaction. Queue generic HA
// writes on that same transaction so a refusal/rollback cannot be replayed.
// The stored SQL must be deterministic when the standby has no primary-only
// EAP-TLS tables; their implicit FK cascades are projected separately.
function captureConfigurationRestore(connection, canCommit = () => true) {
    const begin = connection.beginTransaction.bind(connection);
    const query = connection.query.bind(connection);
    const commit = connection.commit.bind(connection);
    let queueError;
    connection.commit = () => {
        if (queueError) throw queueError;
        if (!canCommit()) throw new Error('HA role or restore fence changed during configuration restore');
        return commit();
    };
    connection.beginTransaction = async () => {
        await begin();
        const [control] = await query('SELECT id FROM ha_control_state WHERE id=1 FOR UPDATE');
        if (control.length !== 1) throw new Error('HA control row missing; apply database migrations');
    };
    connection.query = async (sql, values) => {
        const result = await query(sql, values);
        if (/^\s*(INSERT|UPDATE|DELETE|REPLACE)\b/i.test(sql) && !isLocalSamlWrite(sql) && !isRadsecExportSql(sql)) {
            try {
                await query('INSERT INTO ha_queue (query, values_json, insert_id) VALUES (?, ?, ?)',
                    [sql, JSON.stringify(values || []), result[0]?.insertId || null]);
            } catch {
                // Some optional log restoration errors become warnings. A failed
                // queue write must still prevent committing the configuration.
                queueError = Object.assign(new Error('Could not queue configuration restore for HA replay'),{code:'RESTORE_HA_QUEUE_FAILED'});
                throw queueError;
            }
        }
        return result;
    };
    return connection;
}

module.exports = { createHaWriteCapture, isLocalSamlWrite, captureConfigurationRestore, auditInsert };
