const fs = require('node:fs/promises');
const path = require('node:path');

const DAY = 86400000;
const WINDOW = 7;
const TABLES = { users: 'radcheck', audit: 'admin_audit_log', auth: 'radpostauth', accounting: 'radacct' };
const MAX_FILE_BYTES = 16384;
const utcDate = date => date.toISOString().slice(0, 10);
const statementLimit = 'SET STATEMENT max_statement_time=2, lock_wait_timeout=1 FOR ';

function total(value) {
    if (value === null || value === undefined) return null;
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

async function collectDatabaseHealth(pool) {
    // Table metadata avoids scanning production audit/auth/accounting rows or refreshing engine statistics.
    // Use the connected schema, not a tenant identifier or an externally supplied schema/table name.
    const [rows] = await pool.query(`${statementLimit}
        SELECT TABLE_NAME AS name, TABLE_ROWS AS records, DATA_LENGTH + INDEX_LENGTH AS bytes
        FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'`);
    const byName = new Map(rows.map(row => [row.name, { bytes: total(row.bytes), records: total(row.records) }]));
    if (!Object.values(TABLES).every(name => byName.has(name))) throw new Error('Database health metadata incomplete');
    const sum = field => {
        const values = [...byName.values()].map(row => row[field]);
        return values.includes(null) ? null : total(values.reduce((a, b) => a + b, 0));
    };
    const metrics = { database: { bytes: sum('bytes'), records: sum('records') } };
    for (const [key, name] of Object.entries(TABLES)) metrics[key] = byName.get(name);

    // Match the Users page credential predicate, exclude MAC devices in the same scope and
    // count each username in each owning scope once (including NULL/Global ownership).
    // This exact count runs only in the worker. Report it as unavailable on a database time limit.
    metrics.users.records = null;
    try {
        const [[row]] = await pool.query(`${statementLimit}
            SELECT COUNT(*) AS records FROM (
                SELECT c.tenant_id, c.username FROM radcheck c
                WHERE c.attribute = 'Cleartext-Password' AND NOT EXISTS (
                    SELECT 1 FROM mac_auth_devices m
                    WHERE m.mac_address = c.username AND m.tenant_id <=> c.tenant_id
                ) GROUP BY c.tenant_id, c.username
            ) AS identities`);
        metrics.users.records = total(row.records);
    } catch (error) {
        if (![1205, 1969].includes(error.errno)) throw error;
    }
    return metrics;
}

function createDatabaseHealth({ pool, dir = '/database_health', now = () => new Date(), collect = () => collectDatabaseHealth(pool) }) {
    // A dedicated node-local Compose volume; not in SQL, HA replication, or portal backups.
    const file = path.join(dir, 'snapshots.json');
    let inFlight;

    const dates = date => Array.from({ length: WINDOW }, (_, i) => utcDate(new Date(+date - (WINDOW - 1 - i) * DAY)));

    async function load() {
        let handle;
        try {
            handle = await fs.open(file, 'r');
            if ((await handle.stat()).size > MAX_FILE_BYTES) throw new Error('Database health state exceeds size limit');
            const snapshots = JSON.parse(await handle.readFile('utf8'));
            if (!Array.isArray(snapshots) || snapshots.length > WINDOW) throw new Error('Invalid database health state');
            return snapshots;
        } catch (error) {
            if (error.code === 'ENOENT') return [];
            throw error;
        } finally {
            await handle?.close();
        }
    }

    return {
        async read() {
            const calendar = dates(now());
            const snapshots = new Map((await load()).map(snapshot => [snapshot.at.slice(0, 10), snapshot]));
            const latest = [...calendar].reverse().map(date => snapshots.get(date)).find(Boolean) || null;
            const days = calendar.map(date => {
                const metrics = snapshots.get(date)?.metrics;
                return { date, records: metrics ? Object.fromEntries(Object.entries(metrics).map(([key, value]) => [key, value.records])) : null };
            });
            return { latest, days };
        },
        sample() {
            if (!inFlight) inFlight = (async () => {
                const date = now();
                const calendar = dates(date);
                const snapshots = (await load()).filter(snapshot => calendar.includes(snapshot.at.slice(0, 10)));
                if (snapshots.some(snapshot => snapshot.at.slice(0, 10) === utcDate(date))) return;
                snapshots.push({ at: date.toISOString(), metrics: await collect() });
                await fs.mkdir(dir, { recursive: true, mode: 0o700 });
                const temp = file + '.next';
                const handle = await fs.open(temp, 'w', 0o600);
                try {
                    await handle.writeFile(JSON.stringify(snapshots));
                    await handle.sync();
                } finally {
                    await handle.close();
                }
                await fs.rename(temp, file);
            })().finally(() => { inFlight = undefined; });
            return inFlight;
        }
    };
}

module.exports = { createDatabaseHealth, collectDatabaseHealth };
