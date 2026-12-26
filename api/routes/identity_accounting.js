const ACCOUNTING_SORTS = new Set(['sessions_30d', 'data_30d', 'time_30d', 'last_online']);
const MAX_IDENTITIES = 100; // Largest page offered by the table.

function deferAccounting(tableView, sort) {
    return tableView && !ACCOUNTING_SORTS.has(sort);
}

async function listPage(pool, { tableView, deferred, page, pageSize, fields, joins, clause, params, orderBy }) {
    // Keep count, clamping, and rows in the same snapshot for the table UI.
    const conn = tableView ? await pool.getConnection() : pool;
    try {
        if (tableView) await conn.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
        const [[count]] = await conn.query(`SELECT COUNT(*) AS total ${joins} ${clause}`, params);
        const total = Number(count.total);
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        const currentPage = Math.min(page, totalPages);
        const [items] = await conn.query(`SELECT ${fields} ${joins} ${clause} ORDER BY ${orderBy} LIMIT ? OFFSET ?`, [...params, pageSize, (currentPage - 1) * pageSize]);
        if (tableView) await conn.commit();
        return { items, total, page: currentPage, pageSize, totalPages, ...(deferred ? { accountingDeferred: true } : {}) };
    } catch (err) {
        if (tableView) await conn.rollback();
        throw err;
    } finally {
        if (tableView) conn.release();
    }
}

function registerPageAccounting(app, pool, requireApiAuth, { path, key, source, predicates, getScope }) {
    // This POST is read-only. A body accommodates up to 100 full identities without URL limits.
    app.post(`${path}/page-accounting`, requireApiAuth('users', 'read-only'), async (req, res, next) => {
        const identities = req.body?.identities;
        if (!Array.isArray(identities) || identities.length === 0 || identities.length > MAX_IDENTITIES ||
            identities.some(name => typeof name !== 'string' || !name.trim() || [...name].length > 64 || name.includes('\0')) ||
            new Set(identities).size !== identities.length) {
            return res.status(400).json({ error: 'Supply 1 to 100 distinct identities of at most 64 characters each.' });
        }
        const scoped = getScope(req);
        const placeholders = identities.map(() => '?').join(',');
        try {
            // Recheck identity type and ownership before aggregating. NULL scope is not a wildcard.
            const recent = 'a.acctstarttime >= DATE_SUB(NOW(), INTERVAL 30 DAY)';
            const [items] = await pool.query(`SELECT ${key} AS identity,
                COUNT(CASE WHEN ${recent} THEN 1 END) AS sessions_30d,
                COALESCE(SUM(CASE WHEN ${recent} THEN a.acctinputoctets + a.acctoutputoctets END), 0) AS data_30d,
                COALESCE(SUM(CASE WHEN ${recent} THEN a.acctsessiontime END), 0) AS time_30d,
                MAX(a.acctstarttime) AS last_online
                FROM ${source}
                LEFT JOIN radacct a ON a.username = ${key} AND a.tenant_id <=> i.tenant_id
                WHERE ${predicates}${key} IN (${placeholders})${scoped.sql}
                GROUP BY ${key}`, [...identities, ...scoped.params]);
            res.json({ items });
        } catch (err) { next(err); }
    });
}

module.exports = { deferAccounting, listPage, registerPageAccounting };
