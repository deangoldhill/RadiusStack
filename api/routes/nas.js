module.exports = function(app, pool, requireApiAuth, auditLog, dependencies) {
    const { isSingleIPv4, scope } = require('../tenant');
    const { routing, verifyDestination } = require('./downstream_proxy');
    const { DEFAULT_DYNAMIC_AUTH_ATTRIBUTES, DYNAMIC_AUTH_ATTRIBUTES } = require('../dynamic_auth');
    const { normalizeCustomReplyAttributes } = require('../custom_attributes');
    const { bcrypt, jwt, crypto, exec, fs, qrcode, authenticator, upload, multer, JWT_SECRET, TOTP_ISSUER, generateEnrollmentCode, syncUserTotpToRadius, getRadiusPassword, snapshotUserPlanUsage, calculateRadiusStats, calculateTrendHourly, calculateTrendDaily } = dependencies;
    require('./nas_stats')(app,pool,requireApiAuth);

    const reloadRadiusClients = () => new Promise((resolve, reject) => exec('docker restart radius_server', error => error ? reject(error) : resolve()));
    const nasScope = (req, column = 'tenant_id') => req.tenantScope.enabled ? scope(req.tenantScope, column) : { sql: ` AND ${column} IS NULL`, params: [] };

function normalizeDynamicAuthAttributes(value, customAttributeNames = []) {
    const allowedAttributes = new Set([...DYNAMIC_AUTH_ATTRIBUTES, ...customAttributeNames]);
    const defaults = { coa_attributes: DEFAULT_DYNAMIC_AUTH_ATTRIBUTES, pod_attributes: DEFAULT_DYNAMIC_AUTH_ATTRIBUTES.filter(name => name !== 'Profile-Reply-Attributes') };
    if (value === undefined || value === null) return defaults;
    if (Array.isArray(value)) value = { coa_attributes: value, pod_attributes: value.filter(name => name !== 'Profile-Reply-Attributes') };
    const normalize = (list, label) => { if (!Array.isArray(list) || list.some(name => typeof name !== 'string' || !allowedAttributes.has(name))) throw new Error(`Invalid ${label}`); const selected=[...new Set(list)]; if (!selected.some(name=>['User-Name','Acct-Session-Id','Calling-Station-Id','Framed-IP-Address'].includes(name)) || !selected.some(name=>['NAS-IP-Address','NAS-Identifier'].includes(name))) throw new Error(`${label} needs one session and one NAS identifier`); return selected; };
    return { coa_attributes: normalize(value.coa_attributes, 'CoA attributes'), pod_attributes: normalize(value.pod_attributes, 'PoD attributes').filter(name => name !== 'Profile-Reply-Attributes') };
}
async function savedCustomAttributeNames(pool) {
    const [rows] = await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'custom_reply_attributes' LIMIT 1");
    return rows.length ? normalizeCustomReplyAttributes(rows[0].setting_value).map(attribute => attribute.name) : [];
}
const nasListSort = new Map([
    ['nasname', 'INET_ATON(n.nasname)'],
    ['shortname', 'n.shortname'],
    ['description', 'n.description'],
]);
app.get('/api/nas', requireApiAuth('nas', 'read-only'), async (req, res) => {
    const scoped = nasScope(req, 'n.tenant_id');
    const select = 'SELECT n.id,n.nasname,n.shortname,n.type,n.ports,n.server,n.description,n.tenant_id,n.dynamic_auth_attributes,n.radsec_enabled,n.downstream_destination_id,n.downstream_mode,n.downstream_validate_response,t.name AS tenant_name FROM nas n LEFT JOIN tenants t ON t.id=n.tenant_id';
    const { page: rawPage, page_size: rawSize, search, sort, order } = req.query || {};
    let where = ' WHERE 1=1' + scoped.sql;
    const params = [...scoped.params];
    let conn;
    try {
        // Accounting, the API tester and API clients still use the unpaged array.
        if (rawPage === undefined && rawSize === undefined) {
            const [rows] = await pool.query(select + where, params);
            return res.json(rows);
        }
        const pageSize = ['25', '50', '100'].includes(rawSize) ? Number(rawSize) : 25;
        const parsedPage = typeof rawPage === 'string' && /^[1-9]\d*$/.test(rawPage) ? Number(rawPage) : 1;
        const requestedPage = Number.isSafeInteger(parsedPage) ? parsedPage : 1;
        const term = typeof search === 'string' ? search.trim().slice(0, 200) : '';
        if (term) {
            const needle = '%' + term.replace(/[!%_]/g, '!$&') + '%';
            where += " AND (LOWER(n.nasname) LIKE LOWER(?) ESCAPE '!' OR LOWER(n.shortname) LIKE LOWER(?) ESCAPE '!' OR LOWER(n.description) LIKE LOWER(?) ESCAPE '!')";
            params.push(needle, needle, needle);
        }
        const sortColumn = nasListSort.get(sort) || nasListSort.get('nasname');
        const direction = order === 'desc' ? 'DESC' : 'ASC';
        // Keep legacy non-IPv4 rows after canonical addresses in either direction.
        const nullsLast = sortColumn === nasListSort.get('nasname') ? `${sortColumn} IS NULL ASC, ` : '';
        conn = await pool.getConnection();
        // Count and read a single snapshot so concurrent writes cannot invalidate a page.
        await conn.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await conn.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
        const [[count]] = await conn.query('SELECT COUNT(*) AS total FROM nas n' + where, params);
        const total = Number(count.total);
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        const page = Math.min(requestedPage, totalPages);
        const [items] = await conn.query(`${select}${where} ORDER BY ${nullsLast}${sortColumn} ${direction}, n.id ASC LIMIT ? OFFSET ?`, [...params, pageSize, (page - 1) * pageSize]);
        await conn.commit();
        return res.json({ items, total, page, pageSize, totalPages });
    } catch (error) {
        if (conn) {
            try { await conn.rollback(); } catch { conn.destroy(); conn = null; }
        }
        console.error('Unable to list NAS clients', error.code || 'unknown');
        return res.status(500).json({ error: 'Unable to list NAS clients' });
    } finally {
        if (conn) conn.release();
    }
});

app.post('/api/nas/:id/clone', requireApiAuth('nas', 'read-write'), async (req,res)=>{ const scoped=nasScope(req); const nasname=String(req.body?.nasname||''),shortname=String(req.body?.shortname||''); if(!isSingleIPv4(nasname)||!shortname)return res.status(400).json({error:'New NAS requires one IPv4 address and shortname'}); const conn=await pool.getConnection(); try{await conn.beginTransaction(); const [[src]]=await conn.query('SELECT * FROM nas WHERE id=?'+scoped.sql,[req.params.id,...scoped.params]); if(!src)throw Object.assign(new Error('NAS not found in selected tenant'),{status:404}); const [created]=await conn.query('INSERT INTO nas (nasname,shortname,type,secret,description,dynamic_auth_attributes,tenant_id,radsec_enabled) VALUES (?,?,?,?,?,?,?,?)',[nasname,shortname,src.type,src.secret,req.body?.description ?? src.description,src.dynamic_auth_attributes,src.tenant_id,src.radsec_enabled]); if(src.downstream_destination_id)await conn.query('UPDATE nas SET downstream_destination_id=?,downstream_mode=?,downstream_validate_response=? WHERE id=?',[src.downstream_destination_id,src.downstream_mode,src.downstream_validate_response,created.insertId]); await conn.commit(); await auditLog(req.admin.username,req.origin,`Cloned NAS ${src.id} to ${nasname}`, 'success','',req.ip,req.tenantScope); await reloadRadiusClients(); res.json({success:true,id:created.insertId,reused_credential_set:false});}catch(e){await conn.rollback();res.status(e.status||500).json({error:e.message});}finally{conn.release();} });

app.post('/api/nas', requireApiAuth('nas', 'read-write'), async (req, res) => {
    const { nasname, shortname, type, secret, description, dynamic_auth_attributes, radsec_enabled } = req.body;
    if (!isSingleIPv4(nasname)) return res.status(400).json({ error: 'NAS address must be one canonical IPv4 address (no CIDR or ranges)' });
    if (typeof secret !== 'string' || !secret.length) return res.status(400).json({ error: 'Shared secret is required for a new NAS' });
    const tenantId = req.tenantScope.enabled ? req.tenantScope.tenantId : null;
    let attributes, downstream; try { attributes=normalizeDynamicAuthAttributes(dynamic_auth_attributes, await savedCustomAttributeNames(pool)); downstream=routing(req.body); await verifyDestination(pool,req,downstream.id); } catch (err) { return res.status(err.status||400).json({error:err.message}); }
    await pool.query('INSERT INTO nas (nasname, shortname, type, secret, description, dynamic_auth_attributes, tenant_id, radsec_enabled, downstream_destination_id, downstream_mode, downstream_validate_response) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [nasname, shortname, type || 'other', secret, description, JSON.stringify(attributes), tenantId, radsec_enabled ? 1 : 0, downstream.id, downstream.mode, downstream.validate ? 1 : 0]);
    await auditLog(req.admin.username, req.origin, `Created NAS: ${nasname} (${shortname})`, 'success', '', req.ip, req.tenantScope);
    await reloadRadiusClients();
    res.json({ success: true, radius_reloaded: true });
});

app.put('/api/nas/:id', requireApiAuth('nas', 'read-write'), async (req, res) => {
    const { id } = req.params;
    const { nasname, shortname, type, secret, description, dynamic_auth_attributes, radsec_enabled } = req.body;
    if (!isSingleIPv4(nasname)) return res.status(400).json({ error: 'NAS address must be one canonical IPv4 address (no CIDR or ranges)' });
    if (secret != null && typeof secret !== 'string') return res.status(400).json({ error: 'Shared secret must be text' });
    const scoped = nasScope(req);
    try {
        const attributes=normalizeDynamicAuthAttributes(dynamic_auth_attributes, await savedCustomAttributeNames(pool));
        const downstream=routing(req.body); await verifyDestination(pool,req,downstream.id);
        const replaceSecret = typeof secret === 'string' && secret.length > 0;
        const [result] = await pool.query('UPDATE nas SET nasname=?, shortname=?, type=?, '+(replaceSecret ? 'secret=?, ' : '')+'description=?, dynamic_auth_attributes=?, radsec_enabled=?, downstream_destination_id=?, downstream_mode=?, downstream_validate_response=? WHERE id=?'+scoped.sql, [nasname, shortname, type || 'other', ...(replaceSecret ? [secret] : []), description, JSON.stringify(attributes), radsec_enabled ? 1 : 0, downstream.id, downstream.mode, downstream.validate ? 1 : 0, id, ...scoped.params]);
        if (!result.affectedRows) return res.status(404).json({ error: 'NAS not found in selected tenant' });
        await auditLog(req.admin.username, req.origin, `Updated NAS: ${nasname}`, 'success', '', req.ip, req.tenantScope);
        await reloadRadiusClients();
        res.json({ success: true, radius_reloaded: true });
    } catch (err) {
        res.status(err.status || (err.message.startsWith('Valid destination') || err.message.includes('Response validation') || err.message.includes('Destination is required') ? 400 : 500)).json({ error: err.message });
    }
});

app.delete('/api/nas/:id', requireApiAuth('nas', 'read-write'), async (req, res) => {
    const scoped = nasScope(req);
    let conn, nas, committed = false;
    try {
        conn=await pool.getConnection();
        await conn.beginTransaction();
        if (req.tenantScope.tenantId != null) await conn.query('SELECT id FROM tenants WHERE id=? FOR UPDATE',[req.tenantScope.tenantId]);
        [[nas]]=await conn.query('SELECT id,nasname,tenant_id FROM nas WHERE id=?'+scoped.sql+' FOR UPDATE',[req.params.id,...scoped.params]);
        if (!nas) { await conn.rollback(); return res.status(404).json({error:'NAS not found in selected tenant'}); }
        // HA replay does not execute FK cascades. Explicitly remove source-NAS
        // links and NAS-owned legacy rows, but not tenant credential identities.
        await conn.query('DELETE FROM radsec_credential_set_nas WHERE nas_id=?',[nas.id]);
        await conn.query('DELETE FROM radsec_proxy_enrollments WHERE nas_id=? AND tenant_id <=> ?',[nas.id,nas.tenant_id]);
        await conn.query('DELETE FROM radsec_nas_passphrases WHERE nas_id=? AND tenant_id <=> ?',[nas.id,nas.tenant_id]);
        await conn.query('DELETE FROM radsec_clients WHERE nas_id=? AND tenant_id <=> ?',[nas.id,nas.tenant_id]);
        await conn.query('DELETE FROM nas WHERE id=?'+scoped.sql,[nas.id,...scoped.params]);
        await conn.commit();
        committed=true;
        await auditLog(req.admin.username,req.origin,`Deleted NAS: ${nas.nasname}`,'success','',req.ip,req.tenantScope);
        await reloadRadiusClients();
        return res.json({success:true,radius_reloaded:true});
    } catch(error) {
        if (conn && !committed) await conn.rollback().catch(()=>{});
        console.error('NAS delete failed',error.code || 'unknown');
        return res.status(500).json({error:committed?'NAS deleted, but RADIUS activation was not confirmed':'Could not delete NAS'});
    } finally { if(conn) conn.release(); }
});


};
