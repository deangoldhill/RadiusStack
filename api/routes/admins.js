const { isDeepStrictEqual } = require('node:util');

module.exports = function(app, pool, requireApiAuth, auditLog, dependencies) {
    const { isTheme } = require('../theme_catalog');
    const { MARKER, NO_LOCAL_PASSWORD } = require('../saml_portal');
    const { bcrypt, jwt, crypto, exec, fs, qrcode, authenticator, upload, multer, JWT_SECRET, TOTP_ISSUER, generateEnrollmentCode, syncUserTotpToRadius, getRadiusPassword, snapshotUserPlanUsage, calculateRadiusStats, calculateTrendHourly, calculateTrendDaily } = dependencies;

    // Profile preferences are keyed to the authenticated administrator, not the active tenant.
    async function ownProfile(req, res) {
        const apiKey = req.header('X-API-Key');
        if (!apiKey) { res.status(401).json({ error: 'API Key missing' }); return null; }
        if (apiKey === MARKER) {
            const admin = await dependencies.samlPortal?.authenticate(req);
            if (!admin) res.status(401).json({ error: 'SAML session expired' });
            return admin || null;
        }
        const [rows] = await pool.query('SELECT id, username, ui_theme FROM admins WHERE api_key = ?', [apiKey]);
        if (!rows.length) { res.status(401).json({ error: 'Invalid API Key' }); return null; }
        return rows[0];
    }
    app.get('/api/admins/me/theme', async (req, res) => {
        try {
            const admin = await ownProfile(req, res);
            if (admin) {
                const [settings] = await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'ui_theme'");
                const platformTheme = settings[0]?.setting_value;
                res.json({ username: admin.username, ui_theme: admin.ui_theme,
                    platform_ui_theme: isTheme(platformTheme) ? platformTheme : 'blue' });
            }
        } catch (_) { res.status(500).json({ error: 'Unable to load profile theme' }); }
    });
    app.put('/api/admins/me/theme', async (req, res) => {
        try {
            const admin = await ownProfile(req, res);
            if (!admin) return;
            const color = req.body && req.body.ui_theme;
            if (color !== null && !isTheme(color)) return res.status(400).json({ error: 'Invalid theme' });
            await pool.query('UPDATE admins SET ui_theme = ? WHERE id = ?', [color, admin.id]);
            try { await auditLog(admin.username, req.origin || 'api', 'Updated own theme', 'success', JSON.stringify({ui_theme:color}), req.ip, {enabled:false}); } catch { /* Preference was saved; audit is best-effort. */ }
            res.json({ username: admin.username, ui_theme: color });
        } catch (_) { res.status(500).json({ error: 'Unable to save profile theme' }); }
    });

    const isGlobalSuperAdmin = req => !req.tenantScope.enabled && Number(req.admin?.is_super_admin) === 1;
    const canManageSaml = isGlobalSuperAdmin;
    const validSubject = subject => typeof subject === 'string' && subject.length > 0 && subject === subject.trim() &&
        Buffer.byteLength(subject) <= 512 && !/[\u0000-\u001f\u007f]/.test(subject);
    const samlError = (status, message) => Object.assign(new Error(message), {status});
    const localSamlManager = req => canManageSaml(req) && req.header?.('X-API-Key') !== MARKER;
    async function bindingSubject(connection, username, requested) {
        const custom = (await dependencies.samlSettings?.policy(connection))?.allowCustomIdentity === true;
        if (!custom && requested !== undefined && requested !== username) {
            throw samlError(409, 'Custom IdP identities are disabled. Use the administrator username.');
        }
        const subject = requested ?? username;
        if (!validSubject(subject)) throw samlError(400, 'Invalid identity provider user ID');
        return Buffer.from(subject);
    }
    async function linkConfig(connection, targetId) {
        const config = await dependencies.samlConfig(connection, true);
        if (!config) throw samlError(409, 'Configure and enable the global SAML provider first');
        const [[recovery]] = await connection.query(`SELECT a.id, a.permissions, a.password_hash FROM admins a LEFT JOIN admin_saml s ON s.admin_id = a.id
            WHERE a.username = ? AND a.is_super_admin = 1 AND s.admin_id IS NULL FOR UPDATE`, [config.recoveryUsername]);
        const permissions = typeof recovery?.permissions === 'string' ? JSON.parse(recovery.permissions) : recovery?.permissions;
        if (!recovery || !recovery.password_hash || recovery.password_hash === NO_LOCAL_PASSWORD || permissions?.admins !== 'read-write' || Number(recovery.id) === Number(targetId)) {
            throw samlError(409, 'Keep the designated local super-admin with a password and administrator write access before linking SAML accounts.');
        }
        return config;
    }
    async function recoveryTarget(adminId) {
        if (!dependencies.isSamlRecoveryAccount) return false;
        const [[admin]] = await pool.query('SELECT username FROM admins WHERE id = ?', [adminId]);
        return dependencies.isSamlRecoveryAccount(admin);
    }
    async function assertAdminTargetAccess(req, adminId) {
        if (isGlobalSuperAdmin(req)) return true;
        if (!req.tenantScope.enabled) throw new Error('A tenant context is required');
        const [rows] = await pool.query('SELECT a.id FROM admins a JOIN admin_tenants at ON at.admin_id = a.id WHERE a.id = ? AND a.is_super_admin = 0 AND at.tenant_id = ? AND NOT EXISTS (SELECT 1 FROM admin_tenants other WHERE other.admin_id = a.id AND other.tenant_id <> ?) LIMIT 1', [adminId, req.tenantScope.tenantId, req.tenantScope.tenantId]);
        if (!rows.length) throw new Error('Administrator not found in selected tenant');
        return true;
    }
function normaliseTenantIds(value) {
    if (!Array.isArray(value)) return [];
    return [...new Set(value.map(Number).filter(id => Number.isSafeInteger(id) && id > 0))];
}

async function replaceTenantMemberships(connection, adminId, tenantIds, isSuperAdmin) {
    await connection.query('DELETE FROM admin_tenants WHERE admin_id = ?', [adminId]);
    if (isSuperAdmin) return;
    if (tenantIds.length === 0) return;
    const [tenants] = await connection.query('SELECT id FROM tenants WHERE id IN (?)', [tenantIds]);
    if (tenants.length !== tenantIds.length) throw new Error('One or more selected tenants do not exist');
    for (const tenantId of tenantIds) {
        await connection.query('INSERT INTO admin_tenants (admin_id, tenant_id) VALUES (?, ?)', [adminId, tenantId]);
    }
}

app.get('/api/admins', requireApiAuth('admins', 'read-only'), async (req, res) => {
    const columns = `a.id, a.username, a.require_password_change, a.two_factor_enabled, a.two_factor_setup_complete, a.permissions, a.is_super_admin, a.last_login_at,
        EXISTS (SELECT 1 FROM admin_saml s WHERE s.admin_id = a.id) AS saml_enabled,
        EXISTS (SELECT 1 FROM admin_saml s WHERE s.admin_id = a.id AND s.idp_group_managed = TRUE) AS idp_group_managed`;
    let rows;
    if (req.tenantScope.enabled) {
        [rows] = await pool.query(`SELECT ${columns}, GROUP_CONCAT(at.tenant_id ORDER BY at.tenant_id) AS tenant_ids,
            EXISTS (SELECT 1 FROM admin_tenants other WHERE other.admin_id = a.id AND other.tenant_id <> ?) AS shared_admin
            FROM admins a LEFT JOIN admin_tenants at ON at.admin_id = a.id WHERE a.is_super_admin = 0 AND at.tenant_id = ? GROUP BY a.id, a.username, a.require_password_change, a.two_factor_enabled, a.two_factor_setup_complete, a.permissions, a.is_super_admin, a.last_login_at`, [req.tenantScope.tenantId, req.tenantScope.tenantId]);
    } else if (req.tenantScope.superAdmin) {
        [rows] = await pool.query(`SELECT ${columns}, GROUP_CONCAT(at.tenant_id ORDER BY at.tenant_id) AS tenant_ids FROM admins a LEFT JOIN admin_tenants at ON at.admin_id = a.id GROUP BY a.id, a.username, a.require_password_change, a.two_factor_enabled, a.two_factor_setup_complete, a.permissions, a.is_super_admin, a.last_login_at`);
    } else rows = [];
    let bindings;
    if (dependencies.samlPortal && canManageSaml(req)) {
        const [links] = await pool.query('SELECT admin_id, subject FROM admin_saml');
        bindings = new Map(links.map(link => [Number(link.admin_id), link.subject.toString('utf8')]));
    }
    const samlState = bindings && await dependencies.samlSettings?.state();
    const actorPermissions = typeof req.admin?.permissions === 'string' ? JSON.parse(req.admin.permissions) : req.admin?.permissions;
    res.json(await Promise.all(rows.map(async ({shared_admin, ...row}) => {
        const recovery = bindings && (await dependencies.isSamlRecoveryAccount?.(row, samlState)) === true;
        const reason = actorPermissions?.admins !== 'read-write' ? 'Administrator write access is required' :
            Number(row.id) === Number(req.admin?.id) ? 'You cannot delete your own account' :
            recovery ? 'Cannot delete the designated SAML recovery account' : Number(shared_admin) === 1 ?
                'This administrator belongs to multiple tenants. Delete from Global.' : null;
        return { ...row, saml_enabled: Number(row.saml_enabled) === 1, idp_group_managed: Number(row.idp_group_managed) === 1,
            ...(bindings ? { saml_subject: bindings.get(Number(row.id)) ?? null, saml_recovery: recovery } : {}),
            can_delete: !reason, delete_block_reason: reason,
            tenant_ids: !Number(row.is_super_admin) ? String(row.tenant_ids || '').split(',').filter(Boolean).map(Number) : [] };
    })));
});

app.put('/api/admins/:id/saml', requireApiAuth('admins', 'read-write'), async (req, res) => {
    if (!canManageSaml(req)) return res.status(403).json({ error: 'Global super-admin context required' });
    if (req.header?.('X-API-Key') === MARKER) return res.status(403).json({ error: 'Sign in as a local Global super-admin to change SAML account links.' });
    const id = Number(req.params.id);
    const { enabled, subject } = req.body || {};
    if (!Number.isSafeInteger(id) || id < 1 || typeof enabled !== 'boolean') return res.status(400).json({ error: 'Invalid SAML binding request' });
    if (enabled && subject !== undefined && !validSubject(subject)) {
        return res.status(400).json({ error: 'Enter the exact stable identity issued by the IdP (up to 512 bytes)' });
    }
    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();
        const config = enabled ? await linkConfig(connection, id) : null;
        const [[target]] = await connection.query('SELECT id, username, password_hash FROM admins WHERE id = ? FOR UPDATE', [id]);
        if (!target) {
            await connection.rollback();
            return res.status(404).json({ error: 'Administrator not found' });
        }
        if (enabled) {
            const issuerBytes = Buffer.from(config.issuer);
            const subjectBytes = await bindingSubject(connection, target.username, subject);
            const [[existing]] = await connection.query('SELECT admin_id FROM admin_saml WHERE admin_id = ?', [id]);
            if (existing) await connection.query('UPDATE admin_saml SET issuer = ?, subject = ? WHERE admin_id = ?', [issuerBytes, subjectBytes, id]);
            else await connection.query('INSERT INTO admin_saml (admin_id, issuer, subject) VALUES (?, ?, ?)', [id, issuerBytes, subjectBytes]);
        } else {
            if (target.password_hash === NO_LOCAL_PASSWORD) throw samlError(409, 'Set a local password in Edit Administrator before turning off SAML authentication.');
            const [[binding]] = await connection.query('SELECT idp_group_managed FROM admin_saml WHERE admin_id = ? FOR UPDATE', [id]);
            if (Number(binding?.idp_group_managed) === 1) throw samlError(409, 'Set a local password in Edit Administrator before turning off SAML authentication.');
            await connection.query('DELETE FROM admin_saml WHERE admin_id = ?', [id]);
        }
        await connection.commit();
        dependencies.samlPortal.revokeAdmin(id);
        await auditLog(req.admin.username, req.origin, `${enabled ? 'Linked' : 'Unlinked'} SAML administrator`, 'success', JSON.stringify({ admin_id: id }), req.ip);
        return res.json({ success: true });
    } catch (error) {
        if (connection) await connection.rollback();
        return error.code === 'ER_DUP_ENTRY'
            ? res.status(409).json({ error: 'This SAML identity already belongs to another administrator' })
            : res.status(error.status || 500).json({ error: error.status ? error.message : 'Unable to update the SAML binding' });
    } finally { if (connection) connection.release(); }
});

app.post('/api/admins', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const { username, password, permissions, enable_2fa, is_super_admin, saml_subject, saml_enabled } = req.body || {};
    if ((saml_enabled !== undefined && typeof saml_enabled !== 'boolean') || (saml_enabled === false && saml_subject !== undefined)) {
        return res.status(400).json({ error: 'Invalid SAML authentication settings' });
    }
    const saml = saml_enabled === true || saml_subject !== undefined;
    if (saml && !localSamlManager(req)) {
        return res.status(403).json({ error: 'Sign in as a local Global super-admin to create a SAML administrator.' });
    }
    if (saml_subject !== undefined && !validSubject(saml_subject)) return res.status(400).json({ error: 'Invalid identity provider user ID' });
    if (saml && password !== undefined && password !== '') return res.status(400).json({ error: 'Do not provide a local password when creating a SAML administrator' });
    if (!saml && (typeof password !== 'string' || !password.length)) return res.status(400).json({ error: 'A password is required for a local administrator' });
    const actorIsSuperAdmin = isGlobalSuperAdmin(req);
    const isSuperAdmin = actorIsSuperAdmin && !!is_super_admin;
    const tenantIds = actorIsSuperAdmin ? normaliseTenantIds(req.body.tenant_ids) : (req.tenantScope.enabled ? [req.tenantScope.tenantId] : []);
    let connection;
    try {
        const hash = saml ? NO_LOCAL_PASSWORD : await bcrypt.hash(password, 10);
        const apikey = crypto.randomBytes(32).toString('hex');
        const [settingRows] = req.tenantScope.enabled
            ? await pool.query("SELECT setting_value FROM tenant_settings WHERE tenant_id = ? AND setting_key = 'enforce_2fa'", [req.tenantScope.tenantId])
            : await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'enforce_2fa'");
        const enforce2fa = settingRows.length > 0 && settingRows[0].setting_value === 'true';
        const is2faEnabled = enforce2fa || (!saml && !!enable_2fa);
        connection = await pool.getConnection();
        await connection.beginTransaction();
        const config = saml ? await linkConfig(connection) : null;
        const subject = saml ? await bindingSubject(connection, username, saml_subject) : null;
        const [created] = await connection.query('INSERT INTO admins (username, password_hash, api_key, permissions, two_factor_enabled, two_factor_setup_complete, is_super_admin) VALUES (?, ?, ?, ?, ?, false, ?)', [username, hash, apikey, JSON.stringify(permissions), is2faEnabled, isSuperAdmin ? 1 : 0]);
        if (saml) await connection.query('INSERT INTO admin_saml (admin_id, issuer, subject) VALUES (?, ?, ?)',
            [created.insertId, Buffer.from(config.issuer), subject]);
        await replaceTenantMemberships(connection, created.insertId, tenantIds, isSuperAdmin);
        await connection.commit();
        await auditLog(req.admin.username, req.origin, `Created ${saml ? 'SAML ' : ''}admin: ${username}`, 'success', JSON.stringify({ admin_id: created.insertId, tenant_ids: tenantIds, super_admin: isSuperAdmin }), req.ip, req.tenantScope);
        res.json({ success: true, id: created.insertId });
    } catch (err) {
        if (connection) await connection.rollback();
        res.status(err.status || (err.code === 'ER_DUP_ENTRY' ? 409 : 400)).json({ error: err.code === 'ER_DUP_ENTRY' ? 'Administrator username or SAML identity already exists' : err.message });
    } finally { if (connection) connection.release(); }
});

app.put('/api/admins/:id', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const id = Number(req.params.id);
    const { username, password, permissions, is_super_admin, saml_enabled, saml_subject } = req.body || {};
    if (!Number.isSafeInteger(id) || id < 1 || !validSubject(username) || (password !== undefined && typeof password !== 'string') ||
        (saml_enabled !== undefined && typeof saml_enabled !== 'boolean') ||
        (saml_subject !== undefined && (saml_enabled !== true || !validSubject(saml_subject)))) {
        return res.status(400).json({ error: 'Invalid administrator settings' });
    }
    if (saml_enabled === true && !localSamlManager(req)) return res.status(403).json({error:'Only a local Global super-admin can change SAML authentication'});
    const actorIsSuperAdmin = isGlobalSuperAdmin(req);
    let isSuperAdmin = actorIsSuperAdmin && !!is_super_admin;
    let tenantIds = actorIsSuperAdmin ? normaliseTenantIds(req.body.tenant_ids) : (req.tenantScope.enabled ? [req.tenantScope.tenantId] : []);
    let connection;
    try {
        await assertAdminTargetAccess(req, id);
        if (await recoveryTarget(id) && (!is_super_admin || permissions?.admins !== 'read-write' || !await dependencies.isSamlRecoveryAccount({ username }))) {
            return res.status(409).json({ error: 'Cannot rename, demote, or remove administrator access from the SAML recovery account' });
        }
        connection = await pool.getConnection();
        await connection.beginTransaction();
        const policy = await dependencies.samlSettings?.policy(connection, true);
        const [[target]] = await connection.query('SELECT id, username, password_hash, permissions, is_super_admin FROM admins WHERE id = ? FOR UPDATE', [id]);
        if (!target) throw samlError(404, 'Administrator not found');
        const [[link]] = await connection.query('SELECT issuer, subject, idp_group_managed FROM admin_saml WHERE admin_id = ? FOR UPDATE', [id]);
        const unlink = saml_enabled === false && Boolean(link);
        const managed = Number(link?.idp_group_managed) === 1;
        const lockedPermissions = managed && !unlink;
        if (unlink && !localSamlManager(req)) throw samlError(403, 'Only a local Global super-admin can change SAML authentication');
        if (unlink && (managed || target.password_hash === NO_LOCAL_PASSWORD) && !password) throw samlError(409, 'Set a password to switch this administrator to local sign-in.');
        if ((saml_enabled === true || (link && !unlink)) && password) throw samlError(400, 'Do not supply a password for a SAML administrator.');
        if (lockedPermissions) {
            const locked = () => samlError(409, 'The identity provider manages this administrator’s access while SAML is linked.');
            const savedPermissions = typeof target.permissions === 'string' ? JSON.parse(target.permissions) : target.permissions;
            const savedRole = Number(target.is_super_admin) === 1;
            // A linked editor can omit these fields or echo the saved settings. Never write them.
            if ((permissions !== undefined && !isDeepStrictEqual(permissions, savedPermissions)) ||
                (is_super_admin !== undefined && !!is_super_admin !== savedRole)) throw locked();
            isSuperAdmin = savedRole;
            if (actorIsSuperAdmin) {
                const [memberships] = await connection.query('SELECT tenant_id FROM admin_tenants WHERE admin_id = ? ORDER BY tenant_id FOR UPDATE', [id]);
                const savedTenantIds = memberships.map(row => Number(row.tenant_id));
                if (req.body.tenant_ids !== undefined && !isDeepStrictEqual(tenantIds.sort((a, b) => a - b), savedTenantIds)) throw locked();
                tenantIds = savedTenantIds;
            }
        }
        let nextBinding;
        if (saml_enabled === true && !(link && policy && !policy.enabled &&
            link.subject.equals(Buffer.from(saml_subject ?? username)) && username === target.username)) {
            const config = await linkConfig(connection, id);
            const subject = await bindingSubject(connection, username, saml_subject);
            const issuer = Buffer.from(config.issuer);
            if (!link || !issuer.equals(link.issuer) || !subject.equals(link.subject)) nextBinding = [issuer, subject];
        } else if (link && saml_enabled === undefined && username !== target.username && policy?.allowCustomIdentity !== true) {
            if (!localSamlManager(req)) throw samlError(403, 'Only a local Global super-admin can rename a username-matched SAML administrator');
            nextBinding = [link.issuer, await bindingSubject(connection, username)];
        }
        if (lockedPermissions) {
            await connection.query('UPDATE admins SET username = ? WHERE id = ?', [username, id]);
        } else if (password) {
            const hash = await bcrypt.hash(password, 10);
            if (managed) {
                // Provisioned users have no local API key; password sign-in needs a fresh one.
                const apiKey = crypto.randomBytes(32).toString('hex');
                await connection.query('UPDATE admins SET username = ?, password_hash = ?, api_key = ?, permissions = ?, is_super_admin = ? WHERE id = ?', [username, hash, apiKey, JSON.stringify(permissions), isSuperAdmin ? 1 : 0, id]);
            } else {
                await connection.query('UPDATE admins SET username = ?, password_hash = ?, permissions = ?, is_super_admin = ? WHERE id = ?', [username, hash, JSON.stringify(permissions), isSuperAdmin ? 1 : 0, id]);
            }
        } else {
            await connection.query('UPDATE admins SET username = ?, permissions = ?, is_super_admin = ? WHERE id = ?', [username, JSON.stringify(permissions), isSuperAdmin ? 1 : 0, id]);
        }
        if (unlink) await connection.query('DELETE FROM admin_saml WHERE admin_id = ?', [id]);
        if (nextBinding) {
            if (link) await connection.query('UPDATE admin_saml SET issuer = ?, subject = ? WHERE admin_id = ?', [...nextBinding, id]);
            else await connection.query('INSERT INTO admin_saml (admin_id, issuer, subject) VALUES (?, ?, ?)', [id, ...nextBinding]);
        }
        if (actorIsSuperAdmin && !lockedPermissions) await replaceTenantMemberships(connection, id, tenantIds, isSuperAdmin);
        await connection.commit();
        if (unlink || nextBinding) dependencies.samlPortal?.revokeAdmin(id);
        await auditLog(req.admin.username, req.origin, `Updated admin: ${username}`, 'success', JSON.stringify({ admin_id: id, tenant_ids: tenantIds, super_admin: isSuperAdmin, ...(unlink || nextBinding ? {saml_enabled: !unlink} : {}) }), req.ip, req.tenantScope);
        res.json({ success: true });
    } catch (err) {
        if (connection) await connection.rollback();
        res.status(err.status || (err.code === 'ER_DUP_ENTRY' ? 409 : 400)).json({ error: err.code === 'ER_DUP_ENTRY' ? 'Administrator username or SAML identity already exists' : err.message });
    } finally { if (connection) connection.release(); }
});

app.delete('/api/admins/:id', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid administrator ID' });
    if (id === Number(req.admin.id)) return res.status(409).json({ error: 'You cannot delete your own account' });
    try { await assertAdminTargetAccess(req, id); } catch (err) { return res.status(403).json({ error: err.message }); }
    try {
        if (await recoveryTarget(id)) return res.status(409).json({ error: 'Cannot delete the designated SAML recovery account' });
        const [result] = await pool.query('DELETE FROM admins WHERE id = ?', [id]);
        if (!result.affectedRows) return res.status(404).json({ error: 'Administrator not found' });
        dependencies.samlPortal?.revokeAdmin(id);
        await auditLog(req.admin.username, req.origin, `Deleted admin ID: ${id}`, 'success', JSON.stringify({ admin_id: id }), req.ip, req.tenantScope);
        res.json({ success: true });
    } catch { res.status(500).json({ error: 'Unable to delete administrator' }); }
});

app.post('/api/admins/:id/generate-key', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const { id } = req.params;
    const newKey = crypto.randomBytes(32).toString('hex');
    try {
        await assertAdminTargetAccess(req, id);
        await pool.query('UPDATE admins SET api_key = ? WHERE id = ?', [newKey, id]);
        await auditLog(req.admin.username, req.origin, `Generated new API key for admin ID: ${id}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true, apiKey: newKey });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/admins/:id/enable-2fa', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const { id } = req.params;
    try {
        await assertAdminTargetAccess(req, id);
        const [admins] = await pool.query('SELECT * FROM admins WHERE id = ?', [id]);
        const admin = admins[0];
        if (!admin) return res.status(404).json({ error: 'Admin not found' });

        const secret = authenticator.generateSecret();
        await pool.query('UPDATE admins SET two_factor_enabled = true, two_factor_setup_complete = true, two_factor_secret = ? WHERE id = ?', [secret, id]);

        const qrImage = await qrcode.toDataURL(authenticator.keyuri(admin.username, 'RadiusFullStack', secret));

        await auditLog(req.admin.username, req.origin, `Enabled 2FA for admin: ${admin.username}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true, qrImage, secret });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/admins/:id/disable-2fa', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid administrator ID' });
    try {
        try { await assertAdminTargetAccess(req, id); }
        catch (error) {
            if (error.code) throw error;
            const message = Number(req.admin.is_super_admin) === 1 && req.tenantScope.enabled
                ? 'This administrator cannot be managed from the selected tenant. Switch to Global and try again.'
                : 'You can only change MFA for administrators assigned exclusively to your selected tenant.';
            return res.status(403).json({ error: message });
        }
        await pool.query('UPDATE admins SET two_factor_enabled = false, two_factor_setup_complete = false, two_factor_secret = NULL WHERE id = ?', [id]);
        const [[state]] = await pool.query('SELECT two_factor_enabled, two_factor_setup_complete, two_factor_secret IS NULL AS no_secret FROM admins WHERE id = ?', [id]);
        if (!state) return res.status(404).json({ error: 'Administrator not found' });
        if (Number(state.two_factor_enabled) !== 0 || Number(state.two_factor_setup_complete) !== 0 || Number(state.no_secret) !== 1) {
            return res.status(409).json({ error: 'MFA state changed before it could be confirmed. Refresh the administrator list and try again.' });
        }
        await auditLog(req.admin.username, req.origin, `Disabled 2FA for admin ID: ${id}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true, two_factor_enabled: false });
    } catch {
        res.status(500).json({ error: 'Unable to disable administrator MFA' });
    }
});



app.post('/api/tenants/:id/enforce-2fa', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const tenantId = Number(req.params.id);
    if (!Number.isSafeInteger(tenantId) || tenantId < 1) return res.status(400).json({ error: 'Invalid tenant' });
    try {
        if (req.tenantScope.enabled) {
            if (Number(req.tenantScope.tenantId) !== tenantId) {
                return res.status(403).json({ error: 'Selected tenant does not match request' });
            }
        } else if (!req.tenantScope.superAdmin) {
            return res.status(403).json({ error: 'A selected tenant or super administrator is required' });
        }
        const [tenants] = await pool.query('SELECT id FROM tenants WHERE id = ? LIMIT 1', [tenantId]);
        if (!tenants.length) return res.status(404).json({ error: 'Tenant not found' });
        await pool.query("INSERT INTO tenant_settings (tenant_id, setting_key, setting_value) VALUES (?, 'enforce_2fa', 'true') ON DUPLICATE KEY UPDATE setting_value = 'true'", [tenantId]);
        await auditLog(req.admin.username, req.origin, `Enabled tenant administrator MFA for tenant ${tenantId}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Unable to enable tenant administrator MFA' });
    }
});


app.post('/api/admins/:id/sync-password', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const adminId = Number(req.params.id);
    const password = String(req.body && req.body.password || '');
    if (!Number.isSafeInteger(adminId) || adminId < 1 || password.length < 4) {
        return res.status(400).json({ error: 'Invalid administrator password synchronization request' });
    }
    try {
        await assertAdminTargetAccess(req, adminId);
        const passwordHash = await bcrypt.hash(password, 10);
        await pool.query('UPDATE admins SET password_hash = ? WHERE id = ?', [passwordHash, adminId]);
        await auditLog(req.admin.username, req.origin, `Synchronized password for admin ID: ${adminId}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Unable to synchronize administrator password' });
    }
});

app.post('/api/admins/:id/provision-2fa', requireApiAuth('admins', 'read-write'), async (req, res) => {
    const adminId = Number(req.params.id);
    const secret = String(req.body && req.body.secret || '').trim().toUpperCase();
    if (!Number.isSafeInteger(adminId) || adminId < 1 || !/^[A-Z2-7]{16,128}$/.test(secret)) {
        return res.status(400).json({ error: 'Invalid administrator MFA provisioning request' });
    }
    try {
        await assertAdminTargetAccess(req, adminId);
        await pool.query('UPDATE admins SET two_factor_enabled = true, two_factor_setup_complete = true, two_factor_secret = ? WHERE id = ?', [secret, adminId]);
        await auditLog(req.admin.username, req.origin, `Provisioned existing TOTP secret for admin ID: ${adminId}`, 'success', '', req.ip, req.tenantScope);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Unable to provision administrator MFA' });
    }
});


};
