// Login happens before a tenant is selected. Attribute it only when the actor
// has exactly one tenant; never guess for a multi-tenant administrator.
const { MARKER } = require('../saml_portal');

async function resolveLoginAuditScope(pool, admin) {
    if (Number(admin.is_super_admin) === 1) return null;
    const [[setting]] = await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'");
    if (!['true', '1'].includes(String(setting?.setting_value || '').toLowerCase())) return null;
    const [memberships] = await pool.query('SELECT tenant_id FROM admin_tenants WHERE admin_id = ? LIMIT 2', [admin.id]);
    if (memberships.length !== 1) return null;
    const tenantId = Number(memberships[0].tenant_id);
    return Number.isSafeInteger(tenantId) && tenantId > 0 ? { enabled: true, tenantId } : null;
}

module.exports = function(app, pool, requireApiAuth, auditLog, dependencies) {
    const { bcrypt, jwt, crypto, exec, fs, qrcode, authenticator, upload, multer, JWT_SECRET, TOTP_ISSUER, generateEnrollmentCode, syncUserTotpToRadius, getRadiusPassword, snapshotUserPlanUsage, calculateRadiusStats, calculateTrendHourly, calculateTrendDaily } = dependencies;

app.get('/api/auth/me', async (req, res) => {
    const apiKey = req.header('X-API-Key');
    if (!apiKey) return res.status(401).json({ error: 'API Key missing' });
    if (apiKey === MARKER) {
        const admin = await dependencies.samlPortal?.authenticate(req);
        if (!admin) return res.status(401).json({ error: 'SAML session expired' });
        const { id, username, permissions, is_super_admin } = admin;
        return res.json({ id, username, permissions, is_super_admin, auth_method: 'saml' });
    }
    const [admins] = await pool.query(
        'SELECT id, username, permissions, is_super_admin FROM admins WHERE api_key = ?',
        [apiKey]
    );
    if (!admins.length) return res.status(401).json({ error: 'Invalid API Key' });
    res.json(admins[0]);
});

app.get('/api/auth/context', async (req, res) => {
    const apiKey = req.header('X-API-Key');
    if (!apiKey) return res.status(401).json({ error: 'API Key missing' });
    const admin = apiKey === MARKER ? await dependencies.samlPortal?.authenticate(req) :
        (await pool.query('SELECT id, is_super_admin FROM admins WHERE api_key = ?', [apiKey]))[0][0];
    if (!admin) return res.status(401).json({ error: 'Invalid API Key' });
    const [[setting]] = await pool.query("SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'");
    const multiTenantEnabled = ['true', '1'].includes(String(setting?.setting_value || '').toLowerCase());
    const tenants = !multiTenantEnabled ? [] : Number(admin.is_super_admin) === 1
        ? (await pool.query('SELECT id, name FROM tenants ORDER BY name'))[0]
        : (await pool.query('SELECT t.id, t.name FROM tenants t JOIN admin_tenants at ON at.tenant_id = t.id WHERE at.admin_id = ? ORDER BY t.name', [admin.id]))[0];
    res.json({ multiTenantEnabled, is_super_admin: Number(admin.is_super_admin) === 1, tenants });
});

app.put('/api/auth/me/password', async (req, res) => {
    const apiKey = req.header('X-API-Key');
    if (!apiKey) return res.status(401).json({ error: 'API Key missing' });
    if (apiKey === MARKER) return res.status(403).json({ error: 'SAML accounts manage their credentials with the identity provider' });

    const [admins] = await pool.query('SELECT * FROM admins WHERE api_key = ?', [apiKey]);
    if (!admins.length) return res.status(401).json({ error: 'Invalid API Key' });

    const admin = admins[0];
    const { oldPassword, newPassword } = req.body;

    if (!oldPassword || !newPassword) return res.status(400).json({ error: 'Missing fields' });

    const valid = await bcrypt.compare(oldPassword, admin.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid current password' });

    const hash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE admins SET password_hash = ? WHERE id = ?', [hash, admin.id]);

    const scope = await resolveLoginAuditScope(pool, admin);
    await auditLog(admin.username, 'webui', 'Changed their own password', 'success', '', req.ip || '', scope);
    // Notification failure must not undo or delay a successful password change.
    if (typeof dependencies.notify === 'function') void Promise.resolve().then(async () => {
        const tenantId = Number(admin.is_super_admin) === 1 ? null : scope?.enabled ? scope.tenantId : undefined;
        if (tenantId !== undefined) await dependencies.notify({tenantId, event:'admin_password_changed',title:'Administrator password changed',body:`Administrator ${admin.username} changed their password.`});
    }).catch(() => console.error('[Pushbullet] Password-change notification unavailable'));
    res.json({ success: true });
});


};
module.exports.resolveLoginAuditScope = resolveLoginAuditScope;
