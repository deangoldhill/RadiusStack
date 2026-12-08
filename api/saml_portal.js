const { createHash, randomBytes } = require('node:crypto');
const { groupConfigured } = require('./saml_group');

const COOKIE = '__Host-radiusstack-saml';
const MARKER = 'saml-session';
const NO_LOCAL_PASSWORD = '!'; // Deliberately not a password hash.
const COOKIE_OPTIONS = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };
const LIFETIME = 60 * 60 * 1000;
const MAX_SESSIONS = 2000;
// These are the application modules used by requireApiAuth and local bootstrap.
const PLATFORM_PERMISSIONS = Object.freeze({ admins: 'read-write', nas: 'read-write', plans: 'read-write',
    reports: 'read-write', settings: 'read-write', users: 'read-write' });

function sessionKey(req) {
    const cookie = req.header('Cookie') || '';
    const values = cookie.split(';').map(part => part.trim()).filter(part => part.startsWith(`${COOKIE}=`));
    if (values.length !== 1) return null;
    const token = values[0].slice(COOKIE.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    return digest(token);
}

const digest = token => createHash('sha256').update(token).digest('hex');

function createSamlPortal({ pool, getConfig, now = Date.now }) {
    const sessions = new Map();
    async function currentConfig() {
        try { return await getConfig(); } catch { return null; }
    }
    async function createSession(admin, res, binding) {
        const config = await currentConfig();
        if (!config || !binding || config.revision !== binding.revision || !Buffer.isBuffer(binding.issuer) || !binding.issuer.equals(Buffer.from(config.issuer)) || !Buffer.isBuffer(binding.subject) || !binding.subject.length) {
            throw new Error('Invalid SAML browser session binding');
        }
        const groupElevated = binding.groupElevated === true;
        if (groupElevated && !groupConfigured(config)) throw new Error('Invalid SAML group session binding');
        const time = now();
        for (const [key, session] of sessions) if (session.expires <= time) sessions.delete(key);
        if (sessions.size >= MAX_SESSIONS) throw new Error('SAML browser session capacity reached');
        const token = randomBytes(32).toString('base64url');
        sessions.set(digest(token), { adminId: Number(admin.id), issuer: Buffer.from(binding.issuer), subject: Buffer.from(binding.subject),
            revision: config.revision, groupElevated, expires: time + LIFETIME });
        res.cookie(COOKIE, token, { ...COOKIE_OPTIONS, maxAge: LIFETIME });
    }
    async function authenticate(req) {
        const config = await currentConfig();
        if (!config || req.header('X-API-Key') !== MARKER) return null;
        if (!['GET', 'HEAD'].includes(req.method) && req.header('Origin') !== config.origin) return null;
        const key = sessionKey(req);
        const session = sessions.get(key);
        if (!session) return null;
        if (session.expires <= now() || session.revision !== config.revision || !session.issuer.equals(Buffer.from(config.issuer)) ||
            (session.groupElevated && !groupConfigured(config))) {
            sessions.delete(key);
            return null;
        }
        const [[admin]] = await pool.query('SELECT a.* FROM admins a JOIN admin_saml s ON s.admin_id = a.id WHERE a.id = ? AND s.issuer = ? AND s.subject = ?', [session.adminId, session.issuer, session.subject]);
        if (sessions.get(key) !== session) return null;
        if (!admin || session.expires <= now()) {
            sessions.delete(key);
            return null;
        }
        return session.groupElevated ? { ...admin, is_super_admin: 1, permissions: { ...PLATFORM_PERMISSIONS }, saml_group_elevated: true } : admin;
    }
    async function logout(req, res) {
        const config = await currentConfig();
        if (!config || req.header('Origin') !== config.origin || req.header('X-API-Key') !== MARKER) return false;
        sessions.delete(sessionKey(req));
        res.clearCookie(COOKIE, COOKIE_OPTIONS);
        return true;
    }
    function revokeAdmin(adminId) {
        for (const [key, session] of sessions) if (session.adminId === Number(adminId)) sessions.delete(key);
    }
    return { createSession, authenticate, logout, revokeAdmin, revokeAll: () => sessions.clear() };
}

async function isSamlAdmin(pool, adminId) {
    const [[binding]] = await pool.query('SELECT admin_id FROM admin_saml WHERE admin_id = ?', [adminId]);
    return Boolean(binding);
}

module.exports = { createSamlPortal, isSamlAdmin, MARKER, NO_LOCAL_PASSWORD };
