const { randomUUID } = require('node:crypto');
const { MARKER, NO_LOCAL_PASSWORD } = require('./saml_portal');

const FIELDS = { origin: 512, entryPoint: 2048, issuer: 512, certificates: 65536, subjectClaim: 512, recoveryUsername: 200 };
const LABELS = {
    PORTAL_ORIGIN: 'Portal HTTPS origin', IDP_ENTRY_POINT: 'IdP Sign-in URL', IDP_ISSUER: 'IdP Entity ID / Issuer',
    IDP_CERTS: 'IdP Signing Certificates', SUBJECT_CLAIM: 'Subject Claim', RECOVERY_USERNAME: 'Recovery Administrator'
};
const error = (status, message) => Object.assign(new Error(message), { status });
const customBindingsSql = 'SELECT s.admin_id FROM admin_saml s JOIN admins a ON a.id = s.admin_id WHERE s.subject <> BINARY a.username LIMIT 1';
const guid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const validGroupId = value => typeof value === 'string' && value.length === 36 && guid.test(value);
function readGroupOptions(data) {
    const platformGroupId = validGroupId(data.platformGroupId) ? data.platformGroupId.toLowerCase() : '';
    // A stored policy is usable only if every part of the enabled tuple is well-formed.
    const platformGroupEnabled = data.platformGroupEnabled === true &&
        typeof data.platformGroupAutoProvision === 'boolean' && platformGroupId !== '';
    return { platformGroupEnabled, platformGroupAutoProvision: platformGroupEnabled && data.platformGroupAutoProvision, platformGroupId };
}

function emptySamlSettings() {
    return { enabled: false, config: { origin: '', entryPoint: '', issuer: '', certificates: '',
        subjectClaim: '', recoveryUsername: 'admin' }, revision: 'unconfigured' };
}

function createSamlSettings({ pool, validate, onChange = () => {} }) {
    let cached;
    async function read(connection = pool, lock = false) {
        const [[row]] = await connection.query(`SELECT payload FROM saml_configuration WHERE id = 1${lock ? ' FOR UPDATE' : ''}`);
        if (!row) throw new Error('Missing SAML configuration row');
        const source = typeof row.payload === 'string' ? row.payload :
            JSON.stringify(row.payload ?? emptySamlSettings());
        if (cached?.source === source) return cached;
        const data = JSON.parse(source);
        let parsed;
        try { parsed = validate(data.config); } catch { /* not configured */ }
        const groupOptions = readGroupOptions(data);
        cached = { source, data, parsed, groupOptions, view: { enabled: data.enabled === true, configured: Boolean(parsed), config: data.config } };
        return cached;
    }
    async function active(connection, lock) {
        const {data, parsed, groupOptions} = await read(connection, lock);
        return data.enabled === true && parsed
            ? { ...parsed, revision: data.revision, ...(groupOptions.platformGroupEnabled ? groupOptions : {}) } : null;
    }
    async function customAllowed(connection, data) {
        if (typeof data.allowCustomIdentity === 'boolean') return data.allowCustomIdentity;
        // Preserve previously linked non-username identities on existing installs.
        const [rows] = await connection.query(customBindingsSql);
        return rows.length > 0;
    }
    async function policy(connection = pool, lock = false) {
        const {data, view} = await read(connection, lock);
        return { ...view, allowCustomIdentity: await customAllowed(connection, data) };
    }
    async function state(connection = pool) {
        const {data, view, groupOptions} = await read(connection);
        return { ...view, ...groupOptions, allowCustomIdentity: await customAllowed(connection, data) };
    }
    async function update(change) {
        const connection = await pool.getConnection();
        let changed = false;
        try {
            await connection.beginTransaction();
            const {data} = await read(connection, true);
            const next = await change(data, connection);
            if (next === data) {
                await connection.commit();
                return { ...await state(connection), changed };
            }
            next.revision = randomUUID();
            await connection.query('UPDATE saml_configuration SET payload = ? WHERE id = 1', [JSON.stringify(next)]);
            await connection.commit();
            changed = true;
        } catch (e) {
            await connection.rollback();
            throw e;
        } finally { connection.release(); }
        if (changed) onChange();
        return { ...await state(), changed };
    }
    function setOptions(input) {
        const {enabled, allowCustomIdentity, platformGroupEnabled, platformGroupAutoProvision, platformGroupId} = input || {};
        const patch = Object.fromEntries(Object.entries({enabled, allowCustomIdentity, platformGroupEnabled, platformGroupAutoProvision})
            .filter(([, value]) => value !== undefined));
        if (Object.values(patch).some(value => typeof value !== 'boolean') ||
            (!Object.keys(patch).length && platformGroupId === undefined)) throw error(400, 'Invalid SAML options');
        if (platformGroupId !== undefined && !validGroupId(platformGroupId)) throw error(400, 'Platform group ID must be a GUID.');
        return update(async (data, connection) => {
            if (allowCustomIdentity === false) {
                const [rows] = await connection.query(customBindingsSql);
                if (rows.length) throw error(409, 'Some SAML identities differ from their administrator usernames. Match those values before turning off custom identities.');
            }
            let changes = patch;
            if (platformGroupEnabled !== undefined || platformGroupAutoProvision !== undefined || platformGroupId !== undefined) {
                const group = { ...readGroupOptions(data), ...patch };
                if (platformGroupId !== undefined) group.platformGroupId = platformGroupId.toLowerCase();
                if (group.platformGroupAutoProvision && !group.platformGroupEnabled) {
                    throw error(400, 'Enable platform group sign-in before enabling auto-provisioning.');
                }
                if (group.platformGroupEnabled && !group.platformGroupId) throw error(400, 'Platform group ID is required.');
                changes = group;
            }
            if (Object.entries(changes).every(([key, value]) => data[key] === value) && data.revision !== 'environment') return data;
            return { ...data, ...changes };
        });
    }
    const setEnabled = enabled => setOptions({enabled});
    async function save(input) {
        const config = {};
        for (const [key, size] of Object.entries(FIELDS)) {
            if (typeof input?.[key] !== 'string' || Buffer.byteLength(input[key]) > size) throw error(400, `Invalid or missing ${key}`);
            config[key] = key === 'certificates' ? input[key].trim().replace(/\r\n/g, '\n') : input[key].trim();
        }
        config.recoveryUsername ||= 'admin';
        try { validate(config); } catch (e) {
            const field = LABELS[e.message.replace(/^Invalid SAML /, '')];
            throw error(400, field ? `Check ${field}: the value is missing or invalid.` : 'Provider configuration is invalid.');
        }
        return update(async (data, connection) => {
            if (!data.enabled) throw error(409, 'Enable SAML Authentication in Settings first.');
            const old = data.config;
            if (Object.keys(FIELDS).every(key => config[key] === old[key]) && data.revision !== 'environment') return data;
            const identityChanged = config.issuer !== old.issuer || config.subjectClaim !== old.subjectClaim;
            const recoveryChanged = config.recoveryUsername !== old.recoveryUsername;
            if ((identityChanged && input.confirmBindingChange !== true) || recoveryChanged) {
                const [linked] = await connection.query('SELECT admin_id FROM admin_saml LIMIT 1');
                if (linked.length && identityChanged && input.confirmBindingChange !== true) {
                    throw error(409, 'Confirm the issuer or subject claim change before saving. Existing administrator links are kept.');
                }
                if (linked.length && recoveryChanged) {
                    const [[account]] = await connection.query(`SELECT a.password_hash, a.permissions FROM admins a
                        LEFT JOIN admin_saml s ON s.admin_id = a.id
                        WHERE a.username = ? AND a.is_super_admin = 1 AND s.admin_id IS NULL FOR UPDATE`, [config.recoveryUsername]);
                    const permissions = typeof account?.permissions === 'string' ? JSON.parse(account.permissions) : account?.permissions;
                    if (!account?.password_hash || account.password_hash === NO_LOCAL_PASSWORD || permissions?.admins !== 'read-write') {
                        throw error(409, 'Choose a local Global super-admin with a password and administrator write access as the recovery account.');
                    }
                }
            }
            return { ...data, config };
        });
    }
    return { state, active, policy, setEnabled, setOptions, save };
}

function registerSamlSettingsRoutes(app, { settings, requireApiAuth, auditLog }) {
    const guard = (handler, mutation = false) => async (req, res) => {
        res.set('Cache-Control', 'no-store');
        if (req.tenantScope.enabled || Number(req.admin.is_super_admin) !== 1) return res.status(403).json({ error:'Global super-admin context required' });
        if (mutation && req.header('X-API-Key') === MARKER) return res.status(403).json({ error:'Sign in as a local Global super-admin to change SAML configuration.' });
        try { return res.json(await handler(req)); }
        catch (e) { return res.status(e.status || 503).json({ error:e.status ? e.message : 'SAML configuration unavailable' }); }
    };
    const summary = ({ enabled, configured, allowCustomIdentity }) => ({ enabled, configured, allowCustomIdentity });
    const optionsView = state => ({ ...summary(state), platformGroupEnabled: state.platformGroupEnabled,
        platformGroupAutoProvision: state.platformGroupAutoProvision, platformGroupId: state.platformGroupId });
    const configView = state => ({ ...summary(state), config: state.config });
    app.get('/api/settings/saml', requireApiAuth('settings','read-only'), guard(async () => optionsView(await settings.state())));
    app.put('/api/settings/saml', requireApiAuth('settings','read-write'), guard(async req => {
        const result = await settings.setOptions(req.body);
        if (result.changed) await auditLog(req.admin.username, req.origin, 'Updated SAML authentication options', 'success',
            `SAML ${result.enabled ? 'on' : 'off'}; custom identity ${result.allowCustomIdentity ? 'on' : 'off'}; platform group ${result.platformGroupEnabled ? 'on' : 'off'}; auto-provisioning ${result.platformGroupAutoProvision ? 'on' : 'off'}`, req.ip);
        return optionsView(result);
    }, true));
    app.get('/api/admins/saml/policy', requireApiAuth('admins','read-only'), guard(async () => summary(await settings.state())));
    app.get('/api/settings/saml/config', requireApiAuth('settings','read-only'), guard(async () => configView(await settings.state())));
    app.put('/api/settings/saml/config', requireApiAuth('settings','read-write'), guard(async req => {
        const result = await settings.save(req.body);
        if (result.changed) await auditLog(req.admin.username, req.origin, 'Saved SAML identity provider', 'success', '', req.ip);
        return configView(result);
    }, true));
}

module.exports = { createSamlSettings, registerSamlSettingsRoutes, emptySamlSettings };
