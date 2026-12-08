// A group claim grants platform operations, not a way to convert a temporary
// IdP grant into a durable local credential. Match Express's case-insensitive
// route literals and optional trailing slash.
function blocksSamlGroupAccess(admin, method, path) {
    if (admin.saml_group_elevated !== true) return false;
    if (/^\/api\/system\/(?:backup|restore|backup-jobs|local-backups)(?:\/|$)/i.test(path)) return true;
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return false;
    return /^\/api\/admins(?:\/|$)/i.test(path) ||
        /^\/api\/tenants\/[^/]+\/(?:admins(?:\/|$)|enforce-2fa\/?$)/i.test(path);
}

module.exports = { blocksSamlGroupAccess };
