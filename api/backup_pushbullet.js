'use strict';
const {openApiKey,wrapApiKey,GLOBAL_EVENTS,TENANT_EVENTS} = require('./routes/notifications');

const TABLES = ['settings','tenant_settings'];
const API_KEY = 'pushbullet_api_key';
const LEGACY_KEY = 'pushbullet_access_token';
const PUBLIC_KEYS = ['pushbullet_enabled','pushbullet_events','pushbullet_recipient_email'];
const PUSHBULLET_KEYS = Object.freeze([API_KEY,LEGACY_KEY,...PUBLIC_KEYS]);
const isPushbulletSetting = row => PUSHBULLET_KEYS.includes(String(row?.setting_key).toLowerCase().trim());
const error = (code,message) => Object.assign(new Error(message),{code});
const format = () => error('PKI_FORMAT','Invalid Pushbullet configuration in the backup.');
const requirePassphrase = () => error('PKI_PUSHBULLET_PASSPHRASE','A backup containing a Pushbullet API token must use a backup passphrase. Export it again with a passphrase.');
const hasToken = rows => TABLES.some(table => rows[table].some(row => row.setting_key === API_KEY));
// Largest UTF-8 token that fits the existing v1 wrapper in a MySQL TEXT column.
const MAX_TOKEN_BYTES = 49116;
const isToken = value => typeof value === 'string' && !!value.trim() && Buffer.byteLength(value) <= MAX_TOKEN_BYTES;
const keysOf = (value,keys) => value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));

function validatePushbullet(rows,tenants,encrypted) {
    if (!keysOf(rows,TABLES) || !Array.isArray(tenants)) throw format();
    const ids = new Set(tenants.map(row => row.id));
    for (const table of TABLES) {
        const tenant = table === 'tenant_settings';
        const columns = tenant ? ['tenant_id','setting_key','setting_value'] : ['setting_key','setting_value'];
        const seen = new Set();
        if (!Array.isArray(rows[table])) throw format();
        for (const row of rows[table]) {
            if (!keysOf(row,columns) || (tenant && (!Number.isSafeInteger(row.tenant_id) || row.tenant_id < 1 || !ids.has(row.tenant_id)))) throw format();
            const {setting_key:key,setting_value:value} = row;
            const id = `${tenant ? row.tenant_id : 'global'}:${key}`;
            if (seen.has(id) || (key === API_KEY ? !isToken(value) : !PUBLIC_KEYS.includes(key) ||
                !(typeof value === 'string' && Buffer.byteLength(value) <= 65535 || !tenant && value === null))) throw format();
            seen.add(id);
        }
    }
    if (!encrypted && hasToken(rows)) throw requirePassphrase();
    return rows;
}

function capturePushbullet(settings,tenants,warnings,env) {
    const rows = {};
    for (const table of TABLES) {
        const groups = new Map();
        rows[table] = [];
        for (const row of settings[table].filter(isPushbulletSetting)) {
            const scope = table === 'settings' ? {} : {tenant_id:row.tenant_id};
            const key = String(row.setting_key).toLowerCase().trim();
            if (PUBLIC_KEYS.includes(key)) {
                rows[table].push({...scope,setting_key:key,setting_value:row.setting_value});
            } else if (row.setting_value) {
                const id = scope.tenant_id ?? null;
                const group = groups.get(id) || {scope};
                if (Object.hasOwn(group,key)) throw format();
                group[key] = row.setting_value;
                groups.set(id,group);
            }
        }
        for (const group of groups.values()) {
            const stored = group[API_KEY];
            // A previously saved UI token is authoritative. Upgrade older installations that only have the legacy token.
            if (!stored && !group[LEGACY_KEY]?.trim()) continue;
            let token;
            try { token = stored ? openApiKey(stored,{},env) : group[LEGACY_KEY]; }
            catch {
                const warning='A saved Pushbullet token could not be opened on the source and was omitted. Restore keeps the destination token for that scope.';
                if (!warnings.includes(warning)) warnings.push(warning);
                continue;
            }
            rows[table].push({...group.scope,setting_key:API_KEY,setting_value:token});
        }
    }
    return validatePushbullet(rows,tenants,true);
}

function wrapPushbullet(rows,env,warnings) {
    return Object.fromEntries(TABLES.map(table => [table, rows[table].flatMap(row => {
        if (row.setting_key !== API_KEY) return [row];
        try { return [{...row,setting_value:wrapApiKey(row.setting_value,{},env)}]; }
        catch {
            // Older private packages keep their existing all-or-nothing behavior.
            if (!warnings) throw error('PKI_PUSHBULLET_TARGET','Configure the target’s Pushbullet wrapping key (RADSEC_PASSPHRASE_ENCRYPTION_KEY) before restoring. No settings were imported.');
            const warning='A Pushbullet token could not be saved on the destination and was skipped. Configure its wrapping key and restore again to recover the token.';
            if (!warnings.includes(warning)) warnings.push(warning);
            return [];
        }
    })]));
}

// Overlay only the supplied values for each scope. Never clear a saved token
// merely because the archive omitted it. Only an imported token replaces legacy storage.
function mergePushbullet(current,incoming = [],env = process.env) {
    const groups = new Map();
    const group = row => {
        const id = row.tenant_id ?? null;
        if (!groups.has(id)) groups.set(id,new Map());
        return groups.get(id);
    };
    const keyOf = row => String(row.setting_key).toLowerCase().trim();
    for (const row of current.filter(isPushbulletSetting)) group(row).set(keyOf(row),row);
    for (const row of incoming) {
        const values = group(row);
        values.set(row.setting_key,row);
        if (row.setting_key === API_KEY) values.delete(LEGACY_KEY);
    }
    for (const id of new Set(incoming.map(row=>row.tenant_id ?? null))) {
        const values=groups.get(id), enabled=values.get('pushbullet_enabled');
        if (enabled?.setting_value !== 'true') continue;
        let events, token;
        try { events=JSON.parse(values.get('pushbullet_events')?.setting_value); } catch { /* No usable events. */ }
        try { token=openApiKey(values.get(API_KEY)?.setting_value,{},env); } catch { /* No usable token. */ }
        const allowed=id===null ? GLOBAL_EVENTS : TENANT_EVENTS;
        if (!token || !Array.isArray(events) || !events.some(event=>allowed.has(event))) {
            values.set('pushbullet_enabled',{...enabled,setting_value:'false'});
        }
    }
    return Array.from(groups.values()).flatMap(values=>Array.from(values.values()));
}

const isPushbulletSecret = row => [API_KEY,LEGACY_KEY,'pushbullet_encryption_key'].includes(String(row?.setting_key).toLowerCase().trim());
module.exports = {PUSHBULLET_KEYS,isPushbulletSetting,isPushbulletSecret,capturePushbullet,validatePushbullet,wrapPushbullet,mergePushbullet};
