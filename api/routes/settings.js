const TENANT_SETTING_KEYS = new Set([
  'enforce_2fa', 'mask_user_passwords',
  'mac_auth_autocreate', 'mac_auth_autocreate_plan', 'mac_auth_autocreate_profile', 'mac_auth_autocreate_interval', 'show_mac_auth_vendor_names',
  'clear_stale_sessions', 'stale_session_threshold', 'stale_session_interim_threshold_minutes', 'stale_session_interval',
  'custom_reply_attributes', 'radsec_enabled',
  'authlogs_purge_enabled', 'authlogs_purge_days', 'authlogs_purge_interval'
]);
const { keys: accountingKeys, normalizeValue: normalizeAccountingValue } = require('../utils/accountingRetentionPolicy');
const GLOBAL_SETTING_KEYS = new Set([
  'radius_debug', 'api_debug', 'ui_theme', 'totp_enrollment_hours',
  'authlogs_purge_enabled', 'authlogs_purge_days', 'authlogs_purge_interval',
  ...accountingKeys,
  'radius_stats_retention_days', 'radius_stats_purge_interval', 'radius_stats_poll_interval',
  'syslog_enabled', 'syslog_host', 'syslog_port', 'syslog_protocol', 'syslog_send_audit', 'syslog_send_authlogs'
]);

function asMap(rows) { return rows.filter(row => row.setting_key !== 'pushbullet_api_key').reduce((result, row) => ({ ...result, [row.setting_key]: row.setting_value }), {}); }
function hideAccountingPolicy(rows) { return rows.filter(row => !accountingKeys.includes(row.setting_key)); }
function truthy(value) { return ['true', '1', true, 1].includes(value); }
const { STANDARD_REPLY_ATTRIBUTES, normalizeCustomReplyAttributes } = require('../custom_attributes');
const { isTheme } = require('../theme_catalog');

module.exports = function(app, pool, requireApiAuth, auditLog, dependencies) {
  const syslog = require('../utils/syslog');
  const { exec, setApiDebugMode } = dependencies;
  const ensureTenantRadsecCa = dependencies.ensureTenantRadsecCa || require('../radsec').ensureTenantRadsecCa;
  require('../radsec').registerTenantRadsecRoutes(app, pool, requireApiAuth, auditLog);

  app.get('/api/settings', requireApiAuth('settings', 'read-only'), async (req, res) => {
    try {
      if (req.tenantScope.enabled) {
        const [rows] = await pool.query('SELECT setting_key, setting_value FROM tenant_settings WHERE tenant_id = ?', [req.tenantScope.tenantId]);
        return res.json({ show_mac_auth_vendor_names: 'true', ...asMap(hideAccountingPolicy(rows)) });
      }
      if (req.tenantScope.globalContext && Number(req.admin.is_super_admin) !== 1) return res.status(403).json({ error: 'Global settings require a super administrator' });
      const [rows] = await pool.query('SELECT setting_key, setting_value FROM settings');
      return res.json(asMap(Number(req.admin.is_super_admin) === 1 ? rows : hideAccountingPolicy(rows)));
    } catch (err) { return res.status(500).json({ error: err.message }); }
  });

  app.get('/api/settings/reply-attribute-catalogue', requireApiAuth('settings', 'read-only'), (req, res) => {
    return res.json({ attributes: STANDARD_REPLY_ATTRIBUTES });
  });

  app.post('/api/settings', requireApiAuth('settings', 'read-write'), async (req, res) => {
    try {
      const entries = Object.entries(req.body || {}).filter(([, value]) => value !== undefined);
      const accountingEntries = entries.filter(([key]) => accountingKeys.includes(key));
      if (accountingEntries.length && (req.tenantScope.enabled || Number(req.admin.is_super_admin) !== 1)) {
        return res.status(403).json({ error: 'Accounting data maintenance requires a Global super administrator' });
      }
      for (const entry of accountingEntries) {
        const [key, value] = entry;
        entry[1] = normalizeAccountingValue(key, value);
        if (entry[1] === null) return res.status(400).json({ error: `Invalid value for ${key}` });
      }
      if (entries.some(([key]) => key === 'multi_tenant_enabled')) return res.status(400).json({ error: 'Multi-tenancy is not an editable setting' });
      if (entries.some(([key, value]) => key === 'ui_theme' && !isTheme(value))) return res.status(400).json({ error: 'Invalid theme' });
      const customEntry = entries.find(([key]) => key === 'custom_reply_attributes');
      if (customEntry) {
        try { customEntry[1] = JSON.stringify(normalizeCustomReplyAttributes(customEntry[1])); }
        catch (err) { return res.status(400).json({ error: err.message }); }
      }
      const allowed = req.tenantScope.enabled ? TENANT_SETTING_KEYS : GLOBAL_SETTING_KEYS;
      const unexpected = entries.map(([key]) => key).filter(key => !allowed.has(key));
      if (unexpected.length && !(req.tenantScope.globalContext && Number(req.admin.is_super_admin) === 1)) return res.status(400).json({ error: 'Unexpected settings for selected scope', keys: unexpected });
      if (unexpected.length) entries.splice(0, entries.length, ...entries.filter(([key]) => allowed.has(key)));
      if (!req.tenantScope.enabled && req.tenantScope.globalContext && Number(req.admin.is_super_admin) !== 1) return res.status(403).json({ error: 'Global settings require a super administrator' });

      if (!req.tenantScope.enabled && entries.some(([key]) => key.startsWith('syslog_'))) {
        if (Number(req.admin.is_super_admin) !== 1) return res.status(403).json({ error: 'Syslog settings require a super administrator' });
        const updates = Object.fromEntries(entries);
        const [existing] = await pool.query("SELECT setting_key, setting_value FROM settings WHERE setting_key IN ('syslog_enabled','syslog_host','syslog_port','syslog_protocol')");
        const merged = { ...asMap(existing), ...updates };
        const { validateDestination } = syslog;
        if (Object.hasOwn(updates, 'syslog_host') || Object.hasOwn(updates, 'syslog_port') || Object.hasOwn(updates, 'syslog_protocol') || merged.syslog_enabled === 'true') {
          try {
            if (merged.syslog_host || merged.syslog_enabled === 'true') validateDestination(merged.syslog_host, merged.syslog_port, merged.syslog_protocol);
            else {
              if (Object.hasOwn(updates, 'syslog_host') && updates.syslog_host !== '') throw Error('Invalid syslog host');
              validateDestination('localhost', merged.syslog_port, merged.syslog_protocol);
            }
          } catch (err) { return res.status(400).json({ error: err.message }); }
        }
      }

      if (req.tenantScope.enabled) {
        if (entries.some(([key,value]) => key === 'radsec_enabled' && truthy(value))) {
          await ensureTenantRadsecCa(req.tenantScope.tenantId);
        }
        for (const [key, value] of entries) {
          await pool.query(
            'INSERT INTO tenant_settings (tenant_id, setting_key, setting_value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)',
            [req.tenantScope.tenantId, key, key === 'radsec_enabled' ? (truthy(value) ? 'true' : 'false') : String(value)]
          );
        }
        if (entries.some(([key]) => key === 'radsec_enabled')) await new Promise(resolve=>exec('docker restart radius_server',()=>resolve()));
      } else {
        // Publish the retention policy as one atomic statement, not field by field.
        if (accountingEntries.length) {
          const placeholders = accountingEntries.map(() => '(?, ?)').join(', ');
          await pool.query(`INSERT INTO settings (setting_key, setting_value) VALUES ${placeholders} ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)`, accountingEntries.flat());
        }
        for (const [key, rawValue] of entries) {
          if (accountingKeys.includes(key)) continue;
          const value = String(rawValue);
          await pool.query('INSERT INTO settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)', [key, value]);
          if (key === 'radius_debug') await new Promise(resolve=>exec('docker restart radius_server',()=>resolve()));
          if (key === 'api_debug') setApiDebugMode(value === 'true');
        }
        syslog.invalidateCache();
      }
      const scopeLabel = req.tenantScope.enabled ? `tenant ${req.tenantScope.tenantId}` : 'global platform';
      await auditLog(req.admin.username, req.origin, `Updated ${scopeLabel} settings`, 'success', '', req.ip, req.tenantScope);
      return res.json({ success: true });
    } catch (err) {
      console.error('Settings save error:', err);
      return res.status(500).json({ error: err.message });
    }
  });
};

module.exports.TENANT_SETTING_KEYS = TENANT_SETTING_KEYS;
module.exports.GLOBAL_SETTING_KEYS = GLOBAL_SETTING_KEYS;
