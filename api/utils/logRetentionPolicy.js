'use strict';

const fields = ['enabled', 'days', 'interval'];
const policyKeys = ['auth_log', 'audit_log'].map(name => fields.map(field => `${name}_purge_${field}`));
const keys = policyKeys.flat();
// Even old global rows may have been authorized only to clean up tenant_id IS NULL.
const legacyKeys = fields.map(field => `authlogs_purge_${field}`);
const blockedKey = 'log_retention_ha_blocked';
const haKey = 'log_retention_ha';

function normalizeValue(key, value) {
  if (key.endsWith('_enabled')) return [true, false, 'true', 'false'].includes(value) ? String(value) : null;
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value);
  const max = key.endsWith('_days') ? 36500 : 525600;
  return /^[1-9][0-9]*$/.test(text) && Number(text) <= max ? text : null;
}

module.exports = { policyKeys, keys, legacyKeys, blockedKey, haKey, normalizeValue };
