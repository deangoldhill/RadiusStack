'use strict';

const defaults = Object.freeze({
  accounting_purge_enabled: 'false',
  accounting_purge_days: '90',
  accounting_purge_interval: '60'
});
const keys = Object.keys(defaults);
const max = { accounting_purge_days: 36500, accounting_purge_interval: 525600 };

function normalizeValue(key, value) {
  if (key === 'accounting_purge_enabled') {
    return value === true || value === false || value === 'true' || value === 'false' ? String(value) : null;
  }
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value);
  return /^[1-9][0-9]*$/.test(text) && Number(text) <= max[key] ? text : null;
}

function readPolicy(rows) {
  const values = Object.fromEntries(rows.map(row => [row.setting_key, row.setting_value]));
  // No defaults here: absent or invalid storage must never authorize deletion.
  if (values.accounting_purge_enabled !== 'true' || !keys.every(key => typeof values[key] === 'string' && normalizeValue(key, values[key]) !== null)) return null;
  return { days: Number(values.accounting_purge_days), interval: Number(values.accounting_purge_interval) };
}

module.exports = { keys, normalizeValue, readPolicy };
