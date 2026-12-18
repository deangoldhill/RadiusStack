'use strict';

// Public reports must never select the historical password/response column.
const COLUMNS = ['id', 'username', 'reply', 'authdate', 'class', 'nasipaddress',
  'callingstationid', 'calledstationid', 'replymessage', 'tenant_id', 'origin_node', 'auth_method'];
const publicAuthLogColumns = COLUMNS.map(c => `p.${c}`).join(', ');

function omitAuthLogPass(row) {
  const {pass, ...metadata} = row;
  return metadata;
}

// Both HA scanner and Full Sync generate this canonical upsert. A NULL in a
// mixed-version snapshot conveys no evidence; omit it even from the UPDATE so
// replay cannot erase a previously observed method. Keep the format accepted
// by older reverse receivers. This must not change queue IDs/ACK semantics.
function normalizeAuthLogUpsert(query, values) {
  const match = /^INSERT INTO radpostauth \(([a-z0-9_, ]+)\) VALUES \(/.exec(query);
  if (!match) return {query, values};
  let fields = match[1].split(', ');
  const upsert = keys => `INSERT INTO radpostauth (${keys.join(', ')}) VALUES (${keys.map(() => '?').join(', ')}) ON DUPLICATE KEY UPDATE ${keys.map(k => `${k}=VALUES(${k})`).join(', ')}`;
  if (!fields.includes('id') || values.length !== fields.length || query !== upsert(fields)) return {query, values};
  const method = fields.indexOf('auth_method');
  const pass = fields.indexOf('pass');
  if (pass >= 0) values = values.map((v, i) => i === pass ? '' : v);
  if (method >= 0 && values[method] == null) {
    fields = fields.filter((_, i) => i !== method);
    values = values.filter((_, i) => i !== method);
    query = upsert(fields);
  }
  return {query, values};
}

module.exports = {publicAuthLogColumns, omitAuthLogPass, normalizeAuthLogUpsert};
