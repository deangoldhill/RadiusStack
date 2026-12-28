'use strict';

const identity = ['id','tenant_id','nasname'];
const fields = ['shortname','type','ports','secret','server','community','description','dynamic_auth_attributes',
    'radsec_enabled','downstream_destination_id','downstream_mode','downstream_validate_response'];
const allowed = new Set([...identity,...fields]);
const transport = new Set(['secret','radsec_enabled']);
const dependentTables = ['radsec_clients','radsec_credential_set_nas','radsec_nas_passphrases','radsec_proxy_enrollments'];
const anchored = dependentTables.map(table => `EXISTS (SELECT 1 FROM ${table} r WHERE r.nas_id=nas.id)`).join(' OR ');
const error = (code,message) => Object.assign(new Error(message),{code});
const invalid = () => error('RESTORE_INVALID_NAS','Backup contains invalid NAS rows or duplicate NAS IDs. No changes were applied.');
const conflict = id => error('RESTORE_NAS_IDENTITY_CONFLICT',
    `NAS identity conflicts with an existing or archived NAS (ID ${id}). Reconcile the NAS ID, tenant and address before retrying. No changes were applied.`);
const validId = id => Number.isInteger(id) && id>0 && id<=2147483647;

function readNasSection(section) {
    if (section===undefined) return [];
    if (!Array.isArray(section)) throw invalid();
    const ids = new Set();
    for (const row of section) {
        if (!row || typeof row!=='object' || Array.isArray(row) || !validId(row.id) || !validId(row.tenant_id) ||
            typeof row.nasname!=='string' || !row.nasname.trim() || row.nasname.length>128 || ids.has(row.id) ||
            Object.entries(row).some(([key,value]) => !allowed.has(key) || (value!==null && typeof value==='object')) ||
            (row.downstream_destination_id!=null && !validId(row.downstream_destination_id))) throw invalid();
        ids.add(row.id);
    }
    return section;
}

async function mergeNas(conn, section, results, insert) {
    if (!section.length) return;
    try {
        // In REPEATABLE READ this locks existing parent rows and insertion gaps.
        // A concurrent dependent insert needs an FK lock on its NAS parent.
        const [parents] = await conn.query('SELECT id,tenant_id,nasname FROM nas ORDER BY id FOR UPDATE');
        const byId = new Map(parents.map(row=>[row.id,row]));
        let preserved=0;
        for (const row of section) {
            const current = byId.get(row.id);
            if (current && (current.tenant_id!==row.tenant_id || current.nasname!==row.nasname)) throw conflict(row.id);
            if (row.downstream_destination_id!=null) {
                const [owned] = await conn.query('SELECT id FROM downstream_radius_destinations WHERE id=? AND tenant_id=? FOR UPDATE',
                    [row.downstream_destination_id,row.tenant_id]);
                if (!owned.length) throw error('RESTORE_NAS_DESTINATION_CONFLICT',
                    `NAS ID ${row.id} references a missing or differently owned downstream destination. No changes were applied.`);
            }
            if (!current) {
                // A collision on (tenant_id,nasname) must be detected by the
                // installed MariaDB collation, never handled by an upsert.
                try { await insert(conn,'nas',[row],100,false); }
                catch (e) { if (e.code==='ER_DUP_ENTRY') throw conflict(row.id); throw e; }
                continue;
            }
            const included = fields.filter(key=>Object.hasOwn(row,key));
            const config = included.filter(key=>!transport.has(key));
            const protectedFields = included.filter(key=>transport.has(key));
            const update = (keys, guard='') => conn.query(
                `UPDATE nas SET ${keys.map(key=>`\`${key}\`=?`).join(',')} WHERE id=? AND tenant_id=? AND BINARY nasname=BINARY ?${guard}`,
                [...keys.map(key=>row[key]),row.id,row.tenant_id,row.nasname]);
            if (config.length) await update(config);
            if (protectedFields.length) {
                const [[state]] = await conn.query(`SELECT (${anchored}) AS anchored FROM nas WHERE id=? FOR UPDATE`,[row.id]);
                if (state.anchored) preserved++;
                // Do not queue primary-local protected values. On replay, also
                // guard against anchors that exist only on the receiving node.
                else await update(protectedFields,` AND NOT (${anchored})`);
            }
        }
        results.nas = section.length;
        if (preserved) results.nas_radsec_preserved = preserved;
    } catch (e) {
        // Driver errors may embed query text containing RADIUS shared secrets.
        if (/^RESTORE_/.test(e.code || '')) throw e;
        throw error('RESTORE_NAS_WRITE_FAILED','Could not restore NAS configuration. No changes were applied.');
    }
}

module.exports = {readNasSection,mergeNas};
