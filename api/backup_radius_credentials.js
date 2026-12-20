'use strict';

const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const SQL_MAC = '^([0-9a-fA-F]{2}[:\\-]){5}[0-9a-fA-F]{2}$';
const SECTIONS = ['radcheck_users','radcheck_mac','radcheck'];
const COLS = ['id','tenant_id','username','attribute','op','value'];
const invalid = () => Object.assign(new Error('Invalid RADIUS credential sections: use one archive layout and supply complete rows with unique numeric credential IDs.'),
    {code:'RESTORE_INVALID_CREDENTIALS'});

function readCredentialSections(data, split) {
    for (const section of SECTIONS) {
        if (Object.hasOwn(data,section) && !Array.isArray(data[section])) throw invalid();
    }
    const legacy = data.radcheck || [];
    const users = data.radcheck_users || [];
    const mac = data.radcheck_mac || [];
    // Do not silently ignore rows from a second (or wrong-version) layout.
    if (split ? legacy.length : users.length || mac.length) throw invalid();
    const byId = new Map();
    for (const row of split ? [...users,...mac] : legacy) {
        if (!row || Object.keys(row).length !== COLS.length || !COLS.every(key=>Object.hasOwn(row,key)) ||
            !Number.isInteger(row.id) || row.id < 1 || row.id > 0xffffffff || byId.has(row.id) ||
            !Number.isInteger(row.tenant_id) || row.tenant_id < 1 || row.tenant_id > 0x7fffffff ||
            !['username','attribute','op','value'].every(key=>typeof row[key]==='string')) throw invalid();
        byId.set(row.id,row);
    }
    if (split || !legacy.length) return {users,mac,byId};
    const devices = new Set((data.mac_auth_devices || []).map(row=>row.mac_address.toLowerCase()));
    for (const row of legacy) {
        (devices.has(row.username.toLowerCase()) || MAC.test(row.username) ? mac : users).push(row);
    }
    return {users,mac,byId};
}

function anchorConflicts() {
    const sample = [];
    let count = 0;
    return {
        add(anchor, reason) {
            count++;
            if (sample.length < 10) sample.push({credential_id:anchor.id,tenant_id:anchor.owner_tenant_id,reason});
        },
        check() {
            if (!count) return;
            const ids = sample.map(row=>`${row.credential_id} (tenant ${row.tenant_id})`).join(', ');
            const more = count > sample.length ? `; ${count - sample.length} more` : '';
            throw Object.assign(new Error(`The backup would reassign existing EAP-TLS credentials: ${ids}${more}. No changes were applied. Use a configuration backup with matching credentials or a certificate-inclusive archive for intentional replacement.`),
                {code:'RESTORE_EAP_TLS_ANCHOR_CONFLICT', count, sample});
        }
    };
}

async function restoreRadiusCredentials(conn, credentials, data, insert, results) {
    const {users,mac,byId} = credentials;
    // Historically omitted and empty credential sections both leave their
    // scope alone unless another nonempty section triggers replacement.
    const restoreChecks = byId.size > 0;
    const restoreDevices = !!data.mac_auth_devices?.length;
    if (!restoreChecks && !restoreDevices) return;

    // The caller locks tenants first, as setUser and enrollment/redeem do.
    // This current read locks both the binding and its FK parent; on InnoDB
    // REPEATABLE READ the full binding scan also fences direct FK inserts.
    // Do not filter out disabled/revoked users: their records are retained.
    const [anchors] = await conn.query(`SELECT r.id,r.tenant_id,r.username,r.attribute,r.op,
              u.tenant_id AS owner_tenant_id,u.username AS owner_username,r.username REGEXP ? AS is_mac,
              m.mac_address IS NOT NULL AS is_device
        FROM eap_tls_users u STRAIGHT_JOIN radcheck r ON r.id=u.credential_id
        LEFT JOIN mac_auth_devices m ON m.tenant_id=r.tenant_id AND m.mac_address=r.username
        ORDER BY r.id FOR UPDATE`,[SQL_MAC]);
    const conflicts = anchorConflicts();
    const updates = new Map();
    const absent = new Set();
    for (const anchor of anchors) {
        const row = byId.get(anchor.id);
        if (!row) {
            // Same scope as the existing credential deletes, including the
            // legacy behavior where a MAC-only restore replaces ordinary rows.
            if (restoreChecks && (!anchor.is_mac || mac.length)) absent.add(anchor.id);
            continue;
        }
        if (row.tenant_id !== anchor.tenant_id || row.tenant_id !== anchor.owner_tenant_id ||
            row.username !== anchor.username || row.username !== anchor.owner_username ||
            row.attribute !== anchor.attribute || row.op !== anchor.op) {
            conflicts.add(anchor,'identity_mismatch');
        } else updates.set(anchor.id,row);
    }
    conflicts.check();

    // A backup with the same owner and credential attribute under a different
    // ID is ambiguous, not a post-backup user removal. Use SQL's credential
    // collation (including accent, case and pad behavior), not JS folding.
    if (absent.size) {
        const tenants = new Set(anchors.filter(anchor=>absent.has(anchor.id)).map(anchor=>anchor.tenant_id));
        const candidates = [...byId.values()].filter(row=>tenants.has(row.tenant_id));
        const collisions = new Set();
        for (let i=0; i<candidates.length; i+=100) {
            const batch = candidates.slice(i,i+100);
            const [matches] = await conn.query(`SELECT r.id FROM eap_tls_users u JOIN radcheck r ON r.id=u.credential_id WHERE
                ${batch.map(()=>'(r.tenant_id=? AND r.username=? AND r.attribute=?)').join(' OR ')} FOR UPDATE`,
                batch.flatMap(row=>[row.tenant_id,row.username,row.attribute]));
            for (const match of matches) if (absent.has(match.id)) collisions.add(match.id);
        }
        for (const anchor of anchors) if (collisions.has(anchor.id)) conflicts.add(anchor,'different_credential_id');
        conflicts.check();
    }

    if (restoreDevices) {
        await conn.query('DELETE FROM mac_auth_devices');
        await insert(conn,'mac_auth_devices',data.mac_auth_devices);
        results.mac_auth_devices = data.mac_auth_devices.length;
        if (anchors.length) {
            const alreadyDevices = new Set(anchors.filter(anchor=>anchor.is_device).map(anchor=>anchor.id));
            const [devices] = await conn.query(`SELECT r.id,u.tenant_id AS owner_tenant_id
                FROM eap_tls_users u JOIN radcheck r ON r.id=u.credential_id
                JOIN mac_auth_devices m ON m.tenant_id=r.tenant_id AND m.mac_address=r.username
                ORDER BY r.id FOR UPDATE`);
            // Use the same tenant/collation comparison as EAP-TLS user lookup,
            // not the exporter's case-folded, unscoped MAC section label.
            for (const device of devices) if (!alreadyDevices.has(device.id) && !absent.has(device.id)) conflicts.add(device,'became_mac_device');
            conflicts.check();
        }
    }
    if (!restoreChecks) return;

    try {
        let removed;
        if (absent.size) {
            // Count the exact FK cascade under the tenant and binding locks.
            const [[counts]] = await conn.query(`SELECT COUNT(DISTINCT u.credential_id) AS bindings,
                    COUNT(e.id) AS enrollments,COUNT(c.id) AS certificates
                FROM eap_tls_users u
                JOIN JSON_TABLE(?, '$[*]' COLUMNS (id INT UNSIGNED PATH '$')) gone ON gone.id=u.credential_id
                LEFT JOIN eap_tls_enrollments e ON e.tenant_id=u.tenant_id AND e.username=u.username
                LEFT JOIN eap_tls_certificates c ON c.enrollment_id=e.id FOR UPDATE`,[JSON.stringify([...absent])]);
            removed = {bindings:Number(counts.bindings),enrollments:Number(counts.enrollments),certificates:Number(counts.certificates)};
        }

        // Exclude the **source's** matching anchor IDs, not a join against
        // the receiver's authoritative tables (standby has only a projection).
        // The FK cascade removes bindings only for approved missing anchors.
        // Split large exclusion lists into key ranges to stay within HA queue limits.
        const retained = [...updates.keys()]; // anchors were read ORDER BY id
        const page = 5000;
        let low = 0;
        for (let i=0; i<=retained.length; i+=page) {
            const exclude = retained.slice(i,i+page);
            const high = i+page <= retained.length ? exclude.at(-1) : 0xffffffff;
            if (high <= low) break;
            await conn.query(`DELETE FROM radcheck WHERE id>? AND id<=? AND (? OR username NOT REGEXP ?)
                AND id NOT IN (SELECT id FROM JSON_TABLE(?, '$[*]' COLUMNS (id INT UNSIGNED PATH '$')) kept)`,
                [low,high,Boolean(mac.length),SQL_MAC,JSON.stringify(exclude)]);
            low = high;
        }
        for (const row of updates.values()) {
            await conn.query(`UPDATE radcheck SET value=? WHERE id=? AND tenant_id=?
                AND BINARY username=BINARY ? AND BINARY attribute=BINARY ? AND BINARY op=BINARY ?`,
                [row.value,row.id,row.tenant_id,row.username,row.attribute,row.op]);
        }
        for (const [section,rows] of [['radcheck_users',users],['radcheck_mac',mac]]) {
            if (!rows.length) continue;
            // Strict inserts prevent case/collation-equivalent identities with
            // another ID (or other SQL errors) from silently dropping rows.
            await insert(conn,'radcheck',rows.filter(row=>!updates.has(row.id)),100,false);
            results[section] = rows.length;
        }
        if (updates.size) results.eap_tls_anchors_preserved = updates.size;
        return removed;
    } catch (error) {
        // Driver errors can contain the SQL statement with credential values.
        console.error('[Restore] Credential write failed:', /^[A-Z0-9_]+$/.test(error.code || '') ? error.code : 'error');
        const duplicate = error.code === 'ER_DUP_ENTRY';
        throw Object.assign(new Error(duplicate
            ? 'The backup conflicts with a RADIUS credential ID or username and attribute. No changes were applied.'
            : 'The RADIUS credential rows could not be restored. No changes were applied.'),
        {code:duplicate ? 'RESTORE_CREDENTIAL_IDENTITY_CONFLICT' : 'RESTORE_CREDENTIAL_WRITE_FAILED'});
    }
}

module.exports = {readCredentialSections,restoreRadiusCredentials};
