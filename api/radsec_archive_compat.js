'use strict';
// Recover the same legacy rows as 20261231_radsec_credential_ownership on a
// prior-version PKI archive. Never recreate an assignment for a linked row.
function repairLegacyRadsecRows(tables,nasRows) {
    const sets=tables.radsec_credential_sets, clients=tables.radsec_clients;
    const assignments=tables.radsec_credential_set_nas;
    const byId=new Map(), bySerial=new Map(), labels=new Set();
    const nas=new Map(nasRows.map(row=>[String(row.id),String(row.tenant_id)]));
    const links=new Set(assignments.map(a=>`${a.credential_set_id}:${a.nas_id}`));
    const fail=()=>{throw new Error('Invalid RadSec credential relationship');};
    const id=value=>{
        if ((typeof value==='number' && !Number.isSafeInteger(value)) || !/^[1-9][0-9]{0,18}$/.test(String(value)) || BigInt(value)>9223372036854775807n) fail();
        return BigInt(value);
    };
    const serial=row=>{
        if (typeof row.serial!=='string' || !/^[0-9a-f]{1,64}$/i.test(row.serial)) fail();
        return row.serial.toLowerCase();
    };
    let maximum=0n;
    function register(set) {
        const setId=id(set.id), cert=serial(set);
        if (byId.has(String(setId)) || bySerial.has(cert) || typeof set.label!=='string') fail();
        byId.set(String(setId),set); bySerial.set(cert,set);
        labels.add(`${set.tenant_id}:${set.label.toLowerCase()}`);
        if (setId>maximum) maximum=setId;
    }
    for (const set of sets) register(set);
    for (const client of clients) {
        const cert=serial(client);
        const tenant=String(client.tenant_id), nasId=String(client.nas_id);
        if (nas.get(nasId)!==tenant) fail();
        let set=client.credential_set_id==null ? bySerial.get(cert) : byId.get(String(client.credential_set_id));
        if (!set) {
            if (client.credential_set_id!=null) fail();
            const label=`Recovered NAS ${nasId} credential ${client.serial}`;
            if (labels.has(`${tenant}:${label.toLowerCase()}`)) fail();
            set={id:String(++maximum),tenant_id:client.tenant_id,label,serial:client.serial,common_name:client.common_name,
                 certificate_path:client.certificate_path,created_at:client.issued_at,private_material_available:0,
                 revoked_at:client.revoked_at ?? null,revoked_reason:client.revoked_at?'Legacy client revoked':null};
            register(set); sets.push(set);
        }
        if (String(set.tenant_id)!==tenant || serial(set)!==cert || set.common_name!==client.common_name ||
            set.certificate_path!==client.certificate_path) fail();
        if (client.credential_set_id==null) {
            const key=`${set.id}:${nasId}`;
            if (!links.has(key)) {
                links.add(key);
                assignments.push({credential_set_id:set.id,nas_id:client.nas_id,assigned_at:client.issued_at,assigned_by:null});
            }
            client.credential_set_id=set.id;
        }
        if (client.revoked_at && !set.revoked_at) {
            set.revoked_at=client.revoked_at;
            set.revoked_reason='Legacy client revoked';
        }
    }
    for (const a of assignments) {
        const set=byId.get(String(a.credential_set_id));
        if (!set || String(set.tenant_id)!==nas.get(String(a.nas_id))) fail();
    }
}
module.exports={repairLegacyRadsecRows};
