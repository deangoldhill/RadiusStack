'use strict';
const {execFile} = require('node:child_process');
const {setTimeout: sleep} = require('node:timers/promises');
const probe = tenant => new Promise(resolve => {
    execFile('docker',['exec','radius_server','/usr/bin/python3','/opt/native-radius/eap_tls_policy.py','local-ready',String(tenant)],
        {timeout:8000,maxBuffer:16384},(error,stdout)=>{
            if (error && error.code !== 2) return resolve(null);
            try { resolve(JSON.parse(stdout)); } catch { resolve(null); }
        });
});
const restartRadius = () => new Promise((resolve,reject)=>{
    execFile('docker',['restart','radius_server'],{timeout:25000},error=>error ? reject(error) : resolve());
});
const unconfirmed = () => new Error('Local RADIUS activation was not confirmed');
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const sameBundle = (a,b) => a.mode === b.mode && a.roots_checksum === b.roots_checksum && a.bundle_sha256 === b.bundle_sha256;
function validStatus(status) {
    if (status?.daemon_ready !== true || !/^[a-f0-9]{32}$/.test(status.boot_id)) return false;
    const {prepared,desired,reload_required} = status;
    return [prepared,desired].every(s=>s && ['standalone','ha-primary'].includes(s.mode) &&
        digest(s.roots_checksum) && digest(s.bundle_sha256) && (s.tenant_ca_sha256 === null || digest(s.tenant_ca_sha256))) &&
        prepared.mode === desired.mode && reload_required === !sameBundle(prepared,desired);
}

function createActivation({read=probe,restart=restartRadius,waitMs=15000,attempts=15,sleep:delay=sleep,now=()=>performance.now()}={}) {
    let fences=0, tail;
    const pending = new Map();
    async function activate(tenant, wave) {
        const before = await read(tenant);
        if (!validStatus(before) || !before.desired.tenant_ca_sha256) throw unconfirmed();
        const expected = before.desired.tenant_ca_sha256;
        if (before.prepared.tenant_ca_sha256 === expected) return 'already-active';
        if (wave.failed || !before.reload_required) throw unconfirmed();
        // A timed-out CLI is not proof Docker didn't restart. Only the new daemon can confirm it.
        try { await restart(); } catch { /* Verify the actual state below. */ }
        const end = now() + waitMs;
        for (let i=0; i<attempts && now()<end; i++) {
            const current = await read(tenant);
            if (validStatus(current) && current.boot_id !== before.boot_id && current.prepared.mode === before.prepared.mode &&
                current.prepared.tenant_ca_sha256 === expected && current.desired.tenant_ca_sha256 === expected &&
                (!current.reload_required || sameBundle(current.prepared,before.desired))) return 'restarted';
            if (i+1 < attempts && now()<end) await delay(500);
        }
        throw unconfirmed();
    }
    return {
        publicationFenced:()=>fences>0,
        async withPublicationFence(write) {
            fences++;
            try { return await write(); } finally { fences--; }
        },
        activate(tenant) {
            if (pending.has(tenant)) return pending.get(tenant);
            const wave = tail?.wave || {failed:false};
            // Different tenants recheck after the current attempt; a failed wave cannot pile on restarts.
            const task = (tail?.task || Promise.resolve()).catch(()=>{}).then(()=>activate(tenant,wave)).catch(error=>{
                wave.failed=true;
                throw error;
            }).finally(()=>{
                pending.delete(tenant);
                if (tail?.task === task) tail=undefined;
            });
            tail={task,wave};
            pending.set(tenant,task);
            return task;
        }
    };
}
module.exports = {createActivation};
