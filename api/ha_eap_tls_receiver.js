'use strict';

function createReceiver({applySnapshot,acknowledgeRoots,readTrust,restart,daemonReady}) {
    let busy = false;
    return async (snapshot) => {
        if (busy) throw new Error('EAP-TLS HA receiver busy');
        busy = true;
        try {
            const receipt = await applySnapshot(snapshot);
            const {generation,checksum,rootsChecksum} = receipt;
            const trustMatches = status => Boolean(status?.boot_id && status.reload_required === false &&
                status.prepared?.mode === 'ha-secondary' && status.desired?.mode === 'ha-secondary' &&
                status.prepared.roots_checksum === rootsChecksum && status.desired.roots_checksum === rootsChecksum &&
                status.prepared.bundle_sha256 === status.desired.bundle_sha256);
            const before = await readTrust();
            if (!before?.boot_id || typeof before.reload_required !== 'boolean') throw new Error('EAP-TLS RADIUS trust is unavailable');
            let after = before;
            if (!trustMatches(before)) {
                await restart();
                after = await readTrust();
                if (after?.boot_id === before?.boot_id) throw new Error('EAP-TLS RADIUS boot did not change');
            }
            if (!trustMatches(after) || !await daemonReady(after)) throw new Error('EAP-TLS RADIUS trust is not ready');
            if (!await acknowledgeRoots(receipt)) throw new Error('EAP-TLS HA generation superseded');
            return {generation,checksum};
        } finally { busy = false; }
    };
}

const isAckChallenge = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
function matchesAck(ack, snapshot, challenge) {
    return isAckChallenge(challenge) && ack?.kind === 'eap-tls-ack' &&
        ack.challenge === challenge && ack.generation === snapshot.generation && ack.checksum === snapshot.checksum;
}

module.exports = {createReceiver,isAckChallenge,matchesAck};
