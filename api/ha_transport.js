'use strict';
const net = require('node:net');
const crypto = require('node:crypto');

function createHaCodec(token) {
  const key = crypto.createHash('sha256').update(token || crypto.randomBytes(32)).digest();
  return {
    encrypt(payload) {
      const iv=crypto.randomBytes(12), cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
      const data=cipher.update(JSON.stringify(payload),'utf8','base64')+cipher.final('base64');
      return {iv:iv.toString('base64'),authTag:cipher.getAuthTag().toString('base64'),data};
    },
    decrypt(body) {
      const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(body.iv,'base64'));
      decipher.setAuthTag(Buffer.from(body.authTag,'base64'));
      return JSON.parse(decipher.update(body.data,'base64','utf8')+decipher.final('utf8'));
    }
  };
}

function isUsableIPv4(ip) {
  if (net.isIP(ip) !== 4) return false;
  const [a, b] = ip.split('.').map(Number);
  return a > 0 && a < 224 && a !== 127 && !(a === 169 && b === 254);
}

function createHaTransport(env = process.env) {
  if (env.HA_ENABLED !== 'true') {
    return Object.freeze({ enabled: false, mode: 'disabled',
      peerURL() { throw new Error('HA disabled'); }, allowIncoming() { return false; } });
  }
  if (!env.HA_API_TOKEN || env.HA_API_TOKEN.length < 32 || env.HA_API_TOKEN === 'ha_sync_token_123') {
    throw new Error('HA_API_TOKEN must be a unique 32+ character secret');
  }
  const peer = env.HA_PEER_IP || '';
  if (!isUsableIPv4(peer)) throw new Error('HA_PEER_IP must be a usable IPv4 address');
  const port = Number(env.API_PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('API_PORT invalid');
  return Object.freeze({
    enabled: true, mode: 'http', peer,
    peerURL(path) {
      if (!['/api/sync/execute', '/api/sync/batch', '/api/sync/certificates', '/api/sync/log-reconcile', '/api/sync/logs', '/api/sync/heartbeat', '/api/sync/eap-tls', '/api/sync/accounting-retention', '/api/sync/log-retention', '/api/sync/configuration'].includes(path)) throw new Error('unsupported HA endpoint');
      return `http://${peer}:${port}${path}`;
    },
    allowIncoming(req) {
      const remote = req.socket && req.socket.remoteAddress;
      return remote === peer || remote === `::ffff:${peer}`;
    }
  });
}
module.exports = { createHaTransport, createHaCodec };
