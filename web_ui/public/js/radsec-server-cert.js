(() => {
  'use strict';
  const field = suffix => document.getElementById(`radsecCert${suffix}`);
  const card = document.getElementById('radsecServerCertificate');
  const generate = field('Generate'), upload = field('Upload');
  const downloads = [...card.querySelectorAll('[data-radsec-download]')];
  const buttons = [...card.querySelectorAll('button')];
  const names = {'server-pem':'radsec-server.pem','ca-pem':'radsec-server-ca.pem','server-chain':'radsec-server-chain.pem','server-key':'radsec-server.key'};
  let state, busy = false, started = false, invalidated = false, loaded = false, verifiedKey;

  function allowed() {
    const context = window.radiusstackContext;
    const selection = localStorage.getItem('activeTenantId');
    return !invalidated && !!verifiedKey && verifiedKey === localStorage.getItem('apiKey') &&
      context?.is_super_admin === true && window.currentAdminSuper === true &&
      ['read-only','read-write'].includes(window.currentPermissions?.settings) &&
      (selection === 'global' || (selection === null && (context.multiTenantEnabled === false || context.tenants?.length === 0)));
  }
  const canManage = () => allowed() && window.currentPermissions?.settings === 'read-write' && state?.canManage === true;
  function status(text, error = false) {
    field('Status').classList.toggle('text-red-700', error);
    field('Status').textContent = text;
  }
  function render() {
    if (!allowed()) { card.hidden = true; return; }
    const {identity, certificate, activation, issuer, recoveryRequired, rollbackAvailable} = state || {};
    const writes = canManage();
    const canReplace = writes && !!certificate && activation !== 'disabled' && !recoveryRequired;
    field('Identity').textContent = identity ? `DNS: ${identity.dns}${identity.ip ? ` · IP: ${identity.ip}` : ''}` : '';
    field('Details').textContent = state?.details || '';
    const warnings = [];
    if (certificate) {
      if (!certificate.identityMatches) warnings.push('The saved certificate does not cover the configured DNS or IP. Check client trust before use.');
      if (!certificate.withinValidity) warnings.push('The saved certificate has expired or is not yet valid.');
      if (certificate.source === 'custom') warnings.push('This node uses a custom RadSec identity. Configure client trust for its issuer (or the self-signed leaf); the built-in CA is not its trust anchor.');
      else if (!certificate.issuerMatches) warnings.push('The saved certificate does not validate against the built-in issuer.');
    }
    if (recoveryRequired) warnings.push('An interrupted activation needs recovery. Roll back if available and verify the listener before retrying.');
    field('Warning').hidden = !warnings.length;
    field('Warning').textContent = warnings.join(' ');
    field('Downloads').hidden = !certificate && !issuer;
    for (const button of downloads) button.hidden = !({
      'server-pem':certificate, 'ca-pem':issuer, 'server-chain':certificate?.source === 'custom', 'server-key':writes && certificate
    }[button.dataset.radsecDownload]);
    generate.hidden = !canReplace || !state?.canGenerate;
    upload.hidden = !canReplace;
    field('Rollback').hidden = !writes || !rollbackAvailable || activation === 'disabled';
    for (const button of buttons) button.disabled = busy;
  }
  async function request(action, body) {
    if (!allowed()) throw new Error('The selected scope changed. Reload Settings.');
    const mutating = body !== undefined;
    const res = await apiFetch(`/api/certs/radsec/${action}`, {
      method: mutating ? 'POST' : 'GET',
      headers: {'X-Tenant-ID':'global'}, cache:'no-store',
      signal: AbortSignal.timeout(mutating ? 195000 : 20000),
      body: body instanceof FormData ? body : mutating ? JSON.stringify(body) : undefined
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || `RadSec certificate request failed (HTTP ${res.status}).`);
    }
    return action.startsWith('download/') ? res.blob() : res.json();
  }
  async function perform(fn, {write = false, label = 'Loading…', unknown = false} = {}) {
    if (busy || !allowed() || (write && !canManage())) return;
    busy = true; status(label); render();
    try { await fn(); }
    catch (err) {
      if (allowed()) {
        const message = err.name === 'TimeoutError' || err instanceof TypeError ?
          (unknown ? 'The outcome is unknown. Refresh and check the listener before retrying.' : 'Could not reach the certificate service. Refresh to retry.') : err.message;
        status(message, true);
      }
    } finally { busy = false; render(); }
  }
  async function readState(message) {
    state = null; render();
    const data = await request('details');
    if (!allowed()) return;
    loaded = true; state = data;
    if (!generate.elements.cn.value) generate.elements.cn.value = data.identity?.dns || '';
    const activation = {
      different:'The local listener presents a different certificate from the saved one.',
      disabled:'The RadSec listener is disabled. Enable RadSec for a tenant before replacing its certificate.',
      unverified:'The certificate is saved, but the listener could not be verified.'
    }[data.activation];
    status([message, activation].filter(Boolean).join(' '));
  }
  field('Refresh').onclick = () => perform(() => readState());
  card.addEventListener('toggle', () => { if (card.open && !loaded) perform(() => readState()); });
  generate.onsubmit = event => {
    event.preventDefault();
    if (generate.hidden || busy || !canManage()) return;
    if (!confirm('Replace the RadSec certificate and restart RADIUS on this node?')) return;
    const body = {...Object.fromEntries(new FormData(generate)), confirm:'REPLACE_RADSEC_LEAF'};
    perform(() => replace('generate', body, 'Certificate replaced.'),
      {write:true,label:'Generating certificate and restarting RADIUS…',unknown:true});
  };
  upload.onsubmit = event => {
    event.preventDefault();
    if (upload.hidden || busy || !canManage()) return;
    if (!confirm('Replace the RadSec certificate and restart RADIUS on this node? Make sure clients trust the new issuer and verify the expected DNS name or IP.')) return;
    const body = new FormData(upload);
    body.set('confirm','REPLACE_RADSEC_LEAF');
    upload.reset();
    perform(() => replace('upload', body, 'Certificate replaced.'),
      {write:true,label:'Uploading certificate and restarting RADIUS…',unknown:true});
  };
  async function replace(action, payload, message) {
    try {
      const result = await request(action,payload);
      if (allowed()) await readState(result.activation === 'active' ? message : 'Activation was not confirmed.');
    } catch (err) {
      if (allowed()) await readState().catch(() => {});
      throw err;
    }
  }
  field('Rollback').onclick = () => {
    if (!canManage() || busy || field('Rollback').hidden ||
        !confirm('Restore the previous certificate on this node and restart RADIUS?')) return;
    perform(() => replace('rollback',{confirm:'ROLL_BACK_RADSEC_LEAF'}, 'Previous certificate restored.'),
      {write:true,label:'Rolling back and checking the local listener…',unknown:true});
  };
  for (const button of downloads) button.onclick = () => {
    if (button.hidden) return;
    const type = button.dataset.radsecDownload, key = type === 'server-key';
    if (key && (!canManage() || busy || !confirm('Download the unencrypted RadSec private key? Store it securely. Anyone with it can use this server identity.'))) return;
    perform(async () => {
      const blob = await request(`download/${type}`);
      if (!allowed()) return;
      const url = URL.createObjectURL(blob), a = document.createElement('a');
      a.href = url; a.download = names[type]; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      status('Certificate file downloaded.');
    }, {write:key,label:'Preparing download…'});
  };
  function initialize() {
    if (started || !window.radiusstackContext) return;
    started = true; verifiedKey = localStorage.getItem('apiKey');
    card.hidden = !allowed();
    if (!card.hidden && card.open) perform(() => readState());
  }
  document.addEventListener('radiusstack:tenant-context-ready', initialize);
  window.addEventListener('load', initialize);
  window.addEventListener('storage', event => {
    if (event.key !== 'activeTenantId' && event.key !== 'apiKey' && event.key !== null) return;
    if (!started || card.hidden) return;
    invalidated = true; state = null;
    generate.reset(); upload.reset(); field('Details').textContent = '';
    card.hidden = true;
  });
})();
