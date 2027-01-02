/* Tenant-scoped RadSec credential catalogue. Do not store passphrases outside the open dialog. */
(() => {
  'use strict';
  const el = id => document.getElementById(`radsecClient${id}`);
  const card = el('Card'), list = el('List'), status = el('Status'), add = el('New');
  const dialog = el('Dialog'), form = el('Form'), label = el('Label'), nas = el('NAS');
  const issue = el('Issue'), notice = el('DialogStatus'), download = el('Downloads'), pass = el('Password');
  const url = '/api/radsec/credential-sets';
  const trustCA = { label:'Download RadSec server trust CA', path:'/api/tenant-radsec/download/server-trust-ca/settings', filename:'radiusstack-radsec-server-trust-ca.pem' };
  const trustButton = document.getElementById('downloadRadsecServerTrustCA');
  let tenant, writable = false, generation = 0, editing, entries = [], choices = [], actionBusy = false;
  const scope = () => {
    const id = localStorage.getItem('activeTenantId');
    return window.radiusstackContext?.multiTenantEnabled === true && /^[1-9][0-9]*$/.test(id || '') &&
      window.radiusstackContext.tenants?.some(t => String(t.id) === id) ? id : null;
  };
  const controlsAllowed = () => ['read-only','read-write'].includes(window.currentPermissions?.settings);
  const canExport = () => window.currentPermissions?.settings === 'read-write' && tenant && tenant === scope();
  const canWrite = () => writable && canExport();
  const request = async (path='', method='GET', body, scoped=tenant) => {
    if (!scoped || scoped !== scope() || (method !== 'GET' && !canWrite())) throw new Error('Tenant or permission changed. Reopen Tenant Settings.');
    const result = await apiFetch(path.startsWith('/api/')?path:url+path,{method,cache:'no-store',headers:{'X-Tenant-ID':scoped},...(body ? {body:JSON.stringify(body)} : {})});
    if (!result.ok) {
      const failure = await result.json().catch(()=>({}));
      throw new Error(failure.error || 'RadSec credential request failed');
    }
    return result;
  };
  function clearDownload() {
    pass.textContent='';
    download.replaceChildren();
    download.hidden=true;
  }
  function resetDialog() {
    clearDownload();
    if (dialog.open) dialog.close();
    editing=null;
  }
  function button(text, fn) {
    const control=document.createElement('button');
    control.type='button'; control.textContent=text;
    control.className='rounded border border-blue-200 px-3 py-1.5 text-sm font-semibold text-blue-700';
    control.addEventListener('click',fn);
    return control;
  }
  function node(tag,text,classes) {
    const target=document.createElement(tag);
    target.textContent=text;
    if (classes) target.className=classes;
    return target;
  }
  const nasName = row => `${row.shortname || 'NAS'} (${row.nasname})${Number(row.radsec_enabled)===1?'':' — disabled'}`;
  async function runAction(rowIsCurrent, task) {
    if (actionBusy || !canWrite() || !rowIsCurrent()) return;
    actionBusy=true;
    try { await task(); }
    catch (failure) { if (rowIsCurrent()) status.textContent=failure.message; }
    finally { actionBusy=false; }
  }
  function render() {
    const scoped=tenant;
    add.hidden=!canWrite();
    list.replaceChildren();
    if (!entries.length) { list.append(node('p','No RadSec client credentials in this tenant.','text-sm text-gray-600')); return; }
    for (const entry of entries) {
      const top=node('li','','rounded-lg border border-gray-200 p-4 space-y-2');
      const rowIsCurrent=()=>scoped===tenant && scoped===scope() && list.contains(top);
      const assigned=entry.assigned_nas || [];
      top.append(node('h3',`${entry.label}${entry.revoked_at ? ' — Revoked' : ''}`,'font-semibold'),
        node('p',`Serial ${entry.serial}`,'text-xs text-gray-500 break-all'));
      if (assigned.length) {
        const sources=node('ul','','space-y-1');
        for (const source of assigned) {
          const r=node('li',nasName(source),'text-sm flex flex-wrap gap-2 items-center');
          if (canWrite() && !entry.revoked_at) r.append(button('Unassign',()=>runAction(rowIsCurrent,async()=>{
            if (!confirm(`Stop accepting “${entry.label}” from ${nasName(source)}? Other assigned NAS will keep working.`)) return;
            if (!rowIsCurrent()) return;
            await request(`/${entry.id}/assign-nas/${source.id}`,'DELETE',undefined,scoped);
            if (rowIsCurrent()) await load('NAS unassigned.');
          })));
          sources.append(r);
        }
        top.append(sources);
      } else top.append(node('p','No assigned NAS.','text-sm text-gray-600'));
      {
        const actions=node('div','','flex flex-wrap gap-2');
        if (canWrite() && !entry.revoked_at) actions.append(button('Assign NAS',()=>{if(rowIsCurrent()) open('assign',entry);}),button('Rotate',()=>{if(rowIsCurrent()) open('rotate',entry);}),
          button('Revoke',()=>runAction(rowIsCurrent,async()=>{
            const affected=assigned.map(nasName).join('\n') || 'No assigned NAS';
            if (!confirm(`Revoke “${entry.label}” permanently?\n\nAffected NAS:\n${affected}`)) return;
            if (!rowIsCurrent()) return;
            await request(`/${entry.id}`,'DELETE',{expected_nas_ids:assigned.map(n=>n.id)},scoped);
            if (rowIsCurrent()) await load('Credential revoked on this node. A standby may lag until HA catches up.');
          })));
        if (canWrite() && entry.revoked_at) {
          const remove=button('DELETE',()=>runAction(rowIsCurrent,async()=>{
            if (!confirm(`Permanently delete the revoked credential “${entry.label}”? This discards any stored export and passphrase. This cannot be undone.`)) return;
            if (!rowIsCurrent()) return;
            const result=await (await request(`/${entry.id}/purge`,'DELETE',{confirm:'DELETE_REVOKED'},scoped)).json();
            if (result.success!==true) throw new Error('Deletion was not confirmed. Reload and check the credential before retrying.');
            if (rowIsCurrent()) await load(result.cleanup_pending===true
              ? 'Revoked credential deleted; local file cleanup is still pending.' : 'Revoked credential deleted.');
          }));
          remove.className='rounded border border-red-300 px-3 py-1.5 text-sm font-semibold text-red-700';
          actions.append(remove);
        }
        if (canExport()) actions.append(button('Downloads',()=>{if(rowIsCurrent()) openDownloads(entry);}));
        else actions.append(button('Download client certificate',async()=>{
          if (!rowIsCurrent() || !controlsAllowed()) return;
          try { await downloadFile(`/${entry.id}/download/certificate`,'radsec-client-certificate.pem',scoped,()=>rowIsCurrent() && controlsAllowed()); }
          catch (failure) { if(rowIsCurrent()) status.textContent=failure.message; }
        }));
        top.append(actions);
      }
      list.append(top);
    }
  }
  async function load(message='') {
    const ticket=++generation, scoped=tenant;
    try {
      const payload=await (await request('','GET',undefined,scoped)).json();
      if (ticket!==generation || scope()!==scoped) return;
      entries=payload.credential_sets; choices=payload.nas; writable=payload.writable===true;
      render(); status.textContent=message || (writable?'':'This node is read-only.');
    } catch (failure) {
      if (ticket!==generation || scope()!==scoped) return;
      entries=[]; choices=[]; writable=false;
      list.replaceChildren(); add.hidden=true;
      status.textContent=failure.message;
    }
  }
  function open(mode, entry) {
    if (!canWrite() || actionBusy) return;
    resetDialog();
    editing={mode,entry,tenant};
    form.reset(); form.hidden=false;
    el('Title').textContent={new:'New RadSec client credential',assign:'Assign NAS',rotate:'Rotate RadSec client credential'}[mode];
    notice.textContent=mode==='rotate'?'The replacement starts with the same assignments. The old credential stays active until you revoke it.':'';
    el('IssueFields').hidden=mode==='assign'; label.required=mode!=='assign';
    el('NasFields').hidden=mode==='rotate';
    issue.textContent=mode==='assign'?'Assign NAS':'Issue credential';
    label.value=mode==='rotate'?`${entry.label.slice(0,100)} replacement`:'';
    nas.replaceChildren();
    for (const source of choices) if (Number(source.radsec_enabled)===1 && !entry?.assigned_nas.some(item=>String(item.id)===String(source.id))) {
      const option=node('option',nasName(source)); option.value=String(source.id); nas.append(option);
    }
    dialog.showModal();
  }
  async function downloadFile(path,name,scoped,stillOpen) {
    const response=await request(path,'GET',undefined,scoped);
    const blob=await response.blob();
    if (!stillOpen()) return;
    const link=document.createElement('a');
    const objectUrl=URL.createObjectURL(blob);
    link.href=objectUrl; link.download=name; link.click();
    setTimeout(()=>URL.revokeObjectURL(objectUrl),1000);
  }
  const current = operation => editing===operation && dialog.open && canExport() && operation.tenant===scope();
  async function openDownloads(entry) {
    if (!canExport()) return;
    resetDialog();
    const operation=editing={tenant,entry};
    form.hidden=true;
    el('Title').textContent=`Downloads: ${entry.label}`;
    notice.textContent='Loading downloads…';
    dialog.showModal();
    try {
      const payload=await (await request(`/${entry.id}/artifacts`,'GET',undefined,operation.tenant)).json();
      if (current(operation)) offer({...payload,id:entry.id},operation);
    } catch (failure) { if(current(operation)) notice.textContent=failure.message; }
  }
  function offer(payload, operation) {
    form.hidden=true; download.hidden=false;
    const guidance={
      stored:'Downloads and the passphrase are also available from this credential’s Downloads button.',
      'verified-legacy':'The retained NAS artifact was verified against this certificate.',
      'public-only':'Only the public certificate is available here. For an active legacy credential, use Rotate to issue a replacement with downloadable private material.',
      'not-on-node':'The private export is not on this node. Use the issuing node or its certificate-inclusive backup.',
      unavailable:'No client files are available here. Check the issuing node or its certificate-inclusive backup, or issue a replacement.',
      'storage-error':'The local private export could not be opened. Check the RadSec wrapping key or recover from a certificate-inclusive backup.'
    };
    notice.textContent=(payload.revoked?'This credential remains revoked. ':'')+(guidance[payload.private_status] || 'Check which client files are available below.');
    const labels={p12:'Download PKCS#12 (.p12)',certificate:'Download client certificate','private-key':'Download encrypted client private key'};
    const addFile=(text,href,name)=>{
      const control=button(text,async()=>{
        if(!current(operation) || control.disabled) return;
        control.disabled=true;
        try { await downloadFile(href,name,operation.tenant,()=>current(operation)); }
        catch(failure) { if(current(operation)) notice.textContent=failure.message; }
        finally {control.disabled=false;}
      });
      download.append(control);
    };
    for (const {artifact,name} of payload.downloads) if (Object.hasOwn(labels,artifact)) addFile(labels[artifact],`/${payload.id}/download/${artifact}`,name);
    addFile(trustCA.label,trustCA.path,trustCA.filename);
    if (!payload.passphrase_available) return;
    const reveal=button('Show passphrase',async()=>{
      if (!current(operation) || reveal.disabled) return;
      if(pass.textContent) {pass.textContent='';reveal.textContent='Show passphrase';reveal.setAttribute('aria-expanded','false');return;}
      reveal.disabled=true;
      try {
        const response=await (await request(`/${payload.id}/passphrase`,'GET',undefined,operation.tenant)).json();
        if (!current(operation)) return;
        pass.textContent=response.passphrase;
        reveal.textContent='Hide passphrase';
        reveal.setAttribute('aria-expanded','true');
      } catch(failure) {if(current(operation)) notice.textContent=failure.message;}
      finally {reveal.disabled=false;}
    });
    reveal.setAttribute('aria-controls',pass.id);
    reveal.setAttribute('aria-expanded','false');
    download.append(reveal);
  }
  add.addEventListener('click',()=>open('new'));
  trustButton.addEventListener('click',async()=>{
    const scoped=tenant;
    const currentScope=()=>scoped && scoped===tenant && scoped===scope() && controlsAllowed();
    if (!currentScope() || trustButton.disabled) return;
    trustButton.disabled=true;
    try { await downloadFile(trustCA.path,trustCA.filename,scoped,currentScope); }
    catch (failure) { if(currentScope()) alert(failure.message); }
    finally { trustButton.disabled=false; }
  });
  el('Close').addEventListener('click',resetDialog);
  dialog.addEventListener('close',()=>{if(!dialog.open){clearDownload(); editing=null;}});
  form.addEventListener('submit',async event=>{
    event.preventDefault();
    const operation=editing;
    if (!operation || !canWrite() || actionBusy) return;
    actionBusy=true; issue.disabled=true;
    try {
      const ids=Array.from(nas.selectedOptions,option=>option.value);
      const {mode,entry}=operation;
      if (mode==='assign' && !ids.length) throw new Error('Select at least one NAS.');
      const response=await request(mode==='new'?'':`/${entry.id}/${mode==='assign'?'assign-nas':'rotate'}`,'POST',
        mode==='assign'?{nas_ids:ids}:{label:label.value,...(mode==='new'?{nas_ids:ids}:{})},operation.tenant);
      const payload=await response.json();
      if (editing!==operation || scope()!==operation.tenant) return;
      if (mode==='assign') resetDialog(); else offer(payload, operation);
      await load(mode==='assign'?'NAS assigned.':'Credential issued.');
    } catch (failure) { if (editing===operation) notice.textContent=failure.message; }
    finally { issue.disabled=false; actionBusy=false; }
  });
  function boot() {
    const selected=controlsAllowed()?scope():null;
    if (selected===tenant) return;
    resetDialog(); entries=[]; choices=[]; list.replaceChildren(); status.textContent='';
    tenant=selected; writable=false; add.hidden=true; card.hidden=!tenant;
    if (tenant) {
      if (['#tenantRadsecCard','#radsecClientCard'].includes(location.hash)) document.getElementById('tenantRadsecCard').open=true;
      load();
    } else ++generation;
  }
  document.addEventListener('radiusstack:tenant-context-ready',boot);
  window.addEventListener('load',boot);
  window.addEventListener('storage',event=>{
    if (event.key==='apiKey' || event.key===null) { resetDialog(); location.reload(); }
    else if (event.key==='activeTenantId') boot();
  });
  window.addEventListener('pagehide',resetDialog);
})();
