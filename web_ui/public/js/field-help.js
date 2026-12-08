(() => {
  const HELP = {
    username:'Administrator username used to sign in.', password:'Enter the required account password.',
    pageSize:'Choose how many matching rows are displayed per page.', planPageSize:'Choose how many plans are displayed per page.', profilePageSize:'Choose how many profiles are displayed per page.',
    fUser:'Filter records by a full or partial username.', fNas:'Restrict results to the selected NAS client.', fStart:'Include records on or after this date.', fEnd:'Include records on or before this date.', fCalling:'Filter by Calling-Station-Id, usually a device MAC address.', fFramed:'Filter by assigned framed IP address.',
    userSearch:'Search username, device MAC ID, profile, or plan.', planFilter:'Show only records assigned to this plan.', profileFilter:'Show only records assigned to this profile.',
    uname:'Unique RADIUS username. It cannot be changed while editing.', upass:'RADIUS password for this user.', staticIp:'Optional fixed Framed-IP-Address returned after successful authentication.', uplan:'Optional plan enforcing time, data, and reset rules.', uprofile:'Optional reply-attribute profile returned after authentication.',
    umacid:'Human-readable ID for this MAC-authenticated device.', umacaddr:'Device MAC address in aa:bb:cc:dd:ee:ff format.',
    pName:'Unique assignable plan name.', pData:'Data allowance in MB; 0 means unlimited.', pTime:'Time allowance in hours; 0 means unlimited.', pReset:'How often plan usage counters reset.', pAutoPodData:'Disconnect active sessions once data allowance is depleted.', pAutoPodTime:'Disconnect active sessions once time allowance is depleted.',
    profileName:'Unique profile name.', nasAllowAll:'Allow this profile on all NAS clients instead of selected NAS IPs.', vlanId:'Optional VLAN ID returned to compatible NAS devices.', newAttrKey:'Reply attribute to add to this profile.', newAttrValue:'Value returned for the selected reply attribute.',
    nIp:'NAS IP address or hostname used as the RADIUS client identity.', nShort:'Short descriptive NAS name.', nSec:'Shared secret configured on both NAS and RadiusStack.', nDesc:'Optional note describing this NAS client.', nRadsec:'Enable TLS/RadSec settings; a tenant CA must be provisioned first.',
    aUser:'Administrator username.', aPass:'Administrator password; leave blank while editing to retain the current one.', accessLevel:'Read-only prevents changes; read-write permits changes to allowed modules.', superAdmin:'Super administrators can manage tenants and select Global scope. Grant sparingly.', enable2FA:'Require TOTP setup at first login.',
    uiTheme:'Choose the web UI accent color.', enforce2FA:'Require enrolled administrators to complete two-factor authentication.', maskUserPasswords:'Mask displayed user password values where supported.', radiusDebug:'Verbose FreeRADIUS diagnostics; use temporarily because logs can grow quickly.', apiDebug:'Verbose API diagnostics; use temporarily and protect logs.', totpEnrollmentHours:'Hours a TOTP enrollment code remains valid.',
    syslogEnabled:'Send selected events to an external syslog server.', syslogHost:'External syslog hostname or IP address.', syslogPort:'Port listened to by the external syslog server.', syslogProtocol:'Transport protocol for syslog events.', syslogSendAudit:'Forward administrator audit events.', syslogSendAuthlogs:'Forward RADIUS authentication events.',
    macAuthAutocreate:'Automatically create eligible MAC-auth records.', macAuthAutocreateProfile:'Profile assigned to auto-created MAC records.', macAuthAutocreatePlan:'Plan assigned to auto-created MAC records.', macAuthAutocreateInterval:'Auto-create worker interval in seconds.',
    clearStaleSessions:'Automatically clear accounting sessions that no longer appear active.', staleSessionThreshold:'Age after which a session without updates is stale.', staleSessionInterimThresholdMinutes:'Threshold for sessions expected to send interim updates.', staleSessionInterval:'Stale-session cleanup interval.', authlogsPurgeEnabled:'Automatically remove old authentication records.', authlogsPurgeDays:'Authentication-log retention in days.', authlogsPurgeInterval:'Authentication-log cleanup interval.', radiusStatsDays:'Radius-statistics retention in days.', radiusStatsPurgeInterval:'Statistics cleanup interval.', radiusStatsPollInterval:'How often RadiusStack collects RADIUS statistics.',
    backupType:'Choose full backup or selected partial backup.', backupAccounting:'Include accounting history in a partial backup.', backupAuthLogs:'Include authentication logs in a partial backup.', backupAuditLogs:'Include audit history in a partial backup.', restoreFile:'Choose a RadiusStack JSON backup to restore; verify scope first.',
    certC:'Certificate subject country code.', certST:'Certificate subject state or province.', certL:'Certificate subject city/locality.', certO:'Certificate subject organization.', certCN:'Certificate common name/FQDN clients use to verify the server.', uploadCertFile:'Upload public certificate in PEM/CRT format.', uploadKeyFile:'Upload matching private key in KEY format.', uploadKeyPassword:'Password for an encrypted private key; leave blank only for unencrypted keys.', radsecEnabled:'Enable the active tenant’s RadSec configuration after provisioning its CA.',
    tenantName:'Unique tenant display name.', tenantDescription:'Optional tenant purpose or ownership note.', filter:'Filter API routes by method, path, or module.', method:'HTTP method for the API test request.', path:'API path to test; replace every placeholder first.', body:'Optional JSON request payload; nothing is sent until Send request is selected.', enrollmentCode:'One-time code issued by an administrator for TOTP enrollment.', manualSecret:'Manual TOTP secret when QR scan is unavailable.', otpCode:'Current six-digit authenticator-app code.'
  };
  function labelFor(field) {
    var explicit = field.id && document.querySelector('label[for="' + CSS.escape(field.id) + '"]');
    var wrapper = field.closest('label');
    var text = (explicit || wrapper) && (explicit || wrapper).textContent.replace(/\s+/g, ' ').trim();
    return text || field.getAttribute('aria-label') || field.placeholder || field.name || field.id || 'this field';
  }
  function helpFor(field) { return HELP[field.id] || HELP[field.name] || (labelFor(field) + ': enter or select the value required for this action. See Documentation for details.'); }
  function decorate(scope) {
    (scope || document).querySelectorAll('input[data-help], select[data-help], textarea[data-help]').forEach(function(field) {
      if (field.type === 'hidden' || field.dataset.helpAttached === 'true') return;
      field.dataset.helpAttached = 'true';
      var id = field.id || ('radiusstack-field-' + Math.random().toString(36).slice(2));
      var button = document.createElement('button'); button.type = 'button'; button.className = 'question-mark'; button.setAttribute('aria-label', 'Help for ' + labelFor(field)); button.textContent = '?';
      var tip = document.createElement('span'); tip.className = 'field-help-tooltip'; tip.id = id + '-help'; tip.role = 'tooltip'; tip.textContent = helpFor(field);
      button.appendChild(tip); field.setAttribute('aria-describedby', tip.id); button.addEventListener('click', function() { button.classList.toggle('is-open'); }); field.insertAdjacentElement('afterend', button);
    });
  }
  // Settings copy is authored next to its control and stays readable if JS is unavailable.
  function decorateSettingsHelp() {
    var notes = document.querySelectorAll('[data-settings-help-for]');
    if (!notes.length) return;
    var active = null;
    var closeTimer;
    function close() {
      clearTimeout(closeTimer);
      if (!active) return;
      var tip = active.tip;
      if (tip.hidePopover && tip.matches(':popover-open')) tip.hidePopover();
      tip.hidden = true;
      active.button.classList.remove('is-open');
      active = null;
    }
    function position() {
      if (!active) return;
      var anchor = active.button.getBoundingClientRect();
      if (!anchor.width || !anchor.height || anchor.bottom < 0 || anchor.top > innerHeight) return close();
      var tip = active.tip;
      var left = Math.max(8, Math.min(anchor.left, document.documentElement.clientWidth - tip.offsetWidth - 8));
      var top = anchor.bottom + 6;
      if (top + tip.offsetHeight > innerHeight - 8 && anchor.top - tip.offsetHeight - 6 >= 8) top = anchor.top - tip.offsetHeight - 6;
      tip.style.left = left + 'px';
      tip.style.top = Math.max(8, Math.min(top, innerHeight - tip.offsetHeight - 8)) + 'px';
    }
    function open(entry, pinned) {
      clearTimeout(closeTimer);
      if (active === entry) { entry.pinned = entry.pinned || pinned; return; }
      close();
      active = entry;
      entry.pinned = pinned;
      entry.button.classList.add('is-open');
      entry.tip.hidden = false;
      if (entry.tip.showPopover) entry.tip.showPopover();
      position();
    }
    function closeAfterHover(entry) {
      clearTimeout(closeTimer);
      closeTimer = setTimeout(function() {
        if (active === entry && !entry.pinned && !entry.button.matches(':focus-visible')) close();
      }, 180);
    }
    notes.forEach(function(tip) {
      var field = document.getElementById(tip.dataset.settingsHelpFor);
      if (!field) return;
      var anchor = (field.labels && field.labels[0]) || field;
      var dialog = anchor.closest('dialog');
      tip.id = tip.id || field.id + '-settings-help';
      tip.hidden = true;
      tip.classList.add('settings-help-popover');
      tip.setAttribute('role', 'tooltip');
      if (tip.showPopover) tip.setAttribute('popover', 'manual');
      (dialog || document.body).append(tip);
      var descriptions = new Set((field.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean));
      descriptions.add(tip.id);
      field.setAttribute('aria-describedby', Array.from(descriptions).join(' '));
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'question-mark settings-help-trigger';
      button.setAttribute('aria-label', 'Help for ' + anchor.textContent.trim().replace(/\s+/g, ' '));
      button.setAttribute('aria-describedby', tip.id);
      button.textContent = '?';
      var row = document.createElement('div');
      row.className = 'settings-help-row';
      if (anchor.tagName === 'BUTTON') row.classList.add('settings-help-action');
      anchor.before(row);
      row.append(anchor, button);
      var entry = {button: button, tip: tip, pinned: false};
      button.addEventListener('pointerenter', function(e) { if (e.pointerType === 'mouse') open(entry, false); });
      button.addEventListener('pointerleave', function() { closeAfterHover(entry); });
      tip.addEventListener('pointerenter', function() { clearTimeout(closeTimer); });
      tip.addEventListener('pointerleave', function() { closeAfterHover(entry); });
      button.addEventListener('focus', function() { open(entry, false); });
      button.addEventListener('blur', function() { if (active === entry) close(); });
      button.addEventListener('click', function() {
        if (active === entry && entry.pinned) close(); else open(entry, true);
      });
      if (dialog) dialog.addEventListener('close', function() { if (active === entry) close(); });
    });
    document.addEventListener('pointerdown', function(e) {
      if (active && !active.button.contains(e.target) && !active.tip.contains(e.target)) close();
    });
    document.addEventListener('keydown', function(e) {
      if (active && e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
    }, true);
    document.addEventListener('toggle', position, true);
    window.addEventListener('resize', position);
    window.addEventListener('scroll', position, true);
  }
  var style = document.createElement('style');
  style.textContent = '.question-mark{position:relative;display:inline-flex;align-items:center;justify-content:center;width:1.15rem;height:1.15rem;margin:0 0 0 .35rem;border:1px solid #64748b;border-radius:9999px;background:#f8fafc;color:#334155;font-size:.75rem;font-weight:800;line-height:1;vertical-align:middle;cursor:help}.question-mark:hover,.question-mark:focus,.question-mark.is-open{background:#1d4ed8;color:#fff;border-color:#1d4ed8}.field-help-tooltip{display:none;position:absolute;z-index:10000;left:calc(100% + .5rem);top:50%;transform:translateY(-50%);width:min(20rem,70vw);padding:.65rem .75rem;border-radius:.5rem;background:#0f172a;color:#fff;text-align:left;font:400 .75rem/1.35 system-ui,sans-serif;box-shadow:0 10px 28px rgba(15,23,42,.3)}.question-mark:hover .field-help-tooltip,.question-mark:focus .field-help-tooltip,.question-mark.is-open .field-help-tooltip{display:block}@media(max-width:640px){.field-help-tooltip{left:auto;right:0;top:calc(100% + .5rem);transform:none}}';
  style.textContent += `
    .settings-help-row{display:flex;align-items:center;gap:.15rem;min-width:0}
    .settings-help-action{display:inline-flex}
    .settings-help-row:has(> label[hidden]),.settings-help-row:has(> button[hidden]),.settings-help-row:not(:has(> :not(.settings-help-trigger))){display:none}
    .settings-help-row>label:has(input[type=radio]){flex:1}
    .settings-help-trigger.question-mark{flex:none;width:.9rem;height:.9rem;border-radius:0;pointer-events:auto}
    .settings-help-trigger::after{content:'';position:absolute;inset:-.3rem}
    .settings-help-popover{position:fixed;inset:auto;margin:0;z-index:10000;box-sizing:border-box;width:max-content;max-width:min(24rem,calc(100vw - 16px));max-height:calc(100dvh - 16px);overflow:auto;padding:.65rem .75rem;border:1px solid #475569;border-radius:.5rem;background:#0f172a;color:#fff;font:400 .8125rem/1.45 system-ui,sans-serif;box-shadow:0 10px 28px rgba(15,23,42,.3);overflow-wrap:anywhere}
    .settings-help-popover[hidden]{display:none}
  `;
  document.head.append(style);
  function init() { decorate(document); decorateSettingsHelp(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
  new MutationObserver(function(changes) { changes.forEach(function(change) { change.addedNodes.forEach(function(node) { if (node.nodeType === 1) { if (node.matches && node.matches('input, select, textarea')) decorate(node.parentElement); decorate(node); } }); }); }).observe(document.documentElement, {childList:true, subtree:true});
})();
