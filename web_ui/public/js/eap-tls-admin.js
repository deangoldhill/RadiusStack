(() => {
    const $ = id => document.getElementById(id);
    const card = $('eapSettingsCard');
    const dialog = $('eapUserDialog');
    const module = card ? 'settings' : 'users';
    const prefix = '/api/eap-tls';
    let scope, booted = false, username = null, editor = null, settings = null, settingsBusy = false;
    let editUsername = null;

    function permission() { return window.currentPermissions?.[module]; }
    function readable() { return ['read-only', 'read-write'].includes(permission()); }
    function scoped() {
        return !!(scope && readable() && localStorage.getItem('activeTenantId') === scope.id &&
            localStorage.getItem('apiKey') === scope.key);
    }
    function writable() { return scoped() && permission() === 'read-write'; }
    async function serviceError(response) {
        if (response.status !== 503) return null;
        const data = await response.json().catch(() => null);
        switch (data?.code) {
            case 'EAP_TLS_LOCAL_KEY_INVALID':
                return 'For a new client CA, set EAP_TLS_LOCAL_KEY in the private .env using openssl rand -hex 32, then recreate the API. Preserve any keys used by existing CAs.';
            case 'EAP_TLS_HA_TOKEN_INVALID':
                return 'The HA primary needs a valid shared HA_API_TOKEN to provision a new client CA. Check the HA configuration; do not rotate a token used by an existing CA.';
            case 'EAP_TLS_ISSUER_UNREADABLE':
                return 'Cannot open the existing client CA. Restore the original wrapping input or matching backup. Do not replace the CA.';
            case 'EAP_TLS_HA_NOT_READY':
                return 'Use the configured HA primary and check that HA replication is enabled.';
            case 'PKI_MAINTENANCE':
                return 'Certificate restore maintenance is active. Wait for it to finish or use the Settings recovery panel if it remains pending.';
            default: return null;
        }
    }
    async function request(path, method = 'GET', body) {
        if (!scoped() || (method !== 'GET' && !writable())) throw new Error('Tenant or permissions changed. Reload the page.');
        const response = await apiFetch(prefix + path, {
            method, headers: { 'X-Tenant-ID': scope.id }, cache: 'no-store',
            ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
        if (!response.ok) {
            const message = await serviceError(response);
            throw Object.assign(new Error(`The server did not confirm the request (HTTP ${response.status}).`), {serviceMessage: message});
        }
        if (method !== 'GET' && !path.endsWith('/enrollments') && !(card && ['/settings','/ca'].includes(path))) return;
        return response.json();
    }
    function dateText(value) {
        const date = new Date(value);
        return value && Number.isFinite(date.getTime()) ? date.toLocaleString() : '';
    }
    function errorText(error, writeAttempt) {
        if (error.serviceMessage) return error.serviceMessage;
        const message = error.message?.startsWith('The server did not confirm') ? error.message : 'Unable to verify the EAP-TLS request.';
        return writeAttempt ? `${message} Refresh and check the current state before retrying.` : message;
    }
    function boot() {
        const context = window.radiusstackContext;
        if (booted || !context) return;
        booted = true;
        const id = localStorage.getItem('activeTenantId');
        const key = localStorage.getItem('apiKey');
        if (!key || !readable() || !context.multiTenantEnabled || !id || id === 'global' ||
            !context.tenants?.some(tenant => String(tenant.id) === id)) return;
        scope = { id, key };
        if (card) {
            card.hidden = false;
            runSettings();
        } else if (dialog) {
            syncUserButtons();
        }
    }
    document.addEventListener('radiusstack:tenant-context-ready', boot);
    window.addEventListener('load', boot);
    window.addEventListener('storage', event => {
        if (event.key !== 'activeTenantId' && event.key !== 'apiKey' && event.key !== null) return;
        if (scoped()) return;
        scope = null;
        if (card) card.hidden = true;
        if (dialog) { selectUser(null); selectEditUser(null); }
    });

    function caReady(data) {
        return data.caProvisioned === true || data.provisioned === true || data.ca?.provisioned === true;
    }
    function validPolicy(ttl, minimum) {
        return Number.isInteger(ttl) && ttl >= 1 && ttl <= 10080 &&
            Number.isInteger(minimum) && minimum >= 5 && minimum <= 30;
    }
    function syncSettings() {
        const canWrite = writable() && settings?.readOnly !== true;
        $('eapSettingsWrites').hidden = !canWrite;
        $('eapSettingsRefresh').disabled = settingsBusy;
        $('eapSettingsEnable').disabled = settingsBusy || !settings || (!settings.enabled && !caReady(settings));
        $('eapSettingsProvision').hidden = !!settings && caReady(settings) && !settings.enabled;
        $('eapSettingsProvision').textContent = settings && caReady(settings) ? 'Republish client CA' : 'Provision client CA';
        $('eapSettingsProvision').disabled = settingsBusy || !settings;
        $('eapSettingsSavePolicy').hidden = !canWrite;
        $('eapSettingsSavePolicy').disabled = settingsBusy || !settings || !canWrite;
        for (const id of ['eapSettingsTtl', 'eapSettingsMinPassword']) {
            $(id).disabled = settingsBusy || !settings;
            $(id).readOnly = !canWrite;
        }
    }
    async function runSettings(method = 'GET', path = '/settings', body) {
        const writing = method !== 'GET';
        if (!scoped() || settingsBusy || (writing && (!writable() || !settings || settings.readOnly === true))) return;
        const savingPolicy = writing && body?.enrollTtlMinutes !== undefined;
        const policyStatus = $('eapSettingsPolicyStatus');
        policyStatus.textContent = savingPolicy ? 'Saving enrolment policy…' : '';
        settingsBusy = true;
        syncSettings();
        if (!savingPolicy) $('eapSettingsStatus').textContent = writing ? 'Updating EAP-TLS…' : 'Loading EAP-TLS…';
        let activation = '';
        try {
            if (writing) {
                const saved = await request(path, method, body);
                activation = ({restarted:'Local RADIUS restarted and trust confirmed.',
                    'already-active':'Local RADIUS already trusts this CA.',
                    unconfirmed:'Saved, but local RADIUS activation could not be confirmed. Republish the client CA to retry.'})[saved?.localActivation] || '';
            }
            const result = await request('/settings');
            if (!scoped()) return;
            if (typeof result?.enabled !== 'boolean' || (result.readOnly !== true && !validPolicy(result.enrollTtlMinutes, result.minBundlePasswordLength))) throw new Error();
            settings = result;
            $('eapSettingsTtl').value = result.readOnly ? '' : String(Number((result.enrollTtlMinutes / 60).toFixed(8)));
            $('eapSettingsMinPassword').value = result.readOnly ? '' : String(result.minBundlePasswordLength);
            const ready = caReady(result);
            $('eapSettingsEnable').textContent = result.enabled ? 'Disable EAP-TLS' : 'Enable EAP-TLS';
            const serverName = typeof result.serverName === 'string' && result.serverName ? ` · RADIUS server name: ${result.serverName}` : '';
            $('eapSettingsStatus').textContent = `${result.readOnly ? 'Read-only standby · Last local projection: ' : ''}${result.enabled ? 'Enabled' : 'Disabled'} · Client CA ${ready ? 'provisioned' : 'not provisioned'}${serverName}`;
            if (activation && result.enabled) $('eapSettingsStatus').textContent += ` · ${activation}`;
            if (result.haReplication) {
                const stamp = Date.parse(result.haReplication.lastSuccess || '');
                const last = Number.isFinite(stamp) ? new Date(stamp).toLocaleString() : 'not yet confirmed';
                $('eapSettingsStatus').textContent += ` · Standby last confirmed: ${last}${result.haReplication.lastError ? ' (sync pending)' : ''}`;
            }
            if (savingPolicy) {
                policyStatus.textContent = result.enrollTtlMinutes === body.enrollTtlMinutes && result.minBundlePasswordLength === body.minBundlePasswordLength ?
                    'Enrolment policy saved.' : 'The requested policy was not confirmed. The saved values are shown above.';
            } else if ((method === 'PUT' && result.enabled !== body.enabled) || (path === '/ca' && !ready)) {
                $('eapSettingsStatus').textContent += ' · The requested change was not confirmed.';
            }
        } catch (error) {
            if (scoped()) {
                settings = null;
                $('eapSettingsTtl').value = '';
                $('eapSettingsMinPassword').value = '';
                (savingPolicy ? policyStatus : $('eapSettingsStatus')).textContent = activation ? `${activation} Refresh to check saved settings.` : errorText(error, writing);
            }
        } finally {
            settingsBusy = false;
            if (scoped()) syncSettings();
        }
    }
    if (card) {
        $('eapSettingsPolicy').addEventListener('submit', event => {
            event.preventDefault();
            if (!writable() || !settings || settingsBusy) return;
            const hours = Number($('eapSettingsTtl').value);
            const enrollTtlMinutes = Math.round(hours * 60);
            const minBundlePasswordLength = Number($('eapSettingsMinPassword').value);
            if (hours < 0.01666666 || hours > 168 || !validPolicy(enrollTtlMinutes, minBundlePasswordLength)) {
                $('eapSettingsPolicyStatus').textContent = 'Enter an expiry up to 168 hours and a password minimum of 5–30 characters.';
                return;
            }
            return runSettings('PUT', '/settings', { enrollTtlMinutes, minBundlePasswordLength });
        });
        $('eapSettingsRefresh').addEventListener('click', () => runSettings());
        $('eapSettingsEnable').addEventListener('click', () => {
            if (!writable() || !settings || (!settings.enabled && !caReady(settings))) return;
            if (settings.enabled && !confirm('Disable new EAP-TLS authentications for this tenant? Existing sessions are not disconnected.')) return;
            return runSettings('PUT', '/settings', { enabled: !settings.enabled });
        });
        $('eapSettingsProvision').addEventListener('click', () => {
            if (settings && (settings.enabled || !caReady(settings))) return runSettings('POST', '/ca');
        });
    }

    function syncUserButtons() {
        $('eapUserOpen').hidden = !username || !scoped();
        const editButton = $('eapUserEditOpen');
        if (editButton) editButton.hidden = !editUsername || !scoped();
    }
    function selectUser(next) {
        if (editor?.source === 'details') closeEditor();
        username = next || null;
        syncUserButtons();
    }
    function selectEditUser(next) {
        if (editor?.source === 'edit') closeEditor();
        editUsername = next || null;
        syncUserButtons();
    }
    function current(view) { return scoped() && dialog.open && view === editor; }
    function clearInvite() {
        $('eapUserInvite').hidden = true;
        $('eapUserCode').value = '';
        $('eapUserLink').value = '';
        $('eapUserInviteExpiry').textContent = '';
    }
    function closeEditor() {
        if (!dialog) return;
        editor = null;
        clearInvite();
        $('eapUserLabel').value = '';
        if (dialog.open) dialog.close();
    }
    function syncEditor(view) {
        const canWrite = writable() && view.data?.readOnly !== true;
        $('eapUserWrites').hidden = !canWrite;
        $('eapUserRefresh').disabled = view.busy;
        $('eapUserWrites').disabled = view.busy || !view.data;
        $('eapUserIssueForm').hidden = !canWrite || !view.data?.enabled;
        for (const button of view.revokeButtons) button.disabled = view.busy || !view.data || !writable();
    }
    function renderCertificates(view) {
        const list = $('eapUserCertificates');
        list.replaceChildren();
        view.revokeButtons = [];
        const certs = view.data.certificates;
        if (!certs.length) {
            const empty = document.createElement('li');
            empty.textContent = 'No device certificates.';
            list.append(empty);
        }
        for (const item of certs) {
            const row = document.createElement('li');
            row.className = 'flex flex-wrap items-center justify-between gap-2 border-b py-2';
            const details = document.createElement('span');
            const expiryValue = item.expiresAt ?? item.notAfter ?? item.expires_at ?? item.not_after;
            const expiry = dateText(expiryValue);
            const state = item.status || (item.revokedAt || item.revoked_at ? 'revoked' : expiry && new Date(expiryValue) <= new Date() ? 'expired' : 'active');
            details.className = 'break-all';
            details.textContent = `${item.label || item.serial || 'Device'} · ${state}${expiry ? ` · Expires ${expiry}` : ''}`;
            row.append(details);
            if (writable() && !view.data.readOnly && ['active', 'issued', 'valid'].includes(String(state).toLowerCase()) && item.id != null) {
                const button = document.createElement('button');
                button.type = 'button';
                button.textContent = 'Revoke';
                button.className = 'rounded border border-red-300 px-2 py-1 text-red-700';
                button.addEventListener('click', () => {
                    if (!current(view) || !writable() || view.busy || !view.data) return;
                    if (!confirm('Revoke this certificate? It will stop new authentications, but will not disconnect an existing session.')) return;
                    return runUser(view, 'DELETE', `/certificates/${encodeURIComponent(item.id)}`);
                });
                row.append(button);
                view.revokeButtons.push(button);
            }
            list.append(row);
        }
    }
    function showInvite(data) {
        const code = data?.code || data?.token;
        const expires = dateText(data?.expiresAt);
        if (typeof code !== 'string' || !code || !expires) throw new Error();
        const link = new URL('/eap-tls-enroll.html', location.origin);
        link.hash = `code=${encodeURIComponent(code)}`;
        $('eapUserCode').value = code;
        $('eapUserLink').value = link.href;
        $('eapUserInviteExpiry').textContent = `Expires ${expires}. Shown once; share privately with the device owner.`;
        $('eapUserInvite').hidden = false;
    }
    async function runUser(view, method = 'GET', suffix = '', body) {
        const writing = method !== 'GET';
        if (!current(view) || view.busy || (writing && (!writable() || !view.data || view.data.readOnly === true))) return;
        view.busy = true;
        syncEditor(view);
        const message = $('eapUserMessage');
        message.textContent = writing ? 'Updating EAP-TLS…' : 'Loading EAP-TLS…';
        try {
            if (writing) {
                const result = await request(view.path + suffix, method, body);
                if (!current(view)) return;
                if (suffix === '/enrollments') {
                    showInvite(result);
                    $('eapUserLabel').value = '';
                    message.textContent = 'Single-use enrolment link generated.';
                    return;
                }
            }
            const data = await request(view.path);
            if (!current(view)) return;
            if (typeof data?.enabled !== 'boolean' || !Array.isArray(data.certificates)) throw new Error();
            view.data = data;
            $('eapUserEnable').textContent = data.enabled ? 'Disable for user' : 'Enable for user';
            $('eapUserState').textContent = data.readOnly ? 'Read-only standby. Shows locally replicated active certificates only.' :
                data.enabled ? 'Enabled for this user.' : 'Disabled for this user.';
            renderCertificates(view);
            const revoked = suffix.startsWith('/certificates/') && data.certificates.find(item =>
                suffix.endsWith(`/${encodeURIComponent(item.id)}`) && !item.revokedAt && !item.revoked_at && item.status !== 'revoked');
            message.textContent = (method === 'PUT' && data.enabled !== body.enabled) || revoked ?
                'The requested change was not confirmed.' : method === 'DELETE' ? 'Certificate revoked.' : '';
        } catch (error) {
            if (current(view)) {
                if (suffix !== '/enrollments') {
                    view.data = null;
                    $('eapUserState').textContent = '';
                    $('eapUserCertificates').replaceChildren();
                }
                message.textContent = errorText(error, writing);
            }
        } finally {
            view.busy = false;
            if (current(view)) syncEditor(view);
        }
    }

    if (dialog) {
        window.EapTlsAdmin = { selectUser, selectEditUser };
        function openEditor(target, source) {
            if (!scoped() || !target || dialog.open) return;
            editor = { username: target, source, path: `/users/${encodeURIComponent(target)}`, revokeButtons: [] };
            $('eapUserTitle').textContent = `EAP-TLS devices — ${target}`;
            $('eapUserState').textContent = '';
            $('eapUserCertificates').replaceChildren();
            dialog.showModal();
            return runUser(editor);
        }
        $('eapUserOpen').addEventListener('click', () => openEditor(username, 'details'));
        $('eapUserEditOpen')?.addEventListener('click', () => openEditor(editUsername, 'edit'));
        $('eapUserClose').addEventListener('click', closeEditor);
        dialog.addEventListener('cancel', event => { event.preventDefault(); closeEditor(); });
        window.addEventListener('pagehide', closeEditor);
        $('eapUserRefresh').addEventListener('click', () => { if (editor) return runUser(editor); });
        $('eapUserEnable').addEventListener('click', () => {
            if (!editor?.data || !writable() || editor.busy) return;
            if (editor.data.enabled && !confirm('Disable new EAP-TLS authentications for this user? Existing sessions are not disconnected.')) return;
            return runUser(editor, 'PUT', '', { enabled: !editor.data.enabled });
        });
        $('eapUserIssueForm').addEventListener('submit', event => {
            event.preventDefault();
            const label = $('eapUserLabel').value.trim();
            if (!editor || !current(editor) || !writable() || editor.busy || !editor.data?.enabled || editor.data?.readOnly === true || !label) return;
            clearInvite();
            return runUser(editor, 'POST', '/enrollments', { label });
        });
        for (const id of ['eapUserCode', 'eapUserLink']) $(id).addEventListener('focus', () => $(id).select());
    }
})();
