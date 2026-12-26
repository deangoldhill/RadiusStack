/* Shared visible-page accounting for Users and MAC Auth. */
window.IdentityTable = (() => {
    const tbody = () => document.querySelector('#usersTable tbody');
    const statValues = (item, pending) => pending ? Array(4).fill(pending) : [
        item.sessions_30d || 0, `${((item.data_30d || 0) / 1048576).toFixed(2)} MB`,
        `${((item.time_30d || 0) / 3600).toFixed(1)} hrs`,
        item.last_online ? new Date(item.last_online).toLocaleDateString() : '—'
    ];
    const statCells = (item, pending) => statValues(item, pending).map(value =>
        `<td data-accounting class="p-3 font-mono text-xs text-gray-600">${xssHtml(value)}</td>`).join('');

    function requests(path, key) {
        let generation = 0;
        let mounted = false;
        let tenant, apiKey;
        const inScope = () => mounted && tenant === localStorage.getItem('activeTenantId') && apiKey === localStorage.getItem('apiKey');
        const start = () => {
            const request = ++generation;
            return () => request === generation && inScope();
        };
        function boot(load) {
            const ready = () => {
                if (mounted || !window.radiusstackContext) return;
                tenant = localStorage.getItem('activeTenantId');
                apiKey = getApiKey();
                mounted = true;
                load();
            };
            document.addEventListener('radiusstack:tenant-context-ready', ready, {once: true});
            window.addEventListener('load', ready, {once: true});
            // The layout already reloads for a switch in this tab; do so for a switch elsewhere too.
            window.addEventListener('storage', event => {
                if (mounted && (event.key === 'activeTenantId' || event.key === 'apiKey') && !inScope()) window.location.reload();
            });
        }
        async function hydrate(rows, current) {
            if (!rows.length || !current()) return;
            const identities = [...new Set(rows.map(item => item[key]))];
            let stats;
            try {
                const response = await apiFetch(`${path}/page-accounting`, {
                    method: 'POST', body: JSON.stringify({identities}), signal: AbortSignal.timeout(20000)
                });
                if (response.ok) stats = new Map((await response.json()).items.map(item => [item.identity, item]));
            } catch (_) { /* Leave the identity list usable when accounting fails. */ }
            if (!current()) return;
            for (const row of tbody().querySelectorAll('tr[data-identity]')) {
                const stat = stats?.get(row.dataset.identity);
                // Touch only accounting cells, not checkboxes, row actions, or the editor.
                const values = statValues(stat, stat ? '' : 'Unavailable');
                row.querySelectorAll('[data-accounting]').forEach((cell, index) => {
                    cell.textContent = values[index];
                });
            }
        }
        return { boot, inScope, start, hydrate };
    }

    function appendOptions(ids, entries) {
        for (const id of ids) {
            const select = document.getElementById(id);
            const existing = new Map(Array.from(select.options, option => [option.value, option]));
            for (const [value, label] of entries) {
                const option = existing.get(String(value));
                if (option) {
                    if (option.dataset.assignedOption) {
                        option.textContent = label;
                        delete option.dataset.assignedOption;
                    }
                    continue;
                }
                const added = new Option(label, value);
                select.add(added);
                existing.set(String(value), added);
            }
        }
    }
    function ensureAssigned(id, value, label) {
        const select = document.getElementById(id);
        select.querySelectorAll('[data-assigned-option]').forEach(option => option.remove());
        if (!value || Array.from(select.options).some(option => option.value === String(value))) return;
        const option = new Option(label, value);
        option.dataset.assignedOption = 'true';
        select.add(option);
    }
    return { requests, statCells, appendOptions, ensureAssigned };
})();
