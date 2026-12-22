(() => {
    const panel = document.getElementById('databaseHealth');
    const scroll = document.getElementById('databaseHealthScroll');
    const body = document.getElementById('databaseHealthTable').tBodies[0];
    const status = document.getElementById('databaseHealthStatus');

    const refresh = document.getElementById('systemHealthRefresh');
    const rows = [['database', 'Entire Database'], ['users', 'Users table'], ['audit', 'Audit log'], ['auth', 'Auth log'], ['accounting', 'Accounting']];
    const numbers = new Intl.NumberFormat();
    const sizes = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
    const valid = value => Number.isSafeInteger(value) && value >= 0;
    let started = false;
    let pending;

    function inScope() {
        const context = window.radiusstackContext;
        const tenant = localStorage.getItem('activeTenantId');
        return context?.is_super_admin === true && ['read-only', 'read-write'].includes(window.currentPermissions?.settings) &&
            (tenant === 'global' || (tenant === null && context.multiTenantEnabled === false));
    }

    function formatBytes(bytes) {
        if (!valid(bytes)) return '—';
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
        let size = bytes, unit = 0;
        while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
        return `${sizes.format(size)} ${units[unit]}`;
    }

    function sparkline(cell, label, key, days) {
        const points = days.map(day => valid(day.records?.[key]) ? day.records[key] : null);
        const values = points.filter(value => value !== null);
        if (!values.length) { cell.textContent = '—'; cell.title = 'No samples'; return; }
        const description = `${label}, records by UTC date. ` + days.map(({ date, records }) => {
            const value = records?.[key];
            return `${date}: ${valid(value) ? `${key === 'users' ? '' : 'estimated '}${numbers.format(value)}` : records ? 'unavailable' : 'no sample'}`;
        }).join('; ');
        const ns = 'http://www.w3.org/2000/svg';
        const element = (tag, attributes, parent = null) => {
            const item = document.createElementNS(ns, tag);
            for (const [name, value] of Object.entries(attributes)) item.setAttribute(name, value);
            if (parent) parent.append(item);
            return item;
        };
        const svg = element('svg', { viewBox: '0 0 88 24', width: 88, height: 24, role: 'img', 'aria-label': description,
            class: 'inline-block align-middle max-w-full text-blue-700' }, cell);
        element('title', {}, svg).textContent = description;
        const min = Math.min(...values), max = Math.max(...values);
        let previous = null;
        const coordinates = points.map((value, i) => value === null ? null : [4 + i * 80 / 6, max === min ? 12 : 20 - 16 * (value - min) / (max - min)]);
        for (const point of coordinates) {
            if (point && previous) element('path', { d: `M${previous.join(' ')} L${point.join(' ')}`, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.5 }, svg);
            previous = point;
        }
        for (const point of coordinates) {
            if (point) element('circle', { cx: point[0], cy: point[1], r: 2, fill: 'currentColor' }, svg);
        }
    }

    function reset(message) {
        scroll.hidden = true;

        body.replaceChildren();
        status.textContent = message;
    }

    function render({ latest, days }) {
        if (!latest) { reset('Collecting daily snapshots. No sample yet.'); return; }
        if (!Array.isArray(days) || days.length !== 7 || !days.every(day => /^\d{4}-\d{2}-\d{2}$/.test(day?.date))) throw new Error('Invalid history');
        const end = new Date(latest.at).toISOString();
        const result = document.createDocumentFragment();
        for (const [key, label] of rows) {
            const tr = result.appendChild(document.createElement('tr'));
            tr.className = 'border-t border-gray-100';
            const heading = document.createElement('th');
            heading.scope = 'row';
            heading.className = 'py-1 font-medium text-gray-800';
            heading.textContent = label;
            tr.append(heading);
            const metric = latest.metrics[key];
            const size = tr.insertCell(), count = tr.insertCell(), graph = tr.insertCell();
            for (const cell of [size, count, graph]) cell.className = 'py-1 pl-1 text-right break-words tabular-nums';
            size.textContent = formatBytes(metric.bytes);
            size.title = valid(metric.bytes) ? `${numbers.format(metric.bytes)} bytes of data and indexes${key === 'users' ? ' (entire radcheck table)' : ''}` : 'Unavailable';
            count.textContent = valid(metric.records) ? `${key === 'users' ? '' : '≈'}${numbers.format(metric.records)}` : '—';
            count.title = !valid(metric.records) ? 'Unavailable' : key === 'users' ? 'Distinct login identities by tenant and Global scope, excluding MAC devices' : 'Estimated MariaDB row count';
            sparkline(graph, label, key, days);
        }
        body.replaceChildren(result);
        const samples = days.filter(day => day.records).length;
        status.textContent = `Last snapshot: ${end.slice(0, 10)} ${end.slice(11, 16)} UTC. ` +
            (samples < 2 ? 'Collecting history (1 of 7 daily samples).' : `${samples} of 7 daily samples.`);
        scroll.hidden = false;

    }

    async function load() {
        if (!inScope() || pending) return;
        panel.hidden = false;
        const controller = new AbortController();
        pending = controller;
        const applicable = () => pending === controller && inScope();
        const timeout = setTimeout(() => controller.abort(), 10000);
        status.textContent = 'Loading database statistics…';
        try {
            const response = await apiFetch('/api/system/database-health', { cache: 'no-store', headers: { 'X-Tenant-ID': localStorage.getItem('activeTenantId') ?? 'global' }, signal: controller.signal });
            if (!applicable()) return;
            if (!response.ok) {
                reset(response.status === 403 || response.status === 401
                    ? 'Global administrator and Settings read access required.' : 'Database statistics unavailable. Use Refresh to try again.');
                return;
            }
            const data = await response.json();
            if (applicable()) render(data);
        } catch {
            if (applicable()) reset('Database statistics unavailable. Use Refresh to try again.');
        } finally {
            clearTimeout(timeout);
            if (pending === controller) pending = undefined;
        }
    }

    function initialize() {
        if (!started && inScope()) { started = true; void load(); }
    }
    document.addEventListener('radiusstack:tenant-context-ready', initialize);
    window.addEventListener('load', initialize, { once: true });
    refresh.addEventListener('click', initialize);
    refresh.addEventListener('click', () => { if (started) void load(); });
    window.addEventListener('storage', event => {
        if ((event.key === 'activeTenantId' || event.key === null) && !inScope()) {
            pending?.abort();
            pending = undefined;
            started = false;
            panel.hidden = true;
            reset('Collecting daily snapshots…');
        }
    });
})();
