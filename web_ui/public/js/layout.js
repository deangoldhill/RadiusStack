// Theme assets are local and shared by every authenticated page using layout.js.
const themeStyles = document.createElement('link');
themeStyles.rel = 'stylesheet';
themeStyles.href = '/css/themes.css';
const themeStylesReady = new Promise(resolve => {
  themeStyles.onload = resolve;
  themeStyles.onerror = () => { console.warn('Theme stylesheet unavailable'); resolve(); };
  document.head.appendChild(themeStyles);
});
const themeReady = Promise.all([themeStylesReady, new Promise(resolve => {
  const script = document.createElement('script');
  script.src = '/js/theme-system.js';
  script.onload = () => resolve(window.RSTheme);
  script.onerror = () => { console.warn('Theme catalogue unavailable; using Classic'); resolve(null); };
  document.head.appendChild(script);
})]).then(([, system]) => system);

// Layout also runs on pages that do not load the page-level rendering helper.
function layoutHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[character]));
}

function getApiKey() {
  const key = localStorage.getItem('apiKey');
  if (!key && !window.location.pathname.endsWith('login.html')) window.location.href = 'login.html';
  return key;
}
const SAML_SESSION_MARKER = 'saml-session';
let samlLogoutPending;

function clearApiKey(expectedKey) {
  if (localStorage.getItem('apiKey') !== expectedKey) return;
  localStorage.removeItem('apiKey');
  window.location.href = 'login.html';
}

function logout() {
  const key = localStorage.getItem('apiKey');
  if (key !== SAML_SESSION_MARKER) return clearApiKey(key);
  if (!samlLogoutPending) {
    samlLogoutPending = (async () => {
      try {
        const res = await fetch('/auth/saml/logout', {
          method: 'POST', credentials: 'same-origin', redirect: 'error',
          headers: { 'X-API-Key': SAML_SESSION_MARKER },
        });
        if (!res.ok && res.status !== 401) throw new Error('SSO logout failed');
        clearApiKey(key);
      } catch (_) {
        alert('Could not log out of this SSO session. Please try again.');
      }
    })().finally(() => { samlLogoutPending = null; });
  }
  return samlLogoutPending;
}

function shouldClearApiKey(url, status, key) {
  const path = String(url).split('?')[0];
  return status === 401 && (path === '/api/auth/me' || (key === SAML_SESSION_MARKER && path === '/api/auth/context'));
}

const apiFetch = async (url, options = {}) => {
  const { withoutTenantContext = false, ...fetchOptions } = options;
  const key = getApiKey();
  const tenantId = localStorage.getItem('activeTenantId');
  const multipart = typeof FormData !== 'undefined' && fetchOptions.body instanceof FormData;
  const headers = { 'X-API-Key': key, ...(multipart ? {} : { 'Content-Type': 'application/json' }), ...(!withoutTenantContext && tenantId ? { 'X-Tenant-ID': tenantId } : {}), ...(fetchOptions.headers || {}) };
  const res = await fetch(url, { ...fetchOptions, headers });
  // These endpoints already rejected the credential; don't attempt a remote logout.
  if (shouldClearApiKey(url, res.status, key)) clearApiKey(key);
  return res;
};

document.head.insertAdjacentHTML('beforeend', `<style>
  [data-tooltip]:hover::after {
    content: attr(data-tooltip);
    position: absolute; background: #333; color: #fff;
    padding: 4px 8px; border-radius: 4px;
    font-size: 12px; white-space: nowrap; z-index: 100;
    transform: translateY(-100%); margin-top: -5px;
  }
  .custom-scrollbar::-webkit-scrollbar { width: 4px; }
  .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
  .custom-scrollbar::-webkit-scrollbar-thumb { background: #374151; border-radius: 4px; }
  .custom-scrollbar::-webkit-scrollbar-thumb:hover { background: #4b5563; }
  .nav-hidden { display: none !important; }
  #accessDeniedBanner {
    position: fixed; inset: 0; z-index: 9999;
    background: rgba(0,0,0,0.75);
    display: flex; align-items: center; justify-content: center;
  }
  #accessDeniedBanner .banner-box {
    background: #1f2937; border: 1px solid #ef4444;
    border-radius: 1rem; padding: 2.5rem 3rem;
    text-align: center; color: white; max-width: 400px;
  }
  #accessDeniedBanner .banner-box h2 { font-size: 1.5rem; font-weight: 800; color: #ef4444; margin-bottom: 0.5rem; }
  #accessDeniedBanner .banner-box p  { color: #9ca3af; margin-bottom: 1.5rem; }
  #accessDeniedBanner .banner-box button {
    background: #374151; color: white; border: none;
    padding: 0.6rem 1.5rem; border-radius: 0.5rem; cursor: pointer; font-weight: 600;
  }
  #accessDeniedBanner .banner-box button:hover { background: #4b5563; }
</style>`);

const GLOBAL_CONTEXT_BLOCKED_PAGES = new Set(['users.html', 'profiles.html', 'plans.html', 'mac-auth.html', 'nas.html', 'downstream-destinations.html']);
const TENANT_SWITCH_PENDING = 'radiusstack:tenant-switch-pending';

const PAGE_PERMISSIONS = {
  'index.html': null, 'users.html': 'users', 'mac-auth.html': 'users',
  'profiles.html': 'users', 'plans.html': 'plans', 'nas.html': 'nas', 'downstream-destinations.html': 'nas',
  'authlogs.html': 'reports', 'accounting.html': 'reports', 'reports.html': 'reports',
  'audit.html': 'admins', 'admins.html': 'admins', 'settings.html': 'settings', 'api-docs.html': null,
};

const NAV_MODULES = {
  'users.html': 'users', 'mac-auth.html': 'users', 'profiles.html': 'users',
  'plans.html': 'plans', 'nas.html': 'nas', 'downstream-destinations.html': 'nas',
  'authlogs.html': 'reports', 'accounting.html': 'reports', 'reports.html': 'reports',
  'audit.html': 'admins', 'admins.html': 'admins', 'settings.html': 'settings',
};

function hasPermission(perms, module) {
  if (!module) return true;
  if (!perms || Object.keys(perms).length === 0) return true; // fail open if perms unavailable
  return !!perms[module];
}

function tenantSwitchNeedsDashboard(page, tenantId, multiTenantEnabled, isSuperAdmin, perms) {
  return (multiTenantEnabled && isSuperAdmin && tenantId === 'global' && GLOBAL_CONTEXT_BLOCKED_PAGES.has(page)) ||
    !!(PAGE_PERMISSIONS[page] && !hasPermission(perms, PAGE_PERMISSIONS[page]));
}

function profilePermissionLabel(isSuperAdmin, tenants) {
  if (isSuperAdmin === true) return 'Platform administrator';
  if (!Array.isArray(tenants) || tenants.length === 0) return 'Permissions unavailable';
  return tenants.length > 1 ? 'Multi-tenant administrator' : 'Tenant administrator';
}

function showAccessDenied() {
  const el = document.createElement('div');
  el.id = 'accessDeniedBanner';
  el.innerHTML = '<div class="banner-box"><h2>&#x1F6AB; Access Denied</h2><p>You don\'t have permission to view this page.</p><button onclick="window.location.href=\'index.html\'">Go to Dashboard</button></div>';
  document.body.appendChild(el);
}

async function loadAppVersion() {
  let label = 'Version unavailable';
  let installedVersion = null;
  try {
    const response = await fetch('/version.txt', { cache: 'no-store' });
    if (response.ok) {
      const version = (await response.text()).trim();
      if (/^\d+\.\d+(?:\.\d+)?$/.test(version)) {
        installedVersion = version;
        label = `Version ${version}`;
      }
    }
  } catch (error) { console.warn('RadiusStack version unavailable', error); }
  for (const id of ['sidebarVersion', 'profileVersion', 'settingsVersion']) {
    const target = document.getElementById(id);
    if (target) target.textContent = label;
  }
  return installedVersion;
}

const RELEASES_URL = 'https://github.com/deangoldhill/RadiusStack/releases';
const LATEST_RELEASE_API = 'https://api.github.com/repos/deangoldhill/RadiusStack/releases/latest';
const RELEASE_CACHE_KEY = 'radiusstack:latest-release';
const RELEASE_CACHE_MS = 60 * 60 * 1000;

function compareReleaseVersions(installed, latest) {
  const valid = /^\d+\.\d+(?:\.\d+)?$/;
  if (!valid.test(installed) || !valid.test(latest)) return null;
  const current = installed.split('.').map(Number);
  const published = latest.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((published[i] || 0) !== (current[i] || 0)) return (published[i] || 0) > (current[i] || 0) ? 1 : -1;
  }
  return 0;
}

async function checkForUpdates(installedVersion) {
  const link = document.getElementById('sidebarUpdateStatus');
  if (!link || compareReleaseVersions(installedVersion, installedVersion) === null) return;
  // The destination is fixed: never trust a URL returned by the GitHub API or cache.
  link.href = RELEASES_URL;
  function show(latest) {
    const comparison = compareReleaseVersions(installedVersion, latest);
    if (comparison === null) throw new Error('Invalid GitHub release tag');
    link.textContent = comparison > 0 ? 'Update available' : 'Up to Date';
    link.style.color = comparison > 0 ? '#fbbf24' : '#86efac';
    link.hidden = false;
  }
  try {
    let cached = null;
    try { cached = JSON.parse(localStorage.getItem(RELEASE_CACHE_KEY) || 'null'); } catch (_) { /* storage can be disabled */ }
    if (cached && typeof cached.checkedAt === 'number' &&
        Date.now() >= cached.checkedAt && Date.now() - cached.checkedAt < RELEASE_CACHE_MS &&
        cached.installed === installedVersion && compareReleaseVersions(installedVersion, cached.latest) !== null) {
      show(cached.latest);
      return;
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4000);
    let latest;
    try {
      const response = await fetch(LATEST_RELEASE_API, {
        headers: { Accept: 'application/vnd.github+json' }, signal: controller.signal
      });
      if (!response.ok) throw new Error('GitHub releases unavailable');
      latest = (await response.json()).tag_name;
    } finally { clearTimeout(timeout); }
    show(latest);
    try { localStorage.setItem(RELEASE_CACHE_KEY, JSON.stringify({ installed: installedVersion, latest, checkedAt: Date.now() })); }
    catch (_) { /* storage can be disabled */ }
  } catch (_) {
    link.textContent = 'Check releases';
    link.style.color = '#94a3b8';
    link.hidden = false;
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  if (window.location.pathname.endsWith('login.html')) return;
  getApiKey();
  const RSTheme = await themeReady;

  let themeColor = 'blue';
  let personalTheme = null;
  let platformTheme = 'blue';
  let perms = {};
  let contextResolved = false;

  try {
    const [meRes, contextRes] = await Promise.all([apiFetch('/api/auth/me'), apiFetch('/api/auth/context', { withoutTenantContext: true })]);
    if (!meRes.ok || !contextRes.ok) throw new Error('Unable to load administrator context');
    const [me, context] = await Promise.all([meRes.json(), contextRes.json()]);
    try { perms = typeof me.permissions === 'string' ? JSON.parse(me.permissions) : (me.permissions || {}); }
    catch(e) { perms = {}; }
    window.currentPermissions = perms;
    window.radiusstackContext = context;
    window.currentAdmin = me.username || '';
    window.currentAdminSuper = Number(me.is_super_admin) === 1;
    window.multiTenantEnabled = context.multiTenantEnabled === true;
    window.availableTenants = Array.isArray(context.tenants) ? context.tenants : [];

    if (window.multiTenantEnabled && window.availableTenants.length) {
      const selected = localStorage.getItem('activeTenantId');
      const validTenant = window.availableTenants.some(t => String(t.id) === selected);
      const nextTenant = validTenant ? selected : (window.currentAdminSuper ? 'global' : String(window.availableTenants[0].id));
      localStorage.setItem('activeTenantId', nextTenant);
    } else {
      localStorage.removeItem('activeTenantId');
    }
    contextResolved = true;

    const themeRes = await apiFetch('/api/admins/me/theme', { withoutTenantContext: true });
    if (themeRes.ok) {
      const profile = await themeRes.json();
      if (RSTheme?.valid(profile.platform_ui_theme)) platformTheme = profile.platform_ui_theme;
      if (RSTheme?.valid(profile.ui_theme)) personalTheme = profile.ui_theme;
      themeColor = RSTheme ? RSTheme.resolve(personalTheme, platformTheme) : 'blue';
    }
  } catch(e) { console.warn('RadiusStack layout: permission/context fetch failed', e); }

  // Only a switch initiated in this tab redirects; direct URLs retain their denied banner.
  let pendingSwitch = null;
  try {
    pendingSwitch = JSON.parse(sessionStorage.getItem(TENANT_SWITCH_PENDING) || 'null');
    sessionStorage.removeItem(TENANT_SWITCH_PENDING);
  } catch (_) { /* storage disabled or invalid */ }
  const requestedPage = window.location.pathname.split('/').pop() || 'index.html';
  if (contextResolved && pendingSwitch?.page === requestedPage &&
      pendingSwitch.tenant === localStorage.getItem('activeTenantId') &&
      tenantSwitchNeedsDashboard(requestedPage, pendingSwitch.tenant, window.multiTenantEnabled, window.currentAdminSuper, perms)) {
    window.location.href = 'index.html';
    return;
  }

  RSTheme?.apply(themeColor);
  const theme = { bg: 'bg-blue-600', shadow: 'shadow-blue-500/40' };

  document.body.insertAdjacentHTML('afterbegin', `
    <div id="appSidebar" class="w-64 bg-gray-900 text-white h-screen p-5 flex flex-col shadow-2xl rounded-r-3xl border-r border-gray-800 relative z-20">
      <div id="sidebarBrand" class="flex items-center mb-10 gap-3 px-3 py-3 rounded-2xl" style="background:var(--rs-brand-bg);border:1px solid rgba(59,130,246,0.2);">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" class="w-10 h-10 flex-shrink-0 drop-shadow-lg" aria-label="RadiusStack">
          <defs>
            <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#3b82f6"/>
              <stop offset="100%" stop-color="#1d4ed8"/>
            </linearGradient>
            <clipPath id="shieldClip">
              <path d="M50 8 L88 22 L88 52 C88 72 70 88 50 94 C30 88 12 72 12 52 L12 22 Z"/>
            </clipPath>
          </defs>
          <path d="M50 8 L88 22 L88 52 C88 72 70 88 50 94 C30 88 12 72 12 52 L12 22 Z" fill="url(#shieldGrad)"/>
          <path d="M50 14 L83 26 L83 52 C83 69 67 84 50 89 C33 84 17 69 17 52 L17 26 Z" fill="none" stroke="rgba(255,255,255,0.15)" stroke-width="1.5"/>
          <g clip-path="url(#shieldClip)" fill="none" stroke="white" stroke-linecap="round">
            <path d="M28 56 A26 26 0 0 1 72 56" stroke-width="5.5" stroke-opacity="0.5"/>
            <path d="M34 62 A18 18 0 0 1 66 62" stroke-width="5.5" stroke-opacity="0.75"/>
            <path d="M40 68 A10 10 0 0 1 60 68" stroke-width="5.5"/>
            <circle cx="50" cy="72" r="4.5" fill="white" stroke="none"/>
          </g>
        </svg>
        <div class="min-w-0">
          <div style="font-size:1.1rem;font-weight:800;letter-spacing:-0.02em;line-height:1.2;">
            <span data-brand-first style="color:#f1f5f9;">Radius</span><span data-brand-second style="color:#3b82f6;">Stack</span>
          </div>
          <div data-brand-caption style="font-size:0.65rem;letter-spacing:0.12em;text-transform:uppercase;color:#94a3b8;font-weight:600;margin-top:1px;">Network Auth</div>
          <p id="sidebarVersion" class="text-xs" style="color:#94a3b8;margin-top:2px;">Version unavailable</p>
          <a id="sidebarUpdateStatus" href="https://github.com/deangoldhill/RadiusStack/releases" target="_blank" rel="noopener noreferrer" class="text-xs hover:underline" style="margin-top:2px;" hidden></a>
          <p id="sidebarUsername" class="text-xs truncate max-w-xs" style="color:#64748b;margin-top:2px;"></p>
        </div>
      </div>
      <a href="documentation.html" target="_blank" rel="noopener" class="mb-4 flex items-center justify-center gap-2 rounded-xl border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-sm font-bold text-blue-200 transition hover:bg-blue-500/20 hover:text-white"><svg aria-hidden="true" class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"></circle><path d="M9.5 9a2.5 2.5 0 1 1 4.2 1.8c-1.7 1.4-1.7 2-1.7 3.2"></path><path d="M12 17h.01"></path></svg> Documentation</a>
      <div id="tenantSwitcherWrap" class="mb-5" hidden><label class="block text-xs font-bold text-gray-400 uppercase mb-1">Active tenant</label><select id="tenantSwitcher" class="w-full rounded-lg bg-gray-800 border border-gray-700 p-2 text-sm text-white"></select></div>
      <nav class="flex-1 space-y-2 font-medium overflow-y-auto pr-2 custom-scrollbar" id="sideNav">
        <a href="index.html"      class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4CA;</span> Dashboard</a>
        <a href="active-sessions.html" class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F7E2;</span> Active Sessions</a>
        <a href="users.html"      class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F465;</span> Users</a>
        <a href="mac-auth.html"   class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F5A5;</span> MAC Auth</a>
        <a href="plans.html"      class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4CB;</span> Plans</a>
        <a href="profiles.html"   class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F6E1;&#xFE0F;</span> Profiles</a>
        <a href="nas.html"        class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4E1;</span> NAS Clients</a>
        <a href="downstream-destinations.html" class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F500;</span> Downstream RADIUS</a>
        <a href="authlogs.html"   class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F511;</span> Auth Logs</a>
        <a href="accounting.html" class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x23F1;&#xFE0F;</span> Accounting</a>
        <a href="reports.html"    class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4C8;</span> Reports</a>
        <a href="audit.html"      class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4DD;</span> Audit Log</a>
        <a href="admins.html"     class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x2699;&#xFE0F;</span> Administrators</a>
        <a href="api-docs.html"   class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F4DA;</span> API Schema</a>
        <a id="tenantManagementNav" href="tenant-management.html" class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">🏢</span> Tenants</a>
        <a href="settings.html"   class="nav-link flex items-center py-3 px-4 rounded-xl transition-all duration-200 hover:bg-gray-800 text-gray-400 hover:text-white group"><span class="mr-3 text-lg opacity-70 group-hover:opacity-100 group-hover:scale-110 transition-transform">&#x1F527;</span> Settings</a>
      </nav>
      <div class="mt-auto pt-6 border-t border-gray-800 space-y-3">
        <button onclick="openadminPasswordModal()" class="w-full flex items-center justify-center bg-gray-800 hover:bg-gray-700 transition-all duration-300 text-gray-300 hover:text-white py-3 rounded-xl font-bold shadow-sm group">
          <span class="mr-2 group-hover:-translate-y-1 transition-transform">👤</span> Profile
        </button>
        <button onclick="logout()" class="w-full flex items-center justify-center bg-gray-800 hover:bg-red-600 transition-all duration-300 text-gray-300 hover:text-white py-3 rounded-xl font-bold shadow-sm group">
          <span class="mr-2 group-hover:-translate-x-1 transition-transform"></span> Logout
        </button>
      </div>
    </div>
  `);

  document.getElementById('sidebarUsername').textContent = window.currentAdmin || '';
  document.body.className = "flex bg-gray-100 font-sans h-screen text-gray-800 antialiased";

  if (!window.currentAdminSuper) document.getElementById('tenantManagementNav')?.remove();
  if (window.multiTenantEnabled) { const wrap=document.getElementById('tenantSwitcherWrap'), select=document.getElementById('tenantSwitcher'), tenants=window.availableTenants||[]; if(tenants.length){ wrap.hidden=false; select.innerHTML=(window.currentAdminSuper ? '<option value="global">Global</option>' : '')+tenants.map(t=>`<option value="${layoutHtml(t.id)}">${layoutHtml(t.name)}</option>`).join(''); select.value=localStorage.getItem('activeTenantId'); select.onchange=()=>{
    const page = window.location.pathname.split('/').pop() || 'index.html';
    localStorage.setItem('activeTenantId', select.value);
    try { sessionStorage.setItem(TENANT_SWITCH_PENDING, JSON.stringify({page, tenant: select.value})); } catch (_) { /* storage disabled */ }
    // Permissions returned for the old tenant cannot decide the new tenant's menu.
    // Only the fixed Global-only exclusion is safe to decide before reloading.
    if (select.value === 'global' && window.currentAdminSuper && GLOBAL_CONTEXT_BLOCKED_PAGES.has(page)) {
      try { sessionStorage.removeItem(TENANT_SWITCH_PENDING); } catch (_) { /* storage disabled */ }
      window.location.href = 'index.html';
    } else window.location.reload();
  }; } } document.dispatchEvent(new Event('radiusstack:tenant-context-ready'));

  if (window.multiTenantEnabled && window.currentAdminSuper && localStorage.getItem('activeTenantId') === 'global') { GLOBAL_CONTEXT_BLOCKED_PAGES.forEach(href => document.querySelector(`.nav-link[href="${href}"]`)?.classList.add('nav-hidden')); }
  document.querySelectorAll('.nav-link').forEach(link => {
    const mod = NAV_MODULES[link.getAttribute('href')];
    if (mod && !hasPermission(perms, mod)) link.classList.add('nav-hidden');
  });

  const currentPage = window.location.pathname.split('/').pop() || 'index.html';
  const pageModule = PAGE_PERMISSIONS[currentPage];
  const inGlobalContext = window.multiTenantEnabled && window.currentAdminSuper && localStorage.getItem('activeTenantId') === 'global';
  if (inGlobalContext && GLOBAL_CONTEXT_BLOCKED_PAGES.has(currentPage)) {
    showAccessDenied();
  } else if (pageModule && !hasPermission(perms, pageModule)) {
    showAccessDenied();
  }

  document.querySelectorAll('.nav-link').forEach(link => {
    if (link.getAttribute('href') === currentPage) {
      link.classList.remove('text-gray-400', 'hover:bg-gray-800', 'hover:text-white');
      if (themeColor === 'blue') link.classList.add(theme.bg, 'text-white', 'shadow-lg', 'font-bold', theme.shadow);
      link.classList.add('rs-active');
    }
  });

  const main = document.querySelector('main');
  if (main) main.className = "flex-1 p-8 overflow-y-auto";

    window.appTheme = theme;
  document.body.insertAdjacentHTML('beforeend', `
    <div id="adminPasswordModal" class="fixed inset-0 bg-black bg-opacity-60 hidden flex items-center justify-center p-4 z-50 backdrop-blur-sm">
      <div class="bg-white p-6 rounded-xl shadow-2xl max-w-md w-full border border-gray-100">
        <h2 class="text-xl font-bold mb-4 text-gray-800">My Profile</h2>
        <p class="text-sm mb-4">Username: <strong id="profileUsername"></strong></p>
        <p id="profileVersion" class="text-sm mb-4 text-gray-600" role="status">Version unavailable</p>
        <p class="text-sm mb-4 text-gray-600">My permissions: <strong id="profilePermissions"></strong></p>
        <form id="profileThemeForm" class="space-y-3 mb-6">
          <label class="block text-sm font-bold text-gray-700" for="profileTheme">My appearance</label>
          <select id="profileTheme" class="w-full border p-2 rounded-lg">
            <option value="">Use platform default</option>
          </select>
          <div id="profileThemePreview" class="theme-preview" aria-live="polite"></div>
          <p class="text-xs text-gray-500">Preview now; save to keep this choice across devices. Use platform default to follow the shared setting.</p>
          <button type="submit" class="px-4 py-2 bg-blue-600 text-white rounded-lg font-bold">Save appearance</button>
          <p id="profileThemeStatus" role="status" class="text-sm text-gray-600"></p>
        </form>
        <h3 class="font-bold mb-2">Change My Password</h3>
        <form id="adminPasswordForm" class="space-y-4">
          <div>
            <label class="block text-sm font-bold text-gray-700 mb-1">Current Password</label>
            <input type="password" id="profOldPass" class="w-full border p-2 rounded-lg bg-gray-50 focus:ring focus:ring-blue-200 outline-none" required>
          </div>
          <div>
            <label class="block text-sm font-bold text-gray-700 mb-1">New Password</label>
            <input type="password" id="profNewPass" class="w-full border p-2 rounded-lg bg-gray-50 focus:ring focus:ring-blue-200 outline-none" required>
          </div>
          <div class="flex justify-end gap-3 mt-6">
            <button type="button" onclick="closeadminPasswordModal()" class="px-4 py-2 bg-gray-200 text-gray-800 rounded-lg hover:bg-gray-300 font-bold transition-colors shadow-sm">Cancel</button>
            <button type="submit" class="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 font-bold transition-colors shadow-sm">Save Password</button>
          </div>
        </form>
      </div>
    </div>
  `);

  document.getElementById('profileUsername').textContent = window.currentAdmin || '';
  document.getElementById('profilePermissions').textContent = profilePermissionLabel(window.currentAdminSuper, window.availableTenants);
  loadAppVersion().then(version => { if (version) void checkForUpdates(version); });
  RSTheme?.fillSelector(document.getElementById('profileTheme'), true);
  document.getElementById('profileTheme').value = personalTheme || '';
  RSTheme?.preview(document.getElementById('profileTheme'), document.getElementById('profileThemePreview'), platformTheme);
  document.getElementById('profileTheme').onchange = () => RSTheme?.preview(
    document.getElementById('profileTheme'), document.getElementById('profileThemePreview'), platformTheme, true
  );
  document.getElementById('profileThemeForm').onsubmit = async (e) => {
    e.preventDefault();
    const status = document.getElementById('profileThemeStatus');
    status.textContent = 'Saving…';
    try {
      const res = await apiFetch('/api/admins/me/theme', {
        method: 'PUT', withoutTenantContext: true,
        body: JSON.stringify({ ui_theme: document.getElementById('profileTheme').value || null })
      });
      if (!res.ok) throw new Error('Could not save your colour scheme');
      window.location.reload();
    } catch (err) { status.textContent = err.message; }
  };

  window.openadminPasswordModal = () => {
      document.getElementById('adminPasswordModal').classList.remove('hidden');
      document.getElementById('adminPasswordForm').reset();
  };

  window.closeadminPasswordModal = () => {
      document.getElementById('adminPasswordModal').classList.add('hidden');
      RSTheme?.apply(themeColor);
      document.getElementById('profileTheme').value = personalTheme || '';
      RSTheme?.preview(document.getElementById('profileTheme'), document.getElementById('profileThemePreview'), platformTheme);
  };

  document.getElementById('adminPasswordForm').onsubmit = async (e) => {
      e.preventDefault();
      const oldPassword = document.getElementById('profOldPass').value;
      const newPassword = document.getElementById('profNewPass').value;
      
      const res = await apiFetch('/api/auth/me/password', {
          method: 'PUT',
          body: JSON.stringify({ oldPassword, newPassword })
      });
      
      if (res.ok) {
          alert('Password updated successfully!');
          closeadminPasswordModal();
      } else {
          const data = await res.json();
          alert('Error: ' + data.error);
      }
  };
});
