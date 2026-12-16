'use strict';
/* KubeShield UI. Plain JS, no build step. All text is inserted with textContent (never innerHTML). */

// ---------------------------------------------------------------- tiny DOM toolkit
const $ = (s, r = document) => r.querySelector(s);
const SVGNS = 'http://www.w3.org/2000/svg';
function h(tag, props, ...kids) {
  const el = tag === 'svg' || props?.svg ? document.createElementNS(SVGNS, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false || k === 'svg') continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.setAttribute('class', v);
    else if (k === 'style') el.style.cssText = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  const add = k => { if (Array.isArray(k)) k.forEach(add); else if (k != null && k !== false) el.append(k.nodeType ? k : document.createTextNode(String(k))); };
  kids.forEach(add);
  return el;
}
const S = (tag, props, ...kids) => h(tag, { ...props, svg: true }, ...kids);
const clear = el => { el.replaceChildren(); return el; };

// ---------------------------------------------------------------- state & api
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Informational' };
const STATUS = { passed: ['✓', 'Passed'], failed: ['✕', 'Failed'], not_assessed: ['◌', 'Not assessed'], error: ['!', 'Error'], skipped: ['–', 'Skipped'] };
const state = { config: null, conn: null, user: null, included: null, scanId: null, poll: null, pageDemo: false };
const isAdmin = () => state.user?.role === 'admin';

async function api(path, body) {
  const opt = body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  const r = await fetch('/api' + path, opt);
  let data = {};
  try { data = await r.json(); } catch (e) { /* non-JSON */ }
  if (!r.ok) { const e = new Error(data.error || `Request failed (${r.status})`); e.code = data.code; e.status = r.status; throw e; }
  return data;
}
function toast(msg, kind = '') {
  const t = h('div', { class: 'toast ' + kind }, msg);
  $('#toasts').append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 9000 : 4500);
}
function fail(e) {
  if (e.code === 'no_session') return location.reload();
  if (e.code === 'login_required') return showLogin('Your session ended. Please sign in again.');
  if (e.code === 'password_change_required') return showChangePassword(true);
  if (e.code === 'forbidden') { toast(e.message, 'err'); location.hash = '#/overview'; return; }
  if (e.code === 'credentials_expired' || e.code === 'not_connected') { state.conn = null; renderNav(); toast(e.message, 'err'); location.hash = '#/connect'; return; }
  toast(e.message, 'err');
}
const guard = fn => async (...a) => { try { return await fn(...a); } catch (e) { fail(e); } };
function busy(btn, label, fn) {  // disables a button and shows progress while fn runs
  return async () => {
    const old = btn.textContent; btn.disabled = true; btn.replaceChildren(h('span', { class: 'spinner', 'aria-hidden': 'true' }), ' ' + label);
    try { await fn(); } catch (e) { fail(e); } finally { btn.disabled = false; btn.textContent = old; }
  };
}

// ---------------------------------------------------------------- formatting
function ago(sec) {
  if (sec == null) return '—';
  for (const [n, u] of [[86400, 'd'], [3600, 'h'], [60, 'm']]) if (sec >= n) return Math.floor(sec / n) + u;
  return sec + 's';
}
const when = iso => iso ? new Date(iso).toLocaleString() : '—';
const sevBadge = s => h('span', { class: `chip sev-${s}` }, SEV_LABEL[s] || s);
const statusChip = s => h('span', { class: 'chip ' + ({ passed: 'mint', failed: 'coral', not_assessed: 'yellow', error: 'orange' }[s] || '') }, `${STATUS[s][0]} ${STATUS[s][1]}`);
function copyable(text) {
  return h('div', { class: 'row', style: 'align-items:flex-start' }, h('pre', { class: 'grow' }, text),
    h('button', { class: 'btn small', 'aria-label': 'Copy to clipboard', onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Copied'); } catch (e) { toast('Copy failed. Select the text manually.', 'warn'); } } }, 'Copy'));
}
const skeleton = (n = 4) => h('div', { 'aria-busy': 'true', 'aria-label': 'Loading' }, Array.from({ length: n }, () => h('div', { class: 'skeleton' })));
const forRole = adminText => isAdmin() ? adminText : 'No scan report is available yet. An administrator needs to run a scan.';
const runScanLink = () => isAdmin() ? h('a', { class: 'btn primary', href: '#/scan' }, 'Run a scan') : null;
const empty = (icon, title, text, action) => h('div', { class: 'empty' }, h('div', { class: 'big', 'aria-hidden': 'true' }, icon), h('h2', {}, title), h('p', {}, text), action);
const banner = (kind, ...kids) => h('div', { class: 'banner ' + kind, role: kind === 'err' ? 'alert' : null }, ...kids);
const demoBanner = () => (state.conn?.demo || (state.pageDemo && ['overview', 'findings', 'coverage'].includes(route()))) ? banner('demo', 'DEMO MODE: every object on this page is fictional sample data, not a real cluster. Findings come from the real scanners running on that sample data.') : null;

// ---------------------------------------------------------------- charts (inline SVG, colours via CSS tokens)
const SEV_VAR = { critical: '--sev-critical', high: '--sev-high', medium: '--sev-medium', low: '--sev-low', info: '--sev-info' };
function donut(counts) {
  const total = SEVS.reduce((a, s) => a + (counts[s] || 0), 0), R = 54, C = 2 * Math.PI * R;
  let off = 0;
  const arcs = SEVS.filter(s => counts[s]).map(s => {
    const len = C * counts[s] / total, el = S('circle', { cx: 70, cy: 70, r: R, fill: 'none', 'stroke-width': 18, 'stroke-dasharray': `${len} ${C - len}`, 'stroke-dashoffset': -off, style: `stroke:var(${SEV_VAR[s]})` });
    off += len; return el;
  });
  const summary = SEVS.map(s => `${counts[s] || 0} ${SEV_LABEL[s]}`).join(', ');
  return h('div', { class: 'row', style: 'gap:18px' },
    h('div', { class: 'ring', role: 'img', 'aria-label': 'Findings by severity: ' + summary },
      S('svg', { width: 150, height: 150, viewBox: '0 0 140 140' }, S('circle', { cx: 70, cy: 70, r: R, fill: 'none', 'stroke-width': 18, style: 'stroke:var(--track)' }), arcs),
      h('div', { class: 'c' }, h('div', {}, h('b', {}, total), h('br'), h('span', {}, 'findings')))),
    h('div', { class: 'legend', style: 'flex-direction:column' }, SEVS.map(s => h('span', {}, h('i', { style: `background:var(${SEV_VAR[s]})` }), `${SEV_LABEL[s]}: ${counts[s] || 0}`))));
}
function scoreRing(score, coverage) {
  const R = 60, C = 2 * Math.PI * R, v = score == null ? 0 : score;
  const color = score == null ? '--track' : score >= 80 ? '--mint' : score >= 50 ? '--orange' : '--coral';
  return h('div', { class: 'ring', role: 'img', 'aria-label': `Security score ${score ?? 'unavailable'} out of 100 at ${coverage}% assessment coverage` },
    S('svg', { width: 150, height: 150, viewBox: '0 0 150 150' }, S('circle', { cx: 75, cy: 75, r: R, fill: 'none', 'stroke-width': 14, style: 'stroke:var(--track)' }),
      S('circle', { cx: 75, cy: 75, r: R, fill: 'none', 'stroke-width': 14, 'stroke-linecap': 'round', 'stroke-dasharray': `${C * v / 100} ${C}`, style: `stroke:var(${color})` })),
    h('div', { class: 'c' }, h('div', {}, h('b', {}, score ?? '—'), h('br'), h('span', {}, '/ 100'))));
}
function bars(obj, max) {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return h('p', { class: 'muted' }, 'Nothing to show.');
  const m = max || Math.max(...entries.map(e => e[1]));
  return h('div', {}, entries.map(([k, v]) => h('div', { class: 'bar-row' }, h('span', { class: 'name', title: k }, k), h('div', { class: 'bar', 'aria-hidden': 'true' }, h('i', { style: `width:${Math.max(3, 100 * v / m)}%` })), h('span', { class: 'num' }, v))));
}
function trend(points) {  // points: [{x:label, y:score}] oldest first
  if (points.length < 2) return h('p', { class: 'muted' }, 'Run at least two scans of this cluster to see a trend.');
  const W = 420, H = 110, P = 22, xs = i => P + i * (W - 2 * P) / (points.length - 1), ys = v => H - P - (v ?? 0) * (H - 2 * P) / 100;
  return h('div', {}, S('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': 'Score trend: ' + points.map(p => p.y ?? 'n/a').join(', ') },
    S('polyline', { fill: 'none', 'stroke-width': 3, points: points.map((p, i) => `${xs(i)},${ys(p.y)}`).join(' '), style: 'stroke:var(--coral)' }),
    points.map((p, i) => S('circle', { cx: xs(i), cy: ys(p.y), r: 4, style: 'fill:var(--mint);stroke:var(--coral)', 'stroke-width': 2 }, S('title', {}, `${p.x}: ${p.y ?? 'n/a'}`)))),
    h('p', { class: 'small muted' }, 'Score per scan, oldest to newest. Scans with different coverage are not directly comparable.'));
}

// ---------------------------------------------------------------- shell: nav, theme, router
const NAV = [['connect', '🔌', 'Connect', true], ['overview', '📊', 'Overview'], ['services', '🕸️', 'Service map'], ['monitoring', '📈', 'Monitoring'], ['namespaces', '🗂️', 'Namespaces', true], ['pods', '📦', 'Pods', true], ['scan', '🛡️', 'Scan', true], ['findings', '🔎', 'Findings'], ['coverage', '✅', 'Coverage'], ['history', '🕘', 'History'], ['users', '👥', 'Users', true]];
const ADMIN_PAGES = new Set(NAV.filter(n => n[3]).map(n => n[0]));
const LIVE_PAGES = new Set(['services', 'monitoring']);  // viewers get these only on an in-cluster install
function route() { return (location.hash.replace(/^#\//, '') || (isAdmin() && !state.config?.in_cluster ? 'connect' : 'overview')).split('?')[0]; }
function renderNav() {
  const cur = route();
  clear($('#nav')).append(...NAV.filter(n => isAdmin() || (!n[3] && (state.config.in_cluster || !LIVE_PAGES.has(n[0])))).map(([id, icon, label]) => {
    const locked = isAdmin() && !state.conn && !['connect', 'users'].includes(id);
    return h('a', { href: '#/' + id, 'aria-current': cur === id ? 'page' : null, 'aria-disabled': locked ? 'true' : null, tabindex: locked ? '-1' : null }, h('span', { 'aria-hidden': 'true' }, icon), label);
  }));
  const pill = $('#conn-pill');
  pill.hidden = !state.conn || !isAdmin();
  if (state.conn) pill.textContent = `${state.conn.demo ? 'DEMO · ' : ''}${state.conn.name}`;
}
function renderSession() {
  const box = $('#session'); box.hidden = !state.user; if (!state.user) return;
  clear(box).append(h('span', { class: 'chip ' + (isAdmin() ? 'coral' : 'mint'), title: isAdmin() ? 'Administrator: full access' : 'Viewer: can read scan reports only' }, `👤 ${state.user.username} · ${state.user.role}`),
    h('button', { class: 'btn small ghost', onclick: () => showChangePassword(false) }, 'Password'),
    h('button', { class: 'btn small', onclick: guard(async () => { await api('/logout', {}); location.hash = ''; location.reload(); }) }, 'Sign out'));
}
function applyTheme(t, persist) {
  document.documentElement.dataset.theme = t;
  if (persist) try { localStorage.setItem('ks-theme', t); } catch (e) { /* ignore */ }
  const b = $('#theme'); b.textContent = t === 'dark' ? '☀️' : '🌙'; b.setAttribute('aria-pressed', String(t === 'dark'));
  b.setAttribute('aria-label', t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
}
async function render() {
  clearInterval(state.poll);
  renderNav();
  $('#nav').classList.remove('open'); $('#menu').setAttribute('aria-expanded', 'false');
  const main = clear($('#main')); const id = route(); state.pageDemo = false;
  if (!isAdmin() && ADMIN_PAGES.has(id)) { location.hash = '#/overview'; return; }
  if (isAdmin() && !state.conn && !['connect', 'users'].includes(id)) { location.hash = '#/connect'; return; }
  main.append(skeleton());
  const page = PAGES[id] || (isAdmin() ? PAGES.connect : PAGES.overview);
  try { const body = await page(); clear(main).append(...[demoBanner(), body].filter(Boolean)); } catch (e) { clear(main); fail(e); if (!['login_required', 'password_change_required'].includes(e.code)) main.append(banner('err', e.message)); }
  main.focus({ preventScroll: true });
}

// ---------------------------------------------------------------- shared: namespace selection
const nsKey = () => 'ks-ns-' + (state.conn?.cluster_id || '');
function loadIncluded(all) {  // Set of namespaces included in scans; defaults to all
  let saved = null; try { saved = JSON.parse(localStorage.getItem(nsKey())); } catch (e) { /* ignore */ }
  state.included = new Set(Array.isArray(saved) ? saved.filter(n => all.includes(n)) : all);
}
const saveIncluded = () => { try { localStorage.setItem(nsKey(), JSON.stringify([...state.included])); } catch (e) { /* ignore */ } };

// ---------------------------------------------------------------- page: connect
async function connectPage() {
  const cfg = state.config;
  const root = h('div', { class: 'stack' }, h('h1', {}, 'Connect a cluster'),
    h('p', { class: 'muted' }, 'KubeShield only reads from your cluster. Credentials stay on the KubeShield server, in a private temporary directory that is deleted when you disconnect.'));
  if (cfg.in_cluster && state.conn?.method !== 'in-cluster') {
    const own = h('button', { class: 'btn primary' }, 'Connect to this namespace');
    own.onclick = busy(own, 'Connecting…', async () => connected((await api('/connect/in-cluster', {})).connection));
    root.append(h('div', { class: 'card stack' }, h('h2', {}, 'This installation'), h('p', {}, 'Use the service account KubeShield runs as, limited to its own namespace.'), h('div', {}, own)));
  }
  if (state.conn) {
    const c = state.conn;
    root.append(h('div', { class: 'card' }, h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Connected'), h('span', { class: 'chip mint' }, '● Connected')),
      h('dl', { class: 'kv' }, h('dt', {}, 'Cluster'), h('dd', {}, c.name), h('dt', {}, 'Method'), h('dd', {}, c.method), h('dt', {}, 'Context'), h('dd', {}, c.context || '—'),
        h('dt', {}, 'Credentials'), h('dd', {}, c.credentials_expire_in != null ? `short-lived, refreshed automatically (about ${Math.max(0, Math.round(c.credentials_expire_in / 60))} min left)` : 'static (from your kubeconfig)')),
      h('div', { class: 'row', style: 'margin-top:12px' }, h('a', { class: 'btn primary', href: '#/overview' }, 'Open overview'),
        h('button', { class: 'btn', onclick: guard(async () => { await api('/disconnect', {}); state.conn = null; toast('Disconnected. Temporary credentials were deleted.'); render(); }) }, 'Disconnect')),
      h('p', { class: 'small muted' }, 'To switch clusters, connect below. The current connection is replaced and its credentials are deleted.')));
  }
  const tabs = [['kubeconfig', 'Kubeconfig'], ['gke', 'Google Cloud (GKE)'], ['aks', 'Azure (AKS)'], ['demo', 'Demo']];
  const panel = h('div'); let cur = sessionStorage.getItem('ks-tab') || 'kubeconfig';
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const paint = () => {
    sessionStorage.setItem('ks-tab', cur);
    clear(bar).append(...tabs.map(([id, label]) => h('button', { role: 'tab', 'aria-selected': String(cur === id), onclick: () => { cur = id; paint(); } }, label)));
    clear(panel).append({ kubeconfig: kubeconfigPanel, gke: () => cloudPanel('gke'), aks: () => cloudPanel('aks'), demo: demoPanel }[cur]());
  };
  paint(); root.append(bar, panel);
  if (!cfg.tools.kubectl) root.prepend(banner('err', 'kubectl was not found on the KubeShield server. Use the Docker image or install kubectl.'));
  return root;
}
function kubeconfigPanel() {
  const result = h('div'); const file = h('input', { type: 'file', id: 'kc-file', 'aria-label': 'Kubeconfig file' });
  const text = h('textarea', { rows: 6, id: 'kc-text', spellcheck: 'false', autocomplete: 'off', placeholder: 'Or paste a flattened kubeconfig here', 'aria-label': 'Kubeconfig contents' });
  const read = async () => (file.files[0] ? await file.files[0].text() : text.value);
  const check = h('button', { class: 'btn primary' }, 'Check kubeconfig');
  check.onclick = busy(check, 'Checking…', async () => {
    const config = await read(); const info = await api('/connect/kubeconfig/inspect', { config });
    const usable = info.contexts.filter(c => c.usable);
    let pick = usable.find(c => c.name === info.current)?.name || usable[0]?.name;
    const go = h('button', { class: 'btn primary', disabled: !pick }, 'Connect');
    go.onclick = busy(go, 'Connecting…', async () => { const r = await api('/connect/kubeconfig', { config, context: pick }); text.value = ''; file.value = ''; connected(r.connection); });
    clear(result).append(h('h3', {}, 'Choose a context'), h('div', { class: 'stack', role: 'radiogroup', 'aria-label': 'Contexts' }, info.contexts.map(c =>
      h('label', { class: 'choice', style: c.usable ? '' : 'opacity:.7' }, h('input', { type: 'radio', name: 'ctx', disabled: !c.usable, checked: c.name === pick, onchange: () => { pick = c.name; go.disabled = false; } }),
        h('span', {}, h('b', {}, c.name), h('br'), h('span', { class: 'small muted' }, `cluster ${c.cluster || '?'} · user ${c.user || '?'}${c.namespace ? ' · ns ' + c.namespace : ''}`),
          !c.usable ? h('div', { class: 'small' }, h('span', { class: 'chip yellow' }, 'Not usable'), ' This context ' + c.problem) : null,
          c.insecure_tls ? h('div', { class: 'small' }, h('span', { class: 'chip orange' }, 'TLS verification disabled'), ' in this kubeconfig') : null)))), h('div', { style: 'margin-top:12px' }, go));
  });
  return h('div', { class: 'grid g2' }, h('div', { class: 'card stack' }, h('h2', {}, 'Use a kubeconfig'), file, text, h('div', {}, check), result),
    h('div', { class: 'card' }, h('h2', {}, 'How to prepare one'), h('ol', { class: 'steps' },
      h('li', {}, 'Export a self-contained file (certificates embedded, no external plugins):', copyable('kubectl config view --raw --minify --flatten > kubeconfig.yaml')),
      h('li', {}, 'Minikube: ', h('code', {}, 'minikube start'), ' then run the command above (it embeds the minikube certificates).'),
      h('li', {}, 'GKE/AKS kubeconfigs use exec plugins that cannot run in Docker. Use the Google Cloud or Azure tab instead.'),
      h('li', {}, 'Prefer a read-only identity. See "RBAC permissions required" in the README.')),
      h('p', { class: 'small muted' }, 'The file is sent to the local KubeShield server only. Only the context you choose is kept.')));
}
function statusRow(ok, label, hint) { return h('li', {}, h('span', { class: 'chip ' + (ok ? 'mint' : 'orange') }, ok ? '✓ OK' : '✕ Needs attention'), ' ', label, hint && !ok ? h('div', { class: 'small muted' }, hint) : null); }
function cloudPanel(provider) {
  const gke = provider === 'gke', cli = gke ? 'gcloud' : 'az', status = h('div', { 'aria-live': 'polite' }, skeleton(3)), list = h('div');
  const f = { project: h('input', { id: 'gke-project', autocomplete: 'off', placeholder: 'my-project-id' }), subscription: h('input', { id: 'aks-sub', autocomplete: 'off', placeholder: 'subscription GUID (optional)' }),
    cluster: h('input', { id: provider + '-cluster', autocomplete: 'off' }), location: h('input', { id: 'gke-location', placeholder: 'us-central1 or us-central1-a' }), rg: h('input', { id: 'aks-rg', autocomplete: 'off' }) };
  const params = () => gke ? { project: f.project.value.trim(), cluster: f.cluster.value.trim(), location: f.location.value.trim() } : { subscription: f.subscription.value.trim() || undefined, resource_group: f.rg.value.trim(), cluster: f.cluster.value.trim() };
  const doConnect = async p => { const r = await api('/connect/cloud', { provider, ...p }); connected(r.connection); };
  const loadStatus = async () => {
    clear(status).append(skeleton(3));
    const s = await api('/connect/host-status'); const c = s[cli] || {};
    clear(status).append(h('ul', { style: 'list-style:none;padding:0;display:grid;gap:8px' },
      statusRow(s.reachable, s.mode === 'direct' ? 'CLI access (direct mode)' : 'Host agent reachable', s.error),
      s.reachable ? statusRow(!!c.installed, `${cli} installed`, c.hint) : null,
      s.reachable && c.installed ? statusRow(!!c.authenticated, c.authenticated ? `Signed in as ${c.account || 'unknown'}` : `Signed in to ${cli}`, c.hint) : null));
    if (!gke && c.subscription && !f.subscription.value) f.subscription.value = c.subscription;
    if (gke && c.project && !f.project.value) f.project.value = c.project;
  };
  const find = h('button', { class: 'btn primary' }, 'Find clusters');
  find.onclick = busy(find, 'Searching…', async () => {
    const r = await api('/connect/clusters', { provider, project: f.project.value.trim() || undefined, subscription: f.subscription.value.trim() || undefined });
    clear(list).append(!r.clusters.length ? empty('☁️', 'No clusters found', 'Check the project or subscription, and that your account can list clusters.') :
      h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Cluster', gke ? 'Location' : 'Resource group', 'Version', 'Status', ''].map(x => h('th', {}, x)))),
        h('tbody', {}, r.clusters.map(c => { const b = h('button', { class: 'btn small primary', disabled: !gke && c.aad === false, title: !gke && c.aad === false ? 'Local-account AKS clusters are not supported. Use the Kubeconfig tab.' : '' }, 'Connect');
          b.onclick = busy(b, 'Connecting…', () => doConnect(gke ? { project: f.project.value.trim(), cluster: c.name, location: c.location } : { subscription: f.subscription.value.trim() || undefined, resource_group: c.resource_group, cluster: c.name }));
          return h('tr', {}, h('td', {}, c.name), h('td', {}, gke ? c.location : c.resource_group), h('td', {}, c.version || '—'), h('td', {}, c.status || '—'), h('td', {}, b, !gke && c.aad === false ? h('div', { class: 'small', style: 'margin-top:6px;max-width:220px' }, h('span', { class: 'chip yellow' }, 'Local accounts'), ' Not supported here. Use the Kubeconfig tab (steps below).') : null)); })))),
      !gke && r.clusters.some(c => c.aad === false) ? banner('warn', h('b', {}, 'Local-account cluster? '), 'Run this, then upload the file on the Kubeconfig tab:', copyable('az aks get-credentials --resource-group <resource-group> --name <cluster> --file aks-kubeconfig.yaml')) : null);
  });
  const manual = h('button', { class: 'btn' }, 'Connect to this cluster');
  manual.onclick = busy(manual, 'Connecting…', () => doConnect(params()));
  loadStatus().catch(fail);
  const recheck = h('button', { class: 'btn small', onclick: guard(loadStatus) }, 'Re-check');
  const steps = gke ? [['Sign in on your own computer (not inside Docker):', 'gcloud auth login'], ['Start the host agent from the KubeShield folder:', 'python agent/kubeshield_agent.py'], ['Paste the agent token into .env as KUBESHIELD_AGENT_TOKEN and restart KubeShield.', null]]
    : [['Sign in on your own computer (not inside Docker):', 'az login'], ['Start the host agent from the KubeShield folder:', 'python agent/kubeshield_agent.py'], ['Paste the agent token into .env as KUBESHIELD_AGENT_TOKEN and restart KubeShield.', null]];
  return h('div', { class: 'grid g2' }, h('div', { class: 'card stack' }, h('h2', {}, gke ? 'Google Kubernetes Engine' : 'Azure Kubernetes Service'), h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Prerequisites'), recheck), status,
    h('div', { class: 'grid g2' }, gke ? [h('label', { class: 'field', for: 'gke-project' }, 'Project ID', f.project)] : [h('label', { class: 'field', for: 'aks-sub' }, 'Subscription', f.subscription)]), h('div', {}, find), list,
    h('details', {}, h('summary', {}, 'Connect to a specific cluster by name'), h('div', { class: 'grid g2 stack' },
      gke ? [h('label', { class: 'field', for: 'gke-cluster' }, 'Cluster name', f.cluster), h('label', { class: 'field', for: 'gke-location' }, 'Region or zone', f.location)]
        : [h('label', { class: 'field', for: 'aks-rg' }, 'Resource group', f.rg), h('label', { class: 'field', for: 'aks-cluster' }, 'Cluster name', f.cluster)], h('div', {}, manual)))),
    h('div', { class: 'card' }, h('h2', {}, 'How it works'), h('ol', { class: 'steps' }, steps.map(([t, cmd]) => h('li', {}, t, cmd ? copyable(cmd) : null))),
      h('p', { class: 'small muted' }, 'The agent runs a fixed set of read-only CLI operations on your machine and hands KubeShield a short-lived token. Tokens never reach your browser, and no home directory or Docker socket is mounted. See docs/host-agent.md.'),
      !gke ? h('p', { class: 'small muted' }, 'AKS: clusters must use Microsoft Entra ID authentication. Local-account clusters (client certificates) are intentionally unsupported here.') : null));
}
function demoPanel() {
  const b = h('button', { class: 'btn primary' }, 'Start demo');
  b.onclick = busy(b, 'Starting…', async () => connected((await api('/connect/demo', {})).connection));
  return h('div', { class: 'card stack' }, h('h2', {}, 'Explore with a fictional cluster'), h('p', {}, 'Runs the real scanners against built-in sample objects (intentionally insecure) so you can try every screen without a cluster. Everything is labelled DEMO and is stored separately from real scans. No CVE data is invented: image vulnerability scanning stays "not assessed" in demo mode.'), h('div', {}, b));
}
function connected(info) { state.conn = info; state.included = null; toast(`Connected to ${info.name}`); location.hash = '#/overview'; render(); }

// ---------------------------------------------------------------- dashboard (used by overview)
function dashboard(scan, history) {
  const s = scan.summary, sc = s.score;
  const points = history.filter(h2 => h2.summary?.score && h2.profile === scan.profile).slice(0, 12).reverse().map(x => ({ x: when(x.started), y: x.summary.score.score }));
  return h('div', { class: 'stack' },
    h('div', { class: 'grid g2' },
      h('div', { class: 'card' }, h('h2', {}, 'Security posture'), h('div', { class: 'row', style: 'gap:20px' }, scoreRing(sc.score, sc.coverage),
        h('div', { class: 'stack' }, h('div', { class: 'stat' }, h('span', { class: 'v' }, `${sc.coverage}%`), h('span', { class: 'l' }, 'assessment coverage')),
          sc.complete ? h('span', { class: 'chip mint' }, '✓ All checks assessed') : h('span', { class: 'chip yellow' }, '◌ Incomplete: score is a lower bound'),
          h('a', { href: '#/coverage' }, 'See what was not assessed'))),
        h('details', { style: 'margin-top:12px' }, h('summary', {}, 'How is this calculated?'), h('p', { class: 'small' }, `Each check has a weight: critical 10, high 5, medium 3, low 1, informational 0. A check earns its weight only if it was assessed and passed. A check fails if any resource violates it. Checks that could not be assessed (missing permissions, unavailable data, errors) earn nothing, so poor coverage lowers the score instead of hiding behind it. Score = earned / total in-scope weight = ${sc.earned_weight} / ${sc.total_weight}. Over assessed checks only it would be ${sc.assessed_score ?? '—'}, shown for transparency and never used as the headline.`))),
      h('div', { class: 'card' }, h('h2', {}, 'Findings by severity'), donut(s.severity))),
    h('div', { class: 'grid g4' }, [['Findings', s.total_findings], ['Critical + High', s.severity.critical + s.severity.high], ['Checks passed', s.checks.passed || 0], ['Not assessed', (s.checks.not_assessed || 0) + (s.checks.error || 0)]].map(([l, v]) => h('div', { class: 'card stat' }, h('span', { class: 'v' }, v), h('span', { class: 'l' }, l)))),
    h('div', { class: 'grid g2' }, h('div', { class: 'card' }, h('h2', {}, 'Top remediation priorities'), !s.priorities.length ? h('p', { class: 'muted' }, 'No failed checks.') :
      h('ol', {}, s.priorities.map(p => h('li', { style: 'margin:8px 0' }, sevBadge(p.severity), ' ', h('a', { href: '#/findings?check=' + p.check_id }, p.title), h('span', { class: 'muted small' }, ` · ${p.affected} resource${p.affected === 1 ? '' : 's'}`))))),
      h('div', { class: 'card' }, h('h2', {}, 'Score trend'), trend(points))),
    h('div', { class: 'grid g2' }, h('div', { class: 'card' }, h('h2', {}, 'Findings by category'), bars(Object.fromEntries(Object.entries(s.findings_by_category).map(([k, v]) => [state.config.categories[k], v])))),
      h('div', { class: 'card' }, h('h2', {}, 'Findings by namespace'), bars(s.findings_by_namespace))));
}

// ---------------------------------------------------------------- page: overview
/* While a scan runs, redraw the overview once it finishes. */
function scanProgress(hist) {
  const running = hist.items.find(x => x.status === 'running');
  if (!running) return null;
  every('overview', 3000, async () => { if (!(await api('/scans')).items.some(x => x.id === running.id && x.status === 'running')) render(); });
  return banner('', h('span', { class: 'spinner', 'aria-hidden': 'true' }), ` A ${running.profile} scan is running. This page updates when it finishes.`);
}
const reportLinks = scan => h('div', { class: 'row' }, h('a', { class: 'btn primary', href: `/api/scans/${scan.id}/report.html`, target: '_blank', rel: 'noopener' }, 'Full report with suggested fixes'),
  h('a', { class: 'btn', href: '#/findings?scan=' + scan.id }, 'Browse findings'));
async function overviewPage() {
  if (!isAdmin()) return viewerOverview();
  const [c, hist] = await Promise.all([api('/cluster'), api('/scans')]);
  const done = hist.items.find(x => ['completed', 'partial'].includes(x.status));
  const nodesBad = c.nodes.total - c.nodes.ready;
  const body = h('div', { class: 'stack' }, h('h1', {}, 'Overview'),
    h('div', { class: 'card' }, h('div', { class: 'row' }, h('h2', { class: 'grow' }, c.connection.name), h('span', { class: 'chip mint' }, '● Connected'), h('span', { class: 'chip' }, c.provider),
      h('button', { class: 'btn small', onclick: () => { location.hash = '#/connect'; } }, 'Switch cluster')),
      h('div', { class: 'grid g4', style: 'margin-top:12px' },
        [['Kubernetes', c.version || '—'], ['Namespaces', c.namespaces.denied ? 'no access' : c.namespaces.total], ['Nodes ready', c.nodes.denied ? 'no access' : `${c.nodes.ready}/${c.nodes.total}`],
          ['Control plane', c.health.available ? (c.health.failing.length ? `${c.health.failing.length} failing` : 'healthy') : 'not readable']].map(([l, v]) => h('div', { class: 'stat' }, h('span', { class: 'v' }, v), h('span', { class: 'l' }, l)))),
      nodesBad ? banner('warn', `${nodesBad} node(s) not Ready.`) : null,
      h('p', { class: 'small muted' }, `Context: ${c.connection.context || '—'} · Method: ${c.connection.method}`)),
    c.nodes.items.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'small muted', style: 'text-align:left;padding:8px 12px' }, 'Nodes'),
      h('thead', {}, h('tr', {}, ['Node', 'Ready', 'Roles', 'Kubelet', 'Runtime', 'Pressure'].map(x => h('th', {}, x)))),
      h('tbody', {}, c.nodes.items.map(n => h('tr', {}, h('td', {}, n.name), h('td', {}, n.ready ? h('span', { class: 'chip mint' }, '✓ Ready') : h('span', { class: 'chip coral' }, '✕ Not ready')), h('td', {}, n.roles.join(', ') || '—'), h('td', {}, n.kubelet), h('td', {}, n.runtime), h('td', {}, n.pressure.join(', ') || 'none')))))) : null,
    h('h2', {}, 'Latest security assessment'), scanProgress(hist) || '');
  if (!done) { if (!hist.items.some(x => x.status === 'running')) body.append(empty('🛡️', 'No scans yet', forRole('Run a scan to see your security score, findings and recommendations.'), runScanLink())); }
  else { const full = await api('/scans/' + done.id); body.append(h('p', { class: 'muted small' }, `${done.profile} scan · ${when(done.started)} · ${done.status}`), reportLinks(done), dashboard(full, hist.items)); }
  return body;
}

async function viewerOverview() {  // viewers see the latest report only: no live cluster calls, no connection details
  const hist = await api('/scans'); const done = hist.items.find(x => ['completed', 'partial'].includes(x.status));
  const progress = scanProgress(hist);
  if (!done) return progress || empty('🛡️', 'No scans yet', forRole(''));
  state.pageDemo = done.source === 'demo';
  const full = await api('/scans/' + done.id);
  return h('div', { class: 'stack' }, h('h1', {}, 'Overview'),
    h('div', { class: 'card' }, h('div', { class: 'row' }, h('h2', { class: 'grow' }, done.cluster_name || 'Cluster'), h('span', { class: 'chip' }, '👁 Read-only access')),
      h('p', { class: 'small muted' }, `Latest report: ${done.profile} scan · ${when(done.started)} · ${done.status}`)),
    progress, reportLinks(done), dashboard(full, hist.items));
}

// ---------------------------------------------------------------- page: namespaces
async function namespacesPage() {
  const data = await api('/namespaces'); const names = data.items.map(n => n.name);
  if (!state.included) loadIncluded(names);
  if (data.denied) return h('div', { class: 'stack' }, h('h1', {}, 'Namespaces'), banner('warn', 'The connected identity cannot list namespaces. Cluster-wide pod counts and namespace selection are unavailable. Scans will run against all namespaces it can read.'));
  let q = '', filter = 'all';
  const tbody = h('tbody'), count = h('span', { class: 'muted small', 'aria-live': 'polite' });
  const search = h('input', { type: 'search', placeholder: 'Search namespaces', 'aria-label': 'Search namespaces', oninput: e => { q = e.target.value.toLowerCase(); paint(); } });
  const sel = h('select', { 'aria-label': 'Filter', onchange: e => { filter = e.target.value; paint(); } }, [['all', 'All namespaces'], ['in', 'Included in scan'], ['out', 'Excluded from scan'], ['pods', 'With pods'], ['nopsa', 'No Pod Security enforcement']].map(([v, l]) => h('option', { value: v }, l)));
  const rows = () => data.items.filter(n => n.name.toLowerCase().includes(q) && (filter === 'all' || (filter === 'in' && state.included.has(n.name)) || (filter === 'out' && !state.included.has(n.name)) || (filter === 'pods' && n.pods) || (filter === 'nopsa' && !n.psa_enforce)));
  const master = h('input', { type: 'checkbox', 'aria-label': 'Select all shown namespaces', onchange: e => { rows().forEach(n => e.target.checked ? state.included.add(n.name) : state.included.delete(n.name)); saveIncluded(); paint(); } });
  function paint() {
    const shown = rows();
    clear(tbody).append(...shown.map(n => h('tr', {}, h('td', {}, h('input', { type: 'checkbox', checked: state.included.has(n.name), 'aria-label': `Include ${n.name} in scan`, onchange: e => { e.target.checked ? state.included.add(n.name) : state.included.delete(n.name); saveIncluded(); paint(); } })),
      h('td', {}, h('b', {}, n.name)), h('td', { class: 'num' }, n.pods ?? '—'), h('td', {}, n.phase), h('td', {}, n.psa_enforce ? h('span', { class: 'chip ' + (n.psa_enforce === 'privileged' ? 'coral' : 'mint') }, n.psa_enforce) : h('span', { class: 'chip yellow' }, 'none')),
      h('td', {}, ago(n.age)), h('td', {}, Object.entries(n.labels).slice(0, 3).map(([k, v]) => h('span', { class: 'chip', style: 'margin-right:4px' }, `${k.split('/').pop()}=${v}`))), h('td', {}, state.included.has(n.name) ? h('span', { class: 'chip mint' }, 'Yes') : h('span', { class: 'chip' }, 'No')))));
    master.checked = shown.length > 0 && shown.every(n => state.included.has(n.name));
    count.textContent = `${shown.length} shown · ${state.included.size} of ${names.length} included in scans`;
    if (!shown.length) tbody.append(h('tr', {}, h('td', { colspan: 8 }, empty('🔍', 'No namespaces match', 'Change the search or filter.'))));
  }
  paint();
  return h('div', { class: 'stack' }, h('h1', {}, 'Namespaces'),
    banner('', h('b', {}, 'What does "include" change? '), 'Namespace-scoped checks (workloads, services, network policies, secrets, config maps) run only in included namespaces. Cluster-scoped checks always run regardless: nodes, ClusterRoles and bindings, PersistentVolumes, StorageClasses and control-plane settings. Excluding a namespace therefore reduces coverage of those resources, and the score reflects it.'),
    data.pods_denied ? banner('warn', 'Pod counts are unavailable: the identity cannot list pods cluster-wide.') : null,
    h('div', { class: 'toolbar' }, search, sel, h('button', { class: 'btn small', onclick: () => { names.forEach(n => state.included.add(n)); saveIncluded(); paint(); } }, 'Select all'), h('button', { class: 'btn small', onclick: () => { state.included.clear(); saveIncluded(); paint(); } }, 'Select none'), h('span', { class: 'grow' }), count),
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, master), ['Namespace', 'Pods', 'Phase', 'Pod Security', 'Age', 'Labels', 'In scan'].map((x, i) => h('th', { class: i === 1 ? 'num' : '' }, x)))), tbody)),
    h('div', {}, h('a', { class: 'btn primary', href: '#/scan' }, 'Continue to scan')));
}

// ---------------------------------------------------------------- page: pods
async function podsPage() {
  const nsData = await api('/namespaces'); const names = nsData.items.map(n => n.name);
  let ns = sessionStorage.getItem('ks-pod-ns'); if (!names.includes(ns)) ns = names.includes('default') ? 'default' : names[0];
  let q = '', status = '', offset = 0; const limit = 15;
  const out = h('div'), nsSel = h('select', { 'aria-label': 'Namespace', onchange: e => { ns = e.target.value; sessionStorage.setItem('ks-pod-ns', ns); offset = 0; status = ''; load(); } }, names.map(n => h('option', { value: n, selected: n === ns }, n)));
  const search = h('input', { type: 'search', placeholder: 'Search name, image or node', 'aria-label': 'Search pods', oninput: debounce(e => { q = e.target.value; offset = 0; load(); }, 250) });
  const stSel = h('select', { 'aria-label': 'Status filter', onchange: e => { status = e.target.value; offset = 0; load(); } });
  async function load() {
    clear(out).append(skeleton(5));
    try {
      const r = await api(`/pods?namespace=${encodeURIComponent(ns)}&q=${encodeURIComponent(q)}&status=${encodeURIComponent(status)}&offset=${offset}&limit=${limit}`);
      clear(stSel).append(h('option', { value: '' }, 'All statuses'), ...r.statuses.map(s => h('option', { value: s, selected: s === status }, s)));
      if (r.denied) return clear(out).append(banner('warn', `The identity cannot list pods in "${ns}". Pods there cannot be assessed.`));
      if (!r.items.length) return clear(out).append(empty('📦', 'No pods', q || status ? 'No pod matches the filters.' : `Namespace "${ns}" has no pods.`));
      clear(out).append(h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Pod', 'Status', 'Ready', 'Restarts', 'Node', 'Age', 'Images'].map((x, i) => h('th', { class: i === 3 ? 'num' : '' }, x)))),
        h('tbody', {}, r.items.map(p => h('tr', {}, h('td', {}, h('b', {}, p.name)), h('td', {}, h('span', { class: 'chip ' + (p.status === 'Running' || p.status === 'Succeeded' ? 'mint' : ['Pending', 'ContainerCreating', 'Terminating'].includes(p.status) ? 'yellow' : 'coral') }, p.status)),
          h('td', {}, p.ready), h('td', { class: 'num' }, p.restarts), h('td', {}, p.node || '—'), h('td', {}, ago(p.age)), h('td', { class: 'mono small' }, p.images.join(', '))))))),
        h('div', { class: 'toolbar', style: 'margin-top:12px' }, h('button', { class: 'btn small', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - limit); load(); } }, '← Previous'),
          h('span', { class: 'muted small' }, `${offset + 1}–${Math.min(offset + limit, r.total)} of ${r.total}`), h('button', { class: 'btn small', disabled: offset + limit >= r.total, onclick: () => { offset += limit; load(); } }, 'Next →')));
    } catch (e) { fail(e); clear(out).append(banner('err', e.message)); }
  }
  load();
  return h('div', { class: 'stack' }, h('h1', {}, 'Pods'), h('div', { class: 'toolbar' }, h('label', { class: 'row' }, 'Namespace', nsSel), search, stSel), out);
}
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

// ---------------------------------------------------------------- page: scan
async function scanPage() {
  const [ns, perms, hist] = await Promise.all([api('/namespaces').catch(() => ({ items: [], denied: true })), api('/permissions'), api('/scans')]);
  const names = ns.items.map(n => n.name); if (!state.included && names.length) loadIncluded(names);
  const all = !names.length || state.included.size === names.length;
  let profile = sessionStorage.getItem('ks-profile') || 'quick'; const cats = new Set(['workload', 'rbac']);
  const catBox = h('div', { class: 'row', hidden: profile !== 'custom' }, Object.entries(state.config.categories).map(([k, l]) => h('label', { class: 'row' }, h('input', { type: 'checkbox', checked: cats.has(k), onchange: e => e.target.checked ? cats.add(k) : cats.delete(k) }), l)));
  const prog = h('div', { 'aria-live': 'polite' });
  const run = h('button', { class: 'btn primary' }, 'Run scan');
  run.onclick = busy(run, 'Starting…', async () => {
    const body = { profile, categories: [...cats], namespaces: all ? null : [...state.included] };
    if (!all && !state.included.size) throw new Error('Select at least one namespace first, or select all.');
    const s = await api('/scans', body); state.scanId = s.id; track(s.id);
  });
  async function track(id) {
    const tick = async () => {
      let s; try { s = await api('/scans/' + id); } catch (e) { clearInterval(state.poll); return fail(e); }
      const pct = s.total ? Math.round(100 * s.done / s.total) : 0, running = s.status === 'running';
      clear(prog).append(h('div', { class: 'card stack' }, h('div', { class: 'row' }, h('h2', { class: 'grow' }, running ? 'Scanning…' : 'Scan ' + s.status), running ? h('button', { class: 'btn small', onclick: guard(async () => { await api(`/scans/${id}/cancel`, {}); toast('Cancelling…'); }) }, 'Cancel') : null),
        h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': pct, 'aria-label': 'Scan progress' }, h('i', { style: `width:${pct}%` })),
        h('p', { class: 'small muted' }, `${s.done}/${s.total} checks · running: ${s.current.join(', ') || '—'}`),
        s.error ? banner('err', s.error) : null,
        !running ? h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#/findings?scan=' + id }, 'View findings'), h('a', { class: 'btn', href: '#/coverage?scan=' + id }, 'Coverage'), h('a', { class: 'btn', href: '#/overview' }, 'Dashboard'),
          s.summary?.score ? h('span', { class: 'chip ' + (s.summary.score.complete ? 'mint' : 'yellow') }, `Score ${s.summary.score.score ?? '—'} · coverage ${s.summary.score.coverage}%`) : null) : null));
      run.disabled = running; if (!running) clearInterval(state.poll);
    };
    clearInterval(state.poll); await tick(); state.poll = setInterval(tick, 900);
  }
  const running = hist.items.find(s => s.status === 'running'); if (running) track(running.id);
  const profiles = Object.entries(state.config.profiles);
  const denied = perms.items.filter(p => p.allowed === false);
  return h('div', { class: 'stack' }, h('h1', {}, 'Run a security scan'),
    !state.config.tools.trivy ? banner('warn', 'Trivy is not installed here, so image vulnerability (CVE) checks will be reported as "Not assessed". The Docker image bundles it.') : null,
    h('div', { class: 'card stack' }, h('h2', {}, 'Profile'), h('div', { class: 'grid g2', role: 'radiogroup', 'aria-label': 'Scan profile' }, profiles.map(([k, label]) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'profile', checked: k === profile, onchange: () => { profile = k; sessionStorage.setItem('ks-profile', k); catBox.hidden = k !== 'custom'; } }), h('span', {}, h('b', {}, k[0].toUpperCase() + k.slice(1)), h('br'), h('span', { class: 'small muted' }, label))))), catBox,
      h('p', { class: 'small' }, h('b', {}, 'Scope: '), scopedNs() ? `only the namespace ${scopedNs()}. Checks that need cluster-wide access are skipped.` : [all ? 'all namespaces' : `${state.included.size} of ${names.length} namespaces`, '. Cluster-scoped checks always run. ', h('a', { href: '#/namespaces' }, 'Change namespaces')]),
      h('div', { class: 'row' }, run, h('span', { class: 'small muted' }, '🔒 Read-only. Nothing in your cluster is created, changed or deleted.'))), prog,
    h('div', { class: 'card' }, h('h2', {}, 'Permissions of the connected identity'), denied.length ? banner('warn', `${denied.length} resource type(s) are not readable. Checks that need them will be reported as "Not assessed", never as passed.`) : banner('ok', 'All probed resources are readable cluster-wide.'),
      h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Resource', 'Verb', 'Access', 'Enables'].map(x => h('th', {}, x)))),
        h('tbody', {}, perms.items.map(p => h('tr', {}, h('td', { class: 'mono' }, p.resource), h('td', {}, p.verb), h('td', {}, p.allowed === true ? h('span', { class: 'chip mint' }, '✓ Allowed') : p.allowed === false ? h('span', { class: 'chip orange' }, '✕ Denied cluster-wide') : h('span', { class: 'chip' }, '? Unknown')), h('td', { class: 'small' }, p.enables)))))),
      h('p', { class: 'small muted' }, '"Denied cluster-wide" can still be readable in namespaces where you hold a Role. KubeShield retries namespace by namespace and reports partial data.')));
}

// ---------------------------------------------------------------- page: findings
const qparam = k => new URLSearchParams(location.hash.split('?')[1] || '').get(k);
async function pickScan() {
  const hist = await api('/scans'); const usable = hist.items.filter(s => s.status !== 'running');
  const id = qparam('scan') || state.scanId || usable[0]?.id;
  state.pageDemo = usable.find(x => x.id === id)?.source === 'demo';
  return { hist: usable, id };
}
async function findingsPage() {
  const { hist, id } = await pickScan();
  if (!id) return empty('🔎', 'No findings yet', forRole('Run a scan first.'), runScanLink());
  const f = { severity: '', category: '', namespace: '', q: '', check_id: qparam('check') || '' }; let offset = 0; const limit = 25; const out = h('div');
  const scanSel = h('select', { 'aria-label': 'Scan', onchange: e => { location.hash = '#/findings?scan=' + e.target.value; } }, hist.map(s => h('option', { value: s.id, selected: s.id === id }, `${when(s.started)} · ${s.profile}${s.source === 'demo' ? ' · DEMO' : ''}`)));
  const sevSel = h('select', { 'aria-label': 'Severity', onchange: e => { f.severity = e.target.value; offset = 0; load(); } }, [h('option', { value: '' }, 'All severities'), ...SEVS.map(s => h('option', { value: s }, SEV_LABEL[s]))]);
  const catSel = h('select', { 'aria-label': 'Category', onchange: e => { f.category = e.target.value; offset = 0; load(); } }, [h('option', { value: '' }, 'All categories'), ...Object.entries(state.config.categories).map(([k, l]) => h('option', { value: k }, l))]);
  const nsIn = h('input', { type: 'search', placeholder: 'Namespace', 'aria-label': 'Namespace filter', style: 'width:140px', oninput: debounce(e => { f.namespace = e.target.value.trim(); offset = 0; load(); }, 300) });
  const qIn = h('input', { type: 'search', placeholder: 'Search findings', 'aria-label': 'Search findings', oninput: debounce(e => { f.q = e.target.value; offset = 0; load(); }, 300) });
  async function load() {
    clear(out).append(skeleton(5));
    try {
      const qs = new URLSearchParams({ ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), offset, limit });
      const r = await api(`/scans/${id}/findings?${qs}`);
      if (!r.items.length) return clear(out).append(empty('✅', 'No findings match', f.severity || f.category || f.q || f.namespace || f.check_id ? 'Try clearing the filters. Note that checks which could not be assessed are listed under Coverage.' : 'This scan produced no failed checks. Review Coverage to see what was not assessed.'));
      clear(out).append(h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Finding', 'Resource', 'Namespace', 'Evidence'].map(x => h('th', {}, x)))),
        h('tbody', {}, r.items.map(x => h('tr', { class: 'click', tabindex: '0', role: 'button', 'aria-label': `${x.title} on ${x.resource}. Open details`, onclick: () => showFinding(x), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); showFinding(x); } } },
          h('td', {}, sevBadge(x.severity)), h('td', {}, h('b', {}, x.title), h('div', { class: 'small muted' }, x.check_id)), h('td', { class: 'mono' }, x.resource + (x.container ? ` (${x.container})` : '')), h('td', {}, x.namespace || '—'), h('td', { class: 'small' }, x.evidence)))))),
        h('div', { class: 'toolbar', style: 'margin-top:12px' }, h('button', { class: 'btn small', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - limit); load(); } }, '← Previous'), h('span', { class: 'muted small' }, `${offset + 1}–${Math.min(offset + limit, r.total)} of ${r.total}`), h('button', { class: 'btn small', disabled: offset + limit >= r.total, onclick: () => { offset += limit; load(); } }, 'Next →')));
    } catch (e) { fail(e); clear(out).append(banner('err', e.message)); }
  }
  load();
  return h('div', { class: 'stack' }, h('h1', {}, 'Findings'), f.check_id ? banner('', `Filtered to check ${f.check_id}. `, h('a', { href: '#/findings?scan=' + id }, 'Clear')) : null,
    h('div', { class: 'toolbar' }, scanSel, sevSel, catSel, nsIn, qIn, h('span', { class: 'grow' }), h('a', { class: 'btn small', href: `/api/scans/${id}/export.json`, download: '' }, 'Export JSON'), h('a', { class: 'btn small', href: `/api/scans/${id}/report.html`, target: '_blank', rel: 'noopener' }, 'Printable report')), out);
}
function showFinding(x) {
  const d = $('#dlg'), r = x.remediation;
  clear(d).append(h('div', { class: 'head' }, h('div', { class: 'grow' }, h('h2', { id: 'dlg-title', style: 'margin:0' }, x.title), h('div', { class: 'row', style: 'margin-top:6px' }, sevBadge(x.severity), h('span', { class: 'chip' }, x.check_id), h('span', { class: 'chip' }, state.config.categories[x.category]))),
    h('button', { class: 'icon-btn', 'aria-label': 'Close', onclick: () => d.close() }, '✕')),
    h('div', { class: 'body stack' },
      h('dl', { class: 'kv' }, h('dt', {}, 'Resource'), h('dd', { class: 'mono' }, x.resource + (x.container ? ` · container ${x.container}` : '')), h('dt', {}, 'Namespace'), h('dd', {}, x.namespace || '(cluster-wide)'), h('dt', {}, 'Evidence'), h('dd', {}, x.evidence),
        h('dt', {}, 'Confidence'), h('dd', {}, `${x.confidence}${x.verified ? ' · verified directly from the API object' : ' · heuristic, please verify'}`), h('dt', {}, 'Assessed'), h('dd', {}, when(x.assessed_at)), h('dt', {}, 'Standards'), h('dd', {}, x.standards.length ? x.standards.join(' · ') : '—')),
      h('h3', {}, 'Why this matters'), h('p', {}, x.why), h('h3', {}, 'Potential impact'), h('p', {}, x.impact),
      h('h3', {}, 'How to fix'), h('p', {}, r.text), r.yaml ? copyable(r.yaml) : null, ...r.commands.map(copyable),
      r.impact ? banner('warn', h('b', {}, 'Operational impact: '), r.impact) : null,
      h('p', { class: 'small muted' }, 'KubeShield never applies changes. Review and apply these changes through your normal change process (ideally in Git).')));
  d.showModal();
}

// ---------------------------------------------------------------- page: coverage
async function coveragePage() {
  const { hist, id } = await pickScan();
  if (!id) return empty('✅', 'No assessment yet', forRole('Run a scan to see which checks were assessed.'), runScanLink());
  const [scan, comp] = await Promise.all([api('/scans/' + id), api(`/scans/${id}/compliance`)]); const s = scan.summary, sc = s.score, results = scan.results;
  const filt = h('select', { 'aria-label': 'Filter by status', onchange: e => paint(e.target.value) }, [['', 'All checks'], ['not_assessed', 'Not assessed'], ['error', 'Error'], ['failed', 'Failed'], ['passed', 'Passed'], ['skipped', 'Skipped']].map(([v, l]) => h('option', { value: v }, l)));
  const tbody = h('tbody');
  const paint = st => { const rows = results.filter(r => !st || r.status === st).sort((a, b) => a.id.localeCompare(b.id)); clear(tbody).append(...rows.map(r => h('tr', {}, h('td', { class: 'mono' }, r.id), h('td', {}, r.title, h('div', { class: 'small muted' }, state.config.categories[r.category])), h('td', {}, sevBadge(r.severity)), h('td', {}, statusChip(r.status)), h('td', { class: 'small' }, r.reason || (r.status === 'failed' ? `${r.affected} affected` : '')), h('td', { class: 'small mono' }, r.needs.join(', '))))); };
  paint('');
  return h('div', { class: 'stack' }, h('h1', {}, 'Assessment coverage'),
    h('div', { class: 'toolbar' }, h('label', { class: 'row' }, 'Scan', h('select', { 'aria-label': 'Scan', onchange: e => { location.hash = '#/coverage?scan=' + e.target.value; } }, hist.map(x => h('option', { value: x.id, selected: x.id === id }, `${when(x.started)} · ${x.profile}${x.source === 'demo' ? ' · DEMO' : ''}`))))),
    h('div', { class: 'grid g2' }, h('div', { class: 'card row' }, scoreRing(sc.score, sc.coverage), h('div', { class: 'stack' }, h('div', { class: 'stat' }, h('span', { class: 'v' }, sc.coverage + '%'), h('span', { class: 'l' }, 'of in-scope checks were assessed')),
      h('div', { class: 'row' }, Object.entries(s.checks).map(([k, v]) => h('span', { class: 'chip ' + ({ passed: 'mint', failed: 'coral', not_assessed: 'yellow', error: 'orange' }[k] || '') }, `${STATUS[k][1]}: ${v}`))))),
      h('div', { class: 'card' }, h('h2', {}, 'Missing permissions'), s.missing_permissions.length ? h('ul', {}, s.missing_permissions.map(m => h('li', { class: 'mono' }, m))) : h('p', { class: 'muted' }, 'No permission gaps were recorded for the checks that ran.'),
        h('p', { class: 'small muted' }, 'Grant read access (see README, "RBAC permissions required") to raise coverage. Control-plane flags are not visible on managed clusters (GKE/AKS/EKS), so those checks stay "Not assessed" there.'))),
    banner(sc.complete ? 'ok' : 'warn', sc.complete ? 'Every in-scope check was assessed.' : 'Some checks were not assessed. The security posture cannot be conclusively determined for those areas, and they count against the score.'),
    h('div', { class: 'toolbar' }, h('h2', { class: 'grow', style: 'margin:0' }, 'Checks'), filt),
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Check', 'Title', 'Severity', 'Status', 'Detail', 'Needs'].map(x => h('th', {}, x)))), tbody)),
    h('h2', {}, 'Standards mapping'), h('p', { class: 'muted small' }, 'Only controls that map to checks KubeShield implements are listed. This is not a full benchmark assessment and does not indicate compliance with CIS, NSA/CISA or Pod Security Standards.'),
    h('div', { class: 'grid g2' }, Object.values(comp).map(fam => h('div', { class: 'card' }, h('h3', {}, fam.title), h('div', { class: 'row' }, Object.entries(fam.counts).filter(([, v]) => v).map(([k, v]) => h('span', { class: 'chip ' + ({ passed: 'mint', failed: 'coral', not_assessed: 'yellow', error: 'orange' }[k] || '') }, `${STATUS[k][1]}: ${v}`))),
      h('ul', { class: 'small' }, fam.controls.map(c => h('li', {}, statusChip(c.status), ' ', c.control, h('span', { class: 'muted' }, ' · ' + c.checks.join(', ')))))))));
}

// ---------------------------------------------------------------- page: history
async function historyPage() {
  const hist = await api('/scans'); const items = hist.items.filter(s => s.status !== 'running'); let a = '', b = ''; const out = h('div');
  const cmp = h('button', { class: 'btn primary' }, 'Compare');
  cmp.onclick = busy(cmp, 'Comparing…', async () => {
    if (!a || !b || a === b) throw new Error('Pick two different scans.');
    const r = await api(`/compare?a=${a}&b=${b}`);
    const list = (title, rows, kind) => h('div', { class: 'card' }, h('h3', {}, `${title} (${rows.length})`), rows.length ? h('ul', { class: 'small' }, rows.slice(0, 50).map(x => h('li', {}, sevBadge(x.severity), ' ', x.title, ' · ', h('span', { class: 'mono' }, x.resource), x.namespace ? ` (${x.namespace})` : ''))) : h('p', { class: 'muted' }, 'None.'));
    clear(out).append(!r.same_cluster ? banner('warn', 'These scans are from different clusters.') : null, h('p', {}, `Score ${r.score.a ?? '—'} → ${r.score.b ?? '—'} · unchanged findings: ${r.unchanged}`), h('div', { class: 'grid g2' }, list('New in the later scan', r.new), list('Resolved since the earlier scan', r.resolved)));
  });
  const opt = (v) => h('select', { 'aria-label': v === 'a' ? 'Earlier scan' : 'Later scan', onchange: e => { if (v === 'a') a = e.target.value; else b = e.target.value; } }, [h('option', { value: '' }, v === 'a' ? 'Earlier scan…' : 'Later scan…'), ...items.map(s => h('option', { value: s.id }, `${when(s.started)} · ${s.profile}${s.source === 'demo' ? ' · DEMO' : ''}`))]);
  if (!items.length) return empty('🕘', 'No scan history', forRole('Completed scans of this cluster appear here.'), runScanLink());
  return h('div', { class: 'stack' }, h('h1', {}, 'Scan history'),
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Started', 'Cluster', 'Profile', 'Status', 'Score', 'Coverage', 'Findings', ''].map(x => h('th', {}, x)))),
      h('tbody', {}, items.map(s => h('tr', {}, h('td', {}, when(s.started), s.source === 'demo' ? h('span', { class: 'chip yellow', style: 'margin-left:6px' }, 'DEMO') : null), h('td', {}, s.cluster_name || '—'), h('td', {}, s.profile), h('td', {}, s.status), h('td', {}, s.summary?.score?.score ?? '—'), h('td', {}, s.summary?.score ? s.summary.score.coverage + '%' : '—'), h('td', {}, s.summary?.total_findings ?? '—'),
        h('td', {}, h('div', { class: 'row' }, h('a', { class: 'btn small', href: '#/findings?scan=' + s.id }, 'Open'), h('a', { class: 'btn small', href: `/api/scans/${s.id}/export.json`, download: '' }, 'JSON'),
          isAdmin() && h('button', { class: 'btn small ghost', 'aria-label': 'Delete scan', onclick: guard(async () => { if (!confirm('Delete this scan from history?')) return; await api(`/scans/${s.id}/delete`, {}); render(); }) }, 'Delete')))))))),
    h('div', { class: 'card stack' }, h('h2', {}, 'Compare two scans'), h('div', { class: 'row' }, opt('a'), opt('b'), cmp), out));
}

const PAGES = { connect: connectPage, overview: overviewPage, services: servicesPage, monitoring: monitoringPage, namespaces: namespacesPage, pods: podsPage, scan: scanPage, findings: findingsPage, coverage: coveragePage, history: historyPage, users: usersPage };

// ---------------------------------------------------------------- page: users (admin)
function secretDialog(title, username, password) {
  const d = $('#dlg');
  clear(d).append(h('div', { class: 'head' }, h('h2', { id: 'dlg-title', style: 'margin:0' }, title)),
    h('div', { class: 'body stack' }, h('p', {}, `Temporary password for ${username}. It is shown only once and is not stored anywhere readable. Share it securely; they must choose their own password at first sign-in.`), copyable(password),
      h('div', {}, h('button', { class: 'btn primary', onclick: () => d.close() }, 'Done'))));
  d.showModal();
}
async function usersPage() {
  const { items } = await api('/users'); const me = state.user.username;
  const name = h('input', { id: 'nu', autocomplete: 'off', required: true, minlength: 3, maxlength: 32, placeholder: 'e.g. alice' });
  const role = h('select', { id: 'nr' }, h('option', { value: 'viewer' }, 'Viewer: read scan reports only'), h('option', { value: 'admin' }, 'Administrator: full access'));
  const pw = h('input', { id: 'np', type: 'password', autocomplete: 'new-password', placeholder: 'Leave empty to generate one' });
  const add = h('button', { class: 'btn primary', type: 'submit' }, 'Add user');
  const create = async e => { e.preventDefault(); await busy(add, 'Adding…', async () => {
    const n = name.value.trim().toLowerCase(), r = await api('/users', { username: n, role: role.value, password: pw.value || undefined });
    name.value = ''; pw.value = '';
    if (r.temporary_password) secretDialog('User created', n, r.temporary_password); else toast(`${n} created. They must change the password you set at first sign-in.`);
    render();
  })(); };
  const act = (u, path, body, msg) => guard(async () => { const r = await api(`/users/${u.username}/${path}`, body); if (r.temporary_password) secretDialog('Password reset', u.username, r.temporary_password); else toast(msg); render(); });
  const row = u => {
    const self = u.username === me;
    return h('tr', {}, h('td', {}, u.username, self ? h('span', { class: 'muted small' }, ' (you)') : null),
      h('td', {}, self ? h('span', { class: 'chip coral' }, u.role) : h('select', { 'aria-label': `Role of ${u.username}`, onchange: e => guard(async () => { try { await api(`/users/${u.username}/update`, { role: e.target.value }); toast('Role updated.'); } finally { render(); } })() },
        ['viewer', 'admin'].map(r => h('option', { value: r, selected: r === u.role }, r)))),
      h('td', {}, u.disabled ? h('span', { class: 'chip orange' }, 'Disabled') : h('span', { class: 'chip mint' }, 'Active'), u.must_change ? h('span', { class: 'chip yellow', style: 'margin-left:6px', title: 'Has not chosen their own password yet' }, 'Temporary password') : null),
      h('td', {}, u.last_login ? when(u.last_login) : 'never'),
      h('td', {}, self ? null : h('div', { class: 'row' },
        h('button', { class: 'btn small', onclick: () => { if (confirm(`Reset the password of ${u.username}? Their current password stops working and all their sessions end.`)) act(u, 'reset-password', {})(); } }, 'Reset password'),
        h('button', { class: 'btn small', onclick: act(u, 'update', { disabled: !u.disabled }, u.disabled ? 'User enabled.' : 'User disabled. Their sessions ended.') }, u.disabled ? 'Enable' : 'Disable'),
        h('button', { class: 'btn small ghost', onclick: () => { if (confirm(`Delete ${u.username}? This cannot be undone.`)) act(u, 'delete', {}, 'User deleted.')(); } }, 'Delete'))));
  };
  return h('div', { class: 'stack' }, h('h1', {}, 'Users'),
    h('p', { class: 'muted' }, 'Administrators can connect clusters, run scans and manage users. Viewers can only read scan reports (overview, findings, coverage, history); they cannot see or change anything under Connect.'),
    h('form', { class: 'card stack', onsubmit: create }, h('h2', {}, 'Add a user'),
      h('div', { class: 'row', style: 'align-items:flex-end' }, h('label', { class: 'field', for: 'nu' }, 'Username', name), h('label', { class: 'field', for: 'nr' }, 'Role', role), h('label', { class: 'field', for: 'np' }, 'Temporary password', pw), add),
      h('p', { class: 'small muted' }, 'Usernames: 3 to 32 characters (letters, digits, dot, dash, underscore). Passwords: at least 10 characters. The user must choose their own password at first sign-in.')),
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'Status', 'Last sign-in', ''].map(x => h('th', {}, x)))), h('tbody', {}, items.map(row)))));
}

// ---------------------------------------------------------------- login, password change & boot
const field = (label, input) => h('label', { class: 'field' }, label, input);
function showLogin(message) {
  document.body.dataset.auth = 'out'; state.user = null; state.conn = null; clear($('#nav')); $('#session').hidden = true;
  if ($('#dlg').open) $('#dlg').close();
  const user = h('input', { type: 'text', autocomplete: 'username', required: true, autocapitalize: 'none', spellcheck: 'false' });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Sign in');
  const go = async e => { e.preventDefault(); await busy(btn, 'Signing in…', async () => { await api('/login', { username: user.value, password: pass.value }); location.hash = ''; location.reload(); })(); };
  clear($('#main')).append(h('div', { class: 'login card stack' },
    h('h1', {}, 'Sign in to KubeShield'), message ? banner('warn', message) : null,
    h('form', { class: 'stack', onsubmit: go }, field('Username', user), field('Password', pass), btn),
    h('p', { class: 'small muted' }, 'First time? With Docker the administrator password is printed once in ', h('code', {}, 'docker compose logs kubeshield'), '. With Helm, the install notes show how to read it from its Secret.')));
  user.focus();
}
function passwordForm(forced, done) {
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true }), nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 }), again = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Change password');
  const go = async e => { e.preventDefault(); await busy(btn, 'Saving…', async () => {
    if (nw.value !== again.value) throw new Error('The new passwords do not match.');
    await api('/password', { current_password: cur.value, new_password: nw.value }); toast('Password changed.'); done();
  })(); };
  return h('form', { class: 'stack', onsubmit: go }, forced ? banner('warn', 'You are using a temporary password. Choose your own to continue.') : null,
    field(forced ? 'Temporary password' : 'Current password', cur), field('New password (at least 10 characters)', nw), field('Repeat new password', again), btn,
    h('p', { class: 'small muted' }, 'Changing your password signs you out of all your other sessions.'));
}
function showChangePassword(forced) {
  if (forced) {
    document.body.dataset.auth = 'out'; clear($('#nav'));
    clear($('#main')).append(h('div', { class: 'login card stack' }, h('h1', {}, 'Choose a new password'), passwordForm(true, () => location.reload()),
      h('button', { class: 'btn small ghost', onclick: guard(async () => { await api('/logout', {}); location.hash = ''; location.reload(); }) }, 'Sign out')));
    return;
  }
  const d = $('#dlg');
  clear(d).append(h('div', { class: 'head' }, h('h2', { id: 'dlg-title', style: 'margin:0' }, 'Change password')), h('div', { class: 'body' }, passwordForm(false, () => d.close())));
  d.showModal();
}
async function boot() {
  applyTheme(document.documentElement.dataset.theme, false);
  $('#theme').addEventListener('click', () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark', true));
  $('#menu').addEventListener('click', () => { const o = $('#nav').classList.toggle('open'); $('#menu').setAttribute('aria-expanded', String(o)); });
  $('#dlg').addEventListener('click', e => { if (e.target === $('#dlg')) $('#dlg').close(); });
  window.addEventListener('hashchange', () => { if (state.user && document.body.dataset.auth === 'in') render(); });
  try {
    state.config = await api('/config');
    if (!state.config.authenticated) return showLogin();
    state.user = state.config.user;
    if (state.user.must_change) return showChangePassword(true);
    state.conn = state.config.connection || null;
  } catch (e) { return clear($('#main')).append(banner('err', 'Could not reach the KubeShield API: ' + e.message)); }
  document.body.dataset.auth = 'in'; renderSession(); render();
}
boot();
