'use strict';
/* Service map and monitoring pages (loaded before app.js; uses its helpers at call time). */

const fmtCpu = v => v == null ? '—' : v < 1 ? `${Math.round(v * 1000)}m` : `${v.toFixed(2)} cores`;
const fmtMem = v => v == null ? '—' : v >= 2 ** 30 ? `${(v / 2 ** 30).toFixed(2)} GiB` : `${Math.round(v / 2 ** 20)} MiB`;
const scopedNs = () => state.conn?.method === 'in-cluster' ? state.conn.details.namespace : null;

/* Namespace picker: fixed for in-cluster installs (and for viewers, who cannot list namespaces). */
async function namespaceChoice() {
  if (!isAdmin() || scopedNs()) return { ns: scopedNs() || '', select: null };
  const names = (await api('/namespaces')).items.map(n => n.name);
  let ns = sessionStorage.getItem('ks-pod-ns'); if (!names.includes(ns)) ns = names.includes('default') ? 'default' : names[0];
  const select = h('select', { 'aria-label': 'Namespace', onchange: e => { sessionStorage.setItem('ks-pod-ns', e.target.value); render(); } }, names.map(n => h('option', { value: n, selected: n === ns }, n)));
  return { ns, select: h('label', { class: 'row' }, 'Namespace', select) };
}

/* Re-run `load` while this page is open; render() clears the timer on navigation. */
function every(page, ms, load) {
  clearInterval(state.poll);
  const timer = setInterval(() => { if (route() !== page) return clearInterval(timer); load().catch(e => { clearInterval(timer); fail(e); }); }, ms);
  state.poll = timer;
}

// ---------------------------------------------------------------- monitoring
function lineChart(title, points, key, format, reference, whole) {  // one series, one axis; gaps where nothing was measured
  const W = 460, H = 170, L = 62, R = 10, T = 12, B = 24;
  const values = points.map(p => p[key]), known = values.filter(v => v != null);
  if (!known.length) return h('div', { class: 'card' }, h('h2', {}, title), h('p', { class: 'muted' }, 'No measurements yet.'));
  const peak = Math.max(...known), ref = reference && reference.value <= peak * 4 ? reference : null;  // a far-off limit would flatten the line
  const top = Math.max(peak, ref ? ref.value : 0) * 1.15 || 1, max = whole ? 2 * Math.ceil(top / 2) : top;  // whole: integer axis labels
  const t0 = points[0].t, span = points[points.length - 1].t - t0 || 1;
  const x = p => L + (p.t - t0) / span * (W - L - R), y = v => H - B - v / max * (H - T - B);
  const runs = [[]];
  points.forEach(p => p[key] == null ? runs.push([]) : runs[runs.length - 1].push(`${x(p)},${y(p[key])}`));
  const cross = S('line', { y1: T, y2: H - B, class: 'cross', visibility: 'hidden' }), dot = S('circle', { r: 4, class: 'series-dot', visibility: 'hidden' });
  const tip = h('p', { class: 'small muted', 'aria-live': 'off' }, `Now: ${format(values[values.length - 1])}${reference ? ` · ${reference.label}: ${format(reference.value)}` : ''}`);
  const rest = tip.textContent, clock = t => new Date(t * 1000).toLocaleTimeString();
  const svg = S('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': `${title} over time. Latest ${format(values[values.length - 1])}, peak ${format(peak)}.` },
    [0, 0.5, 1].map(f => [S('line', { x1: L, x2: W - R, y1: y(max * f), y2: y(max * f), class: 'gridline' }), S('text', { x: L - 8, y: y(max * f) + 4, 'text-anchor': 'end', class: 'axis' }, f ? format(max * f) : '0')]),
    S('text', { x: L, y: H - 6, class: 'axis' }, clock(t0)), S('text', { x: W - R, y: H - 6, 'text-anchor': 'end', class: 'axis' }, clock(t0 + span)),
    ref ? S('line', { x1: L, x2: W - R, y1: y(ref.value), y2: y(ref.value), class: 'reference' }) : null,
    runs.filter(r => r.length).map(r => r.length > 1 ? S('polyline', { class: 'series', points: r.join(' ') }) : S('circle', { class: 'series-dot', r: 2.5, cx: r[0].split(',')[0], cy: r[0].split(',')[1] })),
    cross, dot);
  svg.addEventListener('pointermove', e => {
    const box = svg.getBoundingClientRect(), px = (e.clientX - box.left) / box.width * W;
    const p = points.reduce((a, b) => Math.abs(x(b) - px) < Math.abs(x(a) - px) ? b : a);
    cross.setAttribute('x1', x(p)); cross.setAttribute('x2', x(p)); cross.setAttribute('visibility', 'visible');
    dot.setAttribute('visibility', p[key] == null ? 'hidden' : 'visible'); if (p[key] != null) { dot.setAttribute('cx', x(p)); dot.setAttribute('cy', y(p[key])); }
    tip.textContent = `${clock(p.t)}: ${format(p[key])}`;
  });
  svg.addEventListener('pointerleave', () => { cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); tip.textContent = rest; });
  return h('div', { class: 'card' }, h('h2', {}, title), svg, tip);
}

function meter(value, limit, format) {
  if (value == null) return h('span', { class: 'muted' }, '—');
  if (!limit) return h('div', {}, format(value), h('div', { class: 'small muted' }, 'no limit set'));
  const pct = Math.round(100 * value / limit);
  return h('div', { style: 'min-width:150px' }, `${format(value)} / ${format(limit)}`,
    h('div', { class: 'bar', 'aria-hidden': 'true' }, h('i', { class: pct >= 90 ? 'hot' : 'ok', style: `width:${Math.min(100, Math.max(2, pct))}%` })),
    h('div', { class: 'small muted' }, `${pct}% of limit${pct >= 90 ? ' ⚠ near the limit' : ''}`));
}

async function monitoringPage() {
  const { ns, select } = await namespaceChoice();
  const out = h('div', { class: 'stack' });
  const sum = (pods, k) => pods.length && pods.every(p => p[k] != null) ? pods.reduce((a, p) => a + p[k], 0) : null;
  const load = async () => {
    const d = await api('/monitor?namespace=' + encodeURIComponent(ns));
    if (d.denied) return clear(out).append(banner('warn', 'Pods could not be read: ' + d.error));
    const t = d.totals, cpuReq = sum(d.pods, 'cpu_request'), memReq = sum(d.pods, 'mem_request');
    const tile = (v, l) => h('div', { class: 'card stat' }, h('span', { class: 'v' }, v), h('span', { class: 'l' }, l));
    clear(out).append(...[
      d.metrics ? null : banner('warn', h('b', {}, 'No CPU or memory data. '), d.metrics_error, ' Pod status and restarts below are live.'),
      h('div', { class: 'grid g4' }, tile(`${t.healthy}/${t.pods}`, t.healthy === t.pods ? '✓ pods healthy' : '⚠ pods healthy'), tile(t.restarts, 'container restarts'), tile(fmtCpu(t.cpu), 'CPU in use'), tile(fmtMem(t.memory), 'memory in use')),
      h('div', { class: 'grid g2' }, lineChart('CPU', d.history, 'cpu', fmtCpu, cpuReq ? { label: 'requested', value: cpuReq } : null),
        lineChart('Memory', d.history, 'memory', fmtMem, memReq ? { label: 'requested', value: memReq } : null)),
      h('div', { class: 'grid g2' }, lineChart('Healthy pods', d.history, 'healthy', v => v == null ? '—' : String(Math.round(v)), { label: 'total pods', value: t.pods }, true),
        lineChart('Container restarts', d.history, 'restarts', v => v == null ? '—' : String(Math.round(v)), null, true)),
      !d.pods.length ? empty('📦', 'No pods', `Namespace "${ns}" has no pods.`) : h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Pod', 'Status', 'Ready', 'Restarts', 'CPU', 'Memory'].map(x => h('th', {}, x)))),
        h('tbody', {}, d.pods.map(p => h('tr', {}, h('td', {}, h('b', {}, p.name), h('div', { class: 'small muted' }, `${p.kind}/${p.workload}`)),
          h('td', {}, h('span', { class: 'chip ' + (p.healthy ? 'mint' : 'coral') }, `${p.healthy ? '✓' : '✕'} ${p.status}`)), h('td', {}, `${p.ready}/${p.containers}`), h('td', { class: 'num' }, p.restarts),
          h('td', {}, meter(p.cpu, p.cpu_limit, fmtCpu)), h('td', {}, meter(p.memory, p.mem_limit, fmtMem))))))),
      h('p', { class: 'small muted' }, `Sampled every ${d.interval}s. Up to one hour of history is kept in memory and is lost when KubeShield restarts. Network and disk use are not available from the Kubernetes API.`)].filter(Boolean));
  };
  await load();
  every('monitoring', 10000, load);
  return h('div', { class: 'stack' }, h('div', { class: 'row' }, h('h1', { class: 'grow' }, 'Monitoring' + (ns ? ` · ${ns}` : '')), select), out);
}

// ---------------------------------------------------------------- service map
const SVC_STATE = { ok: ['✓', 'ok', 'all pods ready'], degraded: ['⚠', 'warn', 'some pods not ready'], down: ['✕', 'bad', 'no ready pods'], external: ['↗', 'none', 'no selector'] };

async function latestFindings(ns) {
  const done = (await api('/scans')).items.find(x => ['completed', 'partial'].includes(x.status));
  if (!done) return null;
  const r = await api(`/scans/${done.id}/findings?namespace=${encodeURIComponent(ns)}&limit=200`);
  const by = {};
  r.items.forEach(f => (by[f.resource] = by[f.resource] || []).push(f));
  return by;
}

function nodeDialog(title, facts, findings) {
  const d = $('#dlg');
  clear(d).append(h('div', { class: 'head' }, h('h2', { id: 'dlg-title', class: 'grow', style: 'margin:0' }, title), h('button', { class: 'icon-btn', 'aria-label': 'Close', onclick: () => d.close() }, '✕')),
    h('div', { class: 'body stack' }, facts, h('h3', {}, 'Findings and suggested fixes'),
      findings == null ? h('p', { class: 'muted' }, 'No finished scan yet.') : !findings.length ? h('p', { class: 'muted' }, 'The latest scan has no findings for this object.') :
        findings.map(f => h('button', { class: 'choice', style: 'width:100%;text-align:left;color:inherit;font:inherit', onclick: () => { d.close(); showFinding(f); } }, sevBadge(f.severity), h('span', {}, f.title, h('div', { class: 'small muted' }, f.remediation.text))))));
  d.showModal();
}

function serviceMap(t, findings) {
  const W = 230, H = 54, GAP = 14, X = { ingress: 0, service: 300, workload: 600 };
  const order = [...new Set([...t.services.flatMap(s => s.targets), ...t.workloads.map(w => w.id)])];
  const nodes = [], edges = [], pos = {};
  const add = (col, id, row, name, sub, kind, facts, resource) => {
    pos[id] = { x: X[col], y: 34 + row * (H + GAP) };
    const found = findings ? findings[resource] || [] : null, n = found?.length || 0;
    const open = () => nodeDialog(resource, facts, found), label = name.length > 26 ? name.slice(0, 25) + '…' : name;
    nodes.push(S('g', { class: `node ${kind}`, transform: `translate(${pos[id].x},${pos[id].y})`, role: 'button', tabindex: '0', 'aria-label': `${resource}: ${sub}${n ? `, ${n} findings` : ''}. Open details`, onclick: open, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } } },
      S('title', {}, resource), S('rect', { width: W, height: H, rx: 10 }), S('text', { x: 12, y: 22, class: 'name' }, label), S('text', { x: 12, y: 42, class: 'axis' }, sub),
      n ? S('text', { x: W - 10, y: 42, 'text-anchor': 'end', class: 'axis badge' }, `⚠ ${n}`) : null));
  };
  const link = (a, b) => { if (!pos[a] || !pos[b]) return; const x1 = pos[a].x + W, y1 = pos[a].y + H / 2, x2 = pos[b].x, y2 = pos[b].y + H / 2; edges.push(S('path', { class: 'edge', d: `M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2},${y2}` })); };
  const list = items => h('ul', {}, items.map(i => h('li', {}, i)));
  t.ingresses.forEach((i, r) => add('ingress', 'i:' + i.name, r, i.name, `${i.hosts[0] || 'any host'} · ${i.tls ? 'TLS' : 'no TLS'}`, i.tls ? 'ok' : 'warn',
    list([`Hosts: ${i.hosts.join(', ') || 'any'}`, `TLS: ${i.tls ? 'yes' : 'no'}`, `Sends to: ${i.services.join(', ') || 'nothing'}`]), 'Ingress/' + i.name));
  t.services.forEach((s, r) => { const [icon, kind, words] = SVC_STATE[s.state]; add('service', 's:' + s.name, r, s.name, `${icon} ${s.type} :${s.ports.join(',')} · ${s.state === 'external' ? words : `${s.ready}/${s.pods} ready`}`, kind,
    list([`Type: ${s.type}`, `Ports: ${s.ports.join(', ')}`, `State: ${words}`, `Workloads: ${s.targets.join(', ') || 'none'}`]), 'Service/' + s.name); });
  order.forEach((id, r) => { const w = t.workloads.find(x => x.id === id), n = w.pods.length; add('workload', 'w:' + id, r, w.name, `${w.healthy === n ? '✓' : w.healthy ? '⚠' : '✕'} ${w.kind} · ${w.healthy}/${n} ready${w.restarts ? ` · ${w.restarts} restarts` : ''}`,
    w.healthy === n ? 'ok' : w.healthy ? 'warn' : 'bad', list(w.pods.map(p => `${p.name}: ${p.status}, ${p.ready}/${p.containers} ready, ${p.restarts} restarts`)), id); });
  t.ingresses.forEach(i => i.services.forEach(s => link('i:' + i.name, 's:' + s)));
  t.services.forEach(s => s.targets.forEach(w => link('s:' + s.name, 'w:' + w)));
  const height = 34 + Math.max(1, t.ingresses.length, t.services.length, order.length) * (H + GAP);
  return h('div', { class: 'table-wrap' }, S('svg', { class: 'map', viewBox: `0 0 ${X.workload + W} ${height}`, width: X.workload + W, height, role: 'group', 'aria-label': 'Service map' },
    [['Ingress', X.ingress], ['Service', X.service], ['Workload', X.workload]].map(([l, x]) => S('text', { x, y: 18, class: 'axis' }, l)), edges, nodes));
}

async function servicesPage() {
  const { ns, select } = await namespaceChoice();
  const out = h('div', { class: 'stack' });
  let seen = '';
  const load = async () => {
    const [t, findings] = await Promise.all([api('/topology?namespace=' + encodeURIComponent(ns)), latestFindings(ns)]);
    const next = JSON.stringify([t, findings && Object.keys(findings).sort().map(k => [k, findings[k].length])]);
    if (next === seen) return; seen = next;  // redraw only on change, so focus is not lost
    clear(out).append(...[t.denied.length ? banner('warn', `Could not read: ${t.denied.join(', ')}. The map is incomplete.`) : null,
      t.services.length || t.workloads.length ? serviceMap(t, findings) : empty('🕸️', 'Nothing to draw', `Namespace "${ns}" has no services or running pods.`),
      h('p', { class: 'small muted' }, 'Lines show which Ingress routes to which Service, and which workloads each Service selects. It reflects the configuration, not measured network traffic. Select a box for details and suggested fixes.')].filter(Boolean));
  };
  await load();
  every('services', 10000, load);
  return h('div', { class: 'stack' }, h('div', { class: 'row' }, h('h1', { class: 'grow' }, 'Service map' + (ns ? ` · ${ns}` : '')), select), out);
}
