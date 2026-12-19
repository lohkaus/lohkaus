// Flow map: interactive graph of observed flows (GET /graph).
import { api, getSources } from '../api.js';
import { html, setHTML, fmtNum, fmtBytes, fmtCompact, fmtPort, loading, emptyState, toastError, actionBadge, debounce } from '../util.js';
import { hasCytoscape, createCy, buildElements, runLayout, highlight, exportPng, edgeKind, collapseExternal } from '../graph.js';

export const fullBleed = true;

const MIN_STEPS = [0, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 50000, 100000];
const state = JSON.parse(localStorage.getItem('netflowviz.map') || 'null') || {
  level: 'application', action: 'all', minIdx: 0, source: '', external: 'group', colorBy: 'zone', groupBy: 'none', search: '',
};
if (!['hide', 'group', 'each'].includes(state.external)) state.external = 'group';
const save = () => localStorage.setItem('netflowviz.map', JSON.stringify(state));

let cy = null;
let graph = null;
let reqSeq = 0;

function seg(name, value, options) {
  return html`<div class="seg" role="group" data-seg="${name}">${options.map(([v, l]) => html`<button type="button" data-v="${v}" class="${v === value ? 'active' : ''}">${l}</button>`)}</div>`;
}

export async function render(el) {
  setHTML(el, html`
    <div class="map-toolbar" id="map-toolbar">
      <label class="field">Level ${seg('level', state.level, [['application', 'Applications'], ['endpoint', 'Endpoints']])}</label>
      <label class="field">Action ${seg('action', state.action, [['all', 'All'], ['allow', 'Allow'], ['deny', 'Deny']])}</label>
      <label class="field">Min connections <span class="range"><input type="range" id="min-conn" min="0" max="${MIN_STEPS.length - 1}" step="1" value="${state.minIdx}"><output id="min-out">${fmtCompact(MIN_STEPS[state.minIdx])}</output></span></label>
      <label class="field">Source <select id="source"><option value="">All sources</option></select></label>
      <label class="field">Colour by ${seg('colorBy', state.colorBy, [['zone', 'Zone'], ['subnet', 'Subnet']])}</label>
      <label class="field">Group by ${seg('groupBy', state.groupBy, [['none', 'None'], ['zone', 'Zone'], ['subnet', 'Subnet']])}</label>
      <label class="field">External ${seg('external', state.external, [['hide', 'Hide'], ['group', 'Group'], ['each', 'Each IP']])}</label>
    </div>
    <div class="map-body">
      <div class="graph-wrap">
        <div class="cy" id="cy"></div>
        <div class="graph-tools">
          <input type="search" id="search" placeholder="Search app, IP, zone…" value="${state.search}" aria-label="Search nodes" style="width:190px;height:26px;padding:0 8px;box-shadow:var(--shadow)">
          <button class="btn small" id="fit" title="Fit graph to view">⤢ Fit</button>
          <button class="btn small" id="relayout" title="Re-run layout">↻ Relayout</button>
          <button class="btn small" id="png" title="Download PNG">⇩ PNG</button>
        </div>
        <div class="graph-overlay" id="overlay">${loading('Loading graph…')}</div>
        <div class="graph-stats hidden" id="gstats"></div>
        <div class="legend hidden" id="legend"></div>
      </div>
      <aside class="panel hidden" id="panel"></aside>
    </div>`);

  const tb = el.querySelector('#map-toolbar');
  tb.querySelectorAll('[data-seg]').forEach((g) => {
    g.addEventListener('click', (ev) => {
      const b = ev.target.closest('button[data-v]');
      if (!b) return;
      g.querySelectorAll('button').forEach((x) => x.classList.toggle('active', x === b));
      const key = g.dataset.seg;
      state[key] = b.dataset.v;
      save();
      if (key === 'level' || key === 'action' || (key === 'external' && (state.external === 'hide' || graph?.externalHidden))) load(el);
      else redraw(el, true);
    });
  });
  const minIn = el.querySelector('#min-conn');
  const reloadDebounced = debounce(() => load(el), 350);
  minIn.addEventListener('input', () => {
    state.minIdx = Number(minIn.value);
    el.querySelector('#min-out').textContent = fmtCompact(MIN_STEPS[state.minIdx]);
    save();
    reloadDebounced();
  });
  const srcSel = el.querySelector('#source');
  srcSel.addEventListener('change', () => { state.source = srcSel.value; save(); load(el); });
  const search = el.querySelector('#search');
  search.addEventListener('input', debounce(() => {
    state.search = search.value; save();
    if (cy) {
      const n = highlight(cy, state.search);
      if (state.search && !n) el.querySelector('#gstats').textContent = 'No match';
      else updateStats(el);
    }
  }, 250));
  el.querySelector('#fit').onclick = () => cy && cy.animate({ fit: { padding: 40 }, duration: 250 });
  el.querySelector('#relayout').onclick = () => cy && runLayout(cy, { randomize: true });
  el.querySelector('#png').onclick = () => cy && exportPng(cy, `flowmap-${state.level}.png`);

  getSources().then((list) => {
    for (const s of list || []) {
      const o = document.createElement('option');
      o.value = s.name; o.textContent = s.name;
      if (s.name === state.source) o.selected = true;
      srcSel.appendChild(o);
    }
  }).catch(toastError);

  if (!hasCytoscape()) {
    setHTML(el.querySelector('#overlay'), emptyState('Graph library not loaded', 'Check that /static/vendor/cytoscape.min.js is served.'));
    return () => {};
  }
  cy = createCy(el.querySelector('#cy'));
  cy.on('tap', 'node', (evt) => { if (!evt.target.data('isGroup')) showNode(el, evt.target); });
  cy.on('tap', 'edge', (evt) => showEdge(el, evt.target));
  cy.on('tap', (evt) => { if (evt.target === cy) closePanel(el); });

  await load(el);
  return () => { if (cy) { cy.destroy(); cy = null; } graph = null; };
}

async function load(el) {
  const seq = ++reqSeq;
  const overlay = el.querySelector('#overlay');
  setHTML(overlay, loading('Loading graph…'));
  try {
    const g = await api.get('/graph', {
      level: state.level, action: state.action, min_connections: MIN_STEPS[state.minIdx],
      source: state.source, include_external: state.external !== 'hide',
    });
    if (seq !== reqSeq || !cy) return;
    graph = g || { nodes: [], edges: [] };
    graph.externalHidden = state.external === 'hide';
    redraw(el, false);
  } catch (e) {
    if (seq !== reqSeq) return;
    setHTML(overlay, emptyState('Could not load the graph', e.message));
    toastError(e);
  }
}

function redraw(el, keepPositions) {
  if (!cy || !graph) return;
  const overlay = el.querySelector('#overlay');
  closePanel(el);
  const shown = state.external === 'group' ? collapseExternal(graph) : graph;
  const { elements, scale } = buildElements(shown, { colorBy: state.colorBy, groupBy: state.groupBy });
  const oldPos = keepPositions && state.groupBy === 'none' ? new Map(cy.nodes().map((n) => [n.id(), { ...n.position() }])) : null;
  cy.elements().remove();
  cy.add(elements);
  if (!graph.nodes || !graph.nodes.length) {
    setHTML(overlay, emptyState(MIN_STEPS[state.minIdx] || state.source || state.action !== 'all' ? 'No flows match these filters' : 'No flows yet',
      html`Lower the minimum-connections filter, or import a file on the <a href="#/import">Import</a> page / run <code>netflowviz sample</code>.`));
  } else setHTML(overlay, '');
  if (oldPos && cy.nodes().every((n) => n.data('isGroup') || oldPos.has(n.id()))) {
    cy.nodes().forEach((n) => { const p = oldPos.get(n.id()); if (p) n.position(p); });
  } else {
    runLayout(cy);
  }
  renderLegend(el, scale);
  updateStats(el);
  if (state.search) highlight(cy, state.search);
}

function updateStats(el) {
  const s = el.querySelector('#gstats');
  if (!graph || !graph.nodes?.length) { s.classList.add('hidden'); return; }
  const n = cy.nodes().filter((x) => !x.data('isGroup')).length;
  // (collapsed external counts as one node)
  s.classList.remove('hidden');
  s.textContent = `${fmtNum(n)} nodes · ${fmtNum(cy.edges().length)} edges`;
}

function renderLegend(el, scale) {
  const lg = el.querySelector('#legend');
  if (!graph || !graph.nodes?.length) { lg.classList.add('hidden'); return; }
  const types = new Set(cy.nodes().map((n) => n.data('type')));
  const label = state.colorBy === 'zone' ? 'Zone' : 'Current subnet';
  const hasUnassigned = graph.nodes.some((n) => n.type !== 'external' && !(state.colorBy === 'zone' ? n.zone : n.subnet));
  setHTML(lg, html`
    <div class="lg-sec"><h4>${label}</h4>
    ${scale.entries.length ? scale.entries.map(([k, c]) => html`<div class="row"><span class="dot" style="background:${c}"></span>${k}</div>`) : html`<div class="row faint">none known</div>`}
    ${scale.folded || hasUnassigned ? html`<div class="row"><span class="dot" style="background:${scale.other}"></span>${scale.folded ? `other (${scale.folded} more)` : ''}${scale.folded && hasUnassigned ? ' / ' : ''}${hasUnassigned ? 'not set' : ''}</div>` : ''}</div>
    <div class="lg-sec"><h4>Edges</h4>
    <div class="row"><span class="sw-line"></span>allow</div>
    <div class="row"><span class="sw-line" style="border-top:3px dashed var(--edge-deny)"></span>deny</div>
    <div class="row"><span class="sw-line" style="border-color:var(--edge-mixed)"></span>allow + deny</div>
    <div class="row faint">width ~ log(connections)</div></div>
    <div class="lg-sec"><h4>Nodes</h4>
    <div class="row"><span class="dot" style="border:3px double var(--edge-hi);width:14px;height:14px;margin-right:0"></span>⟲ n intra-app</div>
    ${types.has('unmapped') ? html`<div class="row"><span class="dot" style="border-radius:3px;border:2px dashed var(--text-3);margin-right:0"></span>unmapped</div>` : ''}
    ${types.has('external') ? html`<div class="row"><span class="dot" style="transform:rotate(45deg);border-radius:1px;background:var(--text-3);opacity:.6;margin-right:0"></span>external</div>` : ''}</div>`);
  lg.classList.remove('hidden');
}

function closePanel(el) {
  const p = el.querySelector('#panel');
  if (p && !p.classList.contains('hidden')) { p.classList.add('hidden'); setHTML(p, ''); if (cy) cy.resize(); }
  if (cy) cy.elements().unselect();
}

function openPanel(el, content) {
  const p = el.querySelector('#panel');
  setHTML(p, html`<button class="btn ghost small close" type="button" aria-label="Close panel">✕</button>${content}`);
  p.querySelector('.close').onclick = () => closePanel(el);
  if (p.classList.contains('hidden')) { p.classList.remove('hidden'); if (cy) cy.resize(); }
  return p;
}

function peersOf(node) {
  const peers = new Map();
  node.connectedEdges().forEach((e) => {
    const other = e.source().id() === node.id() ? e.target() : e.source();
    const dir = e.source().id() === node.id() ? 'out' : 'in';
    const k = other.id();
    const cur = peers.get(k) || { label: other.data('label'), out: 0, in: 0 };
    cur[dir] += e.data('raw').connections || 0;
    peers.set(k, cur);
  });
  return Array.from(peers.values()).sort((a, b) => b.out + b.in - (a.out + a.in)).slice(0, 10);
}

async function showNode(el, node) {
  const d = node.data();
  const r = d.raw || {};
  const ip = r.ip || (String(d.id).startsWith('ip:') ? String(d.id).slice(3) : null);
  const peers = peersOf(node);
  const flowQuery = r.application && (r.type === 'application' || state.level === 'application') ? { application: r.application } : ip ? { ip } : { application: r.application };
  const p = openPanel(el, html`
    <h2>${d.label}</h2>
    <div style="margin:-4px 0 10px"><span class="badge accent">${r.type || 'node'}</span></div>
    <dl class="kv">
      <dt>Application</dt><dd>${r.application || html`<span class="faint">unassigned</span>`}</dd>
      <dt>Zone</dt><dd>${r.zone || '–'}</dd>
      <dt>Subnet</dt><dd class="mono">${r.subnet || '–'}</dd>
      ${ip ? html`<dt>IP</dt><dd class="mono">${ip}</dd>` : ''}
      ${!ip && r.ips && r.ips.length ? html`<dt>IPs</dt><dd class="mono small">${r.ips.slice(0, 12).join(', ')}${r.ips.length > 12 ? ` … +${r.ips.length - 12}` : ''}</dd>` : ''}
      ${r.endpoint_count !== undefined && r.endpoint_count !== null ? html`<dt>Endpoints</dt><dd>${fmtNum(r.endpoint_count)}</dd>` : ''}
      <dt>Connections</dt><dd>${fmtNum(r.connections)}</dd>
      <dt>Traffic</dt><dd>${fmtBytes(r.bytes)}</dd>
      ${d.intra ? html`<dt>Intra-app</dt><dd>${fmtNum(d.intra)} connections</dd>` : ''}
    </dl>
    <section><h3>Top peers</h3>
      ${peers.length ? html`<table class="tbl"><thead><tr><th>Peer</th><th class="num">Out</th><th class="num">In</th></tr></thead>
      <tbody>${peers.map((x) => html`<tr><td>${x.label}</td><td class="num">${fmtCompact(x.out)}</td><td class="num">${fmtCompact(x.in)}</td></tr>`)}</tbody></table>`
      : html`<div class="faint small">No peers in the current view.</div>`}
    </section>
    <section><h3>Flows <a class="small" style="text-transform:none;letter-spacing:0;font-weight:500" href="#/flows?${new URLSearchParams(flowQuery).toString()}">open in table →</a></h3>
      <div id="node-flows">${loading()}</div></section>`);
  node.select();
  // flows of this node
  if (r.collapsed) {
    setHTML(p.querySelector('#node-flows'), html`<div class="faint small">${r.ips.length} external addresses are grouped into this node. Switch External → “Each IP” to inspect them individually.</div>`);
    return;
  }
  if (!flowQuery.application && !flowQuery.ip) { setHTML(p.querySelector('#node-flows'), ''); return; }
  try {
    const res = await api.get('/flows', { ...flowQuery, limit: 25, sort: 'connections', action: state.action === 'all' ? '' : state.action, source: state.source });
    const box = p.querySelector('#node-flows');
    if (!box) return;
    const items = res.items || [];
    setHTML(box, items.length ? html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Source</th><th>Destination</th><th>Service</th><th class="num">Conns</th></tr></thead>
      <tbody>${items.map((f) => html`<tr><td><div class="mono">${f.src_ip}</div><div class="faint small">${f.src_app || ''}</div></td>
      <td><div class="mono">${f.dst_ip}</div><div class="faint small">${f.dst_app || ''}</div></td>
      <td class="nowrap">${fmtPort(f.dst_port, f.protocol)} ${f.action !== 'allow' ? actionBadge(f.action) : ''}</td><td class="num">${fmtCompact(f.connections)}</td></tr>`)}</tbody></table></div>
      <div class="faint small" style="margin-top:6px">${fmtNum(items.length)} of ${fmtNum(res.total)} flows</div>`
      : html`<div class="faint small">No flows found.</div>`);
  } catch (e) {
    const box = p.querySelector('#node-flows');
    if (box) setHTML(box, html`<div class="faint small">${e.message}</div>`);
  }
}

function showEdge(el, edge) {
  const r = edge.data('raw') || {};
  const services = (r.services || []).slice().sort((a, b) => (b.connections || 0) - (a.connections || 0));
  const total = services.reduce((s, x) => s + (x.connections || 0), 0) || 1;
  const kind = edgeKind(r.actions);
  const src = edge.source().data('raw') || {}, dst = edge.target().data('raw') || {};
  const crosses = src.subnet && dst.subnet && src.subnet !== dst.subnet;
  openPanel(el, html`
    <h2>${edge.source().data('label')} → ${edge.target().data('label')}</h2>
    <div style="margin:-4px 0 10px" class="chips">${(r.actions || []).map((a) => actionBadge(a))}
      ${kind === 'mixed' ? html`<span class="badge warn">allow + deny</span>` : ''}
      ${crosses ? html`<span class="badge accent">crosses subnets</span>` : ''}</div>
    <dl class="kv">
      <dt>Connections</dt><dd>${fmtNum(r.connections)}</dd>
      <dt>Traffic</dt><dd>${fmtBytes(r.bytes)}</dd>
      <dt>Flow records</dt><dd>${fmtNum(r.flow_count)}</dd>
      <dt>Source zone</dt><dd>${src.zone || '–'} <span class="faint mono">${src.subnet || ''}</span></dd>
      <dt>Dest. zone</dt><dd>${dst.zone || '–'} <span class="faint mono">${dst.subnet || ''}</span></dd>
    </dl>
    <section><h3>Services</h3>
      ${services.length ? html`<table class="tbl"><thead><tr><th>Service</th><th class="num">Connections</th><th style="width:40%">Share</th></tr></thead>
      <tbody>${services.map((s) => html`<tr><td class="mono">${fmtPort(s.port, s.protocol)}</td><td class="num">${fmtNum(s.connections)}</td>
        <td><div class="bar-track" style="height:8px"><div class="bar prop" style="width:${Math.max(2, (100 * (s.connections || 0)) / total).toFixed(1)}%"></div></div></td></tr>`)}</tbody></table>`
      : html`<div class="faint small">No service breakdown.</div>`}
    </section>
    ${state.level === 'endpoint' && src.ip && dst.ip ? html`<section><a class="btn small" href="#/flows?src=${encodeURIComponent(src.ip)}&dst=${encodeURIComponent(dst.ip)}">Show flows</a></section>`
      : src.application ? html`<section><a class="btn small" href="#/flows?application=${encodeURIComponent(src.application)}">Flows of ${src.application}</a></section>` : ''}`);
  edge.select();
}
