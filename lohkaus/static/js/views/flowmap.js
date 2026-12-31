// Flow map: interactive graph of observed flows (GET /graph).
import { api, getSources } from '../api.js';
import { html, setHTML, fmtNum, fmtCompact, fmtDate, fmtPort, loading, emptyState, toast, toastError, actionBadge, debounce, serverLink } from '../util.js';
import { hasCytoscape, createCy, buildElements, runLayout, highlight, exportPng, edgeKind, collapseExternal, borderClass } from '../graph.js';

export const fullBleed = true;

const MIN_STEPS = [0, 2, 3, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];
const state = JSON.parse(localStorage.getItem('lohkaus.map') || 'null') || {
  level: 'application', action: 'all', minIdx: 0, source: '', external: 'group', colorBy: 'zone', groupBy: 'none', search: '',
};
if (!['hide', 'group', 'each'].includes(state.external)) state.external = 'group';
if (!['none', 'zone', 'environment', 'both'].includes(state.borders)) state.borders = 'none';
if (!['hide', 'show'].includes(state.infra)) state.infra = 'hide';
state.onlyCrossing = !!state.onlyCrossing;
for (const k of ['envs', 'zones', 'apps']) if (!Array.isArray(state[k])) state[k] = [];
if (state.neighbors === undefined) state.neighbors = true;
if (state.envPeers === undefined) state.envPeers = true;
if (state.zonePeers === undefined) state.zonePeers = true;
state.showAll = false;
let drill = null; // state snapshot to return to after "Expand group"
const SMALL_EDGE_SHARE = 0.012; // on busy maps, edges under 3% of the busiest edge are hidden until "show all"
const MAX_EDGES_BEFORE_TRIM = 60;
const MAX_EDGES = 80; // ...and at most this many edges are drawn
const MAX_EDGES_ALL = 2000; // also with "show" and a flow limit: the browser stops responding with 10,000s of them
const MAX_NODES = 500;
const MAX_NODES_ALL = 2000;
const BORDER_LABEL = { zone: 'zone', environment: 'environment', both: 'zone or environment' };
/** /graph?crossing= and /crossings?type= value for the current Borders mode. */
const crossingParam = () => (state.borders === 'zone' ? 'zone' : state.borders === 'environment' ? 'environment' : 'any');
const save = () => localStorage.setItem('lohkaus.map', JSON.stringify(state));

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
      <label class="field">Min flows <span class="range"><input type="range" id="min-conn" min="0" max="${MIN_STEPS.length - 1}" step="1" value="${state.minIdx}"><output id="min-out">${fmtCompact(MIN_STEPS[state.minIdx])}</output></span></label>
      <label class="field">Source <select id="source"><option value="">All sources</option></select></label>
      <label class="field">Colour by ${seg('colorBy', state.colorBy, [['zone', 'Zone'], ['environment', 'Env'], ['subnet', 'Subnet']])}</label>
      <label class="field">Group by ${seg('groupBy', state.groupBy, [['none', 'None'], ['zone', 'Zone'], ['environment', 'Env'], ['subnet', 'Subnet']])}</label>
      <label class="field">Borders ${seg('borders', state.borders, [['none', 'Off'], ['zone', 'Zone'], ['environment', 'Env'], ['both', 'Both']])}</label>
      <label class="check" title="Show only flows that cross a zone / environment border"><input type="checkbox" id="only-crossing" ${state.onlyCrossing ? 'checked' : ''}> Only crossing</label>
      <label class="field">External ${seg('external', state.external, [['hide', 'Hide'], ['group', 'Group'], ['each', 'Each IP']])}</label>
      <label class="field" title="Active Directory, DNS, monitoring, backup, jump hosts… Marked in Inventory → Core services, or from a node's panel here">Infra servers ${seg('infra', state.infra, [['hide', 'Hide'], ['show', 'Show']])}</label>
    </div>
    <div class="map-toolbar map-filters" id="map-filters">
      <div class="field">Environment <div class="chips" id="f-envs"></div>
        <label class="check small" title="Also show traffic to and from other environments (untick: both ends in the selected environments)"><input type="checkbox" id="f-env-peers" ${state.envPeers ? 'checked' : ''}> + other envs</label></div>
      <div class="field">Zones
        <div class="dd-picker">${dropdown('zone', 'zones')}
        <span class="chips" id="f-zones"></span>
        <label class="check small" title="Also show traffic to and from other zones (untick: both ends in the selected zones)"><input type="checkbox" id="f-zone-peers" ${state.zonePeers ? 'checked' : ''}> + other zones</label></div></div>
      <div class="field">Applications
        <div class="dd-picker">${dropdown('app', 'applications')}
        <span class="chips" id="f-apps"></span>
        <label class="check small" title="Also show the applications they talk to"><input type="checkbox" id="f-neighbors" ${state.neighbors ? 'checked' : ''}> + neighbours</label>
        <button class="btn small ghost" id="f-clear" type="button">Clear filters</button></div></div>
      <span class="spacer"></span><button class="btn small hidden" id="drill-back" type="button">← Back to groups</button>
    </div>
    <div class="map-body">
      <div class="graph-wrap">
        <div class="cy" id="cy"></div>
        <div class="graph-tools">
          <input type="search" id="search" placeholder="Search app, IP, zone…" value="${state.search}" aria-label="Search nodes" style="width:190px;height:26px;padding:0 8px;box-shadow:var(--shadow)">
          <button class="btn small" id="fit" title="Fit graph to view">⤢ Fit</button>
          <button class="btn small" id="relayout" title="Re-run layout">↻ Relayout</button>
          <button class="btn small" id="png" title="Download PNG">⇩ PNG</button>
          <button class="btn small" id="crossings-btn" title="Traffic crossing zone / environment borders">⇄ Border crossings</button>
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
      if (key === 'groupBy') drill = null;
      if (key === 'level' || key === 'action' || key === 'groupBy' || key === 'infra' || (key === 'external' && (state.external === 'hide' || graph?.externalHidden))) load(el);
      else if (key === 'borders') {
        if (state.onlyCrossing) load(el); else applyBorders(el);
        if (crossingsOpen(el)) showCrossings(el);
      } else redraw(el, true);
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
  el.querySelector('#only-crossing').addEventListener('change', (ev) => {
    state.onlyCrossing = ev.target.checked;
    if (state.onlyCrossing && state.borders === 'none') { // highlighting makes the filter readable
      state.borders = 'both';
      tb.querySelectorAll('[data-seg=borders] button').forEach((x) => x.classList.toggle('active', x.dataset.v === 'both'));
    }
    save();
    load(el);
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
  const dropdowns = [bindDropdown(el, 'zone', 'zones'), bindDropdown(el, 'app', 'apps')];
  const outside = (ev) => dropdowns.forEach((close) => close(ev));
  document.addEventListener('mousedown', outside);
  el.querySelector('#f-env-peers').addEventListener('change', (ev) => { state.envPeers = ev.target.checked; save(); if (state.envs.length) load(el); });
  el.querySelector('#f-zone-peers').addEventListener('change', (ev) => { state.zonePeers = ev.target.checked; save(); if (state.zones.length) load(el); });
  el.querySelector('#f-neighbors').addEventListener('change', (ev) => { state.neighbors = ev.target.checked; save(); if (state.apps.length) load(el); });
  el.querySelector('#f-clear').onclick = () => { state.envs = []; state.zones = []; state.apps = []; drill = null; save(); load(el); };
  el.querySelector('#map-filters').addEventListener('click', (ev) => {
    const chip = ev.target.closest('[data-filter]');
    if (!chip) return;
    const list = state[chip.dataset.filter];
    const v = chip.dataset.value;
    const i = list.indexOf(v);
    if (i >= 0) list.splice(i, 1); else list.push(v);
    save(); load(el);
  });
  el.querySelector('#drill-back').onclick = () => { if (drill) { Object.assign(state, drill); drill = null; save(); syncSegs(el); load(el); } };
  el.querySelector('#crossings-btn').onclick = () => (crossingsOpen(el) ? closePanel(el) : showCrossings(el));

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
  cy.on('tap', 'node', (evt) => {
    if (evt.target.data('isGroup')) return;
    if (evt.target.data('type') === 'group') showGroup(el, evt.target); else showNode(el, evt.target);
  });
  cy.on('tap', 'edge', (evt) => showEdge(el, evt.target));
  cy.on('tap', (evt) => { if (evt.target === cy) closePanel(el); });

  await load(el);
  return () => { document.removeEventListener('mousedown', outside); if (cy) { cy.destroy(); cy = null; } graph = null; };
}

async function load(el) {
  const seq = ++reqSeq;
  const overlay = el.querySelector('#overlay');
  setHTML(overlay, loading('Loading graph…'));
  try {
    const g = await api.get('/graph', {
      level: state.level, action: state.action, min_flows: MIN_STEPS[state.minIdx],
      source: state.source, include_external: state.external !== 'hide',
      crossing: state.onlyCrossing ? crossingParam() : '',
      environment: state.envs.join(','), env_mode: state.envPeers ? 'either' : 'both',
      zone: state.zones.join(','), zone_mode: state.zonePeers ? 'either' : 'both',
      applications: state.apps.join(','), neighbors: state.neighbors,
      group_by: state.groupBy === 'none' ? '' : state.groupBy, infra: state.infra,
      external: state.external === 'group' ? 'group' : 'each', max_edges: showsAllEdges() ? MAX_EDGES_ALL : MAX_EDGES, max_nodes: showsAllEdges() ? MAX_NODES_ALL : MAX_NODES,
    });
    if (seq !== reqSeq || !cy || !el.isConnected) return;
    graph = g || { nodes: [], edges: [] };
    graph.externalHidden = state.external === 'hide';
    renderFilters(el);
    redraw(el, false);
  } catch (e) {
    if (seq !== reqSeq) return;
    setHTML(overlay, emptyState('Could not load the graph', e.message));
    toastError(e);
  }
}

const showsAllEdges = () => state.showAll || MIN_STEPS[state.minIdx] > 0;

/** Hide tiny edges on busy maps (unless "show all"); remembers how many were hidden. */
function trimSmallEdges(g) {
  g.hiddenEdges = g.hidden_edges || 0; // the server sends the biggest ones
  const edges = (g.edges || []).filter((e) => e.source !== e.target);
  if (showsAllEdges() || edges.length + g.hiddenEdges <= MAX_EDGES_BEFORE_TRIM) return g;
  const max = Math.max(0, ...edges.map((e) => e.flows || 0));
  const big = new Set(edges.slice().sort((a, b) => (b.flows || 0) - (a.flows || 0))
    .filter((e) => (e.flows || 0) >= max * SMALL_EDGE_SHARE).slice(0, MAX_EDGES));
  const keep = (g.edges || []).filter((e) => e.source === e.target || big.has(e));
  const out = { ...g, edges: keep };
  out.hiddenEdges = g.hiddenEdges + (g.edges || []).length - keep.length;
  return out;
}

/** Multi-select dropdown with search; `id` prefixes the element ids, `noun` is the plural shown to the user. */
function dropdown(id, noun) {
  return html`<div class="dropdown" id="${id}-dd">
            <button type="button" class="btn small dd-toggle" id="${id}-dd-btn" aria-haspopup="listbox" aria-expanded="false">All ${noun} ▾</button>
            <div class="dd-menu hidden" id="${id}-dd-menu" role="listbox" aria-multiselectable="true">
              <input type="search" id="${id}-input" placeholder="Search ${noun}…" aria-label="Search ${noun}">
              <div class="dd-actions"><button type="button" class="btn small ghost" id="${id}-dd-all">Select shown</button><button type="button" class="btn small ghost" id="${id}-dd-none">Clear</button></div>
              <div class="dd-list" id="${id}-list"></div>
              <div class="dd-foot"><button type="button" class="btn small primary" id="${id}-dd-apply">Apply</button></div>
            </div>
          </div>`;
}

/** Tick values, then Apply (or close the menu) to store them in state[key] and reload. Returns the outside-click handler. */
function bindDropdown(el, id, key) {
  const menu = el.querySelector(`#${id}-dd-menu`);
  const btn = el.querySelector(`#${id}-dd-btn`);
  const input = el.querySelector(`#${id}-input`);
  const boxes = (sel = 'input') => Array.from(menu.querySelectorAll(`#${id}-list ${sel}`));
  const isOpen = () => !menu.classList.contains('hidden');
  const close = () => { menu.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
  const apply = () => {
    if (!isOpen()) return;
    close();
    if (!boxes().length) return; // list not loaded yet: keep the saved selection
    const sel = boxes('input:checked').map((x) => x.value);
    if (sel.join('\u0000') !== state[key].join('\u0000')) { state[key] = sel; save(); load(el); }
  };
  btn.onclick = () => {
    if (isOpen()) { apply(); return; }
    menu.classList.remove('hidden'); btn.setAttribute('aria-expanded', 'true');
    input.value = ''; filterList(el, id); input.focus();
  };
  input.addEventListener('input', () => filterList(el, id));
  input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') apply(); });
  menu.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') { close(); renderFilters(el); btn.focus(); } });
  el.querySelector(`#${id}-dd-all`).onclick = () => boxes('label:not(.hidden) input').forEach((x) => { x.checked = true; });
  el.querySelector(`#${id}-dd-none`).onclick = () => boxes().forEach((x) => { x.checked = false; });
  el.querySelector(`#${id}-dd-apply`).onclick = apply;
  return (ev) => { if (!el.querySelector(`#${id}-dd`)?.contains(ev.target)) apply(); };
}

function filterList(el, id) {
  const q = el.querySelector(`#${id}-input`).value.trim().toLowerCase();
  el.querySelectorAll(`#${id}-list label`).forEach((l) => l.classList.toggle('hidden', !!q && !l.dataset.name.includes(q)));
}

/** Button text, removable chips and checkbox list of one dropdown. */
function renderDropdown(el, id, key, noun, available) {
  const selected = state[key];
  setHTML(el.querySelector(`#f-${key}`), html`${selected.map((v) => html`<button type="button" class="chip active" data-filter="${key}" data-value="${v}" title="Remove">${v} ✕</button>`)}`);
  el.querySelector(`#${id}-dd-btn`).textContent = selected.length ? `${selected.length} ${noun}${selected.length > 1 ? 's' : ''} ▾` : `All ${noun}s ▾`;
  const list = el.querySelector(`#${id}-list`);
  // a reload that finishes while the menu is open must not reset ticks that are not applied yet
  if (!el.querySelector(`#${id}-dd-menu`).classList.contains('hidden') && list.querySelector('input')) return;
  const names = Array.from(new Set([...(available || []).map((x) => x.name), ...selected])).sort((a, b) => a.localeCompare(b));
  setHTML(list, names.length
    ? html`${names.map((v) => html`<label class="dd-item" data-name="${v.toLowerCase()}"><input type="checkbox" value="${v}" ${selected.includes(v) ? 'checked' : ''}> ${v}</label>`)}`
    : html`<div class="faint small" style="padding:6px">No ${noun}s known</div>`);
  filterList(el, id);
}

function syncSegs(el) {
  el.querySelectorAll('#map-toolbar [data-seg]').forEach((g) => {
    g.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.dataset.v === state[g.dataset.seg]));
  });
}

function chip(filter, value, label, active) {
  return html`<button type="button" class="chip ${active ? 'active' : ''}" data-filter="${filter}" data-value="${value}">${label}</button>`;
}

function renderFilters(el) {
  const av = graph?.available || {};
  const envs = (av.environments || []).map((x) => x.name);
  for (const v of state.envs) if (!envs.includes(v)) envs.push(v);
  setHTML(el.querySelector('#f-envs'), envs.length ? html`${envs.map((v) => chip('envs', v, v, state.envs.includes(v)))}` : html`<span class="faint small">none known</span>`);
  renderDropdown(el, 'zone', 'zones', 'zone', av.zones);
  renderDropdown(el, 'app', 'apps', 'application', av.applications);
  el.querySelector('#drill-back').classList.toggle('hidden', !drill);
}

function redraw(el, keepPositions) {
  if (!cy || !graph) return;
  const overlay = el.querySelector('#overlay');
  closePanel(el);
  let shown = state.external === 'group' ? collapseExternal(graph) : graph;
  shown = trimSmallEdges(shown);
  graph.hiddenEdges = shown.hiddenEdges;
  const { elements, scale } = buildElements(shown, { colorBy: state.colorBy, groupBy: 'none', colorDomain: ((graph.available || {})[{ zone: 'zones', environment: 'environments' }[state.colorBy]] || []).map((x) => x.name), edgeClass: (e) => borderClass(e, state.borders) });
  const oldPos = keepPositions ? new Map(cy.nodes().map((n) => [n.id(), { ...n.position() }])) : null;
  cy.elements().remove();
  cy.add(elements);
  if (!graph.nodes || !graph.nodes.length) {
    if (graph.infra?.hidden_servers) {
      setHTML(overlay, emptyState('Nothing left to show', html`${infraNote()}.`));
      bindInfraShow(el, overlay);
    } else if (state.onlyCrossing) {
      setHTML(overlay, emptyState(`No flows cross a ${BORDER_LABEL[state.borders] || 'zone or environment'} border`,
        html`Zones and environments come from applications and the server list (<a href="#/import">Import → server list</a>). Untick “Only crossing” to see all flows.`));
    } else {
      setHTML(overlay, emptyState(MIN_STEPS[state.minIdx] || state.source || state.action !== 'all' ? 'No flows match these filters' : 'No flows yet',
        html`Lower the minimum-flows filter, or import a file on the <a href="#/import">Import</a> page / run <code>lohkaus sample</code>.`));
    }
  } else setHTML(overlay, '');
  if (oldPos && oldPos.size && cy.nodes().every((n) => oldPos.has(n.id()))) {
    cy.nodes().forEach((n) => { const p = oldPos.get(n.id()); if (p) n.position(p); });
  } else {
    runLayout(cy);
  }
  renderLegend(el, scale);
  updateStats(el);
  if (state.search) highlight(cy, state.search);
}

/** "5 infra servers hidden, show": the link switches Infra servers to Show. */
function infraNote() {
  const n = graph?.infra?.hidden_servers || 0;
  return n ? html`<a href="#" data-infra-show title="${fmtNum(graph.infra.hidden_flows)} flows to or from Active Directory, DNS, monitoring and other infra servers are left out">${fmtNum(n)} infra server${n > 1 ? 's' : ''} hidden, show</a>` : '';
}

function bindInfraShow(el, box) {
  const a = box.querySelector('[data-infra-show]');
  if (a) a.onclick = (ev) => { ev.preventDefault(); state.infra = 'show'; save(); syncSegs(el); load(el); };
}

/** Re-apply border highlight classes without rebuilding the graph. */
function applyBorders(el) {
  if (!cy) return;
  cy.edges().forEach((e) => {
    e.removeClass('x-zone x-env x-both x-dim');
    const c = borderClass(e.data('raw') || {}, state.borders);
    if (c) e.addClass(c);
  });
  cy.elements().removeClass('xsel');
  renderLegend(el, lastScale);
  updateStats(el);
}

function updateStats(el) {
  const s = el.querySelector('#gstats');
  if (!graph || !graph.nodes?.length) { s.classList.add('hidden'); return; }
  const n = cy.nodes().filter((x) => !x.data('isGroup')).length;
  // (collapsed external counts as one node)
  s.classList.remove('hidden');
  const crossing = state.borders !== 'none' ? cy.edges('.x-zone, .x-env, .x-both').length : 0;
  const hidden = graph.hiddenEdges || 0;
  const hiddenNodes = graph.hidden_nodes || 0;
  const all = showsAllEdges();
  setHTML(s, html`${fmtNum(n)} nodes · ${fmtNum(cy.edges().length)} edges${state.borders !== 'none' ? ` · ${fmtNum(crossing)} crossing` : ''}${hidden ? html` · ${all ? html`<span title="Use the filters to see them">${fmtNum(hidden)} small edges hidden</span>` : html`<a href="#" id="show-all" title="Small edges are hidden to keep the map readable">${fmtNum(hidden)} small hidden, show</a>`}` : ''}${hiddenNodes ? html` · <span id="hidden-nodes" title="Nodes with the fewest flows are left out to keep the map fast. Use the filters to see them">${fmtNum(hiddenNodes)} small nodes hidden</span>` : ''}${graph.infra?.hidden_servers ? html` · ${infraNote()}` : ''}`);
  bindInfraShow(el, s);
  const sa = s.querySelector('#show-all');
  if (sa) sa.onclick = (ev) => { ev.preventDefault(); state.showAll = true; if (graph.hidden_edges || graph.hidden_nodes) load(el); else redraw(el, false); };
}

let lastScale = null;
function renderLegend(el, scale) {
  lastScale = scale;
  const lg = el.querySelector('#legend');
  if (!graph || !graph.nodes?.length || !scale) { lg.classList.add('hidden'); return; }
  const types = new Set(cy.nodes().map((n) => n.data('type')));
  const label = { zone: 'Zone', environment: 'Environment', subnet: 'Current subnet' }[state.colorBy] || 'Zone';
  const hasUnassigned = graph.nodes.some((n) => n.type !== 'external' && !n[state.colorBy === 'subnet' ? 'subnet' : state.colorBy]);
  const b = state.borders;
  setHTML(lg, html`
    <div class="lg-sec"><h4>${label}</h4>
    ${scale.entries.length ? scale.entries.map(([k, c]) => html`<div class="row"><span class="dot" style="background:${c}"></span>${k}</div>`) : html`<div class="row faint">none known</div>`}
    ${scale.folded || hasUnassigned ? html`<div class="row"><span class="dot" style="background:${scale.other}"></span>${scale.folded ? `other (${scale.folded} more)` : ''}${scale.folded && hasUnassigned ? ' / ' : ''}${hasUnassigned ? 'not set' : ''}</div>` : ''}</div>
    ${b !== 'none' ? html`<div class="lg-sec" id="legend-borders"><h4>Borders</h4>
      ${b === 'zone' || b === 'both' ? html`<div class="row"><span class="sw-line" style="border-color:var(--edge-zone)"></span>crosses zone</div>` : ''}
      ${b === 'environment' || b === 'both' ? html`<div class="row"><span class="sw-line" style="border-color:var(--edge-env)"></span>crosses environment</div>` : ''}
      ${b === 'both' ? html`<div class="row"><span class="sw-line" style="border-top:4px dashed var(--edge-both)"></span>crosses both</div>` : ''}
      <div class="row"><span class="sw-line" style="opacity:.3"></span>same / unknown</div></div>` : ''}
    <div class="lg-sec"><h4>Edges</h4>
    <div class="row"><span class="sw-line"></span>allow</div>
    <div class="row"><span class="sw-line" style="border-top:3px dashed var(--edge-deny)"></span>deny</div>
    <div class="row"><span class="sw-line" style="border-color:var(--edge-mixed)"></span>allow + deny</div>
    <div class="row faint">width ~ log(flows)</div></div>
    <div class="lg-sec"><h4>Nodes</h4>
    <div class="row"><span class="dot" style="border:3px double var(--edge-hi);width:14px;height:14px;margin-right:0"></span>⟲ n intra-app</div>
    ${types.has('unmapped') ? html`<div class="row"><span class="dot" style="border-radius:3px;border:2px dashed var(--text-3);margin-right:0"></span>unmapped</div>` : ''}
    ${types.has('external') ? html`<div class="row"><span class="dot" style="transform:rotate(45deg);border-radius:1px;background:var(--text-3);opacity:.6;margin-right:0"></span>external</div>` : ''}</div>`);
  lg.classList.remove('hidden');
}

function closePanel(el) {
  const p = el.querySelector('#panel');
  const wasCrossings = crossingsOpen(el);
  if (p && !p.classList.contains('hidden')) { p.classList.add('hidden'); setHTML(p, ''); delete p.dataset.kind; if (cy) cy.resize(); }
  if (cy) {
    cy.elements().unselect();
    if (wasCrossings) { cy.elements().removeClass('faded hl xsel'); if (state.search) highlight(cy, state.search); }
  }
}

const crossingsOpen = (el) => el.querySelector('#panel')?.dataset.kind === 'crossings';

/** Side panel listing zone→zone and environment→environment pairs (GET /crossings). Click a row to highlight its edges. */
async function showCrossings(el) {
  const type = crossingParam();
  const p = openPanel(el, html`<h2>Border crossings</h2>
    <p class="small muted" style="margin-top:-4px">Traffic between different ${({ zone: 'zones', environment: 'environments' })[state.borders] || 'zones or environments'}, per flow on the endpoints' effective zone / environment. Click a row to highlight it on the map.</p>
    <div id="crossings-body">${loading()}</div>`);
  p.dataset.kind = 'crossings';
  try {
    const res = await api.get('/crossings', { type, action: state.action, source: state.source, infra: state.infra });
    const box = p.querySelector('#crossings-body');
    if (!box || !crossingsOpen(el)) return;
    const rows = res.rows || [];
    const cc = res.crossing_flows || {};
    const unk = res.unknown_flows || {};
    const pct = (x) => (res.total_flows ? `${((100 * (x || 0)) / res.total_flows).toFixed(1)}%` : '–');
    const section = (kind, title) => {
      const list = rows.filter((r) => r.kind === kind);
      if (!(kind in cc)) return '';
      return html`<section><h3>${title} <span class="faint" style="text-transform:none;letter-spacing:0;font-weight:500">${fmtCompact(cc[kind])} flows · ${pct(cc[kind])} of traffic${unk[kind] ? ` · ${fmtCompact(unk[kind])} unknown` : ''}</span></h3>
        ${list.length ? html`<table class="tbl crossings" data-kind="${kind}"><thead><tr><th>From</th><th></th><th>To</th><th class="num">Flows</th><th>Top service</th></tr></thead>
        <tbody>${list.map((r) => html`<tr class="clickable" data-kind="${r.kind}" data-src="${r.src}" data-dst="${r.dst}" title="${(r.applications || []).join(', ')}">
          <td><span class="badge ${kind === 'zone' ? 'x-zone' : 'x-env'}">${r.src}</span></td><td class="faint">→</td><td><span class="badge ${kind === 'zone' ? 'x-zone' : 'x-env'}">${r.dst}</span></td>
          <td class="num">${fmtCompact(r.flows)}</td><td class="mono small nowrap">${r.services && r.services[0] ? fmtPort(r.services[0].port, r.services[0].protocol) : ''}</td></tr>`)}</tbody></table>`
        : html`<div class="faint small">No ${kind} crossings.</div>`}</section>`;
    };
    setHTML(box, html`${section('zone', 'Zone → zone')}${section('environment', 'Environment → environment')}`);
    box.querySelectorAll('tr[data-kind]').forEach((tr) => {
      tr.onclick = () => {
        box.querySelectorAll('tr.active').forEach((x) => x.classList.remove('active'));
        tr.classList.add('active');
        highlightCrossing(tr.dataset.kind, tr.dataset.src, tr.dataset.dst);
      };
    });
  } catch (e) {
    const box = p.querySelector('#crossings-body');
    if (box) setHTML(box, emptyState('Could not load crossings', e.message));
  }
}

function highlightCrossing(kind, src, dst) {
  if (!cy) return 0;
  cy.elements().removeClass('faded hl xsel');
  const [sk, dk] = kind === 'zone' ? ['src_zone', 'dst_zone'] : ['src_environment', 'dst_environment'];
  const edges = cy.edges().filter((e) => { const r = e.data('raw') || {}; return r[sk] === src && r[dk] === dst; });
  if (!edges.length) return 0;
  const hood = edges.union(edges.connectedNodes());
  cy.elements().not(hood).not(hood.ancestors()).addClass('faded');
  edges.addClass('xsel');
  edges.connectedNodes().addClass('hl');
  // fit the pair's edges but do not zoom in further than ~1.2x (a single edge would fill the screen)
  cy.animate({ fit: { eles: hood, padding: 80 }, duration: 300,
    complete: () => { if (cy && cy.zoom() > 1.2) cy.animate({ zoom: 1.2, center: { eles: hood }, duration: 150 }); } });
  return edges.length;
}

function openPanel(el, content) {
  const p = el.querySelector('#panel');
  if (p.dataset.kind === 'crossings' && cy) { cy.elements().removeClass('faded hl xsel'); if (state.search) highlight(cy, state.search); }
  delete p.dataset.kind;
  setHTML(p, html`<button class="btn ghost small close" type="button" aria-label="Close panel">✕</button>${content}`);
  p.querySelector('.close').onclick = () => closePanel(el);
  if (p.classList.contains('hidden')) { p.classList.remove('hidden'); if (cy) cy.resize(); }
  return p;
}

/** Node name; a single server (id "ip:…") links to its endpoint. */
const nodeName = (id, label) => serverLink(String(id).startsWith('ip:') ? String(id).slice(3) : null, label);

function peersOf(node) {
  const peers = new Map();
  node.connectedEdges().forEach((e) => {
    const other = e.source().id() === node.id() ? e.target() : e.source();
    const dir = e.source().id() === node.id() ? 'out' : 'in';
    const k = other.id();
    const cur = peers.get(k) || { id: k, label: other.data('label'), out: 0, in: 0 };
    cur[dir] += e.data('raw').flows || 0;
    peers.set(k, cur);
  });
  return Array.from(peers.values()).sort((a, b) => b.out + b.in - (a.out + a.in)).slice(0, 10);
}

function showGroup(el, node) {
  const r = node.data('raw') || {};
  const members = (r.members || []).slice().sort((a, b) => (b.flows || 0) - (a.flows || 0));
  const kind = { zone: 'Zone', environment: 'Environment', subnet: 'Subnet', application: 'Application' }[r.group_by] || 'Group';
  const p = openPanel(el, html`
    <h2>${r.label}</h2>
    <div style="margin:-4px 0 10px"><span class="badge accent">${kind}</span></div>
    <dl class="kv">
      <dt>Members</dt><dd>${fmtNum(r.member_count)}</dd>
      <dt>Endpoints</dt><dd>${fmtNum(r.endpoint_count)}</dd>
      <dt>To other groups</dt><dd>${fmtNum(r.flows)} flows</dd>
      <dt>Inside the group</dt><dd>${fmtNum(r.internal_flows || 0)} flows</dd>
    </dl>
    ${r.group_by === 'zone' || r.group_by === 'environment' ? html`<button class="btn small primary" id="expand" type="button">Expand: show its ${state.level === 'endpoint' ? 'servers' : 'applications'}</button>` : ''}
    <section><h3>Members</h3>
      <table class="tbl"><thead><tr><th>Name</th><th class="num">Flows</th></tr></thead>
      <tbody>${members.map((m) => html`<tr><td>${nodeName(m.id, m.label)}</td><td class="num">${fmtCompact(m.flows)}</td></tr>`)}</tbody></table>
      ${r.members_truncated ? html`<div class="faint small">List truncated.</div>` : ''}
    </section>`);
  node.select();
  const ex = p.querySelector('#expand');
  if (ex) ex.onclick = () => {
    drill = { groupBy: state.groupBy, envs: [...state.envs], zones: [...state.zones] };
    if (r.group_by === 'zone') state.zones = [r.label]; else state.envs = [r.label];
    state.groupBy = 'none';
    save(); syncSegs(el); load(el);
  };
}

async function showNode(el, node) {
  const d = node.data();
  const r = d.raw || {};
  const ip = r.ip || (String(d.id).startsWith('ip:') ? String(d.id).slice(3) : null);
  const peers = peersOf(node);
  const flowQuery = r.application && (r.type === 'application' || state.level === 'application') ? { application: r.application } : ip ? { ip } : { application: r.application };
  const p = openPanel(el, html`
    <h2>${nodeName(d.id, d.label)}</h2>
    <div style="margin:-4px 0 10px"><span class="badge accent">${r.type || 'node'}</span>${r.infra ? html` <span class="badge warn">infra</span>` : ''}</div>
    <dl class="kv">
      <dt>Application</dt><dd>${r.application || html`<span class="faint">unassigned</span>`}</dd>
      <dt>Zone</dt><dd>${r.zone || '–'}${r.zones && r.zones.length > 1 ? html` <span class="faint small">(mixed: ${r.zones.join(', ')})</span>` : ''}</dd>
      <dt>Environment</dt><dd>${r.environment || '–'}${r.environments && r.environments.length > 1 ? html` <span class="faint small">(mixed: ${r.environments.join(', ')})</span>` : ''}</dd>
      ${r.server_type ? html`<dt>Server type</dt><dd>${r.server_type}${r.server_types && r.server_types.length > 1 ? html` <span class="faint small">(${r.server_types.join(', ')})</span>` : ''}</dd>` : ''}
      <dt>Subnet</dt><dd class="mono">${r.subnet || '–'}</dd>
      ${ip ? html`<dt>IP</dt><dd class="mono">${ip}</dd>` : ''}
      ${!ip && r.ips && r.ips.length ? html`<dt>IPs</dt><dd class="mono small">${r.ips.slice(0, 12).join(', ')}${r.ips.length > 12 ? ` … +${r.ips.length - 12}` : ''}</dd>` : ''}
      ${r.endpoint_count !== undefined && r.endpoint_count !== null ? html`<dt>Endpoints</dt><dd>${fmtNum(r.endpoint_count)}</dd>` : ''}
      <dt>Flows</dt><dd>${fmtNum(r.flows)}</dd>
      ${d.intra ? html`<dt>Intra-app</dt><dd>${fmtNum(d.intra)} flows</dd>` : ''}
    </dl>
    ${r.type !== 'external' && !r.collapsed ? html`<button class="btn small" id="infra-mark" type="button" title="${r.infra ? 'Always keep it on the map' : 'Active Directory, monitoring and similar: hidden from the map by default'}">${r.infra ? 'Not an infra server' : 'Mark as infra server'}</button>` : ''}
    <section><h3>Top peers</h3>
      ${peers.length ? html`<table class="tbl"><thead><tr><th>Peer</th><th class="num">Out</th><th class="num">In</th></tr></thead>
      <tbody>${peers.map((x) => html`<tr><td>${nodeName(x.id, x.label)}</td><td class="num">${fmtCompact(x.out)}</td><td class="num">${fmtCompact(x.in)}</td></tr>`)}</tbody></table>`
      : html`<div class="faint small">No peers in the current view.</div>`}
    </section>
    <section><h3>Flows <a class="small" style="text-transform:none;letter-spacing:0;font-weight:500" href="#/flows?${new URLSearchParams(flowQuery).toString()}">open in table →</a></h3>
      <div id="node-flows">${loading()}</div></section>`);
  node.select();
  const mark = p.querySelector('#infra-mark');
  if (mark) mark.onclick = async () => {
    mark.disabled = true;
    try {
      const res = await api.put('/core-services', { ips: r.ips || [ip], role: r.infra ? 'none' : 'infra' });
      toast(r.infra ? `${d.label} is no longer an infra server` : `${d.label} marked as infra (${fmtNum(res.matched)} server${res.matched === 1 ? '' : 's'})`, 'success');
      load(el);
    } catch (e) { toastError(e); mark.disabled = false; }
  };
  // flows of this node
  if (r.collapsed) {
    setHTML(p.querySelector('#node-flows'), html`<div class="faint small">${fmtNum(r.endpoint_count)} external addresses are grouped into this node. Switch External → “Each IP” to inspect them individually.</div>`);
    return;
  }
  if (!flowQuery.application && !flowQuery.ip) { setHTML(p.querySelector('#node-flows'), ''); return; }
  try {
    const res = await api.get('/flows', { ...flowQuery, limit: 25, action: state.action === 'all' ? '' : state.action, source: state.source });
    const box = p.querySelector('#node-flows');
    if (!box) return;
    const items = res.items || [];
    setHTML(box, items.length ? html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Source</th><th>Destination</th><th>Service</th><th>Last seen</th></tr></thead>
      <tbody>${items.map((f) => html`<tr><td>${f.src_hostname ? html`<div>${serverLink(f.src_ip, f.src_hostname)}</div>` : ''}<div class="mono">${f.src_ip}</div><div class="faint small">${f.src_app || ''}</div></td>
      <td>${f.dst_hostname ? html`<div>${serverLink(f.dst_ip, f.dst_hostname)}</div>` : ''}<div class="mono">${f.dst_ip}</div><div class="faint small">${f.dst_app || ''}</div></td>
      <td class="nowrap">${fmtPort(f.dst_port, f.protocol)} ${f.action !== 'allow' ? actionBadge(f.action) : ''}</td><td class="small muted">${fmtDate(f.last_seen)}</td></tr>`)}</tbody></table></div>
      <div class="faint small" style="margin-top:6px">${fmtNum(items.length)} of ${fmtNum(res.total)} flows</div>`
      : html`<div class="faint small">No flows found.</div>`);
  } catch (e) {
    const box = p.querySelector('#node-flows');
    if (box) setHTML(box, html`<div class="faint small">${e.message}</div>`);
  }
}

function showEdge(el, edge) {
  const r = edge.data('raw') || {};
  const services = (r.services || []).slice().sort((a, b) => (b.flows || 0) - (a.flows || 0));
  const total = services.reduce((s, x) => s + (x.flows || 0), 0) || 1;
  const kind = edgeKind(r.actions);
  const src = edge.source().data('raw') || {}, dst = edge.target().data('raw') || {};
  const crosses = src.subnet && dst.subnet && src.subnet !== dst.subnet;
  openPanel(el, html`
    <h2>${nodeName(edge.source().id(), edge.source().data('label'))} → ${nodeName(edge.target().id(), edge.target().data('label'))}</h2>
    <div style="margin:-4px 0 10px" class="chips">${(r.actions || []).map((a) => actionBadge(a))}
      ${kind === 'mixed' ? html`<span class="badge warn">allow + deny</span>` : ''}
      ${crosses ? html`<span class="badge accent">crosses subnets</span>` : ''}
      ${r.crosses_zone ? html`<span class="badge x-zone" id="badge-x-zone">crosses zone</span>` : ''}
      ${r.crosses_environment ? html`<span class="badge x-env" id="badge-x-env">crosses environment</span>` : ''}
      ${r.border_unknown && !r.crosses_zone && !r.crosses_environment ? html`<span class="badge" title="zone or environment not known on one side">border unknown</span>` : ''}</div>
    <dl class="kv">
      <dt>Flows</dt><dd>${fmtNum(r.flows)}</dd>
      <dt>Source zone</dt><dd>${r.src_zone ?? src.zone ?? '–'} <span class="faint mono">${src.subnet || ''}</span></dd>
      <dt>Dest. zone</dt><dd>${r.dst_zone ?? dst.zone ?? '–'} <span class="faint mono">${dst.subnet || ''}</span></dd>
      <dt>Source env.</dt><dd>${r.src_environment ?? src.environment ?? '–'}</dd>
      <dt>Dest. env.</dt><dd>${r.dst_environment ?? dst.environment ?? '–'}</dd>
    </dl>
    <section><h3>Services</h3>
      ${services.length ? html`<table class="tbl"><thead><tr><th>Service</th><th class="num">Flows</th><th style="width:40%">Share</th></tr></thead>
      <tbody>${services.map((s) => html`<tr><td class="mono">${fmtPort(s.port, s.protocol)}</td><td class="num">${fmtNum(s.flows)}</td>
        <td><div class="bar-track" style="height:8px"><div class="bar prop" style="width:${Math.max(2, (100 * (s.flows || 0)) / total).toFixed(1)}%"></div></div></td></tr>`)}</tbody></table>`
      : html`<div class="faint small">No service breakdown.</div>`}
    </section>
    ${state.level === 'endpoint' && src.ip && dst.ip ? html`<section><a class="btn small" href="#/flows?src=${encodeURIComponent(src.ip)}&dst=${encodeURIComponent(dst.ip)}">Show flows</a></section>`
      : src.application ? html`<section><a class="btn small" href="#/flows?application=${encodeURIComponent(src.application)}">Flows of ${src.application}</a></section>` : ''}`);
  edge.select();
}
