// Re-subnet: design your own subnet layout and compare its traffic flows with today's subnets and a recommendation.
import { api } from '../api.js';
import { html, setHTML, fmtNum, fmtPct, fmtDate, fmtCompact, loading, emptyState, toast, toastError, confirmDialog, openModal, download, debounce } from '../util.js';
import { hasCytoscape, createCy, buildElements, runLayout, exportPng } from '../graph.js';

const LAYOUTS = [['current', 'Current'], ['recommendation', 'Recommendation'], ['plan', 'Your plan']];
const FORMATS = [['csv', 'CSV'], ['iptables', 'iptables'], ['nftables', 'nftables'], ['paloalto', 'Palo Alto (set)'], ['fortigate', 'FortiGate'], ['cisco-asa', 'Cisco ASA'], ['aerleon', 'Aerleon policy (zip)'], ['json', 'JSON']];
const EXT = { json: 'json', csv: 'csv', iptables: 'sh', nftables: 'nft', paloalto: 'txt', fortigate: 'txt', 'cisco-asa': 'txt', labels: 'json', aerleon: 'zip' };
const MAX_ROWS = 300;
const SLOW = 5; // seconds: a slower comparison is not repeated after every change
const WAIT = 20; // seconds the server holds the request: less than the time limits of proxies

let root = null;
let currentId = null;
let state = null; // editable plan: {id, name, base_cidr, recommendation_id, subnets, assignments}
let cmp = null; // latest /plans/compare result
let dirty = false;
let seq = 0;
let slow = false;
let recs = [];
const cys = {};
const ui = { q: '', zone: '', show: 'all', selected: new Set(), expanded: new Set(), onlyChanged: false };

export function update(args) {
  if (!root) return false;
  selectPlan(args[0] ? Number(args[0]) : null);
  return true;
}

export async function render(el, args, query = {}) {
  root = el;
  setHTML(el, html`<div class="page-head"><h1>Re-subnet</h1><span class="sub">Design your own subnet layout and see how traffic flows in it, next to today's subnets and a <a href="#/recommendations">recommendation</a></span></div>
    <div class="card plan-bar"><div class="toolbar" style="align-items:center">
      <label class="field">Plan<select id="plan-pick" style="min-width:260px"></select></label>
      <button class="btn primary write-only" id="plan-new">＋ New plan</button>
      <span class="small muted" id="plan-meta"></span>
    </div></div>
    <div id="plan-detail"></div>`);
  try { recs = ((await api.get('/recommendations')) || []).filter((r) => r.status !== 'failed'); } catch { recs = []; }
  el.querySelector('#plan-new').onclick = () => newPlanDialog(query.rec ? Number(query.rec) : null);
  el.querySelector('#plan-pick').onchange = (e) => { if (e.target.value) location.hash = `#/plans/${e.target.value}`; };
  const list = await loadPlans();
  let id = args[0] ? Number(args[0]) : null;
  if (!id && list && list.length) id = list[0].id;
  selectPlan(id);
  if (query.rec) newPlanDialog(Number(query.rec));
  window.addEventListener('beforeunload', guard);
  return () => { destroyCys(); window.removeEventListener('beforeunload', guard); root = null; currentId = null; state = null; cmp = null; dirty = false; slow = false; };
}

function guard(e) { if (dirty) { e.preventDefault(); e.returnValue = ''; } }
function destroyCys() { for (const k of Object.keys(cys)) { cys[k].destroy(); delete cys[k]; } }

function newPlanDialog(recId) {
  const rid = recId || (recs[0] && recs[0].id) || '';
  openModal('New subnet plan', html`<div class="form-grid">
    <label class="field span-2">Name<input type="text" name="name" placeholder="my plan ${new Date().toISOString().slice(0, 10)}"></label>
    <label class="field span-2">Start from<select name="seed">
      <option value="current" ${recId ? '' : 'selected'}>Current subnets (nothing moved yet)</option>
      <option value="recommendation" ${recId ? 'selected' : ''} ${recs.length ? '' : 'disabled'}>A recommendation${recs.length ? '' : ' (run one first)'}</option>
      <option value="empty">Empty</option></select></label>
    <label class="field span-2">Recommendation<select name="recommendation_id"><option value="">– none –</option>${recs.map((r) => html`<option value="${r.id}" ${r.id === rid ? 'selected' : ''}>${r.name || `#${r.id}`} (#${r.id})</option>`)}</select>
      <span class="hint">the layout to start from, and the one your plan is compared with</span></label></div>`, {
    submitLabel: 'Create plan',
    onSubmit: async (f) => {
      const body = { name: f.elements.name.value.trim() || f.elements.name.placeholder, seed: f.elements.seed.value };
      const r = Number(f.elements.recommendation_id.value) || null;
      if (r) body.recommendation_id = r;
      if (body.seed === 'recommendation' && !r) { toast('Pick a recommendation to start from.', 'error'); return false; }
      const p = await api.post('/plans', body);
      toast('Plan created', 'success');
      dirty = false;
      await loadPlans();
      location.hash = `#/plans/${p.id}`;
      return true;
    },
  });
}

let plansList = [];
async function loadPlans() {
  const sel = root && root.querySelector('#plan-pick');
  if (!sel) return null;
  try {
    plansList = (await api.get('/plans')) || [];
    setHTML(sel, plansList.length ? html`${plansList.map((p) => html`<option value="${p.id}" ${p.id === currentId ? 'selected' : ''}>${p.name} (#${p.id})</option>`)}` : html`<option value="">no plans yet</option>`);
    showMeta();
    return plansList;
  } catch (e) {
    toastError(e);
    return null;
  }
}

function showMeta() {
  const p = plansList.find((x) => x.id === currentId);
  const el = root && root.querySelector('#plan-meta');
  if (el) setHTML(el, p ? `updated ${fmtDate(p.updated_at)}${p.created_by ? ` by ${p.created_by}` : ''} · ${fmtNum(p.subnet_count)} subnets · ${fmtNum(p.assignment_count)} assignments` : '');
}

async function selectPlan(id) {
  if (dirty && id !== currentId && !(await confirmDialog('Discard unsaved changes to this plan?', { okLabel: 'Discard' }))) {
    history.replaceState(null, '', `#/plans/${currentId}`);
    return;
  }
  dirty = false;
  currentId = id;
  const pick = root.querySelector('#plan-pick');
  if (pick && id) pick.value = String(id);
  showMeta();
  const box = root.querySelector('#plan-detail');
  destroyCys();
  ui.selected.clear();
  if (!id) {
    setHTML(box, html`<div class="card">${emptyState('No plan yet', 'Create a plan: start from today\'s subnets or from a recommendation, then move applications into subnets of your own and compare the traffic flows.')}</div>`);
    return;
  }
  setHTML(box, html`<div class="card">${loading('Loading plan…')}</div>`);
  try {
    const p = await api.get(`/plans/${id}`);
    if (currentId !== id || !root) return;
    state = { id: p.id, name: p.name, base_cidr: p.base_cidr, recommendation_id: p.recommendation_id, subnets: p.subnets.map((s) => ({ ...s })), assignments: { ...p.assignments } };
    renderShell(box, p);
    await evaluate();
  } catch (e) {
    setHTML(box, html`<div class="card">${emptyState('Could not load plan', e.message)}</div>`);
    toastError(e);
  }
}

/* ---------------- shell ---------------- */
function renderShell(box, p) {
  setHTML(box, html`<div class="stack" id="plan-${p.id}">
    <div class="card">
      <div class="card-head"><input class="plan-name" id="plan-name" value="${state.name}" aria-label="Plan name">
        <span class="badge warn hidden" id="plan-dirty">unsaved changes</span><span class="spacer"></span>
        <button class="btn small primary write-only" id="plan-save" disabled>Save</button>
        <button class="btn small danger admin-only" id="plan-del">Delete</button></div>
      <div class="toolbar">
        <label class="field">Base CIDR (for new subnets)<input type="text" id="plan-base" value="${state.base_cidr}" style="width:150px"></label>
        <label class="field">Compare with<select id="plan-cmp-rec"><option value="">– no recommendation –</option>${recs.map((r) => html`<option value="${r.id}" ${r.id === state.recommendation_id ? 'selected' : ''}>${r.name || `#${r.id}`} (#${r.id})</option>`)}</select></label>
        <span class="spacer" style="flex:1"></span>
        <label class="field">Firewall rules for your plan<div class="btn-group"><select id="plan-fw-format">${FORMATS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</select><button class="btn small" id="plan-fw-dl">⇩ Download</button></div></label>
      </div>
      <div class="small muted" style="margin-top:8px">Applications you don't assign stay in their current subnet. New subnets without a CIDR get one from the base CIDR that doesn't overlap today's subnets. Every layout is measured on the same endpoint-level flows.</div>
    </div>
    <div id="plan-compare"><div class="card">${loading('Comparing layouts…')}</div></div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 16px 4px"><h2>Traffic between subnets</h2><span class="spacer"></span>
        <span class="topo-legend small muted" style="margin:0"><span class="dot" style="border-radius:3px;background:var(--accent)"></span>subnet, colour = zone <span class="sw-line" style="border-color:var(--edge-hi)"></span>traffic crossing subnets (needs firewall rules)</span></div>
      <div class="plan-topos" id="plan-topos">${LAYOUTS.map(([k, l]) => html`<div class="plan-topo" data-layout="${k}"><div class="plan-topo-head"><b>${l}</b><span class="muted small" data-sub></span><span class="spacer"></span><button class="btn small ghost" data-png="${k}" title="Download PNG">⇩</button></div><div class="cy" id="plan-cy-${k}"></div><div class="graph-overlay" data-overlay></div></div>`)}</div>
    </div>
    <div class="card flush" id="plan-editor-card">
      <div class="card-head" style="padding:14px 16px 6px"><h2>Assign applications and servers to subnets</h2><span class="muted small">▸ expands an application to move single servers; the others follow the application</span><span class="spacer"></span>
        <button class="btn small write-only" id="plan-copy-rec" title="Assign every application to its recommended subnet">Copy recommendation</button>
        <button class="btn small write-only" id="plan-reset" title="Remove every assignment: everything back in its current subnet">Reset to current</button></div>
      <div class="toolbar" style="padding:0 16px 10px">
        <label class="field">Search<input type="search" id="ed-q" placeholder="application, server or IP" style="width:180px"></label>
        <label class="field">Zone<select id="ed-zone"><option value="">all</option></select></label>
        <label class="field">Show<select id="ed-show"><option value="all">all</option><option value="assigned">assigned in plan</option><option value="moved">moved vs current</option><option value="unassigned">not assigned</option></select></label>
        <span class="spacer" style="flex:1"></span>
        <label class="field write-only"><span>Move selected (<span id="ed-count">0</span>) to</span><div class="btn-group"><select id="ed-bulk"></select><button class="btn small" id="ed-bulk-go">Move</button></div></label>
        <button class="btn small write-only" id="ed-new-subnet">＋ New subnet</button>
      </div>
      <div class="table-wrap" style="max-height:520px" id="ed-wrap"></div>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:14px 16px 6px"><h2>Your subnets</h2><span class="muted small" id="sn-summary"></span><span class="spacer"></span><button class="btn small write-only" id="sn-add">＋ Add subnet</button></div>
      <div class="table-wrap" style="max-height:440px" id="sn-wrap"></div>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:14px 16px 6px"><h2>Traffic flows</h2><span class="muted small" id="fl-summary"></span><span class="spacer"></span>
        <label class="check small"><input type="checkbox" id="fl-changed"> only flows where the layouts differ</label></div>
      <div class="table-wrap" style="max-height:520px" id="fl-wrap"></div>
    </div>
    <div id="plan-issues"></div>
  </div>`);

  const $ = (s) => box.querySelector(s);
  $('#plan-name').onchange = (e) => { state.name = e.target.value.trim() || state.name; markDirty(false); };
  $('#plan-base').onchange = (e) => { state.base_cidr = e.target.value.trim(); markDirty(); };
  $('#plan-cmp-rec').onchange = (e) => { state.recommendation_id = Number(e.target.value) || null; markDirty(); };
  $('#plan-save').onclick = save;
  $('#plan-del').onclick = async () => {
    if (!(await confirmDialog(`Delete plan “${state.name}”?`))) return;
    try {
      await api.del(`/plans/${state.id}`);
      dirty = false;
      toast('Plan deleted', 'success');
      const list = await loadPlans();
      if (list && list.length) location.hash = `#/plans/${list[0].id}`; else { history.replaceState(null, '', '#/plans'); selectPlan(null); }
    } catch (e) { toastError(e); }
  };
  $('#plan-fw-dl').onclick = async () => {
    if (dirty) { toast('Save the plan first: the download uses the saved version.', 'error'); return; }
    const fmt = $('#plan-fw-format').value;
    try {
      if (fmt === 'aerleon') {
        const targets = localStorage.getItem('lohkaus.aerleontargets') || undefined;
        download(`plan-${state.id}-aerleon.zip`, await api.get(`/plans/${state.id}/firewall-rules`, { format: fmt, aerleon_targets: targets }, { blob: true }));
        return;
      }
      const out = await api.get(`/plans/${state.id}/firewall-rules`, { format: fmt }, { text: true });
      const text = typeof out === 'string' ? out : JSON.stringify(out, null, 2);
      download(`plan-${state.id}-rules.${EXT[fmt] || 'txt'}`, text, fmt === 'json' ? 'application/json' : 'text/plain');
    } catch (e) { toastError(e); }
  };
  $('#plan-copy-rec').onclick = copyRecommendation;
  $('#plan-reset').onclick = async () => {
    if (!Object.keys(state.assignments).length) return;
    if (!(await confirmDialog('Remove every assignment? All applications go back to their current subnet.', { okLabel: 'Reset' }))) return;
    state.assignments = {};
    markDirty();
  };
  $('#ed-q').oninput = debounce((e) => { ui.q = e.target.value.trim().toLowerCase(); renderEditor(); }, 150);
  $('#ed-zone').onchange = (e) => { ui.zone = e.target.value; renderEditor(); };
  $('#ed-show').onchange = (e) => { ui.show = e.target.value; renderEditor(); };
  $('#ed-bulk-go').onclick = () => {
    const target = $('#ed-bulk').value;
    if (!ui.selected.size) { toast('Select applications in the table first.', 'error'); return; }
    for (const k of ui.selected) assign(k, target);
    ui.selected.clear();
    markDirty();
  };
  $('#ed-new-subnet').onclick = () => newSubnetDialog(Array.from(ui.selected));
  $('#sn-add').onclick = () => newSubnetDialog([]);
  $('#fl-changed').onchange = (e) => { ui.onlyChanged = e.target.checked; renderFlows(); };
  box.querySelectorAll('[data-png]').forEach((b) => (b.onclick = () => cys[b.dataset.png] && exportPng(cys[b.dataset.png], `plan-${state.id}-${b.dataset.png}.png`)));
}

function assign(key, subnet) {
  // servers moved on their own (ip: keys) keep their own subnet when their application moves
  if (subnet) state.assignments[key] = subnet; else delete state.assignments[key];
}

function markDirty(reeval = true) {
  dirty = true;
  const b = root && root.querySelector('#plan-dirty');
  if (b) b.classList.remove('hidden');
  const s = root && root.querySelector('#plan-save');
  if (s) s.disabled = false;
  renderSubnets();
  renderEditor();
  if (!reeval) return;
  if (slow) showStale(); else evaluateSoon();
}

const evaluateSoon = debounce(() => evaluate(), 300);

async function evaluate() {
  if (!state) return;
  const my = ++seq;
  const box = root.querySelector('#plan-compare');
  const started = Date.now();
  const body = { plan: { base_cidr: state.base_cidr, subnets: state.subnets, assignments: state.assignments }, recommendation_id: state.recommendation_id };
  try {
    let res;
    do { // with many flows the server answers "running" until the comparison is done
      res = await api.post('/plans/compare', body, { page: true, wait: WAIT });
      if (my !== seq || !root) return;
      if (res.status === 'running') setHTML(box, html`<div class="card" id="plan-running">${loading(`Comparing layouts… ${fmtNum(res.seconds)} seconds so far. This can take a few minutes on a large network.`)}</div>`);
    } while (res.status === 'running');
    slow = Date.now() - started > SLOW * 1000;
    cmp = res;
    renderAll();
  } catch (e) {
    if (my !== seq || !root) return;
    if (box) setHTML(box, html`<div class="card"><div class="violation"><b>Can't evaluate this plan:</b> ${e.message}</div></div>`);
  }
}

/** Changes are not compared yet: with many flows only on request. */
function showStale() {
  const box = root && root.querySelector('#plan-compare');
  if (!box || box.querySelector('#plan-stale')) return;
  seq += 1; // a comparison under way is of the plan before this change
  const note = document.createElement('div');
  note.className = 'card';
  note.id = 'plan-stale';
  setHTML(note, html`<div class="toolbar" style="align-items:center"><span>The comparison doesn't include your latest changes.</span><button class="btn small primary" id="plan-recompare">Compare again</button></div>`);
  if (box.querySelector('#plan-running')) setHTML(box, '');
  box.prepend(note);
  note.querySelector('#plan-recompare').onclick = () => evaluate();
}

async function save() {
  try {
    const p = await api.put(`/plans/${state.id}`, { name: state.name, base_cidr: state.base_cidr, recommendation_id: state.recommendation_id, subnets: state.subnets, assignments: state.assignments });
    state.subnets = p.subnets.map((s) => ({ ...s }));
    state.assignments = { ...p.assignments };
    dirty = false;
    root.querySelector('#plan-dirty').classList.add('hidden');
    root.querySelector('#plan-save').disabled = true;
    toast('Plan saved', 'success');
    loadPlans();
  } catch (e) { toastError(e); }
}

function copyRecommendation() {
  if (!cmp || !cmp.layouts.recommendation) { toast('Pick a recommendation to compare with first.', 'error'); return; }
  const rec = cmp.layouts.recommendation;
  const have = new Set(state.subnets.map((s) => s.name));
  for (const s of rec.subnets) {
    if (s.kind !== 'proposed' || have.has(s.name)) continue;
    state.subnets.push({ name: s.name, cidr: s.cidr, zone: s.zone, environment: s.environment });
    have.add(s.name);
  }
  for (const n of cmp.nodes) {
    const r = (n.recommendation || []).filter((x) => have.has(x.subnet) && rec.subnets.some((s) => s.name === x.subnet && s.kind === 'proposed'));
    if (r.length === 1 && r[0].endpoints === n.endpoint_count) assign(n.key, r[0].subnet);
    else if (r.length > 1) for (const e of n.endpoints || []) if (have.has(e.recommendation)) state.assignments[e.key] = e.recommendation;
  }
  toast('Copied the recommended subnet of every application', 'success');
  markDirty();
}

function newSubnetDialog(keys) {
  const zones = Array.from(new Set((cmp ? cmp.nodes : []).map((n) => n.zone).filter(Boolean))).sort();
  const firstZone = keys.length ? (findItem(keys[0]) || {}).zone : '';
  openModal('New subnet', html`<div class="form-grid">
    <label class="field span-2">Name *<input type="text" name="name" required placeholder="e.g. prod-web"></label>
    <label class="field">CIDR<input type="text" name="cidr" placeholder="auto from ${state.base_cidr}"></label>
    <label class="field">Zone<input type="text" name="zone" list="zone-list" value="${firstZone || ''}"><datalist id="zone-list">${zones.map((z) => html`<option value="${z}">`)}</datalist></label>
    ${keys.length ? html`<p class="small muted span-2">${keys.length} selected application(s) / server(s) will be moved into it.</p>` : ''}</div>`, {
    submitLabel: 'Add',
    onSubmit: (form) => {
      const name = form.elements.name.value.trim();
      if (!name) return false;
      if (state.subnets.some((s) => s.name === name)) { toast(`A subnet called ${name} already exists`, 'error'); return false; }
      state.subnets.push({ name, cidr: form.elements.cidr.value.trim() || null, zone: form.elements.zone.value.trim() || null });
      for (const k of keys) assign(k, name);
      ui.selected.clear();
      markDirty();
      return true;
    },
  });
}

/* ---------------- rendering from the comparison ---------------- */
function renderAll() {
  renderCompare();
  renderTopologies();
  renderEditor();
  renderSubnets();
  renderFlows();
  renderIssues();
}

function bestOf(vals, lowerBetter = true) {
  const xs = vals.filter((v) => v !== null && v !== undefined);
  if (!xs.length) return null;
  return lowerBetter ? Math.min(...xs) : Math.max(...xs);
}

function renderCompare() {
  const box = root.querySelector('#plan-compare');
  const L = cmp.layouts;
  const recName = cmp.recommendation ? cmp.recommendation.name : null;
  const rows = [
    ['Flows crossing subnets', 'crossing_ratio', (v) => fmtPct(v), true, 'Share of internal flows whose source and destination are in different subnets'],
    ['Crossing flows', 'inter_subnet_flows', (v) => fmtCompact(v), true, ''],
    ['Flows inside a subnet', 'intra_subnet_flows', (v) => fmtCompact(v), false, ''],
    ['Subnets', 'subnet_count', (v) => fmtNum(v), null, 'Subnets that hold at least one endpoint (plus single hosts without a subnet)'],
    ['Firewall allow rules', 'firewall_rule_count', (v) => fmtNum(v), true, 'Allow rules (per subnet pair and service) the layout needs for the observed traffic'],
    ['Subnet pairs with traffic', 'subnet_pairs', (v) => fmtNum(v), true, 'Distinct internal subnet-to-subnet paths a firewall has to permit'],
    ['Requirement violations', 'violation_count', (v) => fmtNum(v), true, 'Segmentation requirements the layout breaks'],
    ['Endpoints re-addressed', 'endpoints_moved', (v) => fmtNum(v), true, 'Endpoints whose subnet differs from today'],
  ];
  const cell = (label, key, fmt, lower) => {
    const m = L[label] && L[label].metrics;
    if (!m) return html`<td class="num faint">–</td>`;
    const vals = LAYOUTS.map(([k]) => L[k] && L[k].metrics ? L[k].metrics[key] : null);
    const best = lower === null ? null : bestOf(vals, lower);
    let extra = '';
    if (label === 'plan' && L.current && key !== 'endpoints_moved') {
      const d = m[key] - L.current.metrics[key];
      if (d && lower !== null) {
        const good = lower ? d < 0 : d > 0;
        extra = html` <span class="delta ${good ? 'good' : 'bad'}">${d < 0 ? '▼' : '▲'} ${key === 'crossing_ratio' ? fmtPct(Math.abs(d)) : fmtCompact(Math.abs(d))}</span>`;
      }
    }
    const extraHost = key === 'subnet_count' && m.host_subnets ? html` <span class="faint small">+${fmtNum(m.host_subnets)} hosts</span>` : '';
    return html`<td class="num ${best !== null && m[key] === best && vals.filter((v) => v === best).length < vals.filter((v) => v !== null).length ? 'best' : ''}">${fmt(m[key])}${extraHost}${extra}</td>`;
  };
  const p = L.plan.metrics, c = L.current.metrics;
  setHTML(box, html`<div class="stack">
    <div class="tiles rec-tiles" style="margin:0">
      ${tile('Your plan: crossing', fmtPct(p.crossing_ratio), `${fmtPct(c.crossing_ratio)} today${L.recommendation ? ` · ${fmtPct(L.recommendation.metrics.crossing_ratio)} recommended` : ''}`, p.crossing_ratio <= c.crossing_ratio ? 'good' : 'bad')}
      ${tile('Firewall rules', fmtNum(p.firewall_rule_count), `${fmtNum(c.firewall_rule_count)} today${L.recommendation ? ` · ${fmtNum(L.recommendation.metrics.firewall_rule_count)} recommended` : ''}`, p.firewall_rule_count <= c.firewall_rule_count ? 'good' : 'bad')}
      ${tile('Subnets', fmtNum(p.subnet_count), `${fmtNum(c.subnet_count)} today`)}
      ${tile('Violations', fmtNum(p.violation_count), `${fmtNum(c.violation_count)} today`, p.violation_count ? 'bad' : 'good')}
      ${tile('Endpoints moved', fmtNum(p.endpoints_moved), `of ${fmtNum(cmp.endpoint_count)}`)}
    </div>
    <div class="card flush"><div class="card-head" style="padding:14px 16px 6px"><h2>Current vs recommendation vs your plan</h2><span class="spacer"></span><span class="small muted">best value in <span class="best-key">green</span></span></div>
      <div class="table-wrap"><table class="tbl plan-cmp" id="plan-cmp-table"><thead><tr><th></th><th class="num">Current</th><th class="num">${recName ? html`Recommendation <span class="faint">${recName}</span>` : 'Recommendation'}</th><th class="num">Your plan</th></tr></thead>
      <tbody>${rows.map(([label, key, fmt, lower, title]) => html`<tr title="${title}"><td>${label}</td>${cell('current', key, fmt, lower)}${cell('recommendation', key, fmt, lower)}${cell('plan', key, fmt, lower)}</tr>`)}</tbody></table></div>
      ${L.recommendation ? '' : html`<div class="small muted" style="padding:8px 16px 12px">Pick a recommendation under “Compare with” to add the third column.</div>`}
    </div></div>`);
}

function tile(label, value, delta, cls = '') {
  return html`<div class="tile"><div class="label">${label}</div><div class="value">${value}</div>${delta ? html`<div class="delta ${cls}">${delta}</div>` : ''}</div>`;
}

function renderTopologies() {
  destroyCys();
  const zones = Array.from(new Set(cmp.nodes.map((n) => n.zone).filter(Boolean))).sort();
  for (const [k] of LAYOUTS) {
    const wrap = root.querySelector(`.plan-topo[data-layout="${k}"]`);
    const ev = cmp.layouts[k];
    const overlay = wrap.querySelector('[data-overlay]');
    const sub = wrap.querySelector('[data-sub]');
    if (!ev) { setHTML(overlay, emptyState('No recommendation selected', 'Choose one under “Compare with”.')); setHTML(sub, ''); continue; }
    setHTML(sub, ` ${fmtPct(ev.metrics.crossing_ratio)} crossing · ${fmtNum(ev.metrics.firewall_rule_count)} rules`);
    if (!hasCytoscape()) { setHTML(overlay, emptyState('Graph library not loaded')); continue; }
    const linked = new Set(ev.links.flatMap((l) => [l.source, l.target]));
    let used = ev.subnets.filter((s) => s.endpoint_count);
    if (used.length > MAX_ROWS) used = used.filter((s) => linked.has(s.name));
    const hidden = (ev.link_count || 0) - ev.links.length;
    if (hidden > 0) setHTML(sub, ` ${fmtPct(ev.metrics.crossing_ratio)} crossing · ${fmtNum(ev.metrics.firewall_rule_count)} rules · the ${fmtNum(ev.links.length)} biggest of ${fmtNum(ev.link_count)} paths`);
    const nodes = used.map((s) => s.kind === 'host'
      ? { id: `sn:${s.name}`, label: s.name.replace(/^host-/, ''), type: 'unmapped', zone: s.zone, environment: s.environment, subnet: s.cidr, flows: s.boundary_flows }
      : { id: `sn:${s.name}`, label: s.name, type: 'subnet', zone: s.zone, environment: s.environment, subnet: s.cidr,
        endpoint_count: s.endpoint_count, flows: s.boundary_flows + s.intra_flows, internal_flows: s.intra_flows });
    const id = (n) => (n === 'external' ? 'external' : `sn:${n}`);
    if (ev.links.some((l) => l.source === 'external' || l.target === 'external')) {
      nodes.push({ id: 'external', label: 'external', type: 'external', flows: ev.metrics.external_flows });
    }
    const edges = ev.links.map((l) => ({ id: `${id(l.source)}->${id(l.target)}`, source: id(l.source), target: id(l.target), flows: l.flows, actions: ['allow'], services: l.services }));
    const { elements } = buildElements({ nodes, edges }, { colorBy: 'zone', colorDomain: zones, edgeClass: () => 'inter-subnet' });
    setHTML(overlay, '');
    const cy = createCy(wrap.querySelector('.cy'));
    cy.add(elements);
    cy.one('layoutstop', () => cy.fit(undefined, 36));
    runLayout(cy);
    cys[k] = cy;
  }
}

function placement(list) {
  if (!list || !list.length) return html`<span class="faint">–</span>`;
  const [first, ...rest] = list;
  return html`<span class="mono small">${first.subnet}</span>${rest.length ? html` <span class="badge warn" title="${list.map((x) => `${x.subnet}: ${x.endpoints}`).join('\n')}">+${rest.length}</span>` : ''}`;
}

function sameSubnets(a, b) {
  if (!a || !b) return true;
  return a.map((x) => `${x.subnet}:${x.endpoints}`).sort().join('|') === b.map((x) => `${x.subnet}:${x.endpoints}`).sort().join('|');
}

function serverHits(n) {
  if (!ui.q) return [];
  return (n.endpoints || []).filter((e) => e.ip.includes(ui.q) || String(e.label).toLowerCase().includes(ui.q));
}

function findItem(key) {
  for (const n of (cmp && cmp.nodes) || []) {
    if (n.key === key) return n;
    const e = (n.endpoints || []).find((x) => x.key === key);
    if (e) return e;
  }
  return null;
}

function renderEditor() {
  const wrap = root && root.querySelector('#ed-wrap');
  if (!wrap || !cmp) return;
  const zoneSel = root.querySelector('#ed-zone');
  if (zoneSel.options.length <= 1) {
    const zones = Array.from(new Set(cmp.nodes.map((n) => n.zone).filter(Boolean))).sort();
    setHTML(zoneSel, html`<option value="">all</option>${zones.map((z) => html`<option value="${z}">${z}</option>`)}`);
    zoneSel.value = ui.zone;
  }
  const names = state.subnets.map((s) => s.name);
  setHTML(root.querySelector('#ed-bulk'), html`<option value="">keep current subnet</option>${names.map((n) => html`<option value="${n}">${n}</option>`)}`);
  const rows = cmp.nodes.filter((n) => {
    if (ui.zone && n.zone !== ui.zone) return false;
    if (ui.q && !(n.label.toLowerCase().includes(ui.q) || serverHits(n).length)) return false;
    const assigned = state.assignments[n.key];
    if (ui.show === 'assigned' && !assigned) return false;
    if (ui.show === 'unassigned' && assigned) return false;
    if (ui.show === 'moved' && sameSubnets(n.current, n.plan)) return false;
    return true;
  });
  const scroll = wrap.scrollTop;
  // hundreds of subnets in hundreds of lists are too much for the browser: a list is filled when it is opened
  const options = (first, own) => html`<option value="">${first}</option>${(names.length > 100 ? names.filter((sn) => sn === own) : names).map((sn) => html`<option value="${sn}" ${sn === own ? 'selected' : ''}>${sn}</option>`)}`;
  const shown = rows.slice(0, MAX_ROWS);
  setHTML(wrap, rows.length ? html`<table class="tbl" id="ed-table"><thead><tr><th class="write-only"><input type="checkbox" id="ed-all" aria-label="Select all shown"></th><th>Application / server</th><th>Zone</th><th>Env</th><th class="num">Endpoints</th><th class="num">Traffic</th><th>Current subnet</th><th>Recommended</th><th>Your plan</th></tr></thead>
    <tbody>${shown.map((n) => {
      const assigned = state.assignments[n.key] || '';
      const moved = !sameSubnets(n.current, n.plan);
      const servers = n.endpoints || [];
      const overrides = servers.filter((e) => state.assignments[e.key]).length;
      const open = ui.expanded.has(n.key) || (ui.q && !n.label.toLowerCase().includes(ui.q) && serverHits(n).length > 0);
      const appRow = html`<tr data-key="${n.key}" class="${moved ? 'moved' : ''}">
        <td class="write-only"><input type="checkbox" data-sel="${n.key}" ${ui.selected.has(n.key) ? 'checked' : ''} aria-label="Select ${n.label}"></td>
        <td class="nowrap">${servers.length ? html`<button class="btn small ghost expander" data-expand="${n.key}" aria-expanded="${open ? 'true' : 'false'}" title="${open ? 'Hide' : 'Show'} the servers of ${n.label}">${open ? '▾' : '▸'}</button>` : html`<span class="expander-pad"></span>`}<b>${n.label}</b>${n.application ? '' : html` <span class="badge" title="endpoint without an application">unmapped</span>`}</td>
        <td>${n.zone ? html`<span class="badge accent">${n.zone}</span>` : ''}</td><td class="small">${n.environment || ''}</td>
        <td class="num">${servers.length ? html`<a href="javascript:void 0" data-expand-link="${n.key}" title="Move single servers">${fmtNum(n.endpoint_count)} server${n.endpoint_count > 1 ? 's' : ''}</a>` : fmtNum(n.endpoint_count)}</td><td class="num">${fmtCompact(n.flows)}</td>
        <td class="nowrap">${placement(n.current)}</td><td class="nowrap">${n.recommendation ? placement(n.recommendation) : html`<span class="faint">–</span>`}</td>
        <td><select data-assign="${n.key}" aria-label="Subnet for ${n.label}" class="${assigned ? 'assigned' : ''}">${options('keep current', assigned)}</select>
          ${overrides ? html` <span class="badge warn" title="${servers.filter((e) => state.assignments[e.key]).map((e) => `${e.label} → ${state.assignments[e.key]}`).join('\n')}">${overrides} server${overrides > 1 ? 's' : ''} moved separately</span>` : ''}</td></tr>`;
      if (!open) return appRow;
      const follow = `↑ with app (${assigned || 'keep current'})`;
      return html`${appRow}${servers.map((e) => {
        const own = state.assignments[e.key] || '';
        return html`<tr class="server-row ${e.plan !== e.current ? 'moved' : ''}" data-key="${e.key}">
          <td class="write-only"><input type="checkbox" data-sel="${e.key}" ${ui.selected.has(e.key) ? 'checked' : ''} aria-label="Select ${e.label}"></td>
          <td class="server-name"><span class="tree">└</span>${e.label}${e.label !== e.ip ? html` <span class="mono small muted">${e.ip}</span>` : ''}${e.server_type ? html` <span class="badge">${e.server_type}</span>` : ''}</td>
          <td>${e.zone && e.zone !== n.zone ? html`<span class="badge accent">${e.zone}</span>` : ''}</td><td class="small">${e.environment && e.environment !== n.environment ? e.environment : ''}</td>
          <td class="num faint">1</td><td></td>
          <td class="mono small nowrap">${e.current}</td><td class="mono small nowrap">${e.recommendation || html`<span class="faint">–</span>`}</td>
          <td><select data-assign="${e.key}" aria-label="Subnet for server ${e.label}" class="${own ? 'assigned' : ''}">${options(follow, own)}</select></td></tr>`;
      })}`;
    })}</tbody></table>${rows.length > MAX_ROWS ? html`<div class="small muted" style="padding:8px 16px">Showing ${MAX_ROWS} of ${fmtNum(rows.length)}; narrow the search to see the rest.</div>` : ''}`
    : emptyState('Nothing matches', 'Change the search or filters.'));
  wrap.scrollTop = scroll;
  root.querySelector('#ed-count').textContent = String(ui.selected.size);
  wrap.querySelectorAll('select[data-assign]').forEach((sel) => {
    sel.onchange = () => { assign(sel.dataset.assign, sel.value); markDirty(); };
    if (names.length > 100) sel.onpointerdown = sel.onfocus = () => {
      sel.onpointerdown = sel.onfocus = null;
      const own = sel.value;
      setHTML(sel, html`<option value="">${sel.options[0].text}</option>${names.map((n) => html`<option value="${n}">${n}</option>`)}`);
      sel.value = own;
    };
  });
  wrap.querySelectorAll('input[data-sel]').forEach((cb) => (cb.onchange = () => {
    if (cb.checked) ui.selected.add(cb.dataset.sel); else ui.selected.delete(cb.dataset.sel);
    root.querySelector('#ed-count').textContent = String(ui.selected.size);
  }));
  const toggle = (key) => { if (ui.expanded.has(key)) ui.expanded.delete(key); else ui.expanded.add(key); renderEditor(); };
  wrap.querySelectorAll('[data-expand]').forEach((b) => (b.onclick = () => toggle(b.dataset.expand)));
  wrap.querySelectorAll('[data-expand-link]').forEach((a) => (a.onclick = (ev) => { ev.preventDefault(); ui.expanded.add(a.dataset.expandLink); renderEditor(); }));
  const all = wrap.querySelector('#ed-all');
  if (all) all.onchange = () => {
    for (const n of shown) { if (all.checked) ui.selected.add(n.key); else ui.selected.delete(n.key); }
    renderEditor();
  };
}

function renderSubnets() {
  const wrap = root && root.querySelector('#sn-wrap');
  if (!wrap) return;
  const ev = cmp && cmp.layouts.plan;
  const stats = new Map((ev ? ev.subnets : []).map((s) => [s.name, s]));
  const counts = {};
  for (const v of Object.values(state.assignments)) counts[v] = (counts[v] || 0) + 1;
  const kept = ev ? ev.subnets.filter((s) => s.kind === 'current' && s.endpoint_count && !state.subnets.some((x) => x.name === s.name)) : [];
  setHTML(root.querySelector('#sn-summary'), ` ${fmtNum(state.subnets.length)} defined${kept.length ? ` · ${fmtNum(kept.length)} current subnet(s) still in use` : ''}`);
  setHTML(wrap, state.subnets.length || kept.length ? html`<table class="tbl" id="sn-table"><thead><tr><th>Name</th><th>CIDR</th><th>Zone</th><th class="num">Assigned</th><th class="num">Endpoints</th><th class="num">Inside</th><th class="num">Crossing</th><th>Applications</th><th class="write-only"></th></tr></thead>
    <tbody>${state.subnets.map((s, i) => {
      const st = stats.get(s.name) || {};
      return html`<tr><td><input class="cell-input" data-field="name" data-i="${i}" value="${s.name}" aria-label="Subnet name"></td>
        <td><input class="cell-input mono" data-field="cidr" data-i="${i}" value="${s.cidr || ''}" placeholder="${!s.cidr && st.cidr ? `auto: ${st.cidr}` : 'auto'}" aria-label="CIDR"></td>
        <td><input class="cell-input" data-field="zone" data-i="${i}" value="${s.zone || ''}" style="width:90px" aria-label="Zone"></td>
        <td class="num">${fmtNum(counts[s.name] || 0)}</td><td class="num">${fmtNum(st.endpoint_count || 0)}</td>
        <td class="num">${fmtCompact(st.intra_flows || 0)}</td><td class="num">${fmtCompact(st.boundary_flows || 0)}</td>
        <td class="small">${(st.applications || []).slice(0, 4).join(', ')}${(st.applications || []).length > 4 ? html` <span class="faint">+${st.applications.length - 4}</span>` : ''}</td>
        <td class="write-only"><button class="btn small ghost" data-rm="${i}" title="Remove subnet">✕</button></td></tr>`;
    })}${kept.map((s) => html`<tr class="kept"><td><span class="mono">${s.name}</span> <span class="badge">unchanged</span></td><td class="mono small">${s.cidr}</td><td>${s.zone || ''}</td><td class="num faint">–</td>
        <td class="num">${fmtNum(s.endpoint_count)}</td><td class="num">${fmtCompact(s.intra_flows)}</td><td class="num">${fmtCompact(s.boundary_flows)}</td>
        <td class="small">${s.applications.slice(0, 4).join(', ')}${s.applications.length > 4 ? html` <span class="faint">+${s.applications.length - 4}</span>` : ''}</td><td class="write-only"></td></tr>`)}</tbody></table>`
    : emptyState('No subnets yet', 'Add a subnet, then assign applications to it.'));
  wrap.querySelectorAll('input[data-field]').forEach((inp) => (inp.onchange = () => {
    const s = state.subnets[Number(inp.dataset.i)];
    const v = inp.value.trim();
    if (inp.dataset.field === 'name') {
      if (!v || state.subnets.some((x) => x !== s && x.name === v)) { toast(v ? `A subnet called ${v} already exists` : 'Name must not be empty', 'error'); inp.value = s.name; return; }
      for (const [k, sn] of Object.entries(state.assignments)) if (sn === s.name) state.assignments[k] = v;
      s.name = v;
    } else {
      s[inp.dataset.field] = v || null;
    }
    markDirty();
  }));
  wrap.querySelectorAll('[data-rm]').forEach((b) => (b.onclick = async () => {
    const s = state.subnets[Number(b.dataset.rm)];
    const n = Object.values(state.assignments).filter((x) => x === s.name).length;
    if (n && !(await confirmDialog(`Remove ${s.name}? Its ${n} assignment(s) go back to their current subnet.`, { okLabel: 'Remove' }))) return;
    for (const [k, sn] of Object.entries(state.assignments)) if (sn === s.name) delete state.assignments[k];
    state.subnets = state.subnets.filter((x) => x !== s);
    markDirty();
  }));
}

function flowCell(x, total) {
  if (!x) return html`<td class="faint">–</td>`;
  if (!x.crossing) return html`<td><span class="badge good">inside</span></td>`;
  const part = total && x.crossing < total ? html` <span class="faint small">${fmtPct(x.crossing / total, 0)}</span>` : '';
  return html`<td><span class="badge x-zone" title="${x.subnets.join('\n')}">crosses</span>${part}<div class="mono small muted">${x.subnets[0] || ''}</div></td>`;
}

function renderFlows() {
  const wrap = root && root.querySelector('#fl-wrap');
  if (!wrap || !cmp) return;
  const differs = (p) => {
    const v = LAYOUTS.map(([k]) => p[k]).filter(Boolean).map((x) => (x.crossing ? 1 : 0));
    return new Set(v).size > 1;
  };
  const rows = ui.onlyChanged ? cmp.pairs.filter(differs) : cmp.pairs;
  setHTML(root.querySelector('#fl-summary'), ` ${fmtNum(cmp.pair_count)} application pairs cross a subnet in at least one layout${cmp.pair_count > cmp.pairs.length ? ` (top ${fmtNum(cmp.pairs.length)} shown)` : ''}`);
  setHTML(wrap, rows.length ? html`<table class="tbl" id="fl-table"><thead><tr><th>Source → destination</th><th>Services</th><th class="num">Flows</th>${LAYOUTS.map(([, l]) => html`<th>${l}</th>`)}</tr></thead>
    <tbody>${rows.slice(0, MAX_ROWS).map((p) => html`<tr class="${differs(p) ? 'differs' : ''}"><td><b>${p.source}</b> → <b>${p.target}</b></td><td class="mono small">${p.services.join(', ')}</td><td class="num">${fmtCompact(p.flows)}</td>
      ${LAYOUTS.map(([k]) => flowCell(p[k], p.flows))}</tr>`)}</tbody></table>`
    : emptyState(ui.onlyChanged ? 'No differences' : 'No crossing traffic', ui.onlyChanged ? 'Every flow crosses (or stays inside) the same way in all layouts.' : 'All traffic stays inside subnets.'));
}

function renderIssues() {
  const box = root.querySelector('#plan-issues');
  const cards = LAYOUTS.map(([k, l]) => {
    const ev = cmp.layouts[k];
    if (!ev || (!ev.violations.length && !ev.warnings.length)) return '';
    return html`<div class="card"><div class="card-head"><h2>${l}: requirements and warnings</h2>${ev.violations.length ? html`<span class="badge bad">${ev.violations.length} violation${ev.violations.length > 1 ? 's' : ''}</span>` : ''}</div>
      ${ev.violations.slice(0, 20).map((v) => html`<div class="violation"><b>${v.policy || 'policy'}</b> <span class="badge">${v.kind || ''}</span> — ${v.detail || ''}</div>`)}
      ${ev.violations.length > 20 ? html`<div class="small muted">+${ev.violations.length - 20} more</div>` : ''}
      ${ev.warnings.map((w) => html`<div class="small" style="color:var(--warn);margin-top:4px">⚠ ${w}</div>`)}</div>`;
  });
  setHTML(box, html`<div class="grid cols-3 plan-issues">${cards}</div>`);
}
