// Regions: admin-defined address ranges (private or public) mapped to data centres and private / public
// cloud regions, traffic between regions, and region migrations that refactor subnets on the way.
// API: /api/v1/regions (see analysis/regions.py).
import { api, getApplications } from '../api.js';
import { debounce, html, setHTML, fmtNum, loading, emptyState, toast, toastError, openModal, confirmDialog, formData, download } from '../util.js';

const TABS = [['overview', 'Regions'], ['migration', 'Migration']];
const KINDS = [['on-prem', 'On-premises data centre'], ['private-cloud', 'Private cloud'], ['public-cloud', 'Public cloud']];
const KIND_LABEL = { 'on-prem': 'on-prem', 'private-cloud': 'private cloud', 'public-cloud': 'public cloud' };
const STRATEGIES = [
  ['keep', 'Same grouping: one new subnet per current subnet, re-addressed and right-sized'],
  ['zone', 'Consolidate: one subnet per environment + zone'],
  ['recommendation', "Recommendation: adopt a subnet recommendation's traffic-based design"],
];
const UNMAPPED = '(no region)';
const ROWS = 300;

let root = null;
const st = { tab: 'overview', regions: [], overview: null, imported: null, mig: null, form: { target_region: '', source_region: '', applications: [], ips: '', strategy: 'keep', recommendation_id: '', headroom: 0.5, min_prefix: 28, name: '' } };

export function update(args) {
  if (!root) return false;
  const tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'overview';
  if (tab !== st.tab) { st.tab = tab; renderTab(); }
  return true;
}

export async function render(el, args) {
  root = el;
  st.tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'overview';
  setHTML(el, html`<div class="page-head"><h1>Regions</h1><span class="sub">Data centres and private / public cloud regions by address range, and migrations between them</span>
      <span class="spacer"></span><button class="btn" type="button" id="rg-refresh">↻ Refresh</button></div>
    <div class="tabs" role="tablist" id="rg-tabs">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}">${l}</button>`)}</div>
    <div id="rg-body"></div>`);
  el.querySelector('#rg-tabs').onclick = (e) => {
    const b = e.target.closest('[data-tab]');
    if (b) location.hash = `#/regions/${b.dataset.tab}`;
  };
  el.querySelector('#rg-refresh').onclick = () => { st.overview = null; renderTab(); };
  st.overview = null;
  st.imported = null;
  await renderTab();
  return () => { root = null; };
}

async function load() {
  [st.regions, st.overview] = await Promise.all([api.get('/regions'), api.get('/regions/overview')]);
}

async function renderTab() {
  if (!root) return;
  root.querySelectorAll('#rg-tabs [data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === st.tab));
  const body = root.querySelector('#rg-body');
  body.onclick = null;
  setHTML(body, loading());
  try {
    if (!st.overview) await load();
    if (st.tab === 'migration') await renderMigration(body);
    else renderOverview(body);
  } catch (e) {
    setHTML(body, emptyState('Could not load regions', e.message));
    toastError(e);
  }
}

const kindBadge = (k) => (k ? html`<span class="badge rg-kind rg-${k}">${KIND_LABEL[k] || k}</span>` : html`<span class="badge faint">unmapped</span>`);
const tile = (label, value, title, cls = '', delta = '') => html`<div class="tile ${cls}" title="${title}"><div class="label">${label}</div><div class="value">${value}</div>${delta ? html`<div class="delta">${delta}</div>` : ''}</div>`;
const svc = (list) => (list || []).map((s) => (s.port == null || s.port < 0 ? s.protocol : `${s.protocol}/${s.port}`)).join(', ');

/* ---------------- overview ---------------- */
function renderOverview(body) {
  const o = st.overview;
  const s = o.summary;
  const rows = [...o.regions, ...(o.unmapped ? [o.unmapped] : [])];
  setHTML(body, html`<div class="tiles">
      ${tile('Regions', fmtNum(s.regions), 'Data centres and cloud regions defined by an admin')}
      ${tile('Endpoints', fmtNum(s.endpoints), 'Internal servers in the inventory, with or without flows')}
      ${tile('Outside every range', fmtNum(s.unmapped_endpoints), 'Internal endpoints whose address is in no region range', s.unmapped_endpoints ? 'warn' : '', s.unmapped_endpoints ? html`<button class="btn small" type="button" data-outside>Show servers</button>` : '')}
      ${tile('Cross-region', fmtNum(s.cross_region_flows), 'Flows between regions (internet counts as no region)', '', s.flows ? `${Math.round(100 * s.cross_region_flows / s.flows)}% of flows` : '')}
    </div>
    ${o.warnings.map((w) => html`<div class="callout warn small" style="margin-bottom:12px">${w}</div>`)}
    <div class="card" style="margin-bottom:16px">
      <div class="card-head"><h2>Regions and address ranges</h2><span class="spacer"></span>
        <button class="btn admin-only" type="button" id="rg-propose" title="Subnets for the endpoints that have none">Propose subnets</button>
        <button class="btn admin-only" type="button" id="rg-import">Import subnets</button>
        <button class="btn primary admin-only" type="button" id="rg-new">+ New region</button></div>
      <p class="muted small" style="margin-top:0">Map private (RFC 1918) or public address ranges to the place they run. The most specific range wins, so a /24 carved out of a data centre's /16 can belong to a cloud region. Only admins can change regions.</p>
      <div id="rg-import-result">${st.imported ? importResult(st.imported) : ''}</div>
      ${o.regions.length || o.subnets.some((x) => x.mapped) ? html`<div class="rg-cards" id="rg-cards">${rows.map((r) => regionCard(r))}</div>`
        : emptyState('No regions yet', 'Add your data centres and cloud regions with their address ranges, e.g. helsinki-dc 10.10.0.0/16 and azure-swedencentral 10.100.0.0/16, or import a subnet list with a region column.')}
    </div>
    ${o.subnets.length ? html`<div class="card flush" id="rg-subnets" style="margin-bottom:16px"></div>` : ''}
    ${s.unmapped_endpoints ? html`<div class="card flush" id="rg-outside" style="margin-bottom:16px;scroll-margin-top:12px"></div>` : ''}
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 14px 0"><h2>Traffic between regions</h2></div>
      ${o.matrix.length ? html`<div class="table-wrap"><table class="tbl" id="rg-matrix"><thead><tr><th>From</th><th>To</th><th class="right">Flows</th><th class="right">Server pairs</th><th>Top services</th></tr></thead>
        <tbody>${o.matrix.map((p) => html`<tr><td><b>${p.source}</b></td><td><b>${p.target}</b></td><td class="right">${fmtNum(p.flows)}</td><td class="right">${fmtNum(p.edges)}</td><td class="small muted">${svc(p.services)}</td></tr>`)}</tbody></table></div>`
        : html`<div style="padding:0 14px 14px">${s.flows ? emptyState('No traffic between regions', 'Every flow stays inside one region.') : emptyState('No allowed traffic yet', 'Import flows to see the traffic between regions.')}</div>`}
    </div>
    ${o.spanning_applications.length ? html`<div class="card flush"><div class="card-head" style="padding:12px 14px 0"><h2>Applications in more than one region</h2></div>
      <div class="table-wrap"><table class="tbl"><thead><tr><th>Application</th><th>Endpoints per region</th></tr></thead>
      <tbody>${o.spanning_applications.slice(0, ROWS).map((a) => html`<tr><td><b>${a.application}</b></td><td class="small">${a.regions.map((r) => `${r.region}: ${r.endpoints}`).join(' · ')}</td></tr>`)}</tbody></table></div></div>` : ''}`);
  if (o.subnets.length) renderSubnets(body.querySelector('#rg-subnets'), o.subnets);
  if (s.unmapped_endpoints) renderOutside(body.querySelector('#rg-outside'), o.unmapped);
  body.querySelectorAll('[data-outside]').forEach((b) => (b.onclick = () => body.querySelector('#rg-outside').scrollIntoView({ behavior: 'smooth' })));
  const nb = body.querySelector('#rg-new');
  if (nb) nb.onclick = () => regionForm(null);
  const pb = body.querySelector('#rg-propose');
  if (pb) pb.onclick = proposeForm;
  const ib = body.querySelector('#rg-import');
  if (ib) ib.onclick = importForm;
  const cards = body.querySelector('#rg-cards');
  if (cards) cards.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]'), mig = e.target.closest('[data-migrate]');
    if (ed) regionForm(st.regions.find((r) => String(r.id) === ed.dataset.edit));
    if (mig) { st.form.target_region = mig.dataset.migrate; st.mig = null; location.hash = '#/regions/migration'; }
    if (del) {
      const r = st.regions.find((x) => String(x.id) === del.dataset.del);
      if (!r || !(await confirmDialog(`Delete region ${r.name} and its ${r.ranges.length} range(s)?`))) return;
      try { await api.del(`/regions/${r.id}`); toast('Region deleted', 'success'); st.overview = null; renderTab(); } catch (err) { toastError(err); }
    }
  };
}

// A subnet's environment: the imported one, else what most of its servers say.
const subnetEnv = (x) => x.environment || (x.server_environments[0] || {}).environment || '';

function envChips(region) {
  const n = new Map();
  for (const x of st.overview.subnets) if (x.region === region && subnetEnv(x)) n.set(subnetEnv(x), (n.get(subnetEnv(x)) || 0) + 1);
  return n.size ? html`<div class="chips rg-envs">${[...n].sort((a, b) => b[1] - a[1]).map(([e, c]) => html`<span class="badge" title="${fmtNum(c)} subnet(s) in ${e}">${e} · ${fmtNum(c)}</span>`)}</div>` : '';
}

function envCell(x) {
  const others = x.server_environments.filter((e) => e.environment !== x.environment);
  if (!x.environment) return subnetEnv(x) ? html`<span class="faint" title="From the servers in the subnet; the subnet has no environment of its own">${others.map((e) => e.environment).join(', ')}</span>` : html`<span class="faint">–</span>`;
  return html`<span class="badge accent">${x.environment}</span>${others.length ? html` <span class="small muted" title="These servers have an environment of their own">servers: ${others.map((e) => `${e.environment} ${e.endpoints}`).join(', ')}</span>` : ''}`;
}

function renderSubnets(box, subnets) {
  setHTML(box, html`<div class="card-head" style="padding:12px 14px 0"><h2>Subnets and environments</h2><span class="spacer"></span>
      <input type="search" id="rg-sn-q" placeholder="Subnet, region, environment…" aria-label="Filter subnets" style="width:220px"></div>
    <div class="table-wrap" style="max-height:420px"><table class="tbl" id="rg-sn-table"><thead><tr><th>Subnet</th><th>Region</th><th>Environment</th><th>Description</th><th class="right">Endpoints</th></tr></thead><tbody></tbody></table></div>
    <p class="faint small" id="rg-sn-count" style="padding:0 14px"></p>`);
  const q = box.querySelector('#rg-sn-q');
  const draw = () => {
    const text = q.value.trim().toLowerCase();
    const hits = subnets.filter((x) => !text || [x.cidr, x.region || UNMAPPED, x.environment, x.description, ...x.server_environments.map((e) => e.environment)].join(' ').toLowerCase().includes(text));
    setHTML(box.querySelector('#rg-sn-table tbody'), html`${hits.slice(0, ROWS).map((x) => html`<tr><td class="mono nowrap">${x.cidr}</td><td>${x.region ? html`<b>${x.region}</b>` : html`<span class="faint">${UNMAPPED}</span>`}</td><td>${envCell(x)}</td><td class="small">${x.description || ''}</td><td class="right">${fmtNum(x.endpoints)}</td></tr>`)}`);
    box.querySelector('#rg-sn-count').textContent = `${hits.length > ROWS ? `First ${ROWS} of ${fmtNum(hits.length)}` : fmtNum(hits.length)} subnets`;
  };
  q.oninput = debounce(draw, 200);
  draw();
}

/** Subnets for the endpoints without one: pick a size, review, add. */
function proposeForm() {
  let found = null;
  const chosen = new Set();
  openModal('Propose subnets', html`
    <p class="muted small" style="margin-top:0">Groups the internal endpoints that have no subnet. Only the subnets you leave ticked are added, and endpoints that already have a subnet keep it.</p>
    <label class="field">Subnet size<select name="prefix">${[20, 21, 22, 23, 24, 25, 26, 27, 28].map((n) => html`<option value="${n}" ${n === 24 ? 'selected' : ''}>/${n}</option>`)}</select></label>
    <div id="rg-prop-list" style="margin-top:12px">${loading('Looking for endpoints without a subnet…')}</div>`, {
    wide: true, submitLabel: 'Add subnets',
    onSubmit: async () => {
      if (!found) return false;
      if (!chosen.size && !found.covered) { toast('Choose at least one subnet', 'error'); return false; }
      const r = await api.post('/regions/subnets/proposals', { cidrs: [...chosen] });
      toast(`${fmtNum(r.created)} subnets added, ${fmtNum(r.servers_updated)} endpoints updated`, 'success');
      st.imported = r;
      st.overview = null;
      renderTab();
      return true;
    },
  });
  const dlg = document.getElementById('modal');
  const list = dlg.querySelector('#rg-prop-list');
  const select = dlg.querySelector('select[name=prefix]');
  const count = () => {
    const n = found.subnets.reduce((sum, x) => sum + (chosen.has(x.cidr) ? x.endpoints : 0), 0);
    list.querySelector('#rg-prop-count').textContent = `${fmtNum(chosen.size)} of ${fmtNum(found.subnets.length)} subnets chosen, for ${fmtNum(n)} of ${fmtNum(found.without_subnet)} endpoints without a subnet`;
  };
  const draw = () => {
    const notes = html`${found.covered ? html`<p class="small">${fmtNum(found.covered)} endpoints are in a subnet that is already known. They get it when you press Add subnets.</p>` : ''}
      ${found.skipped ? html`<p class="small muted">${fmtNum(found.skipped)} multicast, link-local or similar addresses are left out.</p>` : ''}`;
    if (!found.subnets.length) {
      setHTML(list, html`${notes}${found.covered ? '' : emptyState('Nothing to propose', 'Every internal endpoint has a subnet.')}`);
      return;
    }
    setHTML(list, html`${notes}<p class="small" id="rg-prop-count"></p>
      <div class="table-wrap" style="max-height:380px"><table class="tbl" id="rg-prop-table"><thead><tr><th><input type="checkbox" id="rg-prop-all" checked aria-label="Choose all subnets"></th><th>Subnet</th><th class="right">Endpoints</th><th>Environments</th><th>Applications</th></tr></thead>
      <tbody>${found.subnets.slice(0, ROWS).map((x) => html`<tr><td><input type="checkbox" data-cidr="${x.cidr}" ${chosen.has(x.cidr) ? 'checked' : ''} aria-label="Choose ${x.cidr}"></td>
        <td class="mono nowrap">${x.cidr}${x.overlaps.length ? html` <span class="badge warn" title="Smaller subnets inside it are already known and keep their endpoints: ${x.overlaps.slice(0, 10).join(', ')}">overlaps ${fmtNum(x.overlaps.length)}</span>` : ''}</td>
        <td class="right">${fmtNum(x.endpoints)}</td><td class="small">${x.environments.map((e) => `${e.environment} ${fmtNum(e.endpoints)}`).join(', ')}</td>
        <td class="small muted">${x.applications.join(', ')}${x.application_count > x.applications.length ? ` +${fmtNum(x.application_count - x.applications.length)}` : ''}</td></tr>`)}</tbody></table></div>
      ${found.subnets.length > ROWS ? html`<p class="faint small">The ${fmtNum(ROWS)} subnets with the most endpoints are shown. The box at the top chooses all ${fmtNum(found.subnets.length)}.</p>` : ''}`);
    count();
    list.querySelector('#rg-prop-all').onchange = (e) => {
      chosen.clear();
      if (e.target.checked) found.subnets.forEach((x) => chosen.add(x.cidr));
      list.querySelectorAll('[data-cidr]').forEach((b) => { b.checked = e.target.checked; });
      count();
    };
    list.querySelector('tbody').onchange = (e) => {
      const cidr = e.target.dataset.cidr;
      if (e.target.checked) chosen.add(cidr); else chosen.delete(cidr);
      count();
    };
  };
  const look = async () => {
    const prefix = select.value;
    found = null;
    setHTML(list, loading('Looking for endpoints without a subnet…'));
    try {
      const r = await api.get('/regions/subnets/proposals', { prefix });
      if (select.value !== prefix || !list.isConnected) return;
      found = r;
      chosen.clear();
      // a subnet around known ones is the user's decision
      found.subnets.filter((x) => !x.overlaps.length).forEach((x) => chosen.add(x.cidr));
      draw();
      const all = list.querySelector('#rg-prop-all');
      if (all) all.checked = chosen.size === found.subnets.length;
    } catch (e) { setHTML(list, emptyState('Could not propose subnets', e.message)); }
  };
  select.onchange = look;
  look();
}

function importForm() {
  openModal('Import subnets', html`
    <label class="field">Subnet list (CSV, JSON or NDJSON)<input type="file" name="file" accept=".csv,.json,.ndjson,.jsonl,text/csv,application/json" required></label>
    <pre class="small" style="margin:12px 0">subnet,environment,server_type,region,description
10.10.1.0/24,prod,WEB,helsinki-dc,Web servers
10.10.2.0/24,prod,SQL,helsinki-dc,Databases
10.120.0.0/22,dev,,azure-swedencentral,AKS spoke</pre>
    <p class="muted small">Only <code>subnet</code> is required. Without a region, a subnet belongs to the region whose address range contains it. With one, the subnet is added to that region's ranges if needed, and a missing region is created. Importing the same subnet again updates it.</p>
    <p class="muted small">Servers in a subnet get its environment and server type, now and when they are imported later, unless they already have one of their own.</p>
    <label class="check"><input type="checkbox" name="overwrite"> Also replace the subnet, environment and server type these servers already have</label>`, {
    submitLabel: 'Import',
    onSubmit: async (form) => {
      const file = form.elements.file.files[0];
      if (!file) { toast('Choose a file', 'error'); return false; }
      const r = await api.upload('/regions/subnets/import', file, { overwrite: form.elements.overwrite.checked });
      const ok = r.created + r.updated;
      toast(`${fmtNum(ok)} subnets imported${r.failed ? `, ${fmtNum(r.failed)} rows failed` : ''}`, ok ? 'success' : 'error');
      st.imported = r;
      st.overview = null;
      st.mig = null;
      renderTab();
      return true;
    },
  });
}

function importResult(r) {
  return html`<div class="callout small ${r.failed || r.outside_regions ? 'warn' : ''}" style="margin-bottom:12px">
    ${fmtNum(r.created)} subnets added · ${fmtNum(r.updated)} updated · ${fmtNum(r.servers_updated)} servers updated${r.regions_created.length ? ` · regions created: ${r.regions_created.join(', ')}` : ''}${r.failed ? ` · ${fmtNum(r.failed)} rows failed` : ''}
    ${r.outside_regions ? html`<p>${fmtNum(r.outside_regions)} subnets are in no region: ${r.outside_examples.join(', ')}${r.outside_regions > r.outside_examples.length ? ' …' : ''}. Add their networks to a region, or import again with a region column.</p>` : ''}
    ${r.errors.length ? html`<ul>${r.errors.slice(0, 10).map((x) => html`<li>${x}</li>`)}</ul>` : ''}</div>`;
}

// The servers whose address is in no region range, and the networks they sit in (= the ranges that are missing).
function renderOutside(box, u) {
  let network = '';
  setHTML(box, html`<div class="card-head" style="padding:12px 14px 0"><h2>Servers outside every range</h2><span class="spacer"></span>
      <input type="search" id="rg-out-q" placeholder="IP, name, application…" aria-label="Filter servers outside every range" style="width:220px"></div>
    <p class="muted small" style="padding:0 14px;margin:4px 0 8px">Add the missing networks to a region's address ranges to map these servers. Pick a network to see only its servers.</p>
    <div class="chips" id="rg-out-nets" style="padding:0 14px 10px;max-height:120px;overflow:auto"></div>
    <div class="table-wrap" style="max-height:420px"><table class="tbl" id="rg-out-table"><thead><tr><th>IP</th><th>Name</th><th>Application</th><th>Environment</th><th>Current subnet</th></tr></thead><tbody></tbody></table></div>
    <p class="faint small" id="rg-out-count" style="padding:0 14px"></p>`);
  const q = box.querySelector('#rg-out-q');
  const draw = () => {
    const text = q.value.trim().toLowerCase();
    const hits = u.servers.filter((x) => (!network || x.network === network)
      && (!text || [x.ip, x.label, x.application, x.environment, x.subnet].join(' ').toLowerCase().includes(text)));
    setHTML(box.querySelector('#rg-out-nets'), html`${u.networks.map((n) => html`<button type="button" class="btn small ${n.cidr === network ? 'primary' : ''}" aria-pressed="${n.cidr === network}" data-net="${n.cidr}">${n.cidr} · ${fmtNum(n.endpoints)}</button>`)}`);
    setHTML(box.querySelector('#rg-out-table tbody'), html`${hits.slice(0, ROWS).map((x) => html`<tr><td class="mono nowrap">${x.ip}</td><td>${x.label !== x.ip ? x.label : ''}</td><td>${x.application || ''}</td><td>${x.environment || ''}</td><td class="mono small">${x.subnet || ''}</td></tr>`)}`);
    box.querySelector('#rg-out-count').textContent = `${hits.length > ROWS ? `First ${ROWS} of ${fmtNum(hits.length)}` : fmtNum(hits.length)} servers${u.servers.length < u.endpoints ? ` (searching the first ${fmtNum(u.servers.length)} of ${fmtNum(u.endpoints)})` : ''}`;
  };
  q.oninput = debounce(draw, 200);
  box.querySelector('#rg-out-nets').onclick = (e) => {
    const b = e.target.closest('[data-net]');
    if (!b) return;
    network = network === b.dataset.net ? '' : b.dataset.net;
    draw();
  };
  draw();
}

function regionCard(r) {
  const reg = st.regions.find((x) => x.name === r.name);
  const where = [r.provider, r.location].filter(Boolean).join(' · ');
  return html`<div class="rg-card ${r.kind ? `rg-${r.kind}` : 'rg-unmapped'}" data-region="${r.name}">
    <div class="rg-card-head"><b>${r.name}</b>${kindBadge(r.kind)}</div>
    ${where ? html`<div class="small muted">${where}</div>` : ''}
    <div class="rg-stats">
      <div><span class="num">${fmtNum(r.endpoints)}</span><span class="faint small">endpoints</span></div>
      <div><span class="num">${fmtNum(r.applications)}</span><span class="faint small">apps</span></div>
      <div><span class="num">${fmtNum(r.subnets)}</span><span class="faint small">subnets</span></div>
    </div>
    <div class="small"><span title="Flows that stay inside the region">⟲ ${fmtNum(r.flows_within)}</span> · <span title="Flows to other regions">→ ${fmtNum(r.flows_out)}</span> · <span title="Flows from other regions">← ${fmtNum(r.flows_in)}</span></div>
    ${envChips(r.kind ? r.name : null)}
    ${r.ranges ? html`<div class="rg-ranges">${r.ranges.map((x) => html`<div class="small"><code>${x.cidr}</code> <span class="faint">${x.description || ''}${x.endpoints ? ` · ${x.endpoints}` : ''}</span></div>`)}</div>`
      : html`<div class="rg-ranges small faint">Addresses outside every range (including the internet)${r.top_subnets && r.top_subnets.length ? html`: ${r.top_subnets.slice(0, 4).map((t) => t.subnet).join(', ')}` : ''}</div>`}
    ${!r.kind && r.endpoints ? html`<div class="rg-actions"><button class="btn small" type="button" data-outside>Show servers</button></div>` : ''}
    ${reg ? html`<div class="rg-actions"><button class="btn small" type="button" data-migrate="${reg.name}" title="Plan a migration into this region">Migrate here</button>
      <button class="btn small admin-only" type="button" data-edit="${reg.id}">Edit</button> <button class="btn small danger" type="button" data-del="${reg.id}">Delete</button></div>` : ''}
  </div>`;
}

function parseRanges(text) {
  return text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => {
    const [cidr, ...rest] = l.split(/\s+/);
    return { cidr, description: rest.join(' ') || null };
  });
}

function regionForm(region) {
  const r = region || { kind: 'on-prem', ranges: [] };
  openModal(region ? `Edit region ${region.name}` : 'New region', html`
    <div class="form-grid">
      <label class="field">Name *<input type="text" name="name" required value="${r.name || ''}" placeholder="e.g. helsinki-dc, azure-swedencentral"></label>
      <label class="field">Kind<select name="kind">${KINDS.map(([k, l]) => html`<option value="${k}" ${r.kind === k ? 'selected' : ''}>${l}</option>`)}</select></label>
      <label class="field">Provider<input type="text" name="provider" value="${r.provider || ''}" placeholder="azure, aws, gcp, vmware, openstack, own" list="rg-providers">
        <datalist id="rg-providers">${['azure', 'aws', 'gcp', 'oracle', 'vmware', 'openstack', 'nutanix', 'own'].map((p) => html`<option value="${p}">`)}</datalist></label>
      <label class="field">Location<input type="text" name="location" value="${r.location || ''}" placeholder="swedencentral, eu-north-1, Helsinki DC1"></label>
      <label class="field span-2">Address ranges (one per line: CIDR and an optional description)
        <textarea name="ranges" rows="6" placeholder="10.100.0.0/16 hub and spokes&#10;10.101.0.0/20 AKS pods">${(r.ranges || []).map((x) => `${x.cidr}${x.description ? ` ${x.description}` : ''}`).join('\n')}</textarea></label>
      <label class="field span-2">Description<input type="text" name="description" value="${r.description || ''}"></label>
    </div>
    <p class="muted small">Private and public ranges are both fine. An address belongs to the region of the most specific range that contains it.</p>`, {
    wide: true,
    onSubmit: async (form) => {
      const v = formData(form);
      v.ranges = parseRanges(v.ranges || '');
      if (region) await api.patch(`/regions/${region.id}`, v); else await api.post('/regions', v);
      toast(region ? 'Region updated' : 'Region added', 'success');
      st.overview = null;
      st.mig = null;
      renderTab();
    },
  });
}

/* ---------------- migration ---------------- */
async function renderMigration(body) {
  if (!st.regions.length) {
    setHTML(body, html`<div class="card">${emptyState('No regions yet', html`Define your data centres and cloud regions on the <a href="#/regions/overview">Regions</a> tab first.`)}</div>`);
    return;
  }
  const [apps, recs] = await Promise.all([getApplications(), api.get('/recommendations').catch(() => [])]);
  const done = (recs || []).filter((r) => r.status === 'completed');
  const f = st.form;
  if (!f.target_region) f.target_region = (st.regions.find((r) => r.kind === 'public-cloud') || st.regions[0]).name;
  const opt = (v, label, cur) => html`<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${label}</option>`;
  setHTML(body, html`<div class="grid side">
    <form class="card" id="mig-form">
      <h2 style="margin-top:0">Plan a migration</h2>
      <label class="field">Move into<select name="target_region">${st.regions.map((r) => opt(r.name, `${r.name} (${KIND_LABEL[r.kind] || r.kind})`, f.target_region))}</select></label>
      <label class="field">From region<select name="source_region">${opt('', 'any (pick applications / servers)', f.source_region)}${st.regions.map((r) => opt(r.name, r.name, f.source_region))}${opt(UNMAPPED, UNMAPPED, f.source_region)}</select></label>
      <label class="field">Applications <span class="faint small">(empty = everything in the source region)</span>
        <select name="applications" multiple size="7">${(apps || []).map((a) => html`<option value="${a.name}" ${f.applications.includes(a.name) ? 'selected' : ''}>${a.name}</option>`)}</select></label>
      <label class="field">Single servers <span class="faint small">(IPs, comma or space separated)</span><input type="text" name="ips" value="${f.ips}" placeholder="10.10.0.21 10.10.0.22"></label>
      <fieldset class="field" style="border:0;padding:0;margin:8px 0"><legend>Subnets in the new region</legend>
        ${STRATEGIES.map(([k, l]) => html`<label class="radio small" style="display:flex;gap:6px;align-items:flex-start;margin:4px 0"><input type="radio" name="strategy" value="${k}" ${f.strategy === k ? 'checked' : ''} ${k === 'recommendation' && !done.length ? 'disabled' : ''}><span>${l}</span></label>`)}
      </fieldset>
      <label class="field" id="mig-rec" style="${f.strategy === 'recommendation' ? '' : 'display:none'}">Recommendation<select name="recommendation_id">${done.map((r) => opt(r.id, `#${r.id} ${r.name}`, f.recommendation_id))}</select></label>
      <div class="form-grid">
        <label class="field">Headroom<input type="number" name="headroom" min="0" max="10" step="0.1" value="${f.headroom}" title="Growth room when sizing subnets: 0.5 = 50% more addresses than endpoints today"></label>
        <label class="field">Smallest subnet /<input type="number" name="min_prefix" min="8" max="30" value="${f.min_prefix}"></label>
      </div>
      <div class="form-actions" style="justify-content:flex-start"><button class="btn primary" type="submit" id="mig-run">Preview migration</button></div>
    </form>
    <div id="mig-out">${st.mig ? '' : html`<div class="card">${emptyState('Pick what moves', 'Choose the target region and a source region, applications or servers, then preview. Nothing is changed until you save the result as a re-subnet plan.')}</div>`}</div>
  </div>`);
  const form = body.querySelector('#mig-form');
  form.querySelectorAll('input[name=strategy]').forEach((r) => (r.onchange = () => { body.querySelector('#mig-rec').style.display = readForm(form).strategy === 'recommendation' ? '' : 'none'; }));
  form.onsubmit = async (e) => {
    e.preventDefault();
    Object.assign(st.form, readForm(form));
    await runMigration(body);
  };
  if (st.mig) renderResult(body.querySelector('#mig-out'));
}

function readForm(form) {
  const v = formData(form);
  v.strategy = form.querySelector('input[name=strategy]:checked')?.value || 'keep';
  return v;
}

function request() {
  const f = st.form;
  return {
    target_region: f.target_region, source_region: f.source_region || null, applications: f.applications || [],
    ips: String(f.ips || '').split(/[\s,;]+/).filter(Boolean), strategy: f.strategy,
    recommendation_id: f.strategy === 'recommendation' && f.recommendation_id ? Number(f.recommendation_id) : null,
    headroom: f.headroom ?? 0.5, min_prefix: f.min_prefix ?? 28, name: f.name || null,
  };
}

async function runMigration(body) {
  const out = body.querySelector('#mig-out');
  setHTML(out, loading('Planning the migration…'));
  try {
    st.mig = await api.post('/regions/migration', request());
    renderResult(out);
  } catch (e) {
    st.mig = null;
    setHTML(out, html`<div class="card">${emptyState('Cannot plan this migration', e.message)}</div>`);
  }
}

function renderResult(out) {
  const m = st.mig;
  const s = m.summary;
  const diff = s.cross_region_after - s.cross_region_before;
  setHTML(out, html`<div class="tiles rec-tiles" id="mig-tiles">
      ${tile('Endpoints moving', fmtNum(s.endpoints), 'Servers that get a new address', '', `${fmtNum(s.applications)} applications`)}
      ${tile('Subnets', `${fmtNum(s.old_subnets)} → ${fmtNum(s.new_subnets)}`, 'Current subnets of what moves → new subnets in the target region')}
      ${tile('Address space', fmtNum(s.addresses_allocated), `Addresses allocated from ${m.target.ranges.join(', ')}`)}
      ${tile('Cross-region', fmtNum(s.cross_region_after), 'Flows between regions after the move', diff > 0 ? 'warn' : '', html`<span class="${diff > 0 ? 'bad' : diff < 0 ? 'good' : ''}">${diff > 0 ? '+' : ''}${fmtNum(diff)} vs today</span>`)}
      ${tile('Left behind', fmtNum(s.left_behind_flows), 'Flows that were inside one region and cross regions after the move', s.left_behind_flows ? 'warn' : '')}
    </div>
    ${m.warnings.map((w) => html`<div class="callout warn small" style="margin-bottom:12px">${w}</div>`)}
    <div class="card" style="margin-bottom:16px">
      <div class="card-head"><h2>New subnets in ${m.target.name}</h2><span class="spacer"></span>
        <button class="btn small" type="button" id="mig-csv">⇩ Address plan (CSV)</button>
        <button class="btn small primary write-only" type="button" id="mig-save">Save as re-subnet plan</button></div>
      <p class="muted small" style="margin-top:0">Carved from ${m.target.ranges.map((r) => html`<code>${r}</code> `)}around what already uses those ranges. Proposed host addresses start at offset ${s.first_host_offset} (${m.target.kind === 'public-cloud' ? 'the cloud reserves the first four' : 'network and gateway'}).</p>
      <div class="table-wrap"><table class="tbl" id="mig-subnets"><thead><tr><th>Subnet</th><th>CIDR</th><th>Zone</th><th>Env</th><th class="right">Endpoints</th><th class="right">Free</th><th>From today's subnets</th><th>Applications</th></tr></thead>
      <tbody>${m.subnets.map((x) => html`<tr><td class="nowrap"><b>${x.name}</b></td><td>${x.cidr ? html`<code>${x.cidr}</code>` : html`<span class="badge bad">no space</span>`}</td><td>${x.zone || ''}</td><td>${x.environment || ''}</td>
        <td class="right">${fmtNum(x.endpoints)}</td><td class="right">${fmtNum(Math.max(0, x.capacity - x.endpoints))}</td>
        <td class="small">${x.from_subnets.map((f) => `${f.subnet} (${f.endpoints})`).join(', ')}</td><td class="small muted">${x.applications.join(', ')}</td></tr>`)}</tbody></table></div>
    </div>
    <div class="grid cols-2" style="margin-bottom:16px">
      <div class="card flush"><div class="card-head" style="padding:12px 14px 0"><h2>Dependencies left behind</h2></div>
        <p class="muted small" style="padding:0 14px;margin:0 0 8px">Traffic that stays inside one region today and crosses regions after the move: latency, bandwidth and firewall rules to check.</p>
        ${m.left_behind.length ? html`<div class="table-wrap"><table class="tbl" id="mig-left"><thead><tr><th>Moving</th><th>Peer (stays)</th><th class="right">Flows</th><th>Services</th></tr></thead>
          <tbody>${m.left_behind.slice(0, 50).map((r) => html`<tr><td class="nowrap"><b>${r.moved}</b></td><td>${r.peer} <span class="faint small">${r.peer_region}</span></td><td class="right">${fmtNum(r.flows)}</td><td class="small muted">${svc(r.services)}</td></tr>`)}</tbody></table></div>`
          : html`<div style="padding:0 14px 14px">${emptyState('Nothing left behind', 'No traffic that is local today becomes cross-region.')}</div>`}
      </div>
      <div class="card flush"><div class="card-head" style="padding:12px 14px 0"><h2>Consider moving along</h2></div>
        <p class="muted small" style="padding:0 14px;margin:0 0 8px">Applications that stay where they are but talk most to what moves.</p>
        ${m.suggestions.length ? html`<div class="table-wrap"><table class="tbl" id="mig-sugg"><thead><tr><th>Application</th><th>Region</th><th class="right">Flows</th><th></th></tr></thead>
          <tbody>${m.suggestions.slice(0, 15).map((r) => html`<tr><td><b>${r.label}</b> <span class="faint small">${r.endpoints} endpoint(s)</span></td><td class="small">${r.region}</td><td class="right">${fmtNum(r.flows)}</td>
            <td class="right">${r.application ? html`<button class="btn small" type="button" data-add="${r.application}">+ Add</button>` : ''}</td></tr>`)}</tbody></table></div>`
          : html`<div style="padding:0 14px 14px">${emptyState('No other dependencies', '')}</div>`}
      </div>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 14px 0"><h2>Address plan</h2><span class="faint small">${m.moves.length > ROWS ? `first ${ROWS} of ${fmtNum(m.moves.length)}; the CSV has all` : `${fmtNum(m.moves.length)} servers`}</span></div>
      <div class="table-wrap"><table class="tbl" id="mig-moves"><thead><tr><th>Server</th><th>Application</th><th>Today</th><th>Current subnet</th><th></th><th>New subnet</th><th>New IP</th></tr></thead>
      <tbody>${m.moves.slice(0, ROWS).map((x) => html`<tr><td><code>${x.ip}</code> <span class="faint small">${x.label !== x.ip ? x.label : ''}</span></td><td>${x.application || html`<span class="faint">-</span>`}</td>
        <td class="small">${x.current_region}</td><td><code>${x.current_subnet || '-'}</code></td><td class="faint">→</td><td><code>${x.target_cidr || '-'}</code></td><td><code>${x.new_ip || '-'}</code></td></tr>`)}</tbody></table></div>
    </div>`);
  out.querySelector('#mig-csv').onclick = async () => {
    try { download('region-migration.csv', await api.post('/regions/migration.csv', request()), 'text/csv'); } catch (e) { toastError(e); }
  };
  out.querySelector('#mig-save').onclick = () => savePlan();
  const sugg = out.querySelector('#mig-sugg');
  if (sugg) sugg.onclick = async (e) => {
    const b = e.target.closest('[data-add]');
    if (!b) return;
    const apps = new Set(st.form.applications || []);
    if (!apps.size && st.form.source_region) {
      // keep the current selection: everything in the source region, by application
      m.moves.forEach((x) => { if (x.application) apps.add(x.application); });
      const ips = m.moves.filter((x) => !x.application).map((x) => x.ip);
      st.form.ips = [...new Set([...String(st.form.ips || '').split(/[\s,;]+/).filter(Boolean), ...ips])].join(' ');
      st.form.source_region = '';
    }
    apps.add(b.dataset.add);
    st.form.applications = [...apps];
    await renderMigration(root.querySelector('#rg-body'));
    await runMigration(root.querySelector('#rg-body'));
  };
}

function savePlan() {
  openModal('Save as re-subnet plan', html`<label class="field">Plan name<input type="text" name="name" required value="${st.form.name || st.mig.plan.name}"></label>
    <p class="muted small">The new subnets and assignments become a re-subnet plan: refine it in the plan editor, compare it with today and export the firewall rules it needs.</p>`, {
    submitLabel: 'Save plan',
    onSubmit: async (form) => {
      st.form.name = formData(form).name;
      const p = await api.post('/regions/migration/plan', request());
      toast(`Plan "${p.name}" saved`, 'success');
      location.hash = `#/plans/${p.id}`;
    },
  });
}
