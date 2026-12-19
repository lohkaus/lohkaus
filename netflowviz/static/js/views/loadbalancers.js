// Load balancers: import NetScaler / F5 / NSX ALB / Azure configs, map DNS names -> VIPs -> backends,
// join both legs of load-balanced traffic and generate rules for both. API: /api/v1/loadbalancers
import { api, invalidate } from '../api.js';
import { html, setHTML, fmtNum, fmtCompact, fmtDate, loading, emptyState, toast, toastError, confirmDialog, openModal, debounce } from '../util.js';

const VENDORS = [['auto', 'Auto-detect'], ['netscaler', 'Citrix NetScaler (ns.conf)'], ['f5', 'F5 BIG-IP (bigip.conf, iControl REST, AS3)'], ['avi', 'NSX ALB / Avi (export or API JSON)'], ['azure', 'Azure LB / App Gateway / Front Door (ARM or az JSON)']];
const VENDOR_LABEL = { netscaler: 'NetScaler', f5: 'F5 BIG-IP', avi: 'NSX ALB', azure: 'Azure' };
const KIND_LABEL = { lb: 'load balancing', cs: 'content switching', gateway: 'app gateway', frontdoor: 'front door', gslb: 'GSLB' };
const STATUS = { ok: ['in use', 'good'], unused: ['no client traffic', 'warn'], 'no-backend-traffic': ['no backend traffic', 'warn'], 'no-backend': ['no backend', 'bad'], disabled: ['disabled', ''] };
const SNAT_LABEL = { auto: 'SNAT (device addresses)', pool: 'SNAT', none: 'client IP kept', unknown: 'SNAT unknown' };
const TABS = [['frontends', 'Virtual servers'], ['dns', 'DNS names'], ['e2e', 'End-to-end flows'], ['rules', 'Firewall rules'], ['unmatched', 'Unmatched ports'], ['mapping', 'Inventory mapping']];
const TAB_HINT = {
  frontends: 'What clients connect to, with the traffic seen on both legs. Click a row for its content switching rules, pools and members.',
  dns: 'DNS name → address the clients resolve it to → content switching / routing → pool members. From host conditions, listeners and DNS records in the config.',
  e2e: 'Front and back legs joined: which clients reach which applications through the load balancer.',
  rules: 'Firewall rules both legs need: clients → VIP, and SNAT (or the client, when its address is kept) → pool members.',
  unmatched: 'Traffic to VIP addresses on ports no virtual server listens on.',
  mapping: 'Write what the config tells about addresses back into the inventory.',
};
const MAX_ROWS = 500;

let root = null;
let file = null;
const st = { list: [], id: null, cfg: null, analysis: null, tab: 'frontends', filter: '', expanded: new Set() };

export function update(args) {
  if (!root) return false;
  select(args[0] ? Number(args[0]) : null);
  return true;
}

export async function render(el, args) {
  root = el;
  file = null;
  st.expanded = new Set();
  setHTML(el, html`<div class="page-head"><h1>Load balancers</h1><span class="sub">VIPs, DNS names and the backends behind them</span>
      <span class="spacer"></span>
      <label class="ra-picker"><span class="faint small">Config</span><select id="lb-select" aria-label="Load balancer config"></select></label>
      <button class="btn danger" type="button" id="lb-del" title="Delete this configuration">Delete</button>
      <button class="btn primary write-only" type="button" id="lb-new">⇧ Import config</button></div>
    <div id="lb-detail" class="stack"></div>`);
  el.querySelector('#lb-new').onclick = () => importDialog();
  el.querySelector('#lb-select').onchange = (e) => { location.hash = `#/loadbalancers/${e.target.value}`; };
  el.querySelector('#lb-del').onclick = deleteCurrent;
  await loadList();
  let id = args[0] ? Number(args[0]) : null;
  if (!id && st.list.length) id = st.list[0].id;
  await select(id);
  return () => { root = null; st.id = null; st.cfg = null; st.analysis = null; };
}

const importFields = () => html`
    <div class="dropzone" id="lb-drop" tabindex="0" role="button" aria-label="Choose or drop a configuration file">
      <div class="big">⇪</div>
      <div><b>Drop a load balancer configuration</b> or click to choose</div>
      <div class="hint">Citrix NetScaler ns.conf · F5 bigip.conf, iControl REST JSON or AS3 · NSX ALB (Avi) configuration export or API JSON · Azure Load Balancer, Application Gateway and Front Door (ARM export or az CLI JSON) — max 20 MB</div>
      <div class="file" id="lb-fname"></div>
      <input type="file" id="lb-file" hidden>
    </div>
    <div class="form-grid" style="margin-top:14px">
      <label class="field">Vendor<select name="vendor">${VENDORS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</select></label>
      <label class="field">Name<input type="text" name="name" placeholder="defaults to the file name"></label>
      <label class="field">Device<input type="text" name="device" placeholder="from the config when it names one"></label>
    </div>`;

function wireImport(scope) {
  const drop = scope.querySelector('#lb-drop');
  const input = scope.querySelector('#lb-file');
  file = null;
  const setFile = (f) => {
    file = f || null;
    setHTML(scope.querySelector('#lb-fname'), file ? html`${file.name} <span class="faint">(${fmtNum(file.size)} bytes)</span>` : '');
  };
  drop.onclick = () => input.click();
  drop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } };
  input.onchange = () => setFile(input.files[0]);
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); setFile(e.dataTransfer.files[0]); };
  return async (form) => {
    if (!file) throw new Error('Choose a configuration file first');
    if (file.size > 20 * 1024 * 1024) throw new Error('File is larger than 20 MB');
    const f = form.elements;
    const c = await api.upload('/loadbalancers/import', file, { vendor: f.vendor.value, name: f.name.value.trim(), device: f.device.value.trim() });
    toast(`Imported ${fmtNum(c.virtual_server_count)} ${VENDOR_LABEL[c.vendor] || c.vendor} virtual servers${c.warning_count ? ` (${c.warning_count} warning${c.warning_count === 1 ? '' : 's'})` : ''}`, 'success');
    file = null;
    await loadList();
    if (location.hash === `#/loadbalancers/${c.id}`) await select(c.id); else location.hash = `#/loadbalancers/${c.id}`;
  };
}

function importDialog() {
  let submit = null;
  const { form } = openModal('Import load balancer configuration', importFields(), {
    submitLabel: '⇧ Import & analyse', wide: true, onSubmit: (f) => submit(f),
  });
  submit = wireImport(form);
}

async function loadList() {
  if (!root) return;
  try { st.list = (await api.get('/loadbalancers')) || []; } catch (e) { toastError(e); st.list = []; }
  renderList();
}

function renderList() {
  const sel = root && root.querySelector('#lb-select');
  if (!sel) return;
  setHTML(sel, html`${st.list.map((c) => html`<option value="${c.id}" ${c.id === st.id ? 'selected' : ''}>${c.name} · ${VENDOR_LABEL[c.vendor] || c.vendor} · ${fmtNum(c.virtual_server_count)} virtual servers</option>`)}`);
  root.querySelector('.ra-picker').classList.toggle('hidden', !st.list.length);
  root.querySelector('#lb-del').classList.toggle('hidden', !st.id);
}

async function deleteCurrent() {
  const c = st.list.find((x) => x.id === st.id);
  if (!c || !(await confirmDialog(`Delete load balancer config “${c.name}”?`))) return;
  try {
    await api.del(`/loadbalancers/${c.id}`);
    toast('Configuration deleted', 'success');
    await loadList();
    const next = st.list[0] ? st.list[0].id : null;
    if (next) location.hash = `#/loadbalancers/${next}`; else { location.hash = '#/loadbalancers'; await select(null); }
  } catch (err) { toastError(err); }
}

async function select(id) {
  st.id = id;
  renderList();
  const box = root && root.querySelector('#lb-detail');
  if (!box) return;
  if (!id) {
    setHTML(box, html`<div class="card ra-empty"><h2>Import a load balancer or reverse proxy configuration</h2>
      <p class="muted small">A load balancer hides the real flow: clients talk to a VIP and the backends see the load balancer's SNAT addresses.
      The configuration tells which DNS names and VIPs lead to which pool members, so both legs can be joined into one client → application flow,
      VIPs can be mapped to their applications and rules generated for both legs. Synthetic sample configs live in <code>tests/fixtures/loadbalancers/</code>
      (<code>netscaler_ns.conf</code> matches the demo data).</p>
      <form id="lb-form" autocomplete="off">${importFields()}</form>
      <div class="form-actions write-only"><button class="btn primary" type="button" id="lb-inline-import">⇧ Import &amp; analyse</button></div></div>`);
    const submit = wireImport(box);
    const btn = box.querySelector('#lb-inline-import');
    btn.onclick = async () => { btn.disabled = true; try { await submit(box.querySelector('#lb-form')); } catch (e) { toastError(e); } finally { btn.disabled = false; } };
    box.querySelector('#lb-form').onsubmit = (e) => { e.preventDefault(); btn.click(); };
    return;
  }
  setHTML(box, html`<div class="card">${loading()}</div>`);
  try {
    const [cfg, analysis] = await Promise.all([api.get(`/loadbalancers/${id}`), api.get(`/loadbalancers/${id}/analysis`)]);
    if (st.id !== id) return;
    st.cfg = cfg;
    st.analysis = analysis;
  } catch (e) { setHTML(box, html`<div class="card">${emptyState('Could not load configuration', e.message)}</div>`); return; }
  st.expanded = new Set();
  renderDetail();
}

function renderDetail() {
  const box = root && root.querySelector('#lb-detail');
  if (!box || !st.cfg) return;
  const c = st.cfg, a = st.analysis, s = a.summary;
  const tile = (label, value, title, cls = '', tab = '') => html`<button type="button" class="tile ra-tile ${cls}" ${tab ? html`data-goto="${tab}"` : ''} title="${title || ''}"><div class="label">${label}</div><div class="value">${value}</div></button>`;
  const counts = { frontends: a.frontends.length, dns: a.dns.length, e2e: a.e2e.length, rules: a.rules.length, unmatched: a.unmatched.length, mapping: a.suggestions.length };
  setHTML(box, html`<div class="card">
      <div class="card-head ra-head"><h2 class="ra-ellipsis" title="${c.name}">${c.name}</h2><span class="badge accent">${VENDOR_LABEL[c.vendor] || c.vendor}</span>
        ${c.device ? html`<span class="badge" title="device">${c.device}</span>` : ''}
        <span class="faint small">${fmtNum(c.virtual_server_count)} virtual servers · ${fmtNum(c.pool_count)} pools · imported ${fmtDate(c.created_at)}</span>
        ${c.warnings && c.warnings.length ? html`<button class="btn small ghost" id="lb-warn-btn" type="button"><span class="badge warn">${c.warnings.length} warning${c.warnings.length === 1 ? '' : 's'}</span></button>` : ''}
        <span class="spacer"></span>
        <a class="btn small" href="/api/v1/loadbalancers/${c.id}/dns.csv" download>⇩ DNS map CSV</a>
        <a class="btn small" href="/api/v1/loadbalancers/${c.id}/rules.csv" download>⇩ Rules CSV</a></div>
      <div class="errors hidden" id="lb-warnings">${(c.warnings || []).join('\n')}</div>
    </div>
    <div class="tiles ra-tiles">
      ${tile('Frontends', html`${fmtNum(s.frontends)}<span class="ra-of"> · ${fmtNum(s.vips)} VIPs</span>`, `${s.virtual_servers} virtual servers in the config, ${s.frontends} reachable by clients`, '', 'frontends')}
      ${tile('DNS names', fmtNum(s.names), 'host names from content switching / routing rules, listeners and DNS records', '', 'dns')}
      ${tile('Front leg', fmtCompact(s.front_connections), 'connections from clients to VIPs', '', 'e2e')}
      ${tile('Back leg', fmtCompact(s.back_connections), 'connections from the load balancer (SNAT) to pool members', '', 'frontends')}
      ${tile('Unused', fmtNum(s.unused + s.no_backend_traffic), `${s.unused} without client traffic, ${s.no_backend_traffic} without backend traffic, ${s.disabled} disabled`, s.unused + s.no_backend_traffic ? 'warn' : '', 'frontends')}
      ${tile('VIP → app', fmtNum(s.suggestions), 'VIPs that serve a single application and can be mapped to it', s.suggestions ? 'warn' : '', 'mapping')}
    </div>
    <div class="card flush">
      <div class="tabs ra-tabs" role="tablist">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}" class="${st.tab === k ? 'active' : ''}" aria-selected="${st.tab === k}">${l}<span class="ra-count">${fmtNum(counts[k])}</span></button>`)}</div>
      <div class="ra-filterbar"><span class="hint">${TAB_HINT[st.tab] || ''}</span><span class="spacer"></span><input type="search" id="lb-filter" placeholder="Filter names, addresses, pools…" value="${st.filter}" aria-label="Filter"></div>
      <div id="lb-tab">${renderTab(a)}</div>
    </div>`);
  const wb = box.querySelector('#lb-warn-btn');
  if (wb) wb.onclick = () => box.querySelector('#lb-warnings').classList.toggle('hidden');
  box.querySelectorAll('[data-tab]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.tab; renderDetail(); }; });
  box.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.goto; renderDetail(); }; });
  const filter = box.querySelector('#lb-filter');
  filter.oninput = debounce(() => { st.filter = filter.value; refreshTab(); }, 150);
  wireTab(box);
}

function refreshTab() {
  const tab = root && root.querySelector('#lb-tab');
  if (!tab || !st.analysis) return;
  setHTML(tab, renderTab(st.analysis));
  wireTab(root);
}

function wireTab(box) {
  box.querySelectorAll('[data-expand]').forEach((tr) => {
    tr.onclick = (e) => {
      if (e.target.closest('button, a')) return;
      const k = tr.dataset.expand;
      if (st.expanded.has(k)) st.expanded.delete(k); else st.expanded.add(k);
      refreshTab();
    };
    tr.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tr.click(); } };
  });
  const form = box.querySelector('#lb-apply');
  if (form) form.onsubmit = applyMapping;
}

async function applyMapping(e) {
  e.preventDefault();
  const f = e.target.elements;
  const btn = e.target.querySelector('button[type=submit]');
  btn.disabled = true;
  try {
    const r = await api.post(`/loadbalancers/${st.id}/apply`, { dns_records: f.dns_records.checked, tag_endpoints: f.tag_endpoints.checked, assign_vips: f.assign_vips.checked, overwrite: f.overwrite.checked });
    toast(`${fmtNum(r.dns_records)} DNS names, ${fmtNum(r.endpoints_tagged)} endpoints tagged, ${fmtNum(r.vips_assigned)} VIPs assigned`, 'success');
    invalidate();
    st.analysis = await api.get(`/loadbalancers/${st.id}/analysis`);
    renderDetail();
  } catch (err) { toastError(err); } finally { btn.disabled = false; }
}

/* ---------------------------------------------------------------- tabs */
function matches(obj) {
  const q = st.filter.trim().toLowerCase();
  return !q || JSON.stringify(obj).toLowerCase().includes(q);
}
function limited(rows) {
  const filtered = rows.filter(matches);
  return { rows: filtered.slice(0, MAX_ROWS), more: Math.max(0, filtered.length - MAX_ROWS), total: filtered.length };
}
const more = (m) => (m.more ? html`<div class="pager">… ${fmtNum(m.more)} more rows — refine the filter</div>` : '');
const noRows = (msg) => html`<div class="empty small">${st.filter ? 'No rows match the filter.' : msg}</div>`;
const list = (xs, n = 3, anyText = 'any') => {
  const arr = xs || [];
  if (!arr.length) return html`<span class="faint">${anyText}</span>`;
  return html`<span class="mono ra-addr" title="${arr.join(', ')}">${arr.slice(0, n).join(', ')}${arr.length > n ? html` <span class="faint">+${arr.length - n}</span>` : ''}</span>`;
};
const ports = (p) => (p && p.length ? p.join(', ') : '*');
const vipText = (fe) => (fe.vip ? `${fe.vip.includes(':') ? `[${fe.vip}]` : fe.vip}:${ports(fe.ports)}` : `anycast :${ports(fe.ports)}`);
const apps = (xs) => (xs && xs.length ? html`<div class="chips">${xs.map((x) => html`<span class="badge ${x === '(unmapped)' ? '' : 'accent'}">${x}</span>`)}</div>` : html`<span class="faint">–</span>`);
const chain = (c) => html`<span class="small">${(c || []).join(' → ')}</span>`;

function renderTab(a) {
  switch (st.tab) {
    case 'dns': return dnsTab(a);
    case 'e2e': return e2eTab(a);
    case 'rules': return rulesTab(a);
    case 'unmatched': return unmatchedTab(a);
    case 'mapping': return mappingTab(a);
    default: return frontendsTab(a);
  }
}

function frontendsTab(a) {
  const m = limited(a.frontends);
  if (!m.total) return noRows('No addressable virtual servers in this configuration.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-frontends"><thead><tr><th>Virtual server</th><th>Type</th><th>VIP</th><th>Names</th><th>Status</th><th>Clients</th><th class="num" title="connections client → VIP">Front</th><th class="num" title="connections SNAT → pool members">Back</th><th>Backend apps</th><th style="width:28px"></th></tr></thead>
    <tbody>${m.rows.map((fe) => {
      const key = fe.name;
      const open = st.expanded.has(key);
      const [stLabel, stCls] = STATUS[fe.status] || [fe.status, ''];
      return html`<tr class="clickable ${open ? 'selected' : ''}" data-expand="${key}" tabindex="0" aria-expanded="${open}">
        <td class="nowrap"><b>${fe.name}</b>${fe.vip_app ? html`<div class="faint small">VIP in ${fe.vip_app}</div>` : ''}</td>
        <td><span class="badge">${KIND_LABEL[fe.kind] || fe.kind}</span> <span class="faint small">${fe.service_type}</span></td>
        <td class="mono nowrap">${vipText(fe)}</td><td>${list(fe.names, 2, '–')}</td>
        <td><span class="badge ${stCls}">${stLabel}</span></td>
        <td>${fe.clients.length ? list(fe.clients.map((c) => c.client), 2) : html`<span class="faint">–</span>`}</td>
        <td class="num">${fmtNum(fe.front.connections)}</td><td class="num">${fmtNum(fe.back.connections)}</td>
        <td>${apps(fe.backend_apps)}</td><td class="faint">${open ? '▾' : '▸'}</td></tr>
      ${open ? html`<tr class="ra-expand"><td colspan="10">${entriesTable(fe)}</td></tr>` : ''}`;
    })}</tbody></table></div>${more(m)}`;
}

function entriesTable(fe) {
  if (!fe.entries.length) return html`<div class="faint small">No pool behind this virtual server.</div>`;
  return html`<table class="tbl compact lb-entries"><thead><tr><th>Rule</th><th>Hosts</th><th>Paths</th><th>Via</th><th>Pool</th><th>Members</th><th>Source towards pool</th><th class="num">Back</th></tr></thead>
    <tbody>${fe.entries.map((e) => html`<tr>
      <td class="nowrap">${e.route || '(default)'}</td><td>${list(e.hosts, 3)}</td><td>${list(e.paths, 3)}</td><td>${chain(e.chain)}</td>
      <td class="nowrap">${e.pool || html`<span class="badge bad">missing</span>`}</td>
      <td>${e.members.length ? html`<div class="lb-members">${e.members.map((mb) => html`<span class="mono small ${mb.enabled === false ? 'faint' : ''}" title="${mb.name || ''}${mb.enabled === false ? ' (disabled)' : ''}">${mb.ip || mb.fqdn}${mb.port ? `:${mb.port}` : ''}${mb.app ? html` <span class="faint">${mb.app}</span>` : ''}${e.members_idle.includes(mb.ip) ? html` <span class="badge warn" title="no traffic from the load balancer seen">idle</span>` : ''}</span>`)}</div>` : html`<span class="faint">none</span>`}</td>
      <td><span class="small">${SNAT_LABEL[e.snat_mode] || e.snat_mode}</span>${e.snat && e.snat.length ? html`<div>${list(e.snat, 3)}</div>` : ''}</td>
      <td class="num">${fmtNum(e.back.connections)}${e.back.exact ? '' : html`<div class="faint small" title="SNAT addresses unknown: every flow to the members counts">approx.</div>`}</td></tr>`)}</tbody></table>`;
}

function dnsTab(a) {
  const m = limited(a.dns);
  if (!m.total) return noRows('No host names in this configuration.');
  const origin = { route: ['host rule', 'accent'], listener: ['listener', 'accent'], dns: ['DNS record', ''], 'dns-record': ['DNS record', ''], gslb: ['GSLB', ''], vsvip: ['VIP DNS', ''], 'public-ip': ['public IP', ''], any: ['any host', ''] };
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-dns"><thead><tr><th>DNS name</th><th>From</th><th>Address</th><th>Paths</th><th>Via</th><th>Pool</th><th>Backend members</th></tr></thead>
    <tbody>${m.rows.map((r) => {
      const [ol, oc] = origin[r.origin] || [r.origin, ''];
      return html`<tr class="${r.enabled ? '' : 'faint'}">
        <td class="nowrap"><b class="mono">${r.fqdn}</b>${r.resolves && r.resolves.length ? html`<div class="faint small">${r.resolves.join(', ')}</div>` : ''}</td>
        <td><span class="badge ${oc}">${ol}</span>${r.enabled ? '' : html` <span class="badge">disabled</span>`}</td>
        <td class="mono nowrap">${r.vip ? `${r.vip}${r.ports && r.ports.length ? `:${r.ports.join(',')}` : ''}` : html`<span class="faint">anycast</span>`}</td>
        <td>${list(r.paths, 3)}</td><td>${r.frontend ? chain(r.chain) : html`<span class="faint small">not a VIP of this config</span>`}</td>
        <td class="nowrap">${r.pool || html`<span class="faint">–</span>`}</td><td>${list(r.members, 4, '–')}</td></tr>`;
    })}</tbody></table></div>${more(m)}`;
}

function e2eTab(a) {
  const m = limited(a.e2e);
  if (!m.total) return noRows('No client traffic to the VIPs of this configuration in the observed flows.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-e2e"><thead><tr><th>Client</th><th></th><th>Load balancer</th><th>Names</th><th></th><th>Backend applications</th><th class="num">Connections</th><th class="num" title="back-leg connections of the virtual server (all clients; SNAT hides who)">Back leg</th></tr></thead>
    <tbody>${m.rows.map((r) => html`<tr>
      <td class="nowrap"><b>${r.client}</b>${r.client_ips > 1 ? html` <span class="faint small">${fmtNum(r.client_ips)} hosts</span>` : ''}</td><td class="faint">→</td>
      <td class="nowrap"><span class="mono">${r.vip ? `${r.vip}:${ports(r.ports)}` : 'anycast'}</span><div class="faint small">${r.frontend}</div></td>
      <td>${list(r.names, 2, '–')}</td><td class="faint">→</td><td>${apps(r.backend_apps)}</td>
      <td class="num">${fmtNum(r.connections)}</td><td class="num">${fmtNum(r.back_connections)}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

function rulesTab(a) {
  const m = limited(a.rules);
  if (!m.total) return noRows('No rules: every virtual server is disabled or has no members.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-rules"><thead><tr><th>Leg</th><th>Virtual servers</th><th>Source</th><th>Destination</th><th>Service</th><th class="num">Observed</th></tr></thead>
    <tbody>${m.rows.map((r) => html`<tr>
      <td><span class="badge ${r.leg === 'front' ? 'accent' : ''}">${r.leg === 'front' ? 'client → VIP' : 'LB → backend'}</span></td>
      <td>${list(r.frontends, 2)}${r.pool ? html`<div class="faint small">pool ${r.pool}</div>` : ''}</td>
      <td>${list(r.sources, 3)}${r.source_apps && r.source_apps.length ? html`<div class="faint small">${r.source_apps.slice(0, 3).join(', ')}</div>` : ''}${r.snat_mode === 'none' ? html`<div class="faint small">client IP kept</div>` : ''}</td>
      <td>${list(r.destinations, 3)}${r.destination_apps && r.destination_apps.length ? html`<div class="faint small">${r.destination_apps.join(', ')}</div>` : ''}</td>
      <td class="mono nowrap">${r.protocol}/${ports(r.ports)}</td>
      <td class="num">${r.observed ? fmtNum(r.connections) : html`<span class="badge warn" title="no matching traffic in the observed flows">not seen</span>`}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

function unmatchedTab(a) {
  const m = limited(a.unmatched);
  if (!m.total) return noRows('All traffic to the VIPs uses ports a virtual server listens on.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-unmatched"><thead><tr><th>VIP</th><th>Service</th><th>Action</th><th class="num">Sources</th><th class="num">Connections</th></tr></thead>
    <tbody>${m.rows.map((r) => html`<tr><td class="mono">${r.vip}</td><td class="mono">${r.protocol}/${r.port < 0 ? '–' : r.port}</td>
      <td><span class="badge ${r.action === 'deny' ? 'bad' : ''}">${r.action}</span></td><td class="num">${fmtNum(r.sources)}</td><td class="num">${fmtNum(r.connections)}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

function mappingTab(a) {
  const m = limited(a.suggestions);
  const role = { vip: 'VIP', snat: 'SNAT' };
  return html`<div class="lb-mapping">
    <form id="lb-apply" class="toolbar write-only">
      <label class="check"><input type="checkbox" name="dns_records" checked> DNS names → VIPs as DNS evidence <span class="faint small">(egress view, flow naming)</span></label>
      <label class="check"><input type="checkbox" name="tag_endpoints" checked> Tag VIP, SNAT and member endpoints</label>
      <label class="check"><input type="checkbox" name="assign_vips"> Assign single-application VIPs to that application</label>
      <label class="check"><input type="checkbox" name="overwrite"> also VIPs that already have an application</label>
      <button class="btn primary" type="submit">Apply to inventory</button>
    </form>
    ${m.total ? html`<div class="table-wrap"><table class="tbl ra-tbl" id="lb-suggestions"><thead><tr><th>Address</th><th>Role</th><th>Application today</th><th>Suggested</th><th>Why</th></tr></thead>
      <tbody>${m.rows.map((s) => html`<tr><td class="mono">${s.ip}</td><td><span class="badge">${role[s.role] || s.role}</span></td>
        <td>${s.current_app || html`<span class="faint">unassigned</span>`}</td><td>${s.suggested_app ? html`<span class="badge accent">${s.suggested_app}</span>` : html`<span class="faint">–</span>`}</td>
        <td class="small">${s.reason}${s.names && s.names.length ? html`<div class="faint">${s.names.slice(0, 3).join(', ')}</div>` : ''}</td></tr>`)}</tbody></table></div>${more(m)}`
      : noRows('Nothing to map: every VIP is already assigned to the application behind it.')}</div>`;
}
