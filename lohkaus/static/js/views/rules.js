// Rule analysis: import an existing firewall ruleset and compare it with observed flows
// (unused / overly broad / shadowed rules, deny flows that may indicate breakage). API: /api/v1/rulesets
import { api, getSources } from '../api.js';
import { html, setHTML, fmtNum, fmtPct, fmtDate, fmtCompact, loading, emptyState, toast, toastError, confirmDialog, openModal, actionBadge, copyText, debounce } from '../util.js';

const VENDORS = [['auto', 'Auto-detect'], ['paloalto', 'Palo Alto PAN-OS (set / XML)'], ['fortigate', 'FortiGate'], ['asa', 'Cisco ASA'], ['iptables', 'iptables-save'], ['nftables', 'nftables'], ['mellanox', 'NVIDIA/Mellanox ACL (Onyx, Cumulus)'], ['nsx', 'VMware NSX (Policy API JSON)'], ['azure', 'Azure Firewall (policy / ARM JSON)']];
const VENDOR_LABEL = { paloalto: 'PAN-OS', fortigate: 'FortiGate', asa: 'Cisco ASA', iptables: 'iptables', nftables: 'nftables', mellanox: 'NVIDIA/Mellanox', nsx: 'VMware NSX', azure: 'Azure Firewall' };
const TABS = [['broad', 'Overly broad'], ['unused', 'Unused'], ['shadowed', 'Shadowed'], ['deny', 'Deny flows'], ['mismatch', 'Log mismatches'], ['rules', 'All rules']];
const TAB_HINT = {
  broad: 'Allow rules with any source / destination / service, large port ranges or wide destinations — click a rule for the traffic that really uses it.',
  unused: 'Enabled rules without hits in the analysis window (by logged rule name or first-match evaluation).',
  shadowed: 'Rules that can never match because an earlier rule of the same rulebase already covers all their traffic.',
  deny: 'Denied traffic and allowed traffic the ruleset would not permit.',
  mismatch: 'Logged rule names compared with first-match evaluation of the imported ruleset.',
  rules: 'Every rule in evaluation order with its hits in the window.',
};
const MAX_ROWS = 500;
const SEV_CLASS = { high: 'bad', medium: 'warn', low: '', info: 'accent' };
const CATEGORY = {
  implicit_deny: ['no rule (implicit deny)', 'bad'], explicit_deny: ['explicit deny rule', ''], permitted_by_rule: ['ruleset would allow', 'warn'],
  no_matching_rule: ['no rule permits it', 'warn'], denied_by_rule: ['a deny rule matches first', 'warn'],
};

let root = null;
let files = [];
const st = { list: [], id: null, ruleset: null, analysis: null, tab: 'broad', filter: '', expanded: new Set() };

export function update(args) {
  if (!root) return false;
  select(args[0] ? Number(args[0]) : null);
  return true;
}

export async function render(el, args) {
  root = el;
  files = [];
  st.expanded = new Set();
  setHTML(el, html`<div class="page-head"><h1>Rule analysis</h1><span class="sub">How well does the current firewall policy match real traffic?</span>
      <span class="spacer"></span>
      <label class="ra-picker"><span class="faint small">Ruleset</span><select id="ra-select" aria-label="Ruleset"></select></label>
      <button class="btn danger" type="button" id="ra-del" data-del="current" title="Delete this ruleset and its analyses">Delete</button>
      <button class="btn primary write-only" type="button" id="ra-new">⇧ Import ruleset</button></div>
    <div id="ra-detail" class="stack"></div>`);
  el.querySelector('#ra-new').onclick = () => importDialog();
  el.querySelector('#ra-select').onchange = (e) => { location.hash = `#/rules/${e.target.value}`; };
  el.querySelector('#ra-del').onclick = deleteCurrent;
  await loadList();
  let id = args[0] ? Number(args[0]) : null;
  if (!id && st.list.length) id = st.list[0].id;
  await select(id);
  return () => { root = null; st.id = null; st.analysis = null; st.ruleset = null; };
}

const importFields = () => html`
    <div class="dropzone" id="ra-drop" tabindex="0" role="button" aria-label="Choose or drop a configuration file">
      <div class="big">⇪</div>
      <div><b>Drop a firewall configuration export</b> or click to choose</div>
      <div class="hint">NSX: choose several files at once, for example policies with the groups and services they use</div>
      <div class="hint">Palo Alto PAN-OS (set commands or XML) · FortiGate · Cisco ASA · iptables-save · nft list ruleset · NVIDIA Onyx / Cumulus ACLs · VMware NSX (Policy API JSON: infra tree, or security-policies with each policy's rules) · Azure Firewall (policy / ARM JSON) — max 20 MB</div>
      <div class="file" id="ra-fname"></div>
      <input type="file" id="ra-file" multiple hidden>
    </div>
    <div class="form-grid" style="margin-top:14px">
      <label class="field">Vendor<select name="vendor">${VENDORS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</select></label>
      <label class="field">Name<input type="text" name="name" placeholder="defaults to the file or policy name"></label>
      <label class="field">Device<input type="text" name="device" placeholder="device name as in flow logs"><span class="hint">Analysis uses only flows of this device when they carry it</span></label>
      <label class="field">Flow source<select name="source" class="ra-sources"><option value="">all sources</option></select></label>
    </div>
    <label class="check" style="margin-top:12px"><input type="checkbox" name="split_policies"> NSX: create a separate ruleset for each policy</label>`;
const importForm = () => html`<form id="ra-form" autocomplete="off">${importFields()}</form>`;

function wireImport(scope, onDone) {
  const drop = scope.querySelector('#ra-drop');
  const input = scope.querySelector('#ra-file');
  files = [];
  const totalSize = () => files.reduce((sum, f) => sum + f.size, 0);
  const setFiles = (list) => {
    files = [...list];
    const label = files.length === 1 ? files[0].name : `${fmtNum(files.length)} files`;
    setHTML(scope.querySelector('#ra-fname'), files.length ? html`${label} <span class="faint">(${fmtNum(totalSize())} bytes)</span>` : '');
    scope.querySelector('[name=split_policies]').checked = files.length > 1;
  };
  drop.onclick = () => input.click();
  drop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } };
  input.onchange = () => setFiles(input.files);
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); setFiles(e.dataTransfer.files); };
  getSources().then((srcs) => {
    const sel = scope.querySelector('.ra-sources');
    if (sel) sel.insertAdjacentHTML('beforeend', String(html`${(srcs || []).map((x) => html`<option value="${x.name}">${x.name}</option>`)}`));
  }).catch(() => {});
  return async (form) => {
    if (!files.length) throw new Error('Choose a configuration file first');
    if (totalSize() > 20 * 1024 * 1024) throw new Error('The files are larger than 20 MB');
    const f = form.elements;
    const split = f.split_policies.checked;
    const res = await api.upload('/rulesets/import', files, { vendor: f.vendor.value, name: f.name.value.trim(), device: f.device.value.trim(), source: f.source.value, split_policies: split || undefined });
    const imported = split ? res.rulesets : [res];
    const rs = imported[0];
    if (split) toast(`Imported ${fmtNum(imported.length)} NSX polic${imported.length === 1 ? 'y' : 'ies'} as separate rulesets`, 'success');
    else toast(`Imported ${fmtNum(rs.rule_count)} ${VENDOR_LABEL[rs.vendor] || rs.vendor} rules${rs.warning_count ? ` (${rs.warning_count} warning${rs.warning_count === 1 ? '' : 's'})` : ''}`, 'success');
    for (const r of imported) await api.post(`/rulesets/${r.id}/analyze`);
    files = [];
    await loadList();
    if (onDone) onDone();
    if (location.hash === `#/rules/${rs.id}`) await select(rs.id); else location.hash = `#/rules/${rs.id}`;
  };
}

function importDialog() {
  let submit = null;
  const { form } = openModal('Import firewall ruleset', importFields(), {
    submitLabel: '⇧ Import & analyse', wide: true, onSubmit: (f) => submit(f),  // errors keep the dialog open
  });
  submit = wireImport(form);
}

async function loadList() {
  if (!root) return;
  try { st.list = (await api.get('/rulesets')) || []; } catch (e) { toastError(e); st.list = []; }
  renderList();
}

function renderList() {
  const sel = root && root.querySelector('#ra-select');
  if (!sel) return;
  setHTML(sel, html`${st.list.map((r) => {
    const s = r.latest_analysis && r.latest_analysis.summary;
    const cov = s && s.coverage !== null ? `coverage ${fmtPct(s.coverage, s.coverage > 0.99 && s.coverage < 1 ? 1 : 0)}` : 'not analysed';
    return html`<option value="${r.id}" ${r.id === st.id ? 'selected' : ''} title="${cov}">${r.name} · ${VENDOR_LABEL[r.vendor] || r.vendor} · ${fmtNum(r.rule_count)} rules</option>`;
  })}`);
  root.querySelector('.ra-picker').classList.toggle('hidden', !st.list.length);
  root.querySelector('#ra-del').classList.toggle('hidden', !st.id);
}

async function deleteCurrent() {
  const r = st.list.find((x) => x.id === st.id);
  if (!r || !(await confirmDialog(`Delete ruleset “${r.name}” and its analyses?`))) return;
  try {
    await api.del(`/rulesets/${r.id}`);
    toast('Ruleset deleted', 'success');
    await loadList();
    const next = st.list[0] ? st.list[0].id : null;
    if (next) location.hash = `#/rules/${next}`; else { location.hash = '#/rules'; await select(null); }
  } catch (err) { toastError(err); }
}

async function select(id) {
  st.id = id;
  renderList();
  const box = root && root.querySelector('#ra-detail');
  if (!box) return;
  if (!id) {
    setHTML(box, html`<div class="card ra-empty"><h2>Import an existing firewall ruleset</h2>
      <p class="muted small">The rules are evaluated against the observed flows: unused rules, overly broad rules with the traffic that really uses them,
      shadowed rules and denied flows that may indicate breakage. Synthetic sample configs for the demo data live in <code>tests/fixtures/rulesets/</code>.</p>
      ${importForm()}<div class="form-actions write-only"><button class="btn primary" type="button" id="ra-inline-import">⇧ Import &amp; analyse</button></div></div>`);
    const submit = wireImport(box);
    const btn = box.querySelector('#ra-inline-import');
    btn.onclick = async () => { btn.disabled = true; try { await submit(box.querySelector('#ra-form')); } catch (e) { toastError(e); } finally { btn.disabled = false; } };
    box.querySelector('#ra-form').onsubmit = (e) => { e.preventDefault(); btn.click(); };
    return;
  }
  setHTML(box, html`<div class="card">${loading()}</div>`);
  try {
    st.ruleset = await api.get(`/rulesets/${id}`);
    st.analysis = null;
    try { st.analysis = await api.get(`/rulesets/${id}/analysis`); } catch (e) { if (e.status !== 404) throw e; }
  } catch (e) { setHTML(box, html`<div class="card">${emptyState('Could not load ruleset', e.message)}</div>`); return; }
  if (st.id !== id) return;
  st.expanded = new Set();
  renderDetail();
}

function renderDetail() {
  const box = root && root.querySelector('#ra-detail');
  if (!box) return;
  const rs = st.ruleset, a = st.analysis;
  const p = (a && a.params) || {};
  const win = p.window_days ? String(p.window_days) : '';
  setHTML(box, html`<div class="card">
      <div class="card-head ra-head"><h2 class="ra-ellipsis" title="${rs.name}">${rs.name}</h2><span class="badge accent">${VENDOR_LABEL[rs.vendor] || rs.vendor}</span>
        ${rs.device ? html`<span class="badge" title="device">${rs.device}</span>` : ''}<span class="faint small">${fmtNum(rs.rule_count)} rules</span>
        ${rs.warnings && rs.warnings.length ? html`<button class="btn small ghost" id="ra-warn-btn" type="button"><span class="badge warn">${rs.warnings.length} warning${rs.warnings.length === 1 ? '' : 's'}</span></button>` : ''}
        <span class="spacer"></span>${a ? html`<a class="btn small" href="/api/v1/rulesets/${rs.id}/analysis.csv" download>⇩ Findings CSV</a>` : ''}</div>
      <div class="errors hidden" id="ra-warnings">${(rs.warnings || []).join('\n')}</div>
      <form class="toolbar ra-toolbar" id="ra-an-form">
        <label class="field">Window<select name="window_days">${[['', 'all data'], ['1', 'last day'], ['7', 'last 7 days'], ['30', 'last 30 days'], ['90', 'last 90 days']].map(([v, l]) => html`<option value="${v}" ${v === win ? 'selected' : ''}>${l}</option>`)}</select></label>
        <label class="field">Device filter<input type="text" name="device" placeholder="${rs.device ? `auto (${rs.device})` : 'all devices'}" value="${p.device && p.device !== rs.device ? p.device : ''}"></label>
        <label class="field">Broad if port range &gt;<input type="number" name="broad_port_threshold" min="1" max="65535" value="${p.broad_port_threshold || 100}" class="ra-num"></label>
        <button class="btn primary write-only" type="submit" id="ra-run">▶ ${a ? 'Re-analyse' : 'Analyse'}</button>
        ${a ? html`<span class="faint small ra-when">analysed ${fmtDate(a.created_at)} · ${fmtNum(a.summary.flows)} flows${a.window && a.window.since ? html` since ${fmtDate(a.window.since)}` : ''}${p.source ? ` · source ${p.source}` : ''}${p.device ? ` · device ${p.device}` : ''}</span>` : ''}
      </form>
    </div>
    ${a ? renderAnalysis(a) : html`<div class="card">${emptyState('Not analysed yet', 'Run the analysis to compare this ruleset with the observed flows.')}</div>`}`);
  const wb = box.querySelector('#ra-warn-btn');
  if (wb) wb.onclick = () => box.querySelector('#ra-warnings').classList.toggle('hidden');
  box.querySelector('#ra-an-form').onsubmit = runAnalysis;
  if (a) wireAnalysis(box);
}

async function runAnalysis(e) {
  e.preventDefault();
  const f = e.target.elements;
  const btn = e.target.querySelector('#ra-run');
  btn.disabled = true;
  try {
    const q = { broad_port_threshold: f.broad_port_threshold.value || 100 };
    if (f.window_days.value) q.window_days = f.window_days.value;
    if (f.device.value.trim()) q.device = f.device.value.trim();
    st.analysis = await api.post(`/rulesets/${st.id}/analyze`, undefined, q);
    toast('Analysis complete', 'success');
    renderDetail();
    loadList();
  } catch (err) { toastError(err); } finally { btn.disabled = false; }
}

/* ---------------------------------------------------------------- analysis */
function renderAnalysis(a) {
  const s = a.summary;
  const tile = (label, value, title, cls = '', tab = '') => html`<button type="button" class="tile ra-tile ${cls}" ${tab ? html`data-goto="${tab}"` : ''} title="${title || ''}"><div class="label">${label}</div><div class="value">${value}</div></button>`;
  const counts = { broad: a.broad.length, unused: a.unused.length, shadowed: a.shadowed.length, deny: a.deny_flows.length + a.allowed_not_permitted.length, mismatch: a.mismatches.length, rules: a.rules.length };
  return html`<div class="tiles ra-tiles">
      ${tile('Rules used', html`${fmtNum(s.used)}<span class="ra-of"> / ${fmtNum(s.evaluated)}</span>`, `${s.disabled} disabled, ${s.not_evaluated} not evaluated (state / log / jump rules)`, '', 'rules')}
      ${tile('Unused', fmtNum(s.unused), 'enabled rules with no hits in the window', s.unused ? 'warn' : '', 'unused')}
      ${tile('Overly broad', fmtNum(s.broad), `${s.broad_high} high severity`, s.broad_high ? 'bad' : '', 'broad')}
      ${tile('Shadowed', fmtNum(s.shadowed), `${s.redundant} redundant, ${s.conflicting} conflicting`, s.conflicting ? 'bad' : '', 'shadowed')}
      ${tile('Breakage risk', fmtNum(s.possible_breakage), `${s.deny_groups} denied flow groups, ${s.allowed_not_permitted} allowed flow groups no rule permits`, s.possible_breakage ? 'bad' : '', 'deny')}
      ${tile('Coverage', s.coverage === null ? '–' : fmtPct(s.coverage), `${fmtNum(s.covered_connections)} of ${fmtNum(s.allowed_connections)} allowed connections are permitted by an explicit allow rule`, s.coverage !== null && s.coverage < 0.95 ? 'warn' : '')}
    </div>
    <div class="card flush">
      <div class="tabs ra-tabs" role="tablist">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}" class="${st.tab === k ? 'active' : ''}" aria-selected="${st.tab === k}">${l}<span class="ra-count">${fmtNum(counts[k])}</span></button>`)}</div>
      <div class="ra-filterbar"><span class="hint">${TAB_HINT[st.tab] || ''}</span><span class="spacer"></span><input type="search" id="ra-filter" placeholder="Filter rules, addresses, services…" value="${st.filter}" aria-label="Filter"></div>
      <div id="ra-tab">${renderTab(a)}</div>
    </div>`;
}

function wireAnalysis(box) {
  box.querySelectorAll('[data-tab]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.tab; renderDetail(); }; });
  box.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.goto; renderDetail(); }; });
  const filter = box.querySelector('#ra-filter');
  filter.oninput = debounce(() => { st.filter = filter.value; refreshTab(); }, 150);
  wireTab(box);
}

function refreshTab() {
  const tab = root && root.querySelector('#ra-tab');
  if (!tab || !st.analysis) return;
  setHTML(tab, renderTab(st.analysis));
  wireTab(root);
}

function wireTab(box) {
  box.querySelectorAll('[data-expand]').forEach((tr) => {
    tr.onclick = (e) => {
      if (e.target.closest('button, a')) return;
      const k = Number(tr.dataset.expand);
      if (st.expanded.has(k)) st.expanded.delete(k); else st.expanded.add(k);
      refreshTab();
    };
    tr.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tr.click(); } };
  });
  box.querySelectorAll('[data-copy]').forEach((b) => {
    b.onclick = async () => { toast((await copyText(b.dataset.copy)) ? 'Suggested rule copied' : 'Copy failed', 'success'); };
  });
}

function matches(obj) {
  const q = st.filter.trim().toLowerCase();
  if (!q) return true;
  return JSON.stringify(obj).toLowerCase().includes(q);
}

function limited(rows) {
  const filtered = rows.filter(matches);
  return { rows: filtered.slice(0, MAX_ROWS), more: Math.max(0, filtered.length - MAX_ROWS), total: filtered.length };
}

const list = (xs, n = 3) => {
  const arr = xs || [];
  if (!arr.length) return html`<span class="faint">any</span>`;
  return html`<span class="mono ra-addr" title="${arr.join(', ')}">${arr.slice(0, n).join(', ')}${arr.length > n ? html` <span class="faint">+${arr.length - n}</span>` : ''}</span>`;
};
const zones = (r) => (r.src_zones && r.src_zones.length) || (r.dst_zones && r.dst_zones.length)
  ? html`<span class="small ra-zones" title="${(r.src_zones || []).join(', ') || 'any'} → ${(r.dst_zones || []).join(', ') || 'any'}">${(r.src_zones || []).join(', ') || 'any'} → ${(r.dst_zones || []).join(', ') || 'any'}</span>` : html`<span class="faint small">any</span>`;
const shortDate = (v) => (v ? new Date(v).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : '–');
const pos = (n) => html`<span class="ra-pos">#${n}</span>`;
const more = (m) => (m.more ? html`<div class="pager">… ${fmtNum(m.more)} more rows — refine the filter</div>` : '');
const noRows = (msg) => html`<div class="empty small">${st.filter ? 'No rows match the filter.' : msg}</div>`;

function renderTab(a) {
  switch (st.tab) {
    case 'unused': return unusedTab(a);
    case 'shadowed': return shadowedTab(a);
    case 'deny': return denyTab(a);
    case 'mismatch': return mismatchTab(a);
    case 'rules': return rulesTab(a);
    default: return broadTab(a);
  }
}

function broadTab(a) {
  const m = limited(a.broad);
  if (!m.total) return noRows('No overly broad allow rules — every allow rule names its sources, destinations and services.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ra-broad"><thead><tr><th style="width:44px">#</th><th>Rule</th><th>Severity</th><th>Why broad</th><th>Zones</th><th class="num">Connections</th><th class="num" title="unique sources / destinations / services actually used">Used src · dst · svc</th><th style="width:28px"></th></tr></thead>
    <tbody>${m.rows.map((b) => {
      const open = st.expanded.has(b.position);
      const o = b.observed, sug = b.suggestion || {};
      return html`<tr class="clickable ${open ? 'selected' : ''}" data-expand="${b.position}" tabindex="0" aria-expanded="${open}">
        <td>${pos(b.position)}</td><td class="nowrap"><b>${b.name}</b></td><td><span class="badge ${SEV_CLASS[b.severity]}">${b.severity}</span></td>
        <td><div class="chips">${b.reasons.map((r) => html`<span class="badge warn">${r}</span>`)}</div></td><td>${zones(b)}</td>
        <td class="num">${fmtNum(b.hits.connections)}</td><td class="num">${fmtNum(o.unique_sources)} · ${fmtNum(o.unique_destinations)} · ${fmtNum(o.unique_services)}</td>
        <td class="faint">${open ? '▾' : '▸'}</td></tr>
      ${open ? html`<tr class="ra-expand"><td></td><td colspan="7">
        <div class="ra-usage">
          <div><h4>Configured</h4><dl class="kv ra-kv"><dt>Source</dt><dd>${list(b.src, 6)}</dd><dt>Destination</dt><dd>${list(b.dst, 6)}</dd><dt>Service</dt><dd>${list(b.services, 6)}</dd></dl>
            <h4 style="margin-top:12px">Observed services</h4>${peerList(o.services, false)}</div>
          <div><h4>Top sources</h4>${peerList(o.sources, true)}</div>
          <div><h4>Top destinations</h4>${peerList(o.destinations, true)}</div>
        </div>
        <div class="ra-suggest"><h4>Suggested tightened rule</h4>
          ${sug.text ? html`<div class="ra-code"><code>${sug.text}</code><button class="btn small" type="button" data-copy="${sug.text}">Copy</button></div>` : ''}
          ${sug.note ? html`<div class="hint">${sug.note}</div>` : ''}</div></td></tr>` : ''}`;
    })}</tbody></table></div>${more(m)}`;
}

function peerList(rows, withApp) {
  if (!rows || !rows.length) return html`<span class="faint small">none</span>`;
  const max = Math.max(...rows.map((r) => r.connections), 1);
  return html`<div class="ra-peers">${rows.slice(0, 8).map((r) => html`<div class="ra-peer" title="${r.value}${r.app ? ` (${r.app})` : ''}: ${fmtNum(r.connections)} connections">
    <span class="mono ra-ellipsis">${r.value}</span><span class="faint small ra-ellipsis">${withApp && r.app ? r.app : ''}</span>
    <span class="ra-bar"><span style="width:${Math.max(3, Math.round((r.connections / max) * 100))}%"></span></span><span class="num small">${fmtCompact(r.connections)}</span></div>`)}
    ${rows.length > 8 ? html`<div class="faint small">+${rows.length - 8} more</div>` : ''}</div>`;
}

function unusedTab(a) {
  const m = limited(a.unused);
  if (!m.total) return noRows('Every enabled rule matched traffic in the analysis window.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ra-unused"><thead><tr><th style="width:44px">#</th><th>Rule</th><th>Action</th><th>Source</th><th>Destination</th><th>Service</th><th>Last seen</th><th>Notes</th></tr></thead>
    <tbody>${m.rows.map((u) => html`<tr><td>${pos(u.position)}</td><td class="nowrap"><b>${u.name}</b>${u.group ? html`<div class="faint small">${u.group}</div>` : ''}</td><td>${actionBadge(u.action)}</td>
      <td>${list(u.src)}</td><td>${list(u.dst)}</td><td>${list(u.services)}</td>
      <td class="nowrap ${u.last_seen ? '' : 'faint'}">${u.last_seen ? fmtDate(u.last_seen) : 'never'}</td>
      <td class="small">${u.shadowed ? html`<span class="badge bad">shadowed</span> ` : ''}${u.comment ? html`<span class="muted">${u.comment}</span>` : ''}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

function shadowedTab(a) {
  const m = limited(a.shadowed);
  const o = limited(a.overlaps);
  return html`${m.total ? html`<div class="table-wrap"><table class="tbl ra-tbl" id="ra-shadowed"><thead><tr><th style="width:44px">#</th><th>Rule</th><th>Kind</th><th>Shadowed by</th><th>Detail</th></tr></thead>
      <tbody>${m.rows.map((s) => html`<tr><td>${pos(s.position)}</td><td class="nowrap"><b>${s.name}</b> ${actionBadge(s.action)}</td>
        <td><span class="badge ${s.kind === 'conflicting' ? 'bad' : ''}">${s.kind}</span></td>
        <td>${pos(s.shadowed_by.position)} <b>${s.shadowed_by.name}</b> ${actionBadge(s.shadowed_by.action)}</td><td class="small muted">${s.detail}</td></tr>`)}</tbody></table></div>${more(m)}`
      : noRows('No rule is fully covered by an earlier rule.')}
    ${o.total ? html`<div class="ra-sub"><h3>Partial overlaps with a different action <span class="badge accent">info</span></h3></div>
      <div class="table-wrap"><table class="tbl ra-tbl"><thead><tr><th style="width:44px">#</th><th>Rule</th><th>Overlaps earlier rule</th><th>Detail</th></tr></thead>
      <tbody>${o.rows.map((x) => html`<tr><td>${pos(x.position)}</td><td><b>${x.name}</b> ${actionBadge(x.action)}</td><td>${pos(x.overlaps.position)} ${x.overlaps.name} ${actionBadge(x.overlaps.action)}</td><td class="small muted">${x.detail}</td></tr>`)}</tbody></table></div>` : ''}`;
}

function flowGroupTable(rows, id) {
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="${id}"><thead><tr><th>Likelihood</th><th>Source → destination</th><th>Service</th><th>Ruleset verdict</th><th>Rule</th><th class="num">Connections</th><th>Sample IPs</th></tr></thead>
    <tbody>${rows.map((d) => {
      const [label, cls] = CATEGORY[d.category] || [d.category, ''];
      return html`<tr><td><span class="badge ${SEV_CLASS[d.likelihood] || ''}">${d.likelihood || 'review'}</span></td>
        <td><b>${d.src}</b> <span class="faint">→</span> <b>${d.dst}</b>${d.src_zone || d.dst_zone ? html`<div class="faint small">${d.src_zone || '?'} → ${d.dst_zone || '?'}</div>` : ''}</td>
        <td class="mono">${d.service}</td><td><span class="badge ${cls}">${label}</span></td>
        <td class="nowrap">${d.rule ? html`${pos(d.rule_position)} ${d.rule}` : html`<span class="faint">—</span>`}</td><td class="num">${fmtNum(d.connections)}</td>
        <td class="small"><span class="mono ra-addr" title="${[...d.sources, ...d.destinations].join(', ')}">${d.sources.slice(0, 2).join(', ')} → ${d.destinations.slice(0, 2).join(', ')}</span></td></tr>`;
    })}</tbody></table></div>`;
}

function denyTab(a) {
  const d = limited(a.deny_flows);
  const n = limited(a.allowed_not_permitted);
  return html`<div class="ra-sub"><h3>Observed deny flows</h3><span class="hint">Internal application-to-application traffic that is denied may indicate breakage; inbound internet noise is rated low.</span></div>
    ${d.total ? html`${flowGroupTable(d.rows, 'ra-deny')}${more(d)}` : noRows('No denied flows observed in the window.')}
    <div class="ra-sub"><h3>Allowed flows the ruleset would not permit</h3><span class="hint">Logs say allowed, but no allow rule matches first — the imported config differs from the running policy or another layer allows it.</span></div>
    ${n.total ? html`${flowGroupTable(n.rows, 'ra-anp')}${more(n)}` : noRows('Every allowed flow is permitted by an explicit allow rule.')}`;
}

function mismatchTab(a) {
  const m = limited(a.mismatches);
  return html`<div class="ra-sub"><h3>Logged rule ≠ first-match rule</h3><span class="hint">Flows whose log names one rule while first-match evaluation of the imported ruleset picks another (hits are attributed to the logged rule).</span></div>
    ${m.total ? html`<div class="table-wrap"><table class="tbl ra-tbl" id="ra-mismatch"><thead><tr><th>Logged rule</th><th>First match</th><th class="num">Flows</th><th class="num">Connections</th><th>Examples</th></tr></thead>
      <tbody>${m.rows.map((x) => html`<tr><td>${pos(x.logged_position)} <b>${x.logged_rule}</b></td>
        <td>${x.evaluated_rule ? html`${pos(x.evaluated_position)} ${x.evaluated_rule} ${actionBadge(x.evaluated_action)}` : html`<span class="badge bad">implicit deny</span>`}</td>
        <td class="num">${fmtNum(x.flows)}</td><td class="num">${fmtNum(x.connections)}</td>
        <td class="small mono">${x.examples.slice(0, 2).map((e) => html`<div>${e.src_ip} → ${e.dst_ip} ${e.service}</div>`)}</td></tr>`)}</tbody></table></div>${more(m)}`
      : noRows('No disagreements between logged rule names and first-match evaluation.')}
    ${a.unknown_logged_rules.length ? html`<div class="ra-sub"><h3>Rule names in logs that are not in this ruleset</h3></div>
      <div class="chips ra-chips">${a.unknown_logged_rules.map((u) => html`<span class="badge" title="${fmtNum(u.connections)} connections">${u.name} · ${fmtCompact(u.connections)}</span>`)}</div>` : ''}
    ${a.zones_ignored.length ? html`<div class="ra-sub"><h3>Zones / interfaces not seen in flow data</h3><span class="hint">These rules' zone constraints were ignored during evaluation.</span></div>
      <div class="chips ra-chips">${a.zones_ignored.map((n) => html`<span class="badge">${n}</span>`)}</div>` : ''}`;
}

function rulesTab(a) {
  const m = limited(a.rules);
  const max = Math.max(1, ...a.rules.map((r) => r.hits.connections));
  const FLAG = { unused: 'warn', broad: 'warn', shadowed: '', conflicting: 'bad', disabled: '', unresolved: 'warn', 'zones-ignored': '' };
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ra-rules"><thead><tr><th style="width:44px">#</th><th>Rule</th><th>Action</th><th>Zones</th><th>Source</th><th>Destination</th><th>Service</th><th style="width:130px">Hits</th><th>Last hit</th></tr></thead>
    <tbody>${m.rows.map((r) => html`<tr class="${r.enabled ? '' : 'faint'}"><td>${pos(r.position)}</td>
      <td class="nowrap"><b>${r.name}</b><div class="chips">${r.flags.map((f) => html`<span class="badge ${FLAG[f] || ''}">${f}</span>`)}</div></td>
      <td>${r.action === 'other' ? html`<span class="badge" title="${r.comment || ''}">not evaluated</span>` : actionBadge(r.action)}</td><td>${zones(r)}</td>
      <td>${list(r.src)}</td><td>${list(r.dst)}</td><td>${list(r.services)}</td>
      <td><div class="ra-hit" title="${fmtNum(r.hits.connections)} connections in ${fmtNum(r.hits.flows)} flows (${fmtNum(r.hits.by_logged_name)} attributed by logged rule name)"><span class="ra-bar"><span style="width:${r.hits.connections ? Math.max(2, Math.round((r.hits.connections / max) * 100)) : 0}%"></span></span><span class="num small">${fmtCompact(r.hits.connections)}</span></div></td>
      <td class="nowrap small ${r.hits.last_seen ? '' : 'faint'}" title="${r.hits.last_seen ? fmtDate(r.hits.last_seen) : ''}">${shortDate(r.hits.last_seen)}</td></tr>`)}</tbody></table></div>${more(m)}`;
}
