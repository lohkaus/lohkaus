// Recommendations: run the subnet optimizer (+AI), compare metrics, view subnets, topology and firewall rules.
import { api } from '../api.js';
import { html, setHTML, fmtNum, fmtPct, fmtDate, fmtPort, fmtCompact, loading, emptyState, toast, toastError, confirmDialog, formData, download, copyText } from '../util.js';
import { hasCytoscape, createCy, buildElements, runLayout, exportPng, collapseExternal } from '../graph.js';
import { renderMigration } from './migration.js';
import { openChatReview } from './chatreview.js';

const FORMATS = [['json', 'JSON'], ['csv', 'CSV'], ['iptables', 'iptables'], ['nftables', 'nftables'], ['paloalto', 'Palo Alto (set)'], ['fortigate', 'FortiGate'], ['cisco-asa', 'Cisco ASA'], ['labels', 'Label-based policy (JSON)'], ['aerleon', 'Aerleon policy (zip)']];
const EXT = { json: 'json', csv: 'csv', iptables: 'sh', nftables: 'nft', paloalto: 'txt', fortigate: 'txt', 'cisco-asa': 'txt', labels: 'json', aerleon: 'zip' };

let root = null;
let topoCy = null;
let currentId = null;
let fwFormat = localStorage.getItem('lohkaus.fwformat') || 'iptables';

export function update(args) {
  if (!root) return false;
  selectRun(args[0] ? Number(args[0]) : null);
  return true;
}

export async function render(el, args) {
  root = el;
  setHTML(el, html`<div class="page-head"><h1>Recommendations</h1><span class="sub">Subnet layouts that minimise cross-subnet traffic while honouring the <a href="#/policies">segmentation requirements</a></span></div>
    <div class="grid side">
      <div class="stack">
        <div class="card">
          <h2>New recommendation</h2>
          <form id="rec-form" autocomplete="off"><div class="form-grid">
            <label class="field span-2">Name<input type="text" name="name" placeholder="proposal ${new Date().toISOString().slice(0, 10)}"></label>
            <label class="field">Base CIDR *<input type="text" name="base_cidr" required value="10.0.0.0/16"></label>
            <label class="field">Level<select name="level"><option value="application">application</option><option value="endpoint">endpoint</option></select></label>
            <label class="field">Max hosts / subnet<input type="number" name="max_hosts_per_subnet" min="1" value="250"></label>
            <label class="field">Smallest subnet (min prefix)<input type="number" name="min_prefix" min="8" max="30" value="28"></label>
            <label class="field">Headroom<input type="number" name="headroom" min="0" max="5" step="0.05" value="0.5"><span class="hint">0.5 = 50% spare addresses for growth</span></label>
            <label class="field">Min connections<input type="number" name="min_connections" min="0" value="0"><span class="hint">ignore smaller flows</span></label>
            <label class="field span-2">Core services<select name="core_services"><option value="auto">auto: detected + confirmed</option><option value="confirmed">only confirmed (labelled)</option><option value="off">off</option></select><span class="hint">DNS, AD, NTP, monitoring, jump hosts… get shared-services subnets and broad rules (<a href="#/inventory/core">review</a>)</span></label>
            <label class="check span-2"><input type="checkbox" name="use_ai" checked> Refine with AI when configured</label>
            <label class="check span-2"><input type="checkbox" name="include_deny"> Include denied flows in the analysis</label>
          </div><div class="form-actions"><button class="btn primary" type="submit" id="rec-run">✦ Run optimizer</button></div></form>
        </div>
        <div class="card flush"><div class="card-head" style="padding:14px 16px 4px"><h2>Previous runs</h2></div><div id="runs">${loading()}</div></div>
      </div>
      <div id="rec-detail"></div>
    </div>`);
  el.querySelector('#rec-form').onsubmit = submit;
  const list = await loadRuns();
  let id = args[0] ? Number(args[0]) : null;
  if (!id && list && list.length) id = list[0].id;
  selectRun(id);
  return () => { destroyTopo(); root = null; currentId = null; };
}

function destroyTopo() { if (topoCy) { topoCy.destroy(); topoCy = null; } }

async function submit(e) {
  e.preventDefault();
  const form = e.target;
  const d = formData(form);
  if (!d.name) d.name = form.elements.name.placeholder;
  const btn = form.querySelector('#rec-run');
  btn.disabled = true;
  setHTML(btn, html`<span class="spinner" style="width:14px;height:14px"></span> Running…`);
  try {
    const rec = await api.post('/recommendations', d);
    if (rec.status === 'failed') toast(`Recommendation failed: ${rec.error || 'unknown error'}`, 'error');
    else toast('Recommendation ready', 'success');
    await loadRuns();
    location.hash = `#/recommendations/${rec.id}`;
  } catch (err) {
    toastError(err);
  } finally {
    btn.disabled = false;
    setHTML(btn, '✦ Run optimizer');
  }
}

async function loadRuns() {
  const box = root && root.querySelector('#runs');
  if (!box) return null;
  try {
    const list = (await api.get('/recommendations')) || [];
    list.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)) || b.id - a.id);
    setHTML(box, list.length ? html`<div class="run-list">${list.map((r) => {
      const m = r.metrics || {};
      return html`<a class="run-item ${r.id === currentId ? 'active' : ''}" data-id="${r.id}" href="#/recommendations/${r.id}">
        <div class="grow"><div class="name">${r.name || `#${r.id}`}</div><div class="meta">${fmtDate(r.created_at)}${m.subnet_count !== undefined ? ` · ${m.subnet_count} subnets` : ''}</div></div>
        ${r.status === 'failed' ? html`<span class="badge bad">failed</span>` : m.crossing_ratio !== undefined ? html`<span class="badge accent ratio-pill" title="Share of connections crossing subnets">${fmtPct(m.crossing_ratio)}</span>` : ''}</a>`;
    })}</div>` : emptyState('No runs yet', 'Fill in the form above and run the optimizer.'));
    return list;
  } catch (e) {
    setHTML(box, emptyState('Could not load runs', e.message));
    toastError(e);
    return null;
  }
}

async function selectRun(id) {
  currentId = id;
  root.querySelectorAll('.run-item').forEach((a) => a.classList.toggle('active', Number(a.dataset.id) === id));
  const box = root.querySelector('#rec-detail');
  destroyTopo();
  if (!id) {
    setHTML(box, html`<div class="card">${emptyState('No recommendation selected', 'Run the optimizer to get a proposed subnet layout, metrics and firewall rules.')}</div>`);
    return;
  }
  setHTML(box, html`<div class="card">${loading('Loading recommendation…')}</div>`);
  try {
    const rec = await api.get(`/recommendations/${id}`);
    if (currentId !== id || !root) return;
    renderDetail(box, rec);
  } catch (e) {
    setHTML(box, html`<div class="card">${emptyState('Could not load recommendation', e.message)}</div>`);
    toastError(e);
  }
}

function tile(label, value, delta, deltaClass = '', title = '') {
  return html`<div class="tile" title="${title}"><div class="label">${label}</div><div class="value">${value}</div>${delta ? html`<div class="delta ${deltaClass}">${delta}</div>` : ''}</div>`;
}

function barGroup(title, rows, fmt) {
  const max = Math.max(...rows.map((r) => r.value || 0), 1e-9);
  return html`<div><div class="bar-title">${title}</div>${rows.map((r) => html`<div class="bar-row" title="${r.label}: ${fmt(r.value)}">
    <span class="muted">${r.label}</span><div class="bar-track"><div class="bar ${r.cls}" style="width:${Math.max(0.5, (100 * (r.value || 0)) / max).toFixed(1)}%"></div></div><span class="right mono">${fmt(r.value)}</span></div>`)}</div>`;
}

function renderDetail(box, rec) {
  const res = rec.result || {};
  const m = res.metrics || {};
  const base = m.baseline || {};
  const subnets = res.subnets || [];
  const rules = res.firewall_rules || [];
  const violations = res.violations || [];
  const ai = res.ai || null;
  const p = rec.params || {};
  const ratioDelta = base.crossing_ratio !== undefined && m.crossing_ratio !== undefined ? m.crossing_ratio - base.crossing_ratio : null;
  const failed = rec.status === 'failed';

  setHTML(box, html`<div class="stack" id="rec-${rec.id}">
    <div class="card">
      <div class="card-head"><h2 style="font-size:17px">${rec.name || `Recommendation #${rec.id}`}</h2>
        <span class="badge ${failed ? 'bad' : 'good'}">${rec.status || 'completed'}</span><span class="spacer"></span>
        ${rec.approved_at ? html`<span class="badge good" id="rec-approved" title="${fmtDate(rec.approved_at)}">✓ approved by ${rec.approved_by}</span>` : failed ? '' : html`<button class="btn small admin-only" id="rec-approve">Approve</button>`}
        ${failed ? '' : html`<button class="btn small" id="rec-chat" title="Let an AI chat app or coding agent review this layout, without an API key on the server">✦ Review in AI chat</button>`}
        ${failed ? '' : html`<a class="btn small write-only" id="rec-plan" href="#/plans?rec=${rec.id}" title="Start your own subnet plan from this recommendation and compare the traffic flows">Re-subnet from this</a>`}
        <button class="btn small danger admin-only" id="rec-del">Delete</button></div>
      <div class="small muted">${fmtDate(rec.created_at)} · base <span class="mono">${p.base_cidr || '?'}</span> · level ${p.level || 'application'}
        · max ${p.max_hosts_per_subnet ?? '–'} hosts · min /${p.min_prefix ?? '–'} · headroom ${p.headroom ?? '–'}${p.include_deny ? ' · incl. denied flows' : ''}${p.use_ai === false ? ' · AI off' : ''}</div>
      ${failed ? html`<div class="violation" style="margin-top:10px"><b>Error:</b> ${rec.error || 'unknown error'}</div>` : ''}
    </div>
    ${failed ? '' : html`
    <div class="tiles rec-tiles" style="margin:0">
      ${tile('Crossing ratio', fmtPct(m.crossing_ratio), ratioDelta !== null ? `${ratioDelta <= 0 ? '▼' : '▲'} ${fmtPct(Math.abs(ratioDelta))} vs ${fmtPct(base.crossing_ratio)} today` : '', ratioDelta !== null ? (ratioDelta <= 0 ? 'good' : 'bad') : '', 'Share of connections that cross a subnet boundary (proposed vs current layout)')}
      ${tile('Inter-subnet connections', fmtCompact(m.inter_subnet_connections), `${fmtCompact(m.intra_subnet_connections)} stay inside a subnet`, '', `${fmtNum(m.inter_subnet_connections)} of ${fmtNum(m.total_connections)}`)}
      ${tile('Subnets', fmtNum(m.subnet_count ?? subnets.length), base.subnet_count !== undefined ? `${fmtNum(base.subnet_count)} today` : '')}
      ${tile('Firewall rules', fmtNum(m.firewall_rule_count ?? rules.length), 'allow rules needed')}
      ${tile('Violations', fmtNum(violations.length), (violations.length ? 'see below' : 'all requirements met') + (base.violation_count !== undefined ? ` · ${fmtNum(base.violation_count)} in current layout` : ''), violations.length ? 'bad' : 'good', 'Segmentation requirements broken by the proposed layout, compared with the current subnets')}
    </div>
    <div class="grid cols-2">
      <div class="card"><h2>Before vs after</h2><div class="compare">
        ${barGroup('Connections crossing subnets (lower is better)', [{ label: 'Current', value: base.crossing_ratio || 0, cls: 'base' }, { label: 'Proposed', value: m.crossing_ratio || 0, cls: 'prop' }], (v) => fmtPct(v))}
        ${base.violation_count !== undefined ? barGroup('Segmentation violations (lower is better)', [{ label: 'Current', value: base.violation_count || 0, cls: 'base' }, { label: 'Proposed', value: violations.length, cls: 'prop' }], (v) => fmtNum(v)) : ''}
        ${base.subnet_count !== undefined ? barGroup('Subnet count', [{ label: 'Current', value: base.subnet_count || 0, cls: 'base' }, { label: 'Proposed', value: m.subnet_count ?? subnets.length, cls: 'prop' }], (v) => fmtNum(v)) : ''}
        ${res.risk ? barGroup('Mean lateral-movement reach, hosts (lower is better)', [{ label: 'Current', value: res.risk.current_mean_reach.lateral_hosts || 0, cls: 'base' }, { label: 'Proposed', value: res.risk.target_mean_reach.lateral_hosts || 0, cls: 'prop' }], (v) => fmtNum(v)) : ''}
        ${res.risk ? html`<p class="small muted">Risky ports (SMB, RDP, WinRM, SSH…): ${fmtNum(res.risk.current_risky_crossings)} border-crossing flows today; the proposal opens them in ${fmtNum(res.risk.target_risky_rules)} explicit rule(s). <a href="#/risk/blast?recommendation_id=${rec.id}">Blast radius</a></p>` : ''}
        ${barGroup('Proposed: connections by locality', [{ label: 'Intra', value: m.intra_subnet_connections || 0, cls: 'prop' }, { label: 'Inter', value: m.inter_subnet_connections || 0, cls: 'base' }], (v) => fmtCompact(v))}
      </div></div>
      <div class="card ai-card ${ai && ai.used ? '' : 'off'}">
        <div class="card-head"><h2>AI review</h2><span class="spacer"></span>${ai && ai.used ? html`<span class="badge accent">${ai.model || 'AI'}</span>` : html`<span class="badge">not used</span>`}</div>
        ${ai && ai.used ? html`<p>${ai.summary || ''}</p>${ai.changes && ai.changes.length ? html`<h3 style="margin-top:10px">Changes applied</h3><ul>${ai.changes.map((c) => html`<li>${typeof c === 'string' ? c : JSON.stringify(c)}</li>`)}</ul>` : ''}`
          : html`<p class="muted">${ai && ai.error ? ai.error : ai && ai.summary ? ai.summary : p.use_ai === false ? 'AI refinement was disabled for this run.' : 'AI was not used (no API key configured or AI not requested). The layout is the deterministic optimizer result.'}</p>`}
        ${ai && ai.used && ai.error ? html`<p class="small" style="color:var(--warn)">${ai.error}</p>` : ''}
        ${Array.isArray(res.notes) && res.notes.length ? html`<h3 style="margin-top:12px">Optimizer notes</h3><ul class="small">${res.notes.map((n) => html`<li>${typeof n === 'string' ? n : JSON.stringify(n)}</li>`)}</ul>` : ''}
      </div>
    </div>
    ${violations.length ? html`<div class="card"><div class="card-head"><h2>Requirement violations</h2><span class="badge bad">${violations.length}</span></div>
      ${violations.map((v, i) => html`<div class="violation ${i >= 3 ? 'hidden more-viol' : ''}"><b>${v.policy || 'policy'}</b> <span class="badge">${v.kind || ''}</span> — ${v.detail || ''}</div>`)}
      ${violations.length > 3 ? html`<button class="btn small ghost" id="viol-more">Show ${violations.length - 3} more</button>` : ''}</div>` : ''}
    <div class="card flush">
      <div class="card-head" style="padding:12px 16px 4px"><h2>Proposed topology</h2>
        <span class="spacer"></span>
        <label class="check small" title="Draw each application inside its subnet instead of one node per subnet"><input type="checkbox" id="topo-detail"> show applications</label>
        <button class="btn small" id="topo-fit">⤢ Fit</button><button class="btn small" id="topo-png">⇩ PNG</button></div>
      <div class="topo-legend small muted" style="padding:0 16px 10px;margin:0"><span class="dot" style="border-radius:3px;background:var(--accent)"></span>proposed subnet (members), colour = zone
        <span class="sw-line" style="border-color:var(--edge-hi)"></span>traffic between subnets → needs firewall rules · width ~ log(connections)</div>
      <div class="topo"><div class="cy" id="topo-cy"></div><div class="graph-overlay" id="topo-overlay">${loading('Building topology…')}</div>
</div>
    </div>
    <div class="card flush"><div class="card-head" style="padding:14px 16px 6px"><h2>Proposed subnets</h2><span class="spacer"></span><button class="btn small" id="subnets-csv">⇩ CSV</button></div>
      ${subnets.length ? html`<div class="table-wrap" style="max-height:440px"><table class="tbl" id="subnets-table"><thead><tr><th>Name</th><th>CIDR</th><th>Zone</th><th>Environment</th><th>Applications</th><th class="num">Endpoints</th><th>Rationale</th></tr></thead>
        <tbody>${subnets.map((s) => html`<tr><td class="nowrap"><b>${s.name}</b>${s.core_services && s.core_services.length ? html`<div><span class="badge warn" title="Shared-services subnet: core services get broad-but-explicit rules">core: ${s.core_services.join(', ')}</span></div>` : ''}</td><td class="mono nowrap">${s.cidr}</td><td>${s.zone ? html`<span class="badge accent">${s.zone}</span>` : ''}${s.dedicated_zone ? html`<div><span class="badge warn" title="The application requires a dedicated zone: nothing else is in it">dedicated</span></div>` : ''}</td>
          <td>${s.environment ? html`<span class="badge ${s.environments && s.environments.length > 1 ? 'warn' : ''}" title="${(s.environments || []).join(', ')}">${s.environment}${s.environments && s.environments.length > 1 ? ' +' + (s.environments.length - 1) : ''}</span>` : html`<span class="faint">–</span>`}</td>
          <td><div class="chips">${(s.applications || []).map((a) => html`<span class="badge">${a}</span>`)}</div></td><td class="num">${fmtNum(s.endpoint_count ?? (s.endpoints || []).length)}</td>
          <td class="rationale">${s.rationale || ''}</td></tr>`)}</tbody></table></div>` : emptyState('No subnets proposed', 'There may be no flows matching the run parameters.')}
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:14px 16px 6px"><h2>Firewall rules</h2><span class="muted small">${fmtNum(rules.length)} allow rules for the target design</span></div>
      ${rules.length ? html`<div class="table-wrap" style="max-height:420px"><table class="tbl" id="rules-table"><thead><tr><th>#</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th class="num">Conns</th><th>Applications</th></tr></thead>
        <tbody>${rules.map((r, i) => html`<tr title="${r.comment || ''}"><td class="faint">${r.id ?? i + 1}</td>
          <td><b>${r.src_subnet}</b><div class="mono small muted">${r.src_cidr}</div></td><td><b>${r.dst_subnet}</b><div class="mono small muted">${r.dst_cidr}</div></td>
          <td class="mono nowrap">${fmtPort(r.port, r.protocol, r.port_end)}</td><td><span class="badge ${r.action === 'deny' ? 'deny' : 'allow'}">${r.action || 'allow'}</span></td>
          <td class="num">${fmtCompact(r.connections)}</td><td class="small" title="${(r.applications || []).join(', ')}">${(r.applications || []).slice(0, 3).join(', ')}${(r.applications || []).length > 3 ? html` <span class="faint">+${r.applications.length - 3} more</span>` : ''}</td></tr>`)}</tbody></table></div>`
        : emptyState('No firewall rules', 'No traffic crosses the proposed subnets.')}
      <div style="padding:14px 16px;border-top:1px solid var(--border)">
        <div class="toolbar" style="margin-bottom:10px">
          <label class="field">Render as<select id="fw-format">${FORMATS.map(([v, l]) => html`<option value="${v}" ${v === fwFormat ? 'selected' : ''}>${l}</option>`)}</select></label>
          <label class="field ${fwFormat === 'aerleon' ? '' : 'hidden'}" id="fw-aerleon-field" title="Aerleon targets in the policy header, comma separated">Aerleon targets<input id="fw-aerleon-targets" placeholder="cisco,juniper,arista" value="${localStorage.getItem('lohkaus.aerleontargets') || ''}"></label>
          <div class="btn-group"><button class="btn small" id="fw-copy">⧉ Copy</button><button class="btn small" id="fw-dl">⇩ Download</button></div>
        </div>
        <textarea class="rules-text" id="fw-text" readonly spellcheck="false" aria-label="Rendered firewall rules"></textarea>
      </div>
    </div>
    <div id="mig-slot"></div>`}
  </div>`);

  const approveBtn = box.querySelector('#rec-approve');
  if (approveBtn) approveBtn.onclick = async () => {
    try { await api.post(`/recommendations/${rec.id}/approve`); toast('Recommendation approved', 'success'); selectRun(rec.id); } catch (e) { toastError(e); }
  };
  box.querySelector('#rec-del').onclick = async () => {
    if (!(await confirmDialog(`Delete recommendation “${rec.name}”?`))) return;
    try {
      await api.del(`/recommendations/${rec.id}`);
      toast('Recommendation deleted', 'success');
      const list = await loadRuns();
      const next = list && list.length ? list[0].id : null;
      if (next) location.hash = `#/recommendations/${next}`;
      else { history.replaceState(null, '', '#/recommendations'); selectRun(null); }
    } catch (e) { toastError(e); }
  };
  if (failed) return;
  box.querySelector('#rec-chat').onclick = () => openChatReview(rec, async (id) => { await loadRuns(); location.hash = `#/recommendations/${id}`; });
  const vm = box.querySelector('#viol-more');
  if (vm) vm.onclick = () => { box.querySelectorAll('.more-viol').forEach((x) => x.classList.remove('hidden')); vm.remove(); };

  box.querySelector('#subnets-csv').onclick = () => {
    const rows = [['name', 'cidr', 'zone', 'environment', 'applications', 'endpoint_count', 'rationale'], ...subnets.map((s) => [s.name, s.cidr, s.zone || '', s.environment || '', (s.applications || []).join(' '), s.endpoint_count ?? '', s.rationale || ''])];
    download(`subnets-${rec.id}.csv`, rows.map((r) => r.map((v) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : v)).join(',')).join('\n') + '\n', 'text/csv');
  };

  // firewall rule rendering
  const sel = box.querySelector('#fw-format');
  const ta = box.querySelector('#fw-text');
  const loadRules = async () => {
    fwFormat = sel.value;
    localStorage.setItem('lohkaus.fwformat', fwFormat);
    box.querySelector('#fw-aerleon-field').classList.toggle('hidden', fwFormat !== 'aerleon');
    if (fwFormat === 'aerleon') {
      ta.value = 'The Aerleon policy is a zip: policies/<name>.yaml with one term per rule, plus def/networks.yaml and def/services.yaml.\n'
        + 'Download it, adjust the header targets for your devices, then run:\n\n'
        + '  pip install aerleon\n  aclgen --base_directory ./policies --definitions_directory ./def --output_directory ./out\n';
      return;
    }
    ta.value = 'Loading…';
    try {
      const out = await api.get(`/recommendations/${rec.id}/firewall-rules`, { format: fwFormat }, { text: true });
      let text = typeof out === 'string' ? out : JSON.stringify(out, null, 2);
      if (fwFormat === 'json') { try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* keep */ } }
      ta.value = text;
    } catch (e) { ta.value = ''; toastError(e); }
  };
  sel.onchange = loadRules;
  box.querySelector('#fw-copy').onclick = async () => toast((await copyText(ta.value)) ? 'Copied to clipboard' : 'Copy failed', 'success');
  box.querySelector('#fw-dl').onclick = async () => {
    if (fwFormat !== 'aerleon') { download(`firewall-rules-${rec.id}.${EXT[fwFormat] || 'txt'}`, ta.value, fwFormat === 'json' ? 'application/json' : 'text/plain'); return; }
    const targets = box.querySelector('#fw-aerleon-targets').value.trim();
    localStorage.setItem('lohkaus.aerleontargets', targets);
    try {
      const blob = await api.get(`/recommendations/${rec.id}/firewall-rules`, { format: 'aerleon', aerleon_targets: targets || undefined }, { blob: true });
      download(`firewall-rules-${rec.id}-aerleon.zip`, blob);
    } catch (e) { toastError(e); }
  };
  loadRules();

  renderTopology(box, rec);
  renderMigration(box.querySelector('#mig-slot'), rec);
}

/* ---------------- Proposed topology ---------------- */
async function renderTopology(box, rec) {
  const overlay = box.querySelector('#topo-overlay');
  if (!hasCytoscape()) { setHTML(overlay, emptyState('Graph library not loaded')); return; }
  const res = rec.result || {};
  const p = rec.params || {};
  const subnets = res.subnets || [];
  const assignments = res.assignments || {};
  const byName = new Map(subnets.map((s) => [s.name, s]));
  const ipToSubnet = new Map();
  for (const s of subnets) for (const ip of s.endpoints || []) ipToSubnet.set(ip, s.name);
  const appToSubnet = new Map(Object.entries(assignments));
  for (const s of subnets) for (const a of s.applications || []) if (!appToSubnet.has(a)) appToSubnet.set(a, s.name);

  let graph;
  try {
    graph = await api.get('/graph', { level: p.level || 'application', action: p.include_deny ? 'all' : 'allow', min_connections: p.min_connections || 0, include_external: true });
  } catch (e) {
    graph = null;
  }
  if (!root || currentId !== rec.id) return;
  if (!graph || !(graph.nodes || []).length) graph = graphFromRules(res);

  const subnetOf = (n) => appToSubnet.get(n.application) || appToSubnet.get(n.label) || (n.ip && (ipToSubnet.get(n.ip) || appToSubnet.get(n.ip))) || null;
  // keep only nodes that are placed in a proposed subnet or talk to one
  const placed = new Set(graph.nodes.filter((n) => subnetOf(n)).map((n) => n.id));
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const edges = (graph.edges || []).filter((e) => placed.has(e.source) || placed.has(e.target));
  const keep = new Set([...placed, ...edges.flatMap((e) => [e.source, e.target])]);
  const g = collapseExternal({ nodes: graph.nodes.filter((n) => keep.has(n.id)), edges });
  if (!g.nodes.length) { setHTML(overlay, emptyState('Nothing to draw', 'No observed flows map onto the proposed subnets.')); return; }

  const draw = (detail) => {
    const { elements } = detail ? detailElements() : groupedElements();
    destroyTopo();
    topoCy = createCy(box.querySelector('#topo-cy'));
    topoCy.add(elements);
    runLayout(topoCy);
  };
  const groupedElements = () => {
    // one node per proposed subnet; edges aggregated between subnets (unplaced nodes stay individual)
    const gid = (n) => { const sn = subnetOf(n); return sn ? `subnet:${sn}` : n.id; };
    const groups = new Map();
    const nodes = [];
    for (const n of g.nodes) {
      const sn = subnetOf(n);
      if (!sn) { nodes.push(n); continue; }
      let grp = groups.get(sn);
      if (!grp) {
        const meta = byName.get(sn) || {};
        grp = { id: `subnet:${sn}`, label: sn, type: 'group', group_by: 'subnet', zone: meta.zone || n.zone, environment: meta.environment || n.environment,
          subnet: meta.cidr, member_count: 0, endpoint_count: meta.endpoint_count || 0, connections: 0, internal_connections: 0, members: [] };
        groups.set(sn, grp); nodes.push(grp);
      }
      grp.member_count += 1; grp.members.push({ label: n.label, connections: n.connections });
    }
    const agg = new Map();
    for (const e of g.edges) {
      const a = gid(nodeById.get(e.source) || g.nodes.find((x) => x.id === e.source) || { id: e.source });
      const b = gid(nodeById.get(e.target) || g.nodes.find((x) => x.id === e.target) || { id: e.target });
      if (a === b) { const grp = groups.get(a.slice(7)); if (grp) grp.internal_connections += e.connections || 0; continue; }
      const id = `${a}->${b}`;
      let m = agg.get(id);
      if (!m) { m = { id, source: a, target: b, connections: 0, bytes: 0, flow_count: 0, actions: [], services: [] }; agg.set(id, m); }
      m.connections += e.connections || 0; m.bytes += e.bytes || 0; m.flow_count += e.flow_count || 0;
      m.actions = Array.from(new Set([...m.actions, ...(e.actions || [])]));
      for (const sv of e.services || []) {
        const hit = m.services.find((x) => x.protocol === sv.protocol && x.port === sv.port);
        if (hit) hit.connections += sv.connections || 0; else m.services.push({ ...sv });
      }
    }
    for (const m of agg.values()) {
      for (const id of [m.source, m.target]) { const grp = groups.get(id.slice(7)); if (grp && id.startsWith('subnet:')) grp.connections += m.connections; }
    }
    return buildElements({ nodes, edges: Array.from(agg.values()) }, { colorBy: 'zone', edgeClass: () => 'inter-subnet' });
  };
  const detailElements = () => buildElements(g, {
    colorBy: 'zone', groupBy: subnetOf,
    groupLabel: (name) => { const s = byName.get(name); return s ? `${name}  ${s.cidr}` : name; },
    edgeClass: (e) => {
      const a = subnetOf(nodeById.get(e.source) || {}), b = subnetOf(nodeById.get(e.target) || {});
      return a && b && a === b ? 'intra-subnet' : 'inter-subnet';
    },
  });
  setHTML(overlay, '');
  draw(false);
  box.querySelector('#topo-fit').onclick = () => topoCy && topoCy.animate({ fit: { padding: 30 }, duration: 250 });
  box.querySelector('#topo-png').onclick = () => topoCy && exportPng(topoCy, `topology-${rec.id}.png`);
  box.querySelector('#topo-detail').onchange = (e) => draw(e.target.checked);
}

/** Fallback when /graph is unavailable: application nodes from subnets, edges from firewall rules ("a->b"). */
function graphFromRules(res) {
  const nodes = new Map();
  const zoneOfApp = new Map();
  for (const s of res.subnets || []) for (const a of s.applications || []) { zoneOfApp.set(a, s.zone); nodes.set(`app:${a}`, { id: `app:${a}`, label: a, type: 'application', application: a, zone: s.zone, connections: 0 }); }
  const edges = new Map();
  for (const r of res.firewall_rules || []) {
    for (const pair of r.applications || []) {
      const [a, b] = String(pair).split('->');
      if (!a || !b) continue;
      for (const x of [a, b]) if (!nodes.has(`app:${x}`)) nodes.set(`app:${x}`, { id: `app:${x}`, label: x, type: 'application', application: x, zone: zoneOfApp.get(x), connections: 0 });
      const id = `app:${a}->app:${b}`;
      const e = edges.get(id) || { id, source: `app:${a}`, target: `app:${b}`, connections: 0, bytes: 0, actions: [r.action || 'allow'], services: [] };
      e.connections += r.connections || 0;
      e.services.push({ protocol: r.protocol, port: r.port, connections: r.connections || 0 });
      edges.set(id, e);
      nodes.get(`app:${a}`).connections += r.connections || 0;
      nodes.get(`app:${b}`).connections += r.connections || 0;
    }
  }
  return { nodes: Array.from(nodes.values()), edges: Array.from(edges.values()) };
}

