// Risk: risky ports (SMB, RDP, WinRM, SSH, Telnet...) crossing borders, host risk scores, imported vulnerability
// scans (Tenable / Qualys) and the blast radius of a compromised host today vs a recommendation.
// API: /api/v1/risk (see analysis/risk.py).
import { api } from '../api.js';
import { html, setHTML, fmtNum, fmtDate, loading, emptyState, toast, toastError, confirmDialog, download, serverLink } from '../util.js';

const TABS = [['crossings', 'Risky crossings'], ['hosts', 'Host scores'], ['vulns', 'Vulnerabilities'], ['blast', 'Blast radius']];
const CROSS_CLS = { external: 'bad', environment: 'bad', zone: 'warn', subnet: '' };
// filter chips: [type, label, tooltip]; the types come from CROSSING_TYPES in analysis/risk.py
const CROSS_TYPES = [
  ['external', 'Outside', 'Reached from outside'],
  ['environment', 'Environment', 'Between two environments'],
  ['zone', 'Zone', 'Between two security zones'],
  ['subnet_unzoned', 'Subnet, zone not set', 'Between two subnets, where the source or destination has no zone, so a zone border could be crossed unseen'],
  ['subnet', 'Subnet in same zone', 'Between two subnets of one zone, crossing no other border'],
];
const CROSS_KEY = 'lohkaus.risk.crossesHidden';
let root = null;
/** Crossing types the user hides; subnet borders inside one zone until they choose otherwise. */
function hiddenTypes() {
  const saved = localStorage.getItem(CROSS_KEY);
  const hidden = saved === null ? ['subnet'] : saved.split(',').filter((t) => CROSS_TYPES.some(([k]) => k === t));
  return new Set(hidden.length < CROSS_TYPES.length ? hidden : ['subnet']);
}
const filters = () => ({ infra: st.infra, crosses: CROSS_TYPES.map(([k]) => k).filter((k) => !st.crossHidden.has(k)).join(',') });
const st = { tab: 'crossings', data: null, query: {}, infra: localStorage.getItem('lohkaus.risk.infra') === 'hide' ? 'hide' : 'show', crossHidden: hiddenTypes() };

export function update(args, query) {
  if (!root) return false;
  st.query = query || {};
  const tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'crossings';
  if (tab !== st.tab) { st.tab = tab; renderTab(); }
  return true;
}

export async function render(el, args, query) {
  root = el;
  st.query = query || {};
  st.tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'crossings';
  st.data = null;
  setHTML(el, html`<div class="page-head"><h1>Risk</h1><span class="sub">Ransomware-risky ports crossing borders, vulnerable hosts and what a compromised host could reach</span>
      <span class="spacer"></span><button class="btn" type="button" id="rk-refresh">↻ Refresh</button></div>
    <div class="tiles" id="rk-tiles"></div>
    <div class="tabs" role="tablist" id="rk-tabs">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}">${l}</button>`)}</div>
    <div id="rk-body"></div>`);
  el.querySelector('#rk-tabs').onclick = (e) => {
    const b = e.target.closest('[data-tab]');
    if (b) location.hash = `#/risk/${b.dataset.tab}`;
  };
  el.querySelector('#rk-refresh').onclick = () => { st.data = null; renderTab(); };
  await renderTab();
  return () => { root = null; };
}

const tile = (label, value, sub, cls = '') => html`<div class="tile ${cls}"><div class="label">${label}</div><div class="value">${value}</div><div class="sub">${sub || ''}</div></div>`;

async function renderTab() {
  if (!root) return;
  root.querySelectorAll('#rk-tabs [data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === st.tab));
  const body = root.querySelector('#rk-body');
  body.onclick = null;
  setHTML(body, loading());
  try {
    if (!st.data) {
      st.data = await api.get('/risk', filters());
      const s = st.data.summary;
      const off = st.data.crosses.hidden_crossings;
      setHTML(root.querySelector('#rk-tiles'), html`
        ${tile('Risky crossings', fmtNum(s.risky_crossings), `${fmtNum(s.risky_connections)} connections${st.infra === 'hide' ? ', infra servers hidden' : ''}${off ? `, ${fmtNum(off)} flows filtered out` : ''}`, s.risky_crossings ? 'bad' : off ? '' : 'good')}
        ${tile('From the internet', fmtNum(s.from_internet), 'risky ports reached from outside', s.from_internet ? 'bad' : '')}
        ${tile('Across environments', fmtNum(s.across_environments), `${fmtNum(s.across_zones)} across zones`)}
        ${tile('High-risk hosts', fmtNum(s.hosts_high_risk), 'score ≥ 60', s.hosts_high_risk ? 'bad' : '')}
        ${tile('Vulnerable hosts', fmtNum(s.vulnerable_hosts), 'from imported scans')}`);
    }
    if (st.tab === 'hosts') renderHosts(body);
    else if (st.tab === 'vulns') await renderVulns(body);
    else if (st.tab === 'blast') await renderBlast(body);
    else renderCrossings(body);
  } catch (e) {
    setHTML(body, emptyState('Could not load risk data', e.message));
    toastError(e);
  }
}

function renderCrossings(body) {
  const rows = st.data.crossings || [];
  const hidden = st.data.infra?.hidden_crossings || 0;
  const { types, hidden_crossings: filtered } = st.data.crosses;
  const total = st.data.summary.risky_crossings;
  const bySvc = Object.entries(st.data.summary.by_service || {}).sort((a, b) => b[1].flows - a[1].flows);
  setHTML(body, html`<div class="card flush">
    <div class="card-head" style="padding:12px 16px"><h2>${fmtNum(total)} risky flows crossing a border${total > rows.length ? `, top ${fmtNum(rows.length)} shown` : ''}</h2>
      <div class="chips">${bySvc.map(([k, v]) => html`<span class="badge">${k} ${fmtNum(v.flows)}</span>`)}</div><span class="spacer"></span>
      ${hidden ? html`<span class="muted small" id="rk-infra-hidden">${fmtNum(hidden)} flows of ${fmtNum(st.data.infra.hidden_servers)} infra server${st.data.infra.hidden_servers > 1 ? 's' : ''} hidden</span>` : ''}
      ${st.data.msdtc_crossings ? html`<span class="muted small" id="rk-msdtc" title="tcp/135 from a SQL server to an application server is how distributed transactions work, so it is not counted as a risk">${fmtNum(st.data.msdtc_crossings)} MSDTC flow${st.data.msdtc_crossings > 1 ? 's' : ''} from SQL servers not listed</span>` : ''}
      <label class="check small nowrap" title="Active Directory, DNS, monitoring, backup, jump hosts… as marked in Inventory → Core services. SQL servers stay visible. Host scores still count their traffic."><input type="checkbox" id="rk-infra" ${st.infra === 'hide' ? 'checked' : ''}> Hide infra servers</label>
      <button class="btn small" id="rk-csv">⇩ CSV</button></div>
    <div class="chips" id="rk-crosses" role="group" aria-label="Filter by what the flow crosses" style="padding:0 16px 10px;align-items:center"><span class="small muted">Crosses</span>
      ${CROSS_TYPES.map(([k, label, tip]) => html`<button type="button" class="chip ${st.crossHidden.has(k) ? '' : 'active'}" data-cross="${k}" aria-pressed="${st.crossHidden.has(k) ? 'false' : 'true'}" title="${tip}">${label} ${fmtNum(types[k])}</button>`)}
      ${filtered ? html`<span class="muted small" id="rk-cross-hidden">${fmtNum(filtered)} flow${filtered > 1 ? 's' : ''} filtered out</span>` : ''}</div>
    <p class="small muted" style="padding:0 16px">Observed allowed traffic on SMB, RDP, WinRM, SSH, Telnet, RPC, NetBIOS, VNC and FTP that crosses an environment, zone or subnet border, or comes from outside. Score = port weight × border × volume × destination CVSS. Block them with <a href="#/policies">deny-first boundaries</a>.</p>
    ${rows.length ? html`<div class="table-wrap" style="max-height:560px"><table class="tbl" id="rk-cross"><thead><tr><th class="num">Score</th><th>Service</th><th>Source</th><th>Destination</th><th>Crosses</th><th class="num">Conns</th></tr></thead>
      <tbody>${rows.map((r) => html`<tr><td class="num"><b>${r.score}</b></td><td class="nowrap">${r.service} <span class="mono small faint">${r.protocol}/${r.port}</span></td>
        <td><b>${serverLink(r.src, r.src_label)}</b><div class="small muted">${[r.src_application, r.src_environment, r.src_zone].filter(Boolean).join(' · ')}</div></td>
        <td><b>${serverLink(r.dst, r.dst_label)}</b><div class="small muted">${[r.dst_application, r.dst_environment, r.dst_zone].filter(Boolean).join(' · ')}${r.dst_max_cvss ? html` · <span class="badge bad">CVSS ${r.dst_max_cvss}</span>` : ''}</div></td>
        <td><div class="chips">${r.crossings.map((c) => html`<span class="badge ${CROSS_CLS[c] || ''}">${c}</span>`)}</div></td><td class="num">${fmtNum(r.connections)}</td></tr>`)}</tbody></table></div>`
      : emptyState('No risky crossings', filtered ? 'Some are filtered out. Turn on more types next to “Crosses” to see them.' : hidden ? 'All of them are to or from infra servers, which are hidden.' : 'No SMB, RDP, WinRM, SSH or Telnet traffic crosses a border in the observed flows.')}
  </div>`);
  body.querySelector('#rk-infra').onchange = (e) => {
    st.infra = e.target.checked ? 'hide' : 'show';
    localStorage.setItem('lohkaus.risk.infra', st.infra);
    st.data = null;
    renderTab();
  };
  body.querySelector('#rk-crosses').onclick = (e) => {
    const k = e.target.closest('[data-cross]')?.dataset.cross;
    if (!k) return;
    const next = new Set(st.crossHidden);
    if (!next.delete(k)) next.add(k);
    if (next.size === CROSS_TYPES.length) { toast('Keep at least one type on'); return; }
    st.crossHidden = next;
    localStorage.setItem(CROSS_KEY, [...next].join(','));
    st.data = null;
    renderTab();
  };
  body.querySelector('#rk-csv').onclick = async () => {
    try { download('risky-crossings.csv', await api.get('/risk/crossings.csv', filters(), { text: true }), 'text/csv'); } catch (e) { toastError(e); }
  };
}

function renderHosts(body) {
  const hosts = st.data.hosts || [];
  setHTML(body, html`<div class="card flush">
    <div class="card-head" style="padding:12px 16px"><h2>${fmtNum(hosts.length)} hosts with a risk score</h2></div>
    <p class="small muted" style="padding:0 16px">0–100: vulnerabilities (highest CVSS, up to 45), lateral exposure (distinct hosts reaching it on risky ports across a border, up to 30), internet exposure (20) and +5 when an exposed host has a high CVSS.</p>
    ${hosts.length ? html`<div class="table-wrap" style="max-height:560px"><table class="tbl" id="rk-hosts"><thead><tr><th class="num">Score</th><th>Host</th><th>Application</th><th class="num">CVSS</th><th>CVEs</th><th class="num">Risky sources</th><th>Services</th><th></th></tr></thead>
      <tbody>${hosts.map((h) => html`<tr><td class="num"><span class="badge ${h.score >= 60 ? 'bad' : h.score >= 30 ? 'warn' : ''}">${h.score}</span></td>
        <td class="nowrap"><b>${serverLink(h.ip, h.label)}</b><div class="mono small muted">${h.ip}</div></td>
        <td class="small">${[h.application, h.environment, h.zone].filter(Boolean).join(' · ')}</td>
        <td class="num">${h.max_cvss ?? html`<span class="faint">–</span>`}</td>
        <td class="small mono">${(h.cves || []).slice(0, 3).join(', ')}${(h.cves || []).length > 3 ? ' …' : ''}</td>
        <td class="num" title="${fmtNum(h.internet_sources)} from the internet">${fmtNum(h.risky_sources)}${h.internet_sources ? html` <span class="badge bad">internet</span>` : ''}</td>
        <td class="small">${(h.risky_services || []).join(', ')}</td>
        <td><a class="btn small" href="#/risk/blast?ip=${encodeURIComponent(h.ip)}">Blast radius</a></td></tr>`)}</tbody></table></div>`
      : emptyState('No risky hosts', 'Import a vulnerability scan or flows with risky ports to see scores.')}
  </div>`);
}

async function renderVulns(body) {
  const [scans, hosts] = await Promise.all([api.get('/risk/vulns'), api.get('/risk/vulns/hosts')]);
  setHTML(body, html`<div class="grid side">
    <div class="card">
      <h2>Import a scan</h2>
      <p class="small muted">Tenable / Nessus CSV, Qualys CSV report, or a generic CSV / JSON with <code>ip, cve, cvss, severity, port</code>. Findings weight risky crossings and host scores.</p>
      <form id="rk-import"><input type="file" name="file" accept=".csv,.json,.ndjson,text/csv,application/json" required>
        <label class="field" style="margin-top:8px">Format<select name="format"><option value="auto">detect</option><option value="tenable">Tenable / Nessus</option><option value="qualys">Qualys</option><option value="generic">generic</option></select></label>
        <div class="form-actions"><button class="btn primary" type="submit">Import</button></div></form>
      <h3 style="margin-top:14px">Imported scans</h3>
      ${scans.length ? html`<table class="tbl small" id="rk-scans"><tbody>${scans.map((s) => html`<tr><td><b>${s.name}</b><div class="muted">${s.format} · ${fmtNum(s.finding_count)} findings · ${fmtNum(s.host_count)} hosts · ${fmtDate(s.created_at)}</div></td>
        <td class="right"><button class="btn small danger" data-del="${s.id}">Delete</button></td></tr>`)}</tbody></table>` : html`<p class="faint small">None yet.</p>`}
    </div>
    <div class="card flush"><div class="card-head" style="padding:12px 16px"><h2>${fmtNum(hosts.length)} vulnerable hosts</h2></div>
      ${hosts.length ? html`<div class="table-wrap" style="max-height:560px"><table class="tbl" id="rk-vhosts"><thead><tr><th>Host</th><th class="num">Max CVSS</th><th class="num">Critical</th><th class="num">High</th><th class="num">Medium</th><th>CVEs</th></tr></thead>
        <tbody>${hosts.map((h) => html`<tr><td class="mono">${h.ip}</td><td class="num"><b>${h.max_cvss}</b></td><td class="num">${fmtNum(h.critical)}</td><td class="num">${fmtNum(h.high)}</td><td class="num">${fmtNum(h.medium)}</td>
          <td class="small">${(h.cves || []).slice(0, 4).map((c) => ((h.cve_urls || {})[c] ? html`<a class="mono" href="${h.cve_urls[c]}" target="_blank" rel="noopener noreferrer" title="Description in the NVD">${c} ↗</a> ` : html`<span class="mono">${c}</span> `))}</td></tr>`)}</tbody></table></div>`
        : emptyState('No vulnerability data', 'Import a Tenable or Qualys export.')}
    </div></div>`);
  body.querySelector('#rk-import').onsubmit = async (e) => {
    e.preventDefault();
    const file = e.target.elements.file.files[0];
    if (!file) { toast('Choose a file', 'error'); return; }
    try {
      const r = await api.upload('/risk/vulns/import', file, { format: e.target.elements.format.value });
      toast(`Imported ${fmtNum(r.finding_count)} findings on ${fmtNum(r.host_count)} hosts (${r.format})`, 'success');
      st.data = null;
      renderTab();
    } catch (err) { toastError(err); }
  };
  body.onclick = async (e) => {
    const b = e.target.closest('[data-del]');
    if (!b || !(await confirmDialog('Delete this vulnerability scan?'))) return;
    try { await api.del(`/risk/vulns/${b.dataset.del}`); toast('Scan deleted', 'success'); st.data = null; renderTab(); } catch (err) { toastError(err); }
  };
}

async function renderBlast(body) {
  const recs = ((await api.get('/recommendations')) || []).filter((r) => r.status === 'completed');
  const ip = st.query.ip || (st.data.hosts[0] || {}).ip || '';
  const recId = st.query.recommendation_id || (recs[0] ? String(recs[0].id) : '');
  setHTML(body, html`<div class="card">
    <form id="rk-blast" class="toolbar">
      <label class="field">Compromised host (IP)<input type="text" name="ip" value="${ip}" required placeholder="10.0.0.5" list="rk-hostlist"></label>
      <label class="field">Compare with<select name="recommendation_id"><option value="">— today only —</option>${recs.map((r) => html`<option value="${r.id}" ${String(r.id) === String(recId) ? 'selected' : ''}>#${r.id} ${r.name}</option>`)}</select></label>
      <button class="btn primary" type="submit">Show</button>
    </form>
    <datalist id="rk-hostlist">${(st.data.hosts || []).slice(0, 200).map((h) => html`<option value="${h.ip}">${h.label || ''}</option>`)}</datalist>
    <p class="small muted">Today: hosts in the same current subnet (not filtered) plus everything observed from any host of that subnet (rules are mostly per subnet). Target: the same target subnet plus what the recommendation's allow rules let that subnet reach. Lateral = hopping on risky ports (or any-port rules) from subnet to subnet.</p>
    <div id="rk-blast-out"></div></div>`);
  const form = body.querySelector('#rk-blast');
  const show = async () => {
    const out = body.querySelector('#rk-blast-out');
    const q = { ip: form.elements.ip.value.trim(), recommendation_id: form.elements.recommendation_id.value };
    if (!q.ip) return;
    setHTML(out, loading());
    try {
      const r = await api.get('/risk/blast-radius', q);
      const col = (label, d) => d ? html`<div class="card"><h3>${label}</h3><p class="small muted">subnet <b>${d.subnet}</b></p>
        <table class="tbl small"><tbody>
          <tr><td>Hosts reachable directly</td><td class="num"><b>${fmtNum(d.direct_hosts)}</b> in ${fmtNum(d.direct_subnets)} other subnet(s)</td></tr>
          <tr><td>…on risky ports</td><td class="num">${fmtNum(d.risky_hosts)}</td></tr>
          <tr><td>Lateral movement (multi-hop)</td><td class="num"><b>${fmtNum(d.lateral_hosts)}</b> in ${fmtNum(d.lateral_subnets)} other subnet(s)</td></tr>
        </tbody></table></div>` : '';
      setHTML(out, html`<div class="grid cols-2" id="rk-blast-result">${col('Today', r.current)}${col(r.recommendation ? `Recommendation #${r.recommendation.id} ${r.recommendation.name}` : 'Target', r.target)}</div>
        ${r.lateral_reduction !== undefined ? html`<p><span class="badge ${r.lateral_reduction > 0 ? 'good' : 'warn'}">${r.lateral_reduction > 0 ? '▼' : '▲'} ${fmtNum(Math.round(Math.abs(r.lateral_reduction) * 100))}%</span> lateral-movement reach</p>` : ''}`);
    } catch (err) { setHTML(out, emptyState('No result', err.message)); }
  };
  form.onsubmit = (e) => { e.preventDefault(); show(); };
  if (ip) show();
}
