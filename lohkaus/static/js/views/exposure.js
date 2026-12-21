// Internet exposure: Shodan InternetDB ports, HTTP/HTTPS probes without a host name and public DNS names
// (DNSDumpster), mapped to load balancer rules through NAT entries. API: /api/v1/exposure
import { api, invalidate } from '../api.js';
import { html, setHTML, fmtNum, fmtDate, loading, emptyState, toast, toastError, confirmDialog, openModal, debounce } from '../util.js';

const KINDS = [['auto', 'Auto-detect'], ['internetdb', 'Shodan InternetDB (JSON from internetdb.shodan.io)'], ['scan', 'HTTP/HTTPS scan without host name (exposure_scan.py, httpx -json, nmap XML)'], ['dns', 'Public DNS names (DNSDumpster API JSON, CSV or a list of names)']];
const KIND_SHORT = { internetdb: 'InternetDB', scan: 'Scan', dns: 'DNS names' };
const SEV = { high: 'bad', medium: 'warn', low: '', info: '' };
const VERDICT = { serves: ['serves content', 'bad'], redirect: ['redirects', 'warn'], auth: ['asks to log in', ''], forbidden: ['403 forbidden', 'good'], rejected: ['rejected', 'good'], 'no-response': ['no response', ''] };
const VIA = { nat: 'NAT', direct: 'VIP', inferred: 'inferred NAT', inventory: 'inventory' };
const NAME_STATUS = { 'host-rule': ['host rule', 'good'], default: ['default pool', 'warn'], rejected: ['no rule', ''], 'no-lb': ['not on a load balancer', ''], 'lb-elsewhere': ['LB rule, address not mapped', 'warn'] };
const TABS = [['findings', 'Findings'], ['vulns', 'Vulnerabilities'], ['services', 'Services'], ['names', 'Public names'], ['lbnames', 'Load balancer names'], ['nat', 'NAT'], ['imports', 'Imports']];
const TAB_HINT = {
  findings: 'What needs a look, most severe first.',
  vulns: 'Known CVEs Shodan reports per public address. Mark each one solved or risk accepted; who marked it and when is kept.',
  services: 'Every public ip:port seen by Shodan or the scan, what answers without a host name, and the load balancer rule behind it. Click a row for details.',
  names: 'Publicly known names (DNSDumpster, Shodan, certificates, redirects) and the load balancer rule each one reaches.',
  lbnames: 'Host names in load balancer rules, and whether they are publicly known.',
  nat: 'Public address → private address (load balancer VIP). Inferred entries come from public names that load balancer rules answer for.',
  imports: 'Imported data. Everything is combined; delete an import to drop its data.',
};
const VULN_STATUS = { open: ['open', 'bad'], solved: ['solved', 'good'], risk_accepted: ['risk accepted', 'warn'] };
const MAX_ROWS = 500;

let root = null;
let file = null;
const st = { data: null, tab: 'findings', filter: '', expanded: new Set(), vulnStatus: '' };

export async function render(el) {
  root = el;
  file = null;
  st.expanded = new Set();
  setHTML(el, html`<div class="page-head"><h1>Internet exposure</h1><span class="sub">what the internet sees, and which load balancer rule answers</span>
      <span class="spacer"></span>
      <button class="btn write-only hidden" type="button" id="ex-fetch">⟳ Fetch</button>
      <button class="btn primary write-only" type="button" id="ex-new">⇧ Import data</button></div>
    <div id="ex-detail" class="stack"></div>`);
  el.querySelector('#ex-new').onclick = () => importDialog();
  el.querySelector('#ex-fetch').onclick = () => fetchDialog();
  await load();
  return () => { root = null; st.data = null; };
}

async function load() {
  const box = root && root.querySelector('#ex-detail');
  if (!box) return;
  if (!st.data) setHTML(box, html`<div class="card">${loading()}</div>`);
  try {
    st.data = await api.get('/exposure');
  } catch (e) { setHTML(box, html`<div class="card">${emptyState('Could not load the exposure view', e.message)}</div>`); return; }
  if (!root) return;
  const f = st.data.fetch || {};
  root.querySelector('#ex-fetch').classList.toggle('hidden', !(f.internetdb || f.dnsdumpster));
  renderDetail();
}

const importFields = () => html`
    <div class="dropzone" id="ex-drop" tabindex="0" role="button" aria-label="Choose or drop a file">
      <div class="big">⇪</div>
      <div><b>Drop exposure data</b> or click to choose</div>
      <div class="hint">Shodan InternetDB JSON (one response, an array or NDJSON) · scan results from <code class="nowrap">scripts/exposure_scan.py</code>, <code class="nowrap">httpx -json</code> or <code class="nowrap">nmap -oX</code> · DNSDumpster API JSON, CSV with a host column or a list of names — max 50 MB</div>
      <div class="file" id="ex-fname"></div>
      <input type="file" id="ex-file" hidden>
    </div>
    <div class="form-grid" style="margin-top:14px">
      <label class="field">Data<select name="kind">${KINDS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</select></label>
      <label class="field">Name<input type="text" name="name" placeholder="defaults to the file name"></label>
    </div>`;

function wireImport(scope) {
  const drop = scope.querySelector('#ex-drop');
  const input = scope.querySelector('#ex-file');
  file = null;
  const setFile = (f) => {
    file = f || null;
    setHTML(scope.querySelector('#ex-fname'), file ? html`${file.name} <span class="faint">(${fmtNum(file.size)} bytes)</span>` : '');
  };
  drop.onclick = () => input.click();
  drop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } };
  input.onchange = () => setFile(input.files[0]);
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); setFile(e.dataTransfer.files[0]); };
  return async (form) => {
    if (!file) throw new Error('Choose a file first');
    if (file.size > 50 * 1024 * 1024) throw new Error('File is larger than 50 MB');
    const f = form.elements;
    const r = await api.upload('/exposure/import', file, { kind: f.kind.value, name: f.name.value.trim() });
    toast(`Imported ${fmtNum(r.record_count)} ${r.kind_label} records${r.warning_count ? ` (${r.warning_count} warning${r.warning_count === 1 ? '' : 's'})` : ''}`, 'success');
    file = null;
    await load();
  };
}

function importDialog() {
  let submit = null;
  const { form } = openModal('Import internet exposure data', importFields(), { submitLabel: '⇧ Import', wide: true, onSubmit: (f) => submit(f) });
  submit = wireImport(form);
}

function fetchDialog() {
  const f = (st.data && st.data.fetch) || {};
  openModal('Fetch from InternetDB / DNSDumpster', html`
    <p class="muted small">The server queries the service directly. This sends the addresses or the domain to that service.</p>
    ${f.dnsdumpster ? html`<label class="field">DNSDumpster domain<input type="text" name="domain" placeholder="example.com"></label>` : ''}
    ${f.internetdb ? html`<label class="field">Shodan InternetDB addresses<textarea name="ips" rows="3" placeholder="IPs or CIDRs (max 256 addresses); empty = every public address known here"></textarea></label>
      <label class="check"><input type="checkbox" name="internetdb" ${f.dnsdumpster ? '' : 'checked'}> Query InternetDB</label>` : ''}`, {
    submitLabel: '⟳ Fetch',
    onSubmit: async (form) => {
      const e = form.elements;
      if (e.domain && e.domain.value.trim()) {
        const r = await api.post('/exposure/fetch/dnsdumpster', { domain: e.domain.value.trim() });
        toast(`${fmtNum(r.record_count)} names from DNSDumpster`, 'success');
      }
      if (e.internetdb && e.internetdb.checked) {
        const ips = e.ips.value.split(/[\s,;]+/).filter(Boolean);
        const r = await api.post('/exposure/fetch/internetdb', { ips });
        toast(`InternetDB: ${fmtNum(r.record_count)} of ${fmtNum(r.queried)} addresses have data`, 'success');
      }
      await load();
    },
  });
}

function renderDetail() {
  const box = root && root.querySelector('#ex-detail');
  if (!box || !st.data) return;
  const a = st.data, s = a.summary;
  if (!a.imports.length) {
    setHTML(box, html`<div class="card ra-empty"><h2>Import what the internet sees</h2>
      <p class="muted small">Combine three views of your public addresses: open ports from <b>Shodan InternetDB</b>, a <b>scan</b> that asks each HTTP/HTTPS port for a page without a host name (no Host header, or just the IP), and the <b>public DNS names</b> DNSDumpster knows.
      Each public <code>ip:port</code> is then mapped to the load balancer rule that serves it, through NAT entries or names that the rules answer for.
      ${a.load_balancers.length ? html`${fmtNum(a.load_balancers.length)} load balancer config${a.load_balancers.length === 1 ? ' is' : 's are'} imported.` : html`Import load balancer configs under <a href="#/loadbalancers">Load balancers</a> first to get the mapping.`}
      Synthetic samples for the demo data are in <code>tests/fixtures/exposure/</code>.</p>
      <form id="ex-form" autocomplete="off">${importFields()}</form>
      <div class="form-actions write-only"><button class="btn primary" type="button" id="ex-inline-import">⇧ Import</button></div></div>`);
    const submit = wireImport(box);
    const btn = box.querySelector('#ex-inline-import');
    btn.onclick = async () => { btn.disabled = true; try { await submit(box.querySelector('#ex-form')); } catch (e) { toastError(e); } finally { btn.disabled = false; } };
    box.querySelector('#ex-form').onsubmit = (e) => { e.preventDefault(); btn.click(); };
    return;
  }
  const tile = (label, value, title, cls = '', tab = '') => html`<button type="button" class="tile ra-tile ${cls}" ${tab ? html`data-goto="${tab}"` : ''} title="${title || ''}"><div class="label">${label}</div><div class="value">${value}</div></button>`;
  const counts = { findings: a.findings.length, vulns: a.vulns.length, services: a.services.length, names: a.names.length, lbnames: a.lb_names.length, nat: a.nat.length, imports: a.imports.length };
  const kinds = {};
  a.imports.forEach((i) => { kinds[i.kind] = (kinds[i.kind] || 0) + 1; });
  setHTML(box, html`<div class="card">
      <div class="card-head ra-head"><h2>Sources</h2>
        ${['internetdb', 'scan', 'dns'].map((k) => html`<span class="badge ${kinds[k] ? 'accent' : ''}" title="${kinds[k] ? `${kinds[k]} import(s)` : 'nothing imported'}">${KIND_SHORT[k]} ${kinds[k] ? '✓' : '–'}</span>`)}
        <span class="faint small">${fmtNum(a.load_balancers.length)} load balancer config${a.load_balancers.length === 1 ? '' : 's'}</span>
        <span class="spacer"></span>
        <a class="btn small" href="/api/v1/exposure/findings.csv" download>⇩ Findings CSV</a>
        <a class="btn small" href="/api/v1/exposure/services.csv" download>⇩ Services CSV</a>
        <a class="btn small" href="/api/v1/exposure/vulns.csv" download>⇩ Vulnerabilities CSV</a></div>
    </div>
    <div class="tiles ra-tiles">
      ${tile('Public services', html`${fmtNum(s.services)}<span class="ra-of"> · ${fmtNum(s.public_ips)} IPs</span>`, 'open ip:port seen by InternetDB or the scan', '', 'services')}
      ${tile('Without host name', fmtNum(s.ip_only), 'services that return content to a request without a host name (scan)', s.ip_only ? 'bad' : '', 'services')}
      ${tile('Behind a load balancer', html`${fmtNum(s.mapped_to_lb)}<span class="ra-of"> / ${fmtNum(s.services)}</span>`, `${s.ip_only_lb_default} of them have a default pool that answers requests without a known host name`, '', 'services')}
      ${tile('Not behind one', fmtNum(s.not_behind_lb), `${s.risky} services on ports that should not be public (SSH, RDP, databases…)`, s.not_behind_lb ? 'warn' : '', 'services')}
      ${tile('LB names public', html`${fmtNum(s.lb_names_public)}<span class="ra-of"> / ${fmtNum(s.lb_names)}</span>`, 'host names in load balancer rules that are publicly known', '', 'lbnames')}
      ${tile('Findings', html`${fmtNum(s.findings)}${s.high ? html`<span class="ra-of"> · ${fmtNum(s.high)} high</span>` : ''}`, `${s.high} high, ${s.medium} medium, ${s.low} low`, s.high ? 'bad' : (s.medium ? 'warn' : ''), 'findings')}
    </div>
    <div class="card flush">
      <div class="tabs ra-tabs" role="tablist">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}" class="${st.tab === k ? 'active' : ''}" aria-selected="${st.tab === k}">${l}<span class="ra-count">${fmtNum(counts[k])}</span></button>`)}</div>
      <div class="ra-filterbar"><span class="hint">${TAB_HINT[st.tab] || ''}</span><span class="spacer"></span><input type="search" id="ex-filter" placeholder="Filter addresses, names, rules…" value="${st.filter}" aria-label="Filter"></div>
      <div id="ex-tab">${renderTab(a)}</div>
    </div>`);
  box.querySelectorAll('[data-tab]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.tab; renderDetail(); }; });
  box.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.goto; renderDetail(); }; });
  const filter = box.querySelector('#ex-filter');
  filter.oninput = debounce(() => { st.filter = filter.value; refreshTab(); }, 150);
  wireTab(box);
}

function refreshTab() {
  const tab = root && root.querySelector('#ex-tab');
  if (!tab || !st.data) return;
  setHTML(tab, renderTab(st.data));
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
  box.querySelectorAll('[data-del-import]').forEach((b) => { b.onclick = () => deleteImport(Number(b.dataset.delImport)); });
  box.querySelectorAll('[data-del-nat]').forEach((b) => { b.onclick = () => deleteNat(Number(b.dataset.delNat)); });
  box.querySelectorAll('[data-accept-nat]').forEach((b) => { b.onclick = () => acceptNat(b.dataset.acceptNat, b); });
  box.querySelectorAll('#ex-tab [data-goto]').forEach((b) => { b.onclick = () => { st.tab = b.dataset.goto; renderDetail(); }; });
  box.querySelectorAll('[data-vuln]').forEach((b) => { b.onclick = () => markVuln(b.dataset.ip, b.dataset.cve, b.dataset.vuln); });
  const vs = box.querySelector('#ex-vuln-status');
  if (vs) vs.onchange = () => { st.vulnStatus = vs.value; refreshTab(); };
  const add = box.querySelector('#ex-nat-add');
  if (add) add.onclick = () => natDialog();
  const ap = box.querySelector('#ex-apply');
  if (ap) ap.onsubmit = applyNames;
}

function markVuln(ip, cve, status) {
  const v = st.data.vulns.find((x) => x.ip === ip && x.cve === cve);
  const save = async (note) => {
    await api.put('/exposure/vulns', { items: [{ ip, cve, status, note }] });
    toast(status === 'open' ? `${cve} on ${ip} reopened` : `${cve} on ${ip} marked ${VULN_STATUS[status][0]}`, 'success');
    await load();
  };
  if (status === 'open') { save(null).catch(toastError); return; }
  const accept = status === 'risk_accepted';
  openModal(`${accept ? 'Accept the risk of' : 'Mark as solved:'} ${cve} on ${ip}`, html`
    <p class="muted small">${accept ? 'Say why the risk is acceptable (compensating control, not reachable, vendor statement…).' : 'Optionally say how it was solved (patched version, mitigation, false positive…).'} Your name and the time are stored with the mark.</p>
    <label class="field">${accept ? 'Reason' : 'Note'}<textarea name="note" rows="3" maxlength="2000" ${accept ? 'required' : ''}>${(v && v.note) || ''}</textarea></label>`, {
    submitLabel: accept ? 'Accept risk' : 'Mark solved',
    onSubmit: (form) => save(form.elements.note.value.trim() || null),
  });
}

async function deleteImport(id) {
  const i = st.data.imports.find((x) => x.id === id);
  if (!i || !(await confirmDialog(`Delete import “${i.name}”?`))) return;
  try { await api.del(`/exposure/imports/${id}`); toast('Import deleted', 'success'); await load(); } catch (e) { toastError(e); }
}

async function deleteNat(id) {
  const n = st.data.nat.find((x) => x.id === id);
  if (!n || !(await confirmDialog(`Delete NAT entry ${n.public_ip} → ${n.private_ip}?`))) return;
  try { await api.del(`/exposure/nat/${id}`); toast('NAT entry deleted', 'success'); await load(); } catch (e) { toastError(e); }
}

async function acceptNat(ip, btn) {
  btn.disabled = true;
  try {
    const r = await api.post('/exposure/apply', { dns_records: false, accept_nat: true, nat: ip === '*' ? [] : [ip] });
    toast(`${fmtNum(r.nat_added)} NAT entr${r.nat_added === 1 ? 'y' : 'ies'} saved`, 'success');
    await load();
  } catch (e) { toastError(e); btn.disabled = false; }
}

function natDialog() {
  openModal('Add NAT entry', html`<p class="muted small">A public address (or one of its ports) translated to a private address, usually a load balancer VIP. Leave ports empty for the whole address.</p>
    <div class="form-grid">
      <label class="field">Public IP<input type="text" name="public_ip" required placeholder="94.237.10.12"></label>
      <label class="field">Public port<input type="number" name="public_port" min="1" max="65535" placeholder="any"></label>
      <label class="field">Private IP<input type="text" name="private_ip" required placeholder="172.16.10.12"></label>
      <label class="field">Private port<input type="number" name="private_port" min="1" max="65535" placeholder="same"></label>
    </div>
    <label class="field">Description<input type="text" name="description"></label>`, {
    submitLabel: 'Save',
    onSubmit: async (form) => {
      const e = form.elements;
      const num = (v) => (v.value ? Number(v.value) : null);
      await api.post('/exposure/nat', { public_ip: e.public_ip.value.trim(), public_port: num(e.public_port), private_ip: e.private_ip.value.trim(), private_port: num(e.private_port), description: e.description.value.trim() || null });
      toast('NAT entry saved', 'success');
      await load();
    },
  });
}

async function applyNames(e) {
  e.preventDefault();
  const btn = e.target.querySelector('button[type=submit]');
  btn.disabled = true;
  try {
    const r = await api.post('/exposure/apply', { dns_records: true, accept_nat: false });
    toast(`${fmtNum(r.dns_records)} public DNS names written as DNS evidence`, 'success');
    invalidate();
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
const list = (xs, n = 3, anyText = '–') => {
  const arr = xs || [];
  if (!arr.length) return html`<span class="faint">${anyText}</span>`;
  return html`<span class="mono ra-addr" title="${arr.join(', ')}">${arr.slice(0, n).join(', ')}${arr.length > n ? html` <span class="faint">+${arr.length - n}</span>` : ''}</span>`;
};
const badges = (xs, cls = 'accent') => (xs && xs.length ? html`<div class="chips">${xs.map((x) => html`<span class="badge ${cls}">${x}</span>`)}</div>` : html`<span class="faint">–</span>`);
const ipPort = (ip, port) => (ip ? `${ip.includes(':') ? `[${ip}]` : ip}${port ? `:${port}` : ''}` : '');

function renderTab(a) {
  switch (st.tab) {
    case 'vulns': return vulnsTab(a);
    case 'services': return servicesTab(a);
    case 'names': return namesTab(a);
    case 'lbnames': return lbNamesTab(a);
    case 'nat': return natTab(a);
    case 'imports': return importsTab(a);
    default: return findingsTab(a);
  }
}

function findingsTab(a) {
  const m = limited(a.findings);
  if (!m.total) return noRows('No findings.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-findings"><thead><tr><th>Severity</th><th>Finding</th><th>Details</th></tr></thead>
    <tbody>${m.rows.map((f) => html`<tr><td><span class="badge ${SEV[f.severity]}">${f.severity}</span></td>
      <td><b>${f.title}</b><div class="faint small">${f.kind}</div></td><td class="small">${f.kind === 'vulns' ? vulnDetail(f) : f.detail}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

const cveLink = (cve, url) => (url ? html`<a class="mono nowrap" href="${url}" target="_blank" rel="noopener noreferrer" title="Description in the NVD">${cve} ↗</a>` : html`<span class="mono nowrap">${cve}</span>`);

function vulnDetail(f) {
  const links = f.links || {};
  const rest = f.detail.includes(' (') ? f.detail.slice(f.detail.indexOf(' (')) : '';
  return html`${f.vulns.slice(0, 15).map((c, i) => html`${i ? ', ' : ''}${cveLink(c, links[c])}`)}${f.vulns.length > 15 ? html` <span class="faint">+${f.vulns.length - 15}</span>` : ''}<span class="faint">${rest}</span>
    <div><button class="btn small ghost" type="button" data-goto="vulns">Mark solved or accept risk →</button></div>`;
}

function vulnsTab(a) {
  const m = limited(a.vulns.filter((v) => !st.vulnStatus || v.status === st.vulnStatus));
  const n = (k) => a.vulns.filter((v) => v.status === k).length;
  const bar = html`<div class="toolbar"><label class="small">Status <select id="ex-vuln-status" aria-label="Status">
      ${[['', `all (${a.vulns.length})`], ['open', `open (${n('open')})`], ['solved', `solved (${n('solved')})`], ['risk_accepted', `risk accepted (${n('risk_accepted')})`]].map(([v, l]) => html`<option value="${v}" ${st.vulnStatus === v ? 'selected' : ''}>${l}</option>`)}</select></label></div>`;
  if (!m.total) return html`${bar}${noRows(a.vulns.length ? 'No vulnerabilities with this status.' : 'No known vulnerabilities: Shodan InternetDB reports none for the imported addresses.')}`;
  return html`${bar}<div class="table-wrap"><table class="tbl ra-tbl" id="ex-vulns"><thead><tr><th>CVE</th><th>Public address</th><th>Status</th><th>Marked by</th><th>Note</th><th class="write-only"></th></tr></thead>
    <tbody>${m.rows.map((v) => {
      const [sl, sc] = VULN_STATUS[v.status] || [v.status, ''];
      const btn = (status, label, title) => html`<button class="btn small ${status === 'open' ? 'ghost' : ''}" type="button" data-vuln="${status}" data-ip="${v.ip}" data-cve="${v.cve}" title="${title}">${label}</button> `;
      return html`<tr data-vuln-row="${v.ip} ${v.cve}"><td>${cveLink(v.cve, v.url)}</td>
        <td class="nowrap"><span class="mono">${v.ip}</span>${v.hostnames.length ? html`<div class="faint small" title="${v.hostnames.join(', ')}">${v.hostnames[0]}${v.hostnames.length > 1 ? ` +${v.hostnames.length - 1}` : ''}</div>` : ''}</td>
        <td><span class="badge ${sc}">${sl}</span></td>
        <td class="small">${v.marked_by ? html`${v.marked_by}<div class="faint">${fmtDate(v.marked_at)}</div>` : html`<span class="faint">–</span>`}</td>
        <td class="small">${v.note || ''}</td>
        <td class="nowrap write-only">${v.status === 'open' ? html`${btn('solved', 'Solved', 'Mark as solved')}${btn('risk_accepted', 'Accept risk', 'Accept the risk, with a reason')}` : btn('open', 'Reopen', 'Clear the mark')}</td></tr>`;
    })}</tbody></table></div>${more(m)}`;
}

function verdictBadge(v) {
  if (!v) return html`<span class="faint small">not scanned</span>`;
  const [l, c] = VERDICT[v] || [v, ''];
  return html`<span class="badge ${c}">${l}</span>`;
}

function servicesTab(a) {
  const m = limited(a.services);
  if (!m.total) return noRows('No open ports: import Shodan InternetDB data or a scan.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-services"><thead><tr><th>Public address</th><th>Seen by</th><th title="what a request without a host name gets (scan)">Without host name</th><th>Maps to</th><th>Load balancer rule</th><th title="what the load balancer config does with a request without a known host name">LB default</th><th style="width:28px"></th></tr></thead>
    <tbody>${m.rows.map((s) => {
      const key = `${s.ip}:${s.port}`;
      const open = st.expanded.has(key);
      const t = s.target;
      return html`<tr class="clickable ${open ? 'selected' : ''}" data-expand="${key}" tabindex="0" aria-expanded="${open}">
        <td class="nowrap"><b class="mono">${ipPort(s.ip, s.port)}</b>${s.risky ? html` <span class="badge bad" title="should not be open to the internet">${s.risky}</span>` : ''}${s.names.length ? html`<div class="faint small" title="${s.names.join(', ')}">${s.names[0]}${s.names.length > 1 ? ` +${s.names.length - 1}` : ''}</div>` : ''}</td>
        <td class="nowrap small">${s.sources.map((x) => (x === 'internetdb' ? 'Shodan' : 'scan')).join(' · ')}</td>
        <td>${verdictBadge(s.verdict)}</td>
        <td class="nowrap">${t.ip ? html`<span class="mono">${ipPort(t.ip, t.port)}</span> <span class="faint small">${VIA[t.via] || t.via}</span>${s.target_app ? html`<div class="faint small">${s.target_app}</div>` : ''}` : html`<span class="badge warn">unmapped</span>`}</td>
        <td>${s.frontends.length ? s.frontends.map((f) => html`<div class="nowrap"><b>${f.name}</b> <span class="faint small">${f.config}</span>${f.enabled ? '' : html` <span class="badge">disabled</span>`}</div>`) : html`<span class="badge ${t.ip ? 'warn' : ''}">none</span>`}</td>
        <td>${lbDefault(s)}</td><td class="faint">${open ? '▾' : '▸'}</td></tr>
      ${open ? html`<tr class="ra-expand"><td colspan="7">${serviceDetail(s)}</td></tr>` : ''}`;
    })}</tbody></table></div>${more(m)}`;
}

function lbDefault(s) {
  const pools = s.frontends.flatMap((f) => f.defaults.map((d) => d.pool)).filter(Boolean).join(', ');
  switch (s.lb_ip_only) {
    case 'default-pool': return html`<span class="badge warn">default pool</span><div class="faint small">${pools}</div>`;
    case 'l4': return html`<span class="badge" title="layer 4 virtual server: every connection reaches the pool">L4 forward</span><div class="faint small">${pools}</div>`;
    case 'rejected': return html`<span class="badge good">host rules only</span>`;
    case 'no-backend': return html`<span class="badge">no backend</span>`;
    default: return html`<span class="faint">–</span>`;
  }
}

function serviceDetail(s) {
  const obs = Object.entries(s.observed || {});
  return html`<div class="stack small">
    ${s.probes.length ? html`<table class="tbl compact" id="ex-probes"><thead><tr><th>Probe</th><th>Status</th><th>Server</th><th>Title</th><th>Redirect</th><th>Certificate names</th></tr></thead>
      <tbody>${s.probes.map((p) => html`<tr><td class="nowrap">${p.scheme.toUpperCase()} ${p.probe === 'no-host' ? 'no Host header' : (p.probe === 'ip-host' ? 'Host: IP' : p.probe)}</td>
        <td>${verdictBadge(p.verdict)} ${p.status || ''}${p.error ? html` <span class="faint">${p.error}</span>` : ''}</td><td>${p.server || '–'}</td><td>${p.title || '–'}</td>
        <td class="mono">${p.location || '–'}</td><td>${list(p.tls_names, 4)}</td></tr>`)}</tbody></table>` : ''}
    ${s.frontends.map((f) => html`<div><b>${f.name}</b> <span class="faint">${f.config} · ${ipPort(f.vip, (f.ports || []).join(','))} · ${f.service_type}</span>
      <div>Host rules: ${list(f.host_rules, 8, 'none')}</div>
      <div>Without a matching host name: ${f.defaults.length ? f.defaults.map((d) => html`<span class="badge warn">${d.pool || 'missing pool'}</span> ${d.paths.length ? html`<span class="faint">${d.paths.join(', ')}</span> ` : ''}${d.backend_apps.length ? html`→ ${d.backend_apps.map((x) => html`<span class="badge accent">${x}</span> `)}` : ''} `) : html`<span class="badge good">rejected (no default)</span>`}</div></div>`)}
    ${s.names.length ? html`<div>Names pointing here: ${list(s.names, 12)}</div>` : ''}
    ${s.leaked_names.length ? html`<div>Revealed names not in public DNS: ${list(s.leaked_names, 10)}</div>` : ''}
    ${obs.length ? html`<div>Observed connections from the internet: ${obs.map(([k, v]) => html`<span class="badge ${k === 'deny' ? 'bad' : ''}">${k} ${fmtNum(v)}</span> `)}</div>` : ''}
  </div>`;
}

function namesTab(a) {
  const m = limited(a.names);
  return html`<form id="ex-apply" class="toolbar write-only"><span class="small">Use the public names to name flows in the egress view and flow lists</span>
      <button class="btn small" type="submit">Write as DNS evidence</button></form>
    ${m.total ? html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-names"><thead><tr><th>Name</th><th>Type</th><th>Addresses</th><th>Known from</th><th>Load balancer</th><th>Reaches</th></tr></thead>
    <tbody>${m.rows.map((n) => {
      const [sl, sc] = NAME_STATUS[n.status] || [n.status, ''];
      const r = n.routes[0];
      return html`<tr><td class="mono nowrap"><b>${n.fqdn}</b>${n.ptr ? html`<div class="faint small">PTR ${n.ptr}</div>` : ''}</td>
        <td>${n.types.join(', ').toUpperCase()}</td><td>${list(n.ips, 3)}</td><td>${badges(n.sources, '')}</td>
        <td><span class="badge ${sc}">${sl}</span>${r ? html`<div class="faint small">${r.frontend} (${r.config})</div>` : (n.lb_frontends.length ? html`<div class="faint small">${n.lb_frontends.join(', ')}</div>` : '')}</td>
        <td>${r ? html`${r.entries.map((e) => html`<span class="nowrap">${e.pool || 'missing'}${e.paths.length ? html` <span class="faint">${e.paths.join(',')}</span>` : ''}</span> `)}${badges([...new Set(r.entries.flatMap((e) => e.backend_apps))])}` : html`<span class="faint">–</span>`}</td></tr>`;
    })}</tbody></table></div>${more(m)}` : noRows('No public names: import DNSDumpster data.')}`;
}

function lbNamesTab(a) {
  const m = limited(a.lb_names);
  if (!m.total) return noRows(a.load_balancers.length ? 'The load balancer configs have no host names.' : 'Import load balancer configs under Load balancers first.');
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-lbnames"><thead><tr><th>Name in rule</th><th>Publicly known</th><th>Public addresses</th><th>Virtual server</th><th>VIP</th><th>Pools</th><th title="public addresses that map to this VIP">Exposed via</th></tr></thead>
    <tbody>${m.rows.map((n) => html`<tr class="${n.enabled ? '' : 'faint'}"><td class="mono nowrap"><b>${n.fqdn}</b>${n.fqdn.includes('*') && n.public_names.length ? html`<div class="faint small">${n.public_names.slice(0, 3).join(', ')}</div>` : ''}</td>
      <td>${n.publicly_known ? html`<span class="badge accent">public</span>` : html`<span class="badge">not listed</span>`}</td>
      <td>${list(n.public_ips, 3)}</td><td class="nowrap">${n.frontend} <span class="faint small">${n.config}</span></td>
      <td class="mono">${ipPort(n.vip, (n.ports || []).join(','))}</td><td>${list(n.pools, 3)}</td><td>${list(n.exposed_via, 3, 'not exposed')}</td></tr>`)}</tbody></table></div>${more(m)}`;
}

function natTab(a) {
  const m = limited(a.nat);
  const inferred = a.nat.filter((n) => n.kind === 'inferred' && !n.ambiguous).length;
  return html`<div class="toolbar write-only"><button class="btn small" type="button" id="ex-nat-add">+ NAT entry</button>
      ${inferred ? html`<button class="btn small" type="button" data-accept-nat="*">Save all ${fmtNum(inferred)} inferred</button>` : ''}
      <span class="faint small">CSV import: <code>POST /api/v1/exposure/nat/import</code> (public_ip, public_port, private_ip, private_port, description)</span></div>
    ${m.total ? html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-nat"><thead><tr><th>Public</th><th></th><th>Private</th><th>Kind</th><th>Why</th><th></th></tr></thead>
    <tbody>${m.rows.map((n) => html`<tr><td class="mono nowrap">${ipPort(n.public_ip, n.public_port)}</td><td class="faint">→</td>
      <td class="mono nowrap">${ipPort(n.private_ip, n.private_port)}${n.config ? html`<div class="faint small">${n.config}</div>` : ''}</td>
      <td>${n.kind === 'explicit' ? html`<span class="badge accent">saved</span>` : html`<span class="badge ${n.ambiguous ? 'warn' : ''}">${n.ambiguous ? 'ambiguous' : 'inferred'}</span>`}</td>
      <td class="small">${n.description || ''}${n.ambiguous ? html`<div class="faint">candidates: ${n.candidates.map((c) => c.vip).join(', ')}</div>` : ''}${n.sources ? html`<div class="faint">from ${n.sources.join(', ')}</div>` : ''}</td>
      <td class="nowrap write-only">${n.kind === 'explicit' ? html`<button class="btn small ghost" type="button" data-del-nat="${n.id}" title="Delete">✕</button>` : (n.ambiguous ? '' : html`<button class="btn small" type="button" data-accept-nat="${n.public_ip}">Save</button>`)}</td></tr>`)}</tbody></table></div>${more(m)}`
    : noRows('No NAT entries. Public addresses that are VIPs themselves need none.')}`;
}

const ranges = (xs, n = 6) => (xs && xs.length
  ? html`<span class="mono small" title="${xs.join(', ')}">${xs.slice(0, n).join(', ')}${xs.length > n ? html` <span class="faint">+${xs.length - n} more</span>` : ''}</span>`
  : html`<span class="faint">–</span>`);

function importsTab(a) {
  const m = limited(a.imports);
  return html`<div class="table-wrap"><table class="tbl ra-tbl" id="ex-imports"><thead><tr><th>Name</th><th>Data</th><th>IP ranges</th><th>Format</th><th class="num">Records</th><th>Imported</th><th></th></tr></thead>
    <tbody>${m.rows.map((i) => html`<tr><td><b>${i.name}</b>${i.warning_count ? html` <span class="badge warn">${i.warning_count} warning${i.warning_count === 1 ? '' : 's'}</span>` : ''}</td>
      <td>${i.kind_label}</td><td>${ranges(i.ranges)}</td><td>${i.format || ''}${i.origin === 'fetch' ? html` <span class="badge">fetched</span>` : ''}</td><td class="num">${fmtNum(i.record_count)}</td>
      <td class="small">${fmtDate(i.created_at)}${i.created_by ? html` · ${i.created_by}` : ''}</td>
      <td class="write-only"><button class="btn small ghost" type="button" data-del-import="${i.id}" title="Delete">✕</button></td></tr>`)}</tbody></table></div>${more(m)}`;
}
