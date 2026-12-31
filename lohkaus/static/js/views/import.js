// Import: upload flow files to /flows/import/file, show ImportResult, CSV template.
import { api, invalidate, getSources } from '../api.js';
import { html, setHTML, fmtNum, fmtDate, loading, emptyState, toast, toastError, download } from '../util.js';
import { ignoredNote, previewImport, rowsNote } from './importpreview.js';

const COLUMNS = [
  ['src_ip', 'required', 'Source IPv4/IPv6 address'],
  ['dst_ip', 'required', 'Destination IP address'],
  ['src_port', 'int', 'Source port (informational)'],
  ['dst_port', 'int', 'Destination port; empty or -1 if not applicable'],
  ['protocol', 'str/int', 'tcp, udp, icmp… or IANA number'],
  ['action', 'str', 'allow / deny (accept, permit, drop, reject… are normalised)'],
  ['first_seen, last_seen, timestamp', 'ISO-8601', 'timestamp fills first/last_seen when missing; without any of them the import time is used'],
  ['src_hostname, dst_hostname', 'str', 'Stored on the endpoint'],
  ['src_app, dst_app', 'str', 'Application name — auto-created, endpoint mapped to it'],
  ['src_zone, dst_zone', 'str', 'Firewall zone names'],
  ['device, rule, application_hint', 'str', 'Informational'],
  ['source', 'str', 'Per-row source override'],
];
const TEMPLATE_HEADER = ['src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'action', 'first_seen', 'last_seen',
  'src_hostname', 'dst_hostname', 'src_app', 'dst_app', 'src_zone', 'dst_zone', 'device', 'rule', 'application_hint'];
const TEMPLATE_ROWS = [
  ['10.10.1.15', '10.20.3.40', '51544', '5432', 'tcp', 'allow', '2026-12-01T08:00:00Z', '2026-12-01T09:00:00Z', 'web-01', 'db-01', 'webshop', 'orders-db', 'dmz', 'data', 'fw-edge-1', 'web-to-db', 'postgres'],
  ['10.10.1.16', '10.30.0.10', '40122', '443', 'tcp', 'allow', '2026-12-01T08:00:00Z', '2026-12-01T09:00:00Z', 'web-02', 'pay-01', 'webshop', 'payments', 'dmz', 'pci', 'fw-edge-1', 'web-to-pci', 'ssl'],
  ['192.0.2.77', '10.10.1.15', '61000', '22', 'tcp', 'deny', '2026-12-01T08:12:00Z', '', '', 'web-01', '', 'webshop', 'outside', 'dmz', 'fw-edge-1', 'default-deny', 'ssh'],
];
const csvCell = (v) => (/[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
export const templateCsv = () => [TEMPLATE_HEADER, ...TEMPLATE_ROWS].map((r) => r.map(csvCell).join(',')).join('\n') + '\n';

export const SERVER_HEADER = ['name', 'ip', 'server_type', 'environment', 'zone', 'application', 'owner', 'description'];
const SERVER_ROWS = [
  ['web-01', '10.10.1.15', 'web', 'prod', 'dmz', 'webshop', 'ecommerce', 'Shop frontend'],
  ['db-01', '10.20.3.40;10.20.3.41', 'db', 'prod', 'data', 'orders-db', 'dba-team', 'Primary + VIP'],
  ['web-t01', '10.50.1.15', 'web', 'test', 'dmz', 'webshop-test', 'ecommerce', 'Test frontend'],
];
export const serverTemplateCsv = () => [SERVER_HEADER, ...SERVER_ROWS].map((r) => r.map(csvCell).join(',')).join('\n') + '\n';
const SERVER_COLUMNS = [
  ['name', 'hostname, server, server_name', 'Server name'],
  ['ip', 'ip_address, address, ips', 'Required. Several IPs separated by ; or |, or repeat the row'],
  ['server_type', 'type, role', 'web, db, app, lb, vm, k8s-node…'],
  ['environment', 'env', 'prod, test, dev…'],
  ['zone', 'security_zone, segment', 'Security zone'],
  ['domain', 'ad_domain, dns_domain, os_domain', 'DNS / Active Directory domain; empty = taken from a full host name'],
  ['application', 'app', 'Created if missing; endpoint is assigned to it'],
  ['owner, description, tags', '', 'Optional; tags as "pci;team=x"'],
];

let files = [];
let serverFile = null;

export async function render(el) {
  files = [];
  serverFile = null;
  setHTML(el, html`
    <div class="page-head"><h1>Import flows</h1><span class="sub">CSV, JSON or NDJSON in the canonical format, from any firewall, NetFlow collector or SIEM export, or raw NSX logs from Aria</span></div>
    <div class="grid cols-2">
      <div class="stack">
        <div class="card">
          <h2>Upload files</h2>
          <form id="imp-form">
            <div class="dropzone" id="drop" tabindex="0" role="button" aria-label="Choose or drop files or folders">
              <div class="big">⇪</div>
              <div><b>Drop files or folders here</b> or click to choose files</div>
              <div class="hint">.csv · .json · .ndjson / .jsonl, also gzip (.gz) · raw NSX firewall logs from Aria Operations for Logs (.jsonl.gz)</div>
              <div class="file" id="fname"></div>
              <input type="file" id="file" multiple accept=".csv,.json,.ndjson,.jsonl,.gz,.txt,text/csv,application/json" hidden>
              <input type="file" id="folder" webkitdirectory hidden>
            </div>
            <button class="btn small" type="button" id="pick-folder" style="margin-top:8px">Choose a folder…</button>
            <div class="form-grid" style="margin-top:14px">
              <label class="field">Source name *<input type="text" name="source" required placeholder="e.g. fw-dc1" list="imp-sources"></label>
              <label class="field">Source kind<input type="text" name="source_kind" placeholder="paloalto, fortigate, nsx, azure-firewall…" list="imp-kinds"></label>
              <label class="field">Format<select name="format"><option value="">auto-detect</option><option value="csv">CSV</option><option value="ndjson">NDJSON</option><option value="json">JSON</option><option value="nsx">NSX log (Aria export)</option></select></label>
            </div>
            <datalist id="imp-sources"></datalist>
            <datalist id="imp-kinds"><option value="generic"><option value="paloalto"><option value="fortigate"><option value="cisco-asa"><option value="checkpoint"><option value="iptables"><option value="nsx"><option value="azure-firewall"><option value="mellanox"><option value="netflow"><option value="akvorado"><option value="aws-vpc-flow-logs"><option value="azure-nsg"></datalist>
            <div class="form-actions"><button class="btn primary" type="submit" id="imp-btn">⇧ Import</button></div>
          </form>
          <div id="imp-result" class="result"></div>
        </div>
        <div class="card hidden" id="akv-card">
          <h2>Import from Akvorado</h2>
          <p class="muted small">Reads NetFlow / IPFIX / sFlow that Akvorado collected
            from routers and switches (<span id="akv-host"></span>). Replies are folded into their requests.
            The data is <b>sampled</b>: rare flows can be missing, so keep firewall logs as a source before generating rules.
            Without a start time the import continues from the newest flow already imported for the source.</p>
          <form id="akv-form">
            <div class="form-grid">
              <label class="field">Source name<input type="text" name="source" value="akvorado" required></label>
              <label class="field">Start (optional)<input type="datetime-local" name="since"></label>
              <label class="field">First import: hours back<input type="number" name="lookback_hours" value="24" min="1" max="9600"></label>
              <label class="field">Akvorado network names<select name="netname_as"><option value="none">ignore</option><option value="app">as applications</option><option value="zone">as zones</option></select></label>
            </div>
            <div class="form-actions"><button class="btn primary" type="submit" id="akv-btn">⇧ Import from Akvorado</button></div>
          </form>
          <div id="akv-result" class="result"></div>
        </div>
        <div class="card" id="srv-card">
          <div class="card-head"><h2>Import server list</h2><span class="spacer"></span><button class="btn small" id="srv-tpl" type="button">⇩ Server list template</button></div>
          <p class="muted small">CMDB / VM inventory export with server name, IP address, server type, environment and security zone.
            Endpoints are matched by IP (created if new); environment and zone on a server override its application's values and drive the
            <a href="#/map">flow map</a> border highlighting. You see every change before anything is saved. Addresses 0.0.0.0 and 169.254.x.x are ignored; admins can ignore more ranges under <b>Admin</b>.</p>
          <form id="srv-form">
            <div class="dropzone" id="srv-drop" tabindex="0" role="button" aria-label="Choose or drop a server list">
              <div class="big">⇪</div>
              <div><b>Drop a server list here</b> or click to choose</div>
              <div class="hint">.csv (comma or semicolon separated) · .json · .ndjson — headers are matched case-insensitively (hostname, ip_address, role, env, security_zone…)</div>
              <div class="file" id="srv-fname"></div>
              <input type="file" id="srv-file" accept=".csv,.json,.ndjson,.jsonl,.txt,text/csv,application/json" hidden>
            </div>
            <details class="small" style="margin-top:10px"><summary>Columns &amp; accepted aliases</summary>
              <table class="tbl" style="margin-top:6px"><thead><tr><th>Column</th><th>Aliases</th><th>Meaning</th></tr></thead>
              <tbody>${SERVER_COLUMNS.map(([c, a, m]) => html`<tr><td class="mono">${c}</td><td class="small faint">${a}</td><td class="small">${m}</td></tr>`)}</tbody></table></details>
            <label class="check" style="margin-top:10px"><input type="checkbox" name="skip_existing"> Skip servers that are already in Lohkaus (matched by IP address)</label>
            <div class="form-actions"><a class="btn small ghost" href="/api/v1/servers/export?format=csv" download>⇩ Export current servers</a><span class="spacer"></span><button class="btn primary" type="submit" id="srv-btn">Preview changes</button></div>
          </form>
          <div id="srv-result" class="result"></div>
        </div>
        <div class="card flush"><div class="card-head" style="padding:14px 16px 0"><h2>Recent imports</h2></div><div id="imp-list">${loading()}</div></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Canonical CSV columns</h2><span class="spacer"></span><button class="btn small" id="tpl">⇩ CSV template</button></div>
        <p class="muted small">Header row = field names, unknown columns are ignored. JSON may be an array of records or <code>{"flows": [...]}</code>; NDJSON is one record per line.
          Firewall syslog exporters in <code>exporters/</code> produce this format. Records with errors are skipped and reported — valid ones are still imported.</p>
        <div class="table-wrap"><table class="tbl"><thead><tr><th>Column</th><th>Type</th><th>Meaning</th></tr></thead>
          <tbody>${COLUMNS.map(([c, t, m]) => html`<tr><td class="mono">${c}</td><td>${t === 'required' ? html`<span class="badge accent">required</span>` : html`<span class="faint small">${t}</span>`}</td><td class="small">${m}</td></tr>`)}</tbody></table></div>
        <p class="muted small" style="margin-top:10px">API alternative: <code>POST /api/v1/flows/import</code> with <code>{"source": "...", "flows": [...]}</code>.</p>
      </div>
    </div>`);

  const drop = el.querySelector('#drop');
  const input = el.querySelector('#file');
  const folder = el.querySelector('#folder');
  const setFiles = (list) => {
    files = list;
    const size = files.reduce((n, f) => n + f.size, 0);
    const name = files.length === 1 ? files[0].name : `${fmtNum(files.length)} files`;
    setHTML(el.querySelector('#fname'), files.length ? html`${name} <span class="faint">(${fmtNum(size)} bytes)</span>` : '');
    const src = el.querySelector('input[name=source]');
    if (files.length === 1 && !src.value) src.value = files[0].name.replace(/\.gz$/i, '').replace(/\.[^.]+$/, '');
  };
  const setFolderFiles = (list) => {
    const found = flowFiles(list);
    if (!found.length) toast('No .csv, .json, .ndjson or .jsonl files (plain or .gz) in the folder', 'error');
    setFiles(found);
  };
  drop.onclick = () => input.click();
  drop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } };
  input.onclick = (e) => e.stopPropagation();
  folder.onclick = (e) => e.stopPropagation();
  input.onchange = () => setFiles(byPath([...input.files]));
  folder.onchange = () => setFolderFiles([...folder.files]);
  el.querySelector('#pick-folder').onclick = () => folder.click();
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', async (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    const plain = [...e.dataTransfer.files];
    const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (!entries.some((x) => x.isDirectory)) { if (plain.length) setFiles(byPath(plain)); return; }
    setHTML(el.querySelector('#fname'), 'Reading the folder…');
    try {
      setFolderFiles((await Promise.all(entries.map(entryFiles))).flat());
    } catch (err) {
      setFiles([]);
      toastError(err);
    }
  });
  el.querySelector('#tpl').onclick = () => download('lohkaus-template.csv', templateCsv(), 'text/csv');

  el.querySelector('#imp-form').onsubmit = async (e) => {
    e.preventDefault();
    const form = e.target;
    if (!files.length) { toast('Choose a file first', 'error'); return; }
    const btn = el.querySelector('#imp-btn');
    btn.disabled = true;
    const res = el.querySelector('#imp-result');
    setHTML(res, loading('Importing…'));
    const query = { source: form.elements.source.value.trim(), source_kind: form.elements.source_kind.value.trim(), format: form.elements.format.value };
    const todo = files;
    let done = 0;
    let r = null;
    try {
      let limit = FIRST_UPLOAD;
      while (done < todo.length) {
        const part = nextUpload(todo, done, limit);
        if (todo.length > 1) setHTML(res, loading(`Importing… ${fmtNum(done)} of ${fmtNum(todo.length)} files done`));
        const started = performance.now();
        r = addResult(r, await api.upload('/flows/import/file', part, query));
        done += part.length;
        const rate = part.length / ((performance.now() - started) / 1000);
        limit = Math.round(Math.max(1, Math.min(UPLOAD_FILES, limit * 4, rate * UPLOAD_SECONDS)));
      }
      showResult(res, r);
      invalidate('sources', 'apps');
      toast(`Imported ${fmtNum(r.imported)} of ${fmtNum(r.received)} records`, r.failed ? 'info' : 'success');
      loadList(el);
    } catch (err) {
      if (done) {
        showResult(res, r);
        res.insertAdjacentHTML('afterbegin', String(html`<p><b>Stopped after ${fmtNum(done)} of ${fmtNum(todo.length)} files.</b> Import them again to continue: flows that are already in Lohkaus are not duplicated.</p>`));
        invalidate('sources', 'apps');
        loadList(el);
      } else setHTML(res, '');
      toastError(err);
    } finally {
      btn.disabled = false;
    }
  };
  // ---- Akvorado (shown only when the server has LOHKAUS_AKVORADO_CLICKHOUSE_URL)
  api.get('/akvorado/status').then((st) => {
    if (!st || !st.configured) return;
    el.querySelector('#akv-card').classList.remove('hidden');
    el.querySelector('#akv-host').textContent = `ClickHouse ${st.host || ''}, ${st.database}.${st.table}`;
  }).catch(() => {});
  el.querySelector('#akv-form').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    const btn = el.querySelector('#akv-btn');
    const res = el.querySelector('#akv-result');
    btn.disabled = true;
    setHTML(res, loading('Querying Akvorado…'));
    try {
      const body = { source: f.source.value.trim() || 'akvorado', lookback_hours: Number(f.lookback_hours.value) || 24, netname_as: f.netname_as.value };
      if (f.since.value) body.since = new Date(f.since.value).toISOString();
      const r = await api.post('/akvorado/import', body);
      showResult(res, r);
      if (r.window) {
        res.insertAdjacentHTML('beforeend', `<div class="small muted" style="margin-top:6px"></div>`);
        res.lastElementChild.textContent = `Window ${fmtDate(r.window.since)} – ${fmtDate(r.window.until)} · ${fmtNum(r.window.rows)} aggregated rows`
          + (r.window.truncated ? ' (row cap reached: import a shorter window)' : '');
      }
      invalidate('sources', 'apps');
      toast(`Imported ${fmtNum(r.imported)} of ${fmtNum(r.received)} records from Akvorado`, r.failed ? 'info' : 'success');
      loadList(el);
    } catch (err) {
      setHTML(res, '');
      toastError(err);
    } finally {
      btn.disabled = false;
    }
  };
  // ---- server list
  const sdrop = el.querySelector('#srv-drop');
  const sinput = el.querySelector('#srv-file');
  const setServerFile = (f) => {
    serverFile = f || null;
    setHTML(el.querySelector('#srv-fname'), serverFile ? html`${serverFile.name} <span class="faint">(${fmtNum(serverFile.size)} bytes)</span>` : '');
  };
  sdrop.onclick = () => sinput.click();
  sdrop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); sinput.click(); } };
  sinput.onchange = () => setServerFile(sinput.files[0]);
  sdrop.addEventListener('dragover', (e) => { e.preventDefault(); sdrop.classList.add('over'); });
  sdrop.addEventListener('dragleave', () => sdrop.classList.remove('over'));
  sdrop.addEventListener('drop', (e) => { e.preventDefault(); sdrop.classList.remove('over'); if (e.dataTransfer.files.length) setServerFile(e.dataTransfer.files[0]); });
  el.querySelector('#srv-tpl').onclick = () => download('lohkaus-servers-template.csv', serverTemplateCsv(), 'text/csv');
  el.querySelector('#srv-form').onsubmit = async (e) => {
    e.preventDefault();
    if (!serverFile) { toast('Choose a server list first', 'error'); return; }
    const btn = el.querySelector('#srv-btn');
    btn.disabled = true;
    const res = el.querySelector('#srv-result');
    setHTML(res, loading('Comparing with the inventory…'));
    try {
      await previewImport({
        path: '/servers/import', file: serverFile, query: { skip_existing: e.target.elements.skip_existing.checked },
        onDone: (r) => {
          showServerResult(res, r);
          invalidate('apps');
          toast(`Servers: ${fmtNum(r.created)} created, ${fmtNum(r.updated)} updated`, r.failed ? 'info' : 'success');
        },
      });
    } catch (err) {
      toastError(err);
    } finally {
      setHTML(res, '');
      btn.disabled = false;
    }
  };

  getSources().then((list) => {
    const dl = el.querySelector('#imp-sources');
    for (const s of list || []) { const o = document.createElement('option'); o.value = s.name; dl.appendChild(o); }
  }).catch(() => {});
  loadList(el);
}

const FLOW_FILE = /\.(csv|json|ndjson|jsonl)(\.gz)?$/i;
const pathOf = (f) => f.relPath || f.webkitRelativePath || f.name;
/* Log exports are named by time: in name order the first import of a flow has its real first seen. */
const byPath = (list) => list.map((f) => { f.relPath = pathOf(f); return f; })
  .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
const flowFiles = (list) => byPath(list.filter((f) => FLOW_FILE.test(f.name)));

/** All files of a dropped file or folder. */
async function entryFiles(entry) {
  if (entry.isFile) {
    const f = await new Promise((ok, fail) => { entry.file(ok, fail); });
    f.relPath = entry.fullPath.replace(/^\//, '');
    return [f];
  }
  const reader = entry.createReader();
  const out = [];
  for (;;) {  // readEntries returns at most 100 at a time
    const part = await new Promise((ok, fail) => { reader.readEntries(ok, fail); });
    if (!part.length) return out;
    out.push(...(await Promise.all(part.map(entryFiles))).flat());
  }
}

const UPLOAD_FILES = 1000;
const UPLOAD_BYTES = 32 * 1024 * 1024;
const FIRST_UPLOAD = 20;   // files
const UPLOAD_SECONDS = 8;  // aim: progress moves often, without a request per file
const typeOf = (f) => (f.name.match(FLOW_FILE) || [])[1];
/** Files for the next request, from `start`: at most `limit`, 32 MB, and of one type. */
function nextUpload(list, start, limit) {
  let size = list[start].size;
  let end = start + 1;
  while (end < list.length && end - start < limit && size + list[end].size <= UPLOAD_BYTES && typeOf(list[end]) === typeOf(list[start])) {
    size += list[end].size;
    end += 1;
  }
  return list.slice(start, end);
}

/** Sum of the results of several requests. */
function addResult(sum, r) {
  if (!sum) return r;
  const out = { ...r, errors: [...(sum.errors || []), ...(r.errors || [])], requests: (sum.requests || 1) + 1 };
  for (const k of ['received', 'imported', 'failed', 'files', 'log_lines', 'skipped_lines']) {
    if (sum[k] !== undefined || r[k] !== undefined) out[k] = (sum[k] || 0) + (r[k] || 0);
  }
  out.skipped_examples = [...(sum.skipped_examples || []), ...(r.skipped_examples || [])].slice(0, 3);
  return out;
}

function logNote(r) {
  if (r.log_lines === undefined) return '';
  return html`<p class="small">Read ${fmtNum(r.log_lines)} log lines from ${fmtNum(r.files)} file${r.files === 1 ? '' : 's'}.
    Lines of the same flow are combined${r.requests ? `. The files were sent in ${fmtNum(r.requests)} parts, and a flow seen in several parts is counted in each but stored once` : ''}.</p>
    ${r.skipped_lines ? html`<p class="small"><b>${fmtNum(r.skipped_lines)} lines are not NSX firewall packet logs</b> and were skipped, for example:</p>
      <div class="errors">${r.skipped_examples.map((x) => `${x}\n`)}</div>` : ''}`;
}

function showResult(box, r) {
  const errs = r.errors || [];
  setHTML(box, html`<div class="tiles" style="margin:0 0 10px">
      <div class="tile"><div class="label">Received</div><div class="value">${fmtNum(r.received)}</div></div>
      <div class="tile"><div class="label">Imported</div><div class="value" style="color:var(--good)">${fmtNum(r.imported)}</div></div>
      <div class="tile ${r.failed ? 'warn' : ''}"><div class="label">Failed</div><div class="value">${fmtNum(r.failed)}</div></div></div>
    <div class="small muted">Batch #${r.batch_id ?? '–'} · source <b>${r.source}</b> — <a href="#/map">view on flow map →</a></div>
    ${logNote(r)}
    ${errs.length ? html`<h3 style="margin-top:12px">Errors</h3><div class="errors">${errs.slice(0, 200).map((x) => (typeof x === 'string' ? x : JSON.stringify(x)) + '\n')}</div>` : ''}`);
}

function showServerResult(box, r) {
  const errs = r.errors || [];
  setHTML(box, html`<div class="tiles" style="margin:0 0 10px">
      <div class="tile"><div class="label">Received</div><div class="value">${fmtNum(r.received)}</div></div>
      <div class="tile"><div class="label">Created</div><div class="value" style="color:var(--good)">${fmtNum(r.created)}</div></div>
      <div class="tile"><div class="label">Updated</div><div class="value">${fmtNum(r.updated)}</div></div>
      <div class="tile"><div class="label">Unchanged</div><div class="value">${fmtNum(r.unchanged)}</div></div>
      <div class="tile"><div class="label">Skipped</div><div class="value">${fmtNum(r.skipped)}</div></div>
      <div class="tile ${r.failed ? 'warn' : ''}"><div class="label">Failed</div><div class="value">${fmtNum(r.failed)}</div></div></div>
    ${rowsNote(r)}${ignoredNote(r)}
    <div class="small muted"><a href="#/inventory/endpoints">view endpoints →</a> · <a href="#/map">highlight border crossings on the flow map →</a></div>
    ${errs.length ? html`<h3 style="margin-top:12px">Errors</h3><div class="errors">${errs.slice(0, 200).map((x) => (typeof x === 'string' ? x : JSON.stringify(x)) + '\n')}</div>` : ''}`);
}

async function loadList(el) {
  const box = el.querySelector('#imp-list');
  if (!box) return;
  try {
    const list = (await api.get('/imports')) || [];
    setHTML(box, list.length ? html`<div class="table-wrap"><table class="tbl"><thead><tr><th>When</th><th>Source</th><th>Format</th><th class="num">Imported</th><th class="num">Failed</th></tr></thead>
      <tbody>${list.slice(0, 15).map((b) => html`<tr><td class="nowrap muted">${fmtDate(b.created_at)}</td><td>${b.source}</td><td>${b.format || '–'}</td>
      <td class="num">${fmtNum(b.imported)} <span class="faint">/ ${fmtNum(b.received)}</span></td><td class="num">${b.failed ? html`<span class="badge bad">${fmtNum(b.failed)}</span>` : '0'}</td></tr>`)}</tbody></table></div>`
      : emptyState('No imports yet'));
  } catch (e) { setHTML(box, emptyState('Could not load imports', e.message)); }
}
