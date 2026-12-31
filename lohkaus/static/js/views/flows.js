// Flows table: filterable + paginated GET /flows, exports via /flows/export.
import { api, getSources, url } from '../api.js';
import { html, setHTML, fmtNum, fmtDate, fmtPort, loading, emptyState, toastError, actionBadge, formData, serverLink } from '../util.js';

const FILTERS = ['src', 'dst', 'ip', 'port', 'protocol', 'action', 'application', 'source', 'sort'];
const PAGE = 50;
let filters = {};
let offset = 0;
let rootEl = null;

export function update(args, query) {
  // re-entering with a new query (e.g. from the flow map) -> apply it
  if (!rootEl) return false;
  filters = pick(query);
  offset = 0;
  fillForm();
  load();
  return true;
}
const pick = (q) => Object.fromEntries(FILTERS.filter((k) => q && q[k]).map((k) => [k, q[k]]));

export async function render(el, args, query) {
  rootEl = el;
  filters = pick(query);
  offset = 0;
  setHTML(el, html`
    <div class="page-head"><h1>Flows</h1><span class="sub">Each flow once, with when it was seen and by which source</span><span class="spacer"></span>
      <div class="btn-group" id="exports">
        <span class="muted small" style="align-self:center">Export:</span>
        <a class="btn small" data-fmt="csv">CSV</a><a class="btn small" data-fmt="ndjson">NDJSON</a><a class="btn small" data-fmt="json">JSON</a>
      </div></div>
    <div class="card" style="margin-bottom:14px">
      <form id="flt" class="toolbar" autocomplete="off">
        <label class="field">Source IP<input type="text" name="src" placeholder="10.0.0.5" size="13"></label>
        <label class="field">Destination IP<input type="text" name="dst" size="13"></label>
        <label class="field">Either IP<input type="text" name="ip" size="13"></label>
        <label class="field">Port<input type="number" name="port" min="0" max="65535" style="width:90px"></label>
        <label class="field">Protocol<select name="protocol"><option value="">any</option><option>tcp</option><option>udp</option><option>icmp</option></select></label>
        <label class="field">Action<select name="action"><option value="">any</option><option>allow</option><option>deny</option><option>unknown</option></select></label>
        <label class="field">Application<input type="text" name="application" list="flows-apps" size="12"></label>
        <label class="field">Source<select name="source"><option value="">all</option></select></label>
        <label class="field">Sort<select name="sort"><option value="last_seen">last seen</option><option value="first_seen">first seen</option></select></label>
        <div class="btn-group"><button class="btn primary" type="submit">Apply</button><button class="btn ghost" type="button" id="reset">Reset</button></div>
        <datalist id="flows-apps"></datalist>
      </form>
    </div>
    <div class="card flush"><div id="tbl">${loading()}</div></div>`);
  const form = el.querySelector('#flt');
  form.onsubmit = (e) => {
    e.preventDefault();
    const d = formData(form);
    filters = Object.fromEntries(Object.entries(d).filter(([, v]) => v !== '' && v !== null));
    if (filters.sort === 'last_seen') delete filters.sort;
    offset = 0;
    syncHash();
    load();
  };
  el.querySelector('#reset').onclick = () => { filters = {}; offset = 0; fillForm(); syncHash(); load(); };
  el.querySelector('#exports').addEventListener('click', (e) => {
    const a = e.target.closest('a[data-fmt]');
    if (!a) return;
    a.href = url('/flows/export', { format: a.dataset.fmt, source: filters.source });
    a.setAttribute('download', `flows.${a.dataset.fmt === 'ndjson' ? 'ndjson' : a.dataset.fmt}`);
  });
  getSources().then((list) => {
    const sel = form.elements.source;
    for (const s of list || []) { const o = document.createElement('option'); o.value = s.name; o.textContent = s.name; sel.appendChild(o); }
    fillForm();
  }).catch(toastError);
  api.get('/applications').then((apps) => {
    const dl = el.querySelector('#flows-apps');
    for (const a of apps || []) { const o = document.createElement('option'); o.value = a.name; dl.appendChild(o); }
  }).catch(() => {});
  fillForm();
  await load();
  return () => { rootEl = null; };
}

function syncHash() {
  const q = new URLSearchParams(filters).toString();
  history.replaceState(null, '', `#/flows${q ? '?' + q : ''}`);
}

function fillForm() {
  if (!rootEl) return;
  const form = rootEl.querySelector('#flt');
  for (const k of FILTERS) if (form.elements[k]) form.elements[k].value = filters[k] || (k === 'sort' ? 'last_seen' : '');
}

async function load() {
  const box = rootEl && rootEl.querySelector('#tbl');
  if (!box) return;
  setHTML(box, loading());
  try {
    const res = await api.get('/flows', { ...filters, limit: PAGE, offset });
    if (!rootEl) return;
    const items = res.items || [];
    const total = res.total || 0;
    if (!items.length) {
      setHTML(box, Object.keys(filters).length ? emptyState('No flows match these filters', 'Try removing some filters.')
        : emptyState('No flows yet', html`Import a file on the <a href="#/import">Import</a> page or run <code>lohkaus sample</code>.`));
      return;
    }
    setHTML(box, html`<div class="table-wrap"><table class="tbl" id="flows-table">
      <thead><tr><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Zones</th><th>Device / rule</th><th>First seen</th><th>Last seen</th><th>Seen by</th></tr></thead>
      <tbody>${items.map((f) => html`<tr>
        <td>${f.src_hostname ? html`<div>${serverLink(f.src_ip, f.src_hostname)}</div>` : ''}<div class="mono">${f.src_ip}</div>${f.src_app ? html`<div class="small muted">${f.src_app}</div>` : ''}</td>
        <td>${f.dst_hostname ? html`<div>${serverLink(f.dst_ip, f.dst_hostname)}</div>` : ''}<div class="mono">${f.dst_ip}</div>${f.dst_app ? html`<div class="small muted">${f.dst_app}</div>` : ''}</td>
        <td class="mono nowrap">${fmtPort(f.dst_port, f.protocol)}${f.application_hint ? html`<div class="small muted">${f.application_hint}</div>` : ''}</td>
        <td>${actionBadge(f.action)}</td>
        <td class="small nowrap">${f.src_zone || f.dst_zone ? `${f.src_zone || '?'} → ${f.dst_zone || '?'}` : ''}</td>
        <td class="small">${f.device || ''}${f.rule ? html`<div class="muted">${f.rule}</div>` : ''}</td>
        <td class="small nowrap muted">${fmtDate(f.first_seen)}</td><td class="small nowrap muted">${fmtDate(f.last_seen)}</td><td class="small">${(f.sources || []).join(', ')}</td></tr>`)}</tbody></table></div>
      <div class="pager"><span>${fmtNum(offset + 1)}–${fmtNum(offset + items.length)} of ${fmtNum(total)}</span><span class="spacer"></span>
        <button class="btn small" id="prev" ${offset === 0 ? 'disabled' : ''}>← Prev</button>
        <button class="btn small" id="next" ${offset + items.length >= total ? 'disabled' : ''}>Next →</button></div>`);
    box.querySelector('#prev').onclick = () => { offset = Math.max(0, offset - PAGE); load(); };
    box.querySelector('#next').onclick = () => { offset += PAGE; load(); };
  } catch (e) {
    setHTML(box, emptyState('Could not load flows', e.message));
    toastError(e);
  }
}
