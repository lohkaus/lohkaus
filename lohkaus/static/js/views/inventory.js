// Inventory: applications CRUD, endpoints (assign to app), CIDR mappings.
import { api, getApplications, invalidate } from '../api.js';
import { html, setHTML, fmtNum, fmtDate, loading, emptyState, toast, toastError, openModal, confirmDialog, formData, debounce, tagList, parseTags } from '../util.js';
import { ignoredNote, previewImport, rowsNote } from './importpreview.js';

const TABS = [['applications', 'Applications'], ['endpoints', 'Endpoints'], ['mappings', 'CIDR mappings'], ['labels', 'Labels'], ['core', 'Core services']];
const CRITICALITY = ['', 'low', 'medium', 'high', 'critical'];
let root = null;
let tab = 'applications';

export function update(args, query) {
  if (!root) return false;
  openEndpoint(query);
  switchTab(args[0]);
  return true;
}

export async function render(el, args, query) {
  root = el;
  openEndpoint(query);
  setHTML(el, html`<div class="page-head"><h1>Inventory</h1><span class="sub">Applications, endpoints and IP-to-application mappings</span></div>
    <div class="tabs" id="inv-tabs">${TABS.map(([k, l]) => html`<button type="button" data-tab="${k}">${l}</button>`)}</div>
    <div id="inv-body"></div>`);
  el.querySelector('#inv-tabs').onclick = (e) => {
    const b = e.target.closest('button[data-tab]');
    if (b) location.hash = `#/inventory/${b.dataset.tab}`;
  };
  switchTab(args[0]);
  return () => { root = null; };
}

function switchTab(name) {
  tab = TABS.some(([k]) => k === name) ? name : 'applications';
  root.querySelectorAll('#inv-tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  const body = root.querySelector('#inv-body');
  body.onclick = null;
  setHTML(body, loading());
  ({ applications: renderApps, endpoints: renderEndpoints, mappings: renderMappings, labels: renderLabels, core: renderCore })[tab](body);
}

const appOptions = (apps, selected, emptyLabel = '— none —') => html`<option value="">${emptyLabel}</option>${apps.map((a) => html`<option value="${a.id}" ${String(a.id) === String(selected) ? 'selected' : ''}>${a.name}</option>`)}`;

/* ---------------- Applications ---------------- */
async function renderApps(body) {
  let apps;
  try { invalidate('apps'); apps = await getApplications(); } catch (e) { setHTML(body, emptyState('Could not load applications', e.message)); toastError(e); return; }
  const zones = Array.from(new Set(apps.map((a) => a.zone).filter(Boolean))).sort();
  setHTML(body, html`<div class="card flush">
    <div class="card-head" style="padding:12px 16px"><h2>${fmtNum(apps.length)} applications</h2><span class="spacer"></span>
      <input type="search" id="app-q" placeholder="Filter…" style="width:180px"><button class="btn primary" id="app-new">+ New application</button></div>
    ${apps.length ? html`<div class="table-wrap"><table class="tbl" id="apps-table"><thead><tr><th>Name</th><th>Zone</th><th>Environment</th><th>Owner</th><th>Criticality</th><th class="num">Endpoints</th><th>Tags</th><th></th></tr></thead>
      <tbody>${apps.map((a) => html`<tr data-q="${[a.name, a.zone, a.environment, a.owner, a.dedicated_zone ? 'dedicated' : ''].join(' ').toLowerCase()}">
        <td><b>${a.name}</b>${a.description ? html`<div class="small muted">${a.description}</div>` : ''}</td>
        <td>${a.zone ? html`<span class="badge accent">${a.zone}</span>` : html`<span class="faint">–</span>`}${a.dedicated_zone ? html` <span class="badge warn" title="Requires a dedicated zone: recommendations give it a zone with no other application in it">dedicated</span>` : ''}</td>
        <td>${a.environment || ''}</td><td>${a.owner || ''}</td>
        <td>${a.criticality ? html`<span class="badge ${a.criticality === 'critical' || a.criticality === 'high' ? 'warn' : ''}">${a.criticality}</span>` : ''}</td>
        <td class="num"><a href="#/inventory/endpoints" data-app-endpoints="${a.name}">${fmtNum(a.endpoint_count)}</a></td>
        <td><div class="chips">${tagList(a.tags).map((t) => html`<span class="badge">${t}</span>`)}</div></td>
        <td class="nowrap right"><button class="btn small" data-edit="${a.id}">Edit</button> <button class="btn small danger" data-del="${a.id}">Delete</button></td></tr>`)}</tbody></table></div>`
      : emptyState('No applications yet', 'Applications are created automatically from src_app/dst_app columns on import, or add them here.')}
  </div>`);
  body.querySelector('#app-new').onclick = () => appForm(null, zones);
  const q = body.querySelector('#app-q');
  q.oninput = () => body.querySelectorAll('#apps-table tbody tr').forEach((tr) => tr.classList.toggle('hidden', !tr.dataset.q.includes(q.value.toLowerCase())));
  body.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]');
    const del = e.target.closest('[data-del]');
    const ep = e.target.closest('[data-app-endpoints]');
    if (ed) appForm(apps.find((a) => String(a.id) === ed.dataset.edit), zones);
    if (ep) Object.assign(epFilter, epFilter.exact ? EP_NO_FILTER : {}, { application: ep.dataset.appEndpoints });
    if (del) {
      const a = apps.find((x) => String(x.id) === del.dataset.del);
      if (!a) return;
      if (!(await confirmDialog(`Delete application “${a.name}”? Its endpoints become unmapped.`))) return;
      try { await api.del(`/applications/${a.id}`); toast('Application deleted', 'success'); invalidate('apps'); renderApps(body); } catch (err) { toastError(err); }
    }
  };
}

function appForm(app, zones) {
  const a = app || {};
  openModal(app ? `Edit ${app.name}` : 'New application', html`<div class="form-grid">
    <label class="field">Name *<input type="text" name="name" required value="${a.name || ''}"></label>
    <label class="field">Zone<input type="text" name="zone" list="zone-list" value="${a.zone || ''}" placeholder="dmz, app, data, pci…"></label>
    <label class="field">Environment<input type="text" name="environment" list="env-list" value="${a.environment || ''}" placeholder="optional"></label>
    <label class="field">Owner<input type="text" name="owner" value="${a.owner || ''}"></label>
    <label class="field">Criticality<select name="criticality">${CRITICALITY.map((c) => html`<option value="${c}" ${c === (a.criticality || '') ? 'selected' : ''}>${c || '—'}</option>`)}</select></label>
    <label class="field">Tags<input type="text" name="tags" value="${tagList(a.tags).join(', ')}" placeholder="pci, team=shop"></label>
    <label class="field span-2">Description<input type="text" name="description" value="${a.description || ''}"></label>
    <label class="check span-2"><input type="checkbox" name="dedicated_zone" ${a.dedicated_zone ? 'checked' : ''}> Requires a dedicated zone</label>
    <p class="span-2 hint">Recommendations put an application with a dedicated zone into a zone with no other application in it.</p>
    <p class="span-2 hint">Only the name is required. Zone and environment are defaults for servers that don't have their own, so leave Environment empty if the application runs in several.</p>
    <datalist id="zone-list">${zones.map((z) => html`<option value="${z}">`)}</datalist>
    <datalist id="env-list"><option value="production"><option value="staging"><option value="test"><option value="development"></datalist></div>`, {
    onSubmit: async (form) => {
      const d = formData(form);
      const payload = { ...d, tags: parseTags(d.tags) };
      for (const k of ['zone', 'environment', 'owner', 'criticality', 'description']) if (payload[k] === '') payload[k] = null;
      if (app) await api.patch(`/applications/${app.id}`, payload);
      else await api.post('/applications', payload);
      toast(app ? 'Application updated' : 'Application created', 'success');
      invalidate('apps');
      if (root && tab === 'applications') renderApps(root.querySelector('#inv-body'));
    },
  });
}

/* ---------------- Endpoints ---------------- */
// exact: q is one address (a link to that endpoint), not a search text
const EP_NO_FILTER = { q: '', exact: false, unmapped: false, application: '', environment: '', zone: '', label: '', offset: 0 };
const epFilter = { ...EP_NO_FILTER };
/** #/inventory/endpoints?ip=… (server names on Risk, Flows and the Flow map) shows only that endpoint. */
function openEndpoint(query) {
  if (query && query.ip) Object.assign(epFilter, EP_NO_FILTER, { q: query.ip, exact: true });
}
const BUILTIN_LABELS = ['app', 'env', 'zone', 'type'];
let epCore = { roles: [], detected: new Map() }; // core service roles and ip -> label of detected ones
const customLabels = (labels) => Object.entries(labels || {}).filter(([k]) => !BUILTIN_LABELS.includes(k) && !['core_service', 'domain'].includes(k)); // these have their own columns
const EP_PAGE = 50;

const SERVER_TYPES = ['web', 'app', 'db', 'lb', 'cache', 'middleware', 'vm', 'k8s-node', 'bastion', 'infra', 'workstation'];

async function renderEndpoints(body) {
  // finding the core services reads every flow: show the list first and fill that column when they arrive
  api.get('/core-services').then((c) => {
    epCore = { roles: c.roles || [], detected: new Map((c.items || []).filter((i) => i.source === 'detected').flatMap((i) => i.ips.map((ip) => [ip, i.role_label]))) };
    body.querySelectorAll('select[data-ep-core]').forEach((sel) => setHTML(sel, coreOptions(sel.dataset.epCore, sel.value)));
  }).catch(toastError);
  const [apps, loaded] = await Promise.all([getApplications().catch((e) => { toastError(e); return []; }), api.get('/endpoints/names').catch(toastError)]);
  const names = loaded || { environments: [], zones: [], server_types: [] };
  const { environments: envs, zones } = names;
  const types = Array.from(new Set([...SERVER_TYPES, ...names.server_types]));
  const opt = (list, sel) => list.map((v) => html`<option ${v === sel ? 'selected' : ''}>${v}</option>`);
  setHTML(body, html`<div class="card flush">
    <div class="toolbar" style="padding:12px 16px;border-bottom:1px solid var(--border)">
      <label class="field">Search<input type="search" id="ep-q" placeholder="IP or hostname" value="${epFilter.q}"></label>
      <label class="field">Application<select id="ep-app"><option value="">all</option>${apps.map((a) => html`<option ${a.name === epFilter.application ? 'selected' : ''}>${a.name}</option>`)}</select></label>
      <label class="field">Environment<select id="ep-env"><option value="">all</option>${opt(envs, epFilter.environment)}</select></label>
      <label class="field">Zone<select id="ep-zone"><option value="">all</option>${opt(zones, epFilter.zone)}</select></label>
      <label class="field">Label<input type="search" id="ep-label" placeholder="role=web" value="${epFilter.label}" style="width:130px"></label>
      <label class="check" style="padding-bottom:6px"><input type="checkbox" id="ep-unmapped" ${epFilter.unmapped ? 'checked' : ''}> Unmapped only</label>
    </div>
    <div id="ep-table">${loading()}</div>
  </div>
    <datalist id="ep-env-list">${envs.map((v) => html`<option value="${v}">`)}</datalist>
    <datalist id="ep-zone-list">${zones.map((v) => html`<option value="${v}">`)}</datalist>
    <datalist id="ep-type-list">${types.map((v) => html`<option value="${v}">`)}</datalist>`);
  const reload = () => loadEndpoints(body, apps);
  body.querySelector('#ep-env').onchange = (e) => { epFilter.environment = e.target.value; epFilter.offset = 0; reload(); };
  body.querySelector('#ep-zone').onchange = (e) => { epFilter.zone = e.target.value; epFilter.offset = 0; reload(); };
  body.querySelector('#ep-q').oninput = debounce((e) => { epFilter.q = e.target.value.trim(); epFilter.exact = false; epFilter.offset = 0; reload(); }, 300);
  body.querySelector('#ep-label').oninput = debounce((e) => { epFilter.label = e.target.value.trim(); epFilter.offset = 0; reload(); }, 400);
  body.querySelector('#ep-app').onchange = (e) => { epFilter.application = e.target.value; epFilter.offset = 0; reload(); };
  body.querySelector('#ep-unmapped').onchange = (e) => { epFilter.unmapped = e.target.checked; epFilter.offset = 0; reload(); };
  reload();
}

async function loadEndpoints(body, apps) {
  const box = body.querySelector('#ep-table');
  if (!box) return;
  setHTML(box, loading());
  try {
    const res = await api.get('/endpoints', { [epFilter.exact ? 'ip' : 'q']: epFilter.q, application: epFilter.application, unmapped: epFilter.unmapped ? 'true' : '',
      environment: epFilter.environment, zone: epFilter.zone, label: epFilter.label.includes('=') ? epFilter.label : '', limit: EP_PAGE, offset: epFilter.offset });
    const items = res.items || [];
    const total = res.total || 0;
    if (!items.length) { setHTML(box, emptyState('No endpoints', epFilter.q || epFilter.unmapped || epFilter.application || epFilter.environment || epFilter.zone ? 'Nothing matches the filters.' : 'Endpoints appear when flows or a server list are imported.')); return; }
    // value set on the endpoint itself vs inherited from its application
    const eff = (own, effective) => (own ? html`${own}` : effective ? html`<span class="faint" title="inherited from the application">${effective}</span>` : html`<span class="faint">–</span>`);
    setHTML(box, html`<div class="table-wrap"><table class="tbl" id="ep-tbl"><thead><tr><th>IP</th><th>Hostname</th><th>Domain</th><th>Type</th><th>Environment</th><th>Zone</th><th>Application</th><th>Core service</th><th>Labels</th><th>Region</th><th>Current subnet</th><th></th></tr></thead>
      <tbody>${items.map((ep) => html`<tr>
        <td class="mono nowrap" title="last seen ${fmtDate(ep.last_seen)}">${ep.ip}${ep.external ? html` <span class="badge">external</span>` : ''}</td>
        <td class="nowrap">${ep.hostname || ''}</td>
        <td class="ep-domain nowrap">${(ep.tags || {}).domain ? ep.domain : ep.domain ? html`<span class="faint" title="from the host name or the application">${ep.domain}</span>` : html`<span class="faint">–</span>`}</td>
        <td>${ep.server_type ? html`<span class="badge">${ep.server_type}</span>` : ''}</td>
        <td class="ep-env">${eff(ep.environment, ep.effective_environment)}</td>
        <td class="ep-zone">${ep.zone || ep.effective_zone ? html`<span class="badge accent">${eff(ep.zone, ep.effective_zone)}</span>` : html`<span class="faint">–</span>`}</td>
        <td><select data-ep="${ep.id}" style="max-width:200px">${appOptions(apps, ep.application_id, '— unmapped —')}</select></td>
        <td>${ep.external ? '' : coreSelect(ep)}</td>
        <td><div class="chips">${customLabels(ep.labels).slice(0, 4).map(([k, v]) => html`<span class="badge" title="${k}=${v}">${k}=${v}</span>`)}</div></td>
        <td class="ep-region nowrap">${ep.region || html`<span class="faint" title="The address is in no region's ranges">–</span>`}</td>
        <td class="mono small">${ep.current_subnet || ''}</td>
        <td class="right"><button class="btn small" data-ep-edit="${ep.id}">Edit</button></td></tr>`)}</tbody></table></div>
      <div class="pager"><span>${fmtNum(epFilter.offset + 1)}–${fmtNum(epFilter.offset + items.length)} of ${fmtNum(total)}</span><span class="spacer"></span>
        <button class="btn small" id="ep-prev" ${epFilter.offset === 0 ? 'disabled' : ''}>← Prev</button>
        <button class="btn small" id="ep-next" ${epFilter.offset + items.length >= total ? 'disabled' : ''}>Next →</button></div>`);
    box.querySelector('#ep-prev').onclick = () => { epFilter.offset = Math.max(0, epFilter.offset - EP_PAGE); loadEndpoints(body, apps); };
    box.querySelector('#ep-next').onclick = () => { epFilter.offset += EP_PAGE; loadEndpoints(body, apps); };
    box.querySelectorAll('[data-ep-edit]').forEach((b) => {
      b.onclick = () => endpointForm(items.find((x) => String(x.id) === b.dataset.epEdit), apps, () => loadEndpoints(body, apps));
    });
    box.querySelectorAll('select[data-ep-core]').forEach((sel) => {
      sel.onchange = async () => {
        try {
          await api.put('/core-services', { ips: [sel.dataset.epCore], role: sel.value || null });
          toast('Core service updated', 'success');
        } catch (e) { toastError(e); loadEndpoints(body, apps); }
      };
    });
    box.querySelectorAll('select[data-ep]').forEach((sel) => {
      sel.onchange = async () => {
        try {
          await api.patch(`/endpoints/${sel.dataset.ep}`, { application_id: sel.value ? Number(sel.value) : null });
          toast('Endpoint updated', 'success');
          invalidate('apps');
        } catch (e) { toastError(e); }
      };
    });
  } catch (e) { setHTML(box, emptyState('Could not load endpoints', e.message)); toastError(e); }
}

/** Core service mark of one endpoint; without a mark the first option names the detected role, if any. */
function coreSelect(ep) {
  return html`<select data-ep-core="${ep.ip}" style="max-width:170px" aria-label="Core service" title="Shared infrastructure such as Active Directory, DNS or monitoring. Hidden from the Flow map by default.">${coreOptions(ep.ip, (ep.tags || {}).core_service || '')}</select>`;
}

function coreOptions(ip, mark) {
  const auto = epCore.detected.get(ip);
  const roles = epCore.roles.some((r) => r.role === mark) || !mark || mark === 'none' ? epCore.roles : [...epCore.roles, { role: mark, label: mark }];
  return html`<option value="">${auto ? `auto: ${auto}` : '— no —'}</option>
    ${roles.map((r) => html`<option value="${r.role}" ${r.role === mark ? 'selected' : ''}>${r.label}</option>`)}
    <option value="none" ${mark === 'none' ? 'selected' : ''}>Never (ignore detection)</option>`;
}

function endpointForm(ep, apps, done) {
  if (!ep) return;
  openModal(`Edit ${ep.hostname || ep.ip}`, html`<div class="form-grid">
    <label class="field">Hostname<input type="text" name="hostname" value="${ep.hostname || ''}"></label>
    <label class="field">Server type<input type="text" name="server_type" list="ep-type-list" value="${ep.server_type || ''}" placeholder="web, db, app, lb…"></label>
    <label class="field">Environment<input type="text" name="environment" list="ep-env-list" value="${ep.environment || ''}" placeholder="${ep.effective_environment ? `inherited: ${ep.effective_environment}` : 'prod, test, dev…'}"></label>
    <label class="field">Zone<input type="text" name="zone" list="ep-zone-list" value="${ep.zone || ''}" placeholder="${ep.effective_zone ? `inherited: ${ep.effective_zone}` : 'dmz, app, data…'}"></label>
    <label class="field">Application<select name="application_id">${appOptions(apps, ep.application_id, '— unmapped —')}</select></label>
    <label class="field">Current subnet<input type="text" name="current_subnet" value="${ep.current_subnet || ''}" placeholder="10.0.0.0/24"></label>
    <label class="field">Domain<input type="text" name="domain" maxlength="200" value="${(ep.tags || {}).domain || ''}" placeholder="${!(ep.tags || {}).domain && ep.domain ? `automatic: ${ep.domain}` : 'corp.example.com'}"></label>
    <p class="span-2 hint">Leave environment / zone empty to inherit them from the application, and domain empty to take it from the host name.</p></div>`, {
    onSubmit: async (form) => {
      const d = formData(form);
      const payload = {
        hostname: d.hostname || null, server_type: d.server_type || null, environment: d.environment || null, zone: d.zone || null,
        application_id: d.application_id ? Number(d.application_id) : null, current_subnet: d.current_subnet || null,
        domain: d.domain || null,
      };
      await api.patch(`/endpoints/${ep.id}`, payload);
      toast('Endpoint updated', 'success');
      invalidate('apps');
      done();
    },
  });
}

/* ---------------- Mappings ---------------- */
const NONE = '\u0000none';  // filter value: mappings without one
const MAP_FILTERS = [['environment', 'Environment'], ['application', 'Application'], ['server_type', 'Server type'], ['region', 'Region']];
const mapFilter = { environment: '', application: '', server_type: '', region: '' };
let mapShowEmpty = false;  // mappings with no known IP address in their range

const mappingFields = (m, apps, names) => html`<div class="form-grid">
  <label class="field span-2">CIDR *<input type="text" name="cidr" required value="${m.cidr || ''}" placeholder="10.20.0.0/24"></label>
  <label class="field span-2">Application<select name="application_id">${appOptions(apps, m.application_id || '')}</select></label>
  <label class="field">Environment<input type="text" name="environment" maxlength="64" list="map-envs" value="${m.environment || ''}" placeholder="prod, test, dev…"></label>
  <label class="field">Server type<input type="text" name="server_type" maxlength="64" list="map-types" value="${m.server_type || ''}" placeholder="WEB, SQL…"></label>
  <label class="field">Priority<input type="number" name="priority" value="${m.priority ?? 0}"></label>
  <div style="display:flex;flex-direction:column;gap:6px;justify-content:flex-end">
    <label class="check"><input type="checkbox" name="is_subnet" ${m.is_subnet ? 'checked' : ''}> Is a current subnet</label>
    <label class="check"><input type="checkbox" name="external" ${m.external ? 'checked' : ''}> External range</label></div>
  <label class="field span-2">Description<input type="text" name="description" value="${m.description || ''}"></label></div>
  <datalist id="map-envs">${names.environments.map((v) => html`<option value="${v}">`)}</datalist>
  <datalist id="map-types">${names.server_types.map((v) => html`<option value="${v}">`)}</datalist>`;

function mappingPayload(form) {
  const d = formData(form);
  return { ...d, application_id: d.application_id ? Number(d.application_id) : null, priority: d.priority ?? 0, environment: d.environment || null,
    server_type: d.server_type || null, description: d.description || null };
}

function editMapping(m, apps, names, done) {
  openModal('Edit mapping', html`${mappingFields(m, apps, names)}
    <p class="small muted">Servers keep the values they already have. To replace them, tick “overwrite existing assignments” and choose “Apply mappings” afterwards.</p>`, {
    onSubmit: async (form) => {
      await api.patch(`/mappings/${m.id}`, mappingPayload(form));
      toast('Mapping updated', 'success');
      done();
    },
  });
}

async function renderMappings(body) {
  let apps = [], maps = [], names;
  try { [apps, maps, names] = await Promise.all([getApplications(), api.get('/mappings'), api.get('/endpoints/names')]); } catch (e) { setHTML(body, emptyState('Could not load mappings', e.message)); toastError(e); return; }
  const options = (key) => {
    const values = [...new Set(maps.map((m) => m[key]).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    if (mapFilter[key] && mapFilter[key] !== NONE && !values.includes(mapFilter[key])) mapFilter[key] = '';  // its last mapping is gone
    return html`<option value="">all</option>${values.map((v) => html`<option value="${v}" ${v === mapFilter[key] ? 'selected' : ''}>${v}</option>`)}<option value="${NONE}" ${mapFilter[key] === NONE ? 'selected' : ''}>(none)</option>`;
  };
  setHTML(body, html`<div class="grid side">
    <div class="card">
      <h2>New mapping</h2>
      <p class="small muted">Map a CIDR to an application, environment or server type (and/or declare it a current subnet or external range). Higher priority wins on overlap. To add many subnets, use <a href="#/regions">Regions → Import subnets</a>.</p>
      <form id="map-form">${mappingFields({}, apps, names)}<div class="form-actions"><button class="btn primary" type="submit">Add mapping</button></div></form>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 16px"><h2 id="map-count"></h2><span class="spacer"></span>
        <label class="check small"><input type="checkbox" id="overwrite"> overwrite existing assignments</label>
        <button class="btn primary" id="apply" ${maps.length ? '' : 'disabled'}>Apply mappings</button></div>
      ${maps.length ? html`<div class="toolbar" id="map-filters" style="padding:0 16px 12px">${MAP_FILTERS.map(([k, label]) => html`<label class="field">${label}<select data-filter="${k}">${options(k)}</select></label>`)}
          <label class="check" style="padding-bottom:6px"><input type="checkbox" id="map-empty" ${mapShowEmpty ? 'checked' : ''}> Show empty subnets</label></div>
        <div id="map-table"></div>`
        : emptyState('No mappings', 'Add CIDR → application rules, then “Apply mappings” to assign matching endpoints.')}
    </div></div>`);
  const draw = () => {
    const matching = maps.filter((m) => MAP_FILTERS.every(([k]) => !mapFilter[k] || (mapFilter[k] === NONE ? !m[k] : m[k] === mapFilter[k])));
    const hits = matching.filter((m) => mapShowEmpty || m.ip_count > 0);
    const hidden = matching.length - hits.length;
    body.querySelector('#map-count').textContent = `${hits.length === maps.length ? '' : `${fmtNum(hits.length)} of `}${fmtNum(maps.length)} mappings${hidden ? `, ${fmtNum(hidden)} empty hidden` : ''}`;
    if (!maps.length) return;
    const cell = (v) => v || html`<span class="faint">–</span>`;
    setHTML(body.querySelector('#map-table'), hits.length ? html`<div class="table-wrap"><table class="tbl"><thead><tr><th>CIDR</th><th class="num" title="Known endpoints with an address in this range">IPs</th><th>Region</th><th>Application</th><th>Environment</th><th>Server type</th><th>Flags</th><th class="num">Priority</th><th>Description</th><th></th></tr></thead>
      <tbody>${hits.map((m) => html`<tr><td class="mono">${m.cidr}</td><td class="num">${fmtNum(m.ip_count)}</td><td>${cell(m.region)}</td><td>${cell(m.application)}</td><td>${cell(m.environment)}</td><td>${cell(m.server_type)}</td>
        <td><div class="chips">${m.is_subnet ? html`<span class="badge accent">subnet</span>` : ''}${m.external ? html`<span class="badge">external</span>` : ''}</div></td>
        <td class="num">${m.priority ?? 0}</td><td class="small">${m.description || ''}</td>
        <td class="nowrap right"><button class="btn small" data-edit="${m.id}">Edit</button> <button class="btn small danger" data-del="${m.id}">Delete</button></td></tr>`)}</tbody></table></div>`
      : (hidden ? emptyState('Only empty subnets match', 'No known IP address is in them. Tick “Show empty subnets” to list them.') : emptyState('No mappings match', 'Change or clear the filters.')));
  };
  draw();
  body.querySelector('#map-form').onsubmit = async (e) => {
    e.preventDefault();
    try {
      const m = await api.post('/mappings', mappingPayload(e.target));
      toast(m.ip_count || mapShowEmpty ? 'Mapping added' : 'Mapping added. It is hidden because no known IP address is in it.', 'success'); renderMappings(body);
    } catch (err) { toastError(err); }
  };
  body.querySelector('#apply').onclick = async () => {
    try {
      const r = await api.post('/mappings/apply', undefined, { overwrite: body.querySelector('#overwrite').checked });
      toast(`Mappings applied — ${fmtNum(r.updated)} endpoints updated`, 'success');
      invalidate('apps');
    } catch (err) { toastError(err); }
  };
  if (!maps.length) return;
  body.querySelector('#map-filters').onchange = (e) => {
    if (e.target.id === 'map-empty') mapShowEmpty = e.target.checked;
    else mapFilter[e.target.dataset.filter] = e.target.value;
    draw();
  };
  body.querySelector('#map-table').onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]');
    if (ed) editMapping(maps.find((m) => String(m.id) === ed.dataset.edit), apps, names, () => renderMappings(body));
    if (del && await confirmDialog('Delete this mapping?')) {
      try { await api.del(`/mappings/${del.dataset.del}`); toast('Mapping deleted', 'success'); renderMappings(body); } catch (err) { toastError(err); }
    }
  };
}

/* ---------------- Core services ---------------- */
const CORE_SOURCE = {
  detected: ['accent', 'detected'], confirmed: ['good', 'confirmed'], generic: ['', 'suggestion'],
};

async function renderCore(body) {
  let res;
  try { res = await api.get('/core-services'); } catch (e) { setHTML(body, emptyState('Could not load core services', e.message)); toastError(e); return; }
  const items = res.items || [];
  const roles = res.roles || [];
  const roleOpts = (sel) => roles.map((r) => html`<option value="${r.role}" ${r.role === sel ? 'selected' : ''}>${r.label}</option>`);
  setHTML(body, html`<div class="grid side">
    <div class="card">
      <h2>Mark a core service</h2>
      <p class="small muted">Shared infrastructure that most systems talk to. The optimizer gives core services shared-services subnets and one broad-but-explicit rule per service (from every internal subnet), so they don't pull everything into one group. The <a href="#/map">Flow map</a> hides them by default, except SQL servers, which also keep one rule per subnet. Use “Other infrastructure” for infra servers that fit no other role.</p>
      <form id="core-mark">
        <label class="field">IP addresses<textarea name="ips" rows="3" placeholder="10.30.0.8, 10.30.0.9"></textarea></label>
        <label class="field" style="margin-top:10px">Role<select name="role" required>${roleOpts('')}</select></label>
        <div class="form-actions"><button class="btn primary" type="submit">Mark</button></div>
      </form>
      <h3 style="margin-top:16px">Well-known ports</h3>
      <p class="small muted">Admins can add static SQL Server ports under <b>Admin</b>.</p>
      <table class="tbl small"><tbody>${roles.map((r) => html`<tr><td>${r.label}</td><td class="mono">${[...r.in.map((x) => 'in ' + x), ...r.out.map((x) => 'out ' + x)].join(', ')}</td></tr>`)}</tbody></table>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 16px"><h2>${fmtNum(items.filter((i) => i.applied).length)} core services</h2>
        <span class="muted small">detected from fan-in on well-known ports (≥ 3 client hosts and ≥ 10% of hosts); confirm or reject to override</span></div>
      ${items.length ? html`<div class="table-wrap"><table class="tbl" id="core-table"><thead><tr><th>Host</th><th>Role</th><th>Status</th><th>Services</th><th class="num">Clients</th><th>Zone</th><th></th></tr></thead>
        <tbody>${items.map((c, i) => {
          const [cls, label] = c.override === 'none' ? ['bad', 'rejected'] : (CORE_SOURCE[c.source] || ['', c.source]);
          return html`<tr class="${c.applied ? '' : 'faint'}">
            <td class="nowrap"><b>${c.label}</b><div class="mono small muted">${(c.ips || []).slice(0, 3).join(', ')}</div></td>
            <td>${c.role_label}${c.direction === 'out' ? html` <span class="faint small">(fan-out)</span>` : ''}</td>
            <td><span class="badge ${cls}">${label}</span></td>
            <td class="mono small">${(c.services || []).join(', ')}</td>
            <td class="num" title="${fmtNum(Math.round((c.share || 0) * 100))}% of internal hosts">${fmtNum(c.clients)}</td>
            <td>${c.zone ? html`<span class="badge accent">${c.zone}</span>` : ''}</td>
            <td class="nowrap right">${c.source !== 'confirmed' && c.role !== 'shared' && c.override !== 'none' ? html`<button class="btn small" data-core-confirm="${i}">Confirm</button> ` : ''}${c.role === 'shared' ? html`<button class="btn small" data-core-pick="${i}">Mark…</button> ` : ''}${c.override !== 'none' && c.role !== 'shared' ? html`<button class="btn small" data-core-reject="${i}">Reject</button> ` : ''}${c.override ? html`<button class="btn small ghost" data-core-clear="${i}">Reset</button>` : ''}</td></tr>`;
        })}</tbody></table></div>` : emptyState('No core services found', 'Import flows first. DNS, LDAP, NTP, syslog, monitoring and jump host traffic is recognised by its well-known ports.')}
    </div></div>`);
  const mark = async (ips, role) => {
    try {
      const r = await api.put('/core-services', { ips, role });
      toast(`Updated ${fmtNum(r.updated)} endpoint(s)`, 'success');
      renderCore(body);
    } catch (err) { toastError(err); }
  };
  body.querySelector('#core-mark').onsubmit = (e) => {
    e.preventDefault();
    const d = formData(e.target);
    const ips = (d.ips || '').split(/[\s,;]+/).filter(Boolean);
    if (!ips.length) { toast('Enter at least one IP address', 'error'); return; }
    mark(ips, d.role);
  };
  body.onclick = (e) => {
    const b = e.target.closest('[data-core-confirm],[data-core-reject],[data-core-clear],[data-core-pick]');
    if (!b) return;
    const c = items[Number(b.dataset.coreConfirm ?? b.dataset.coreReject ?? b.dataset.coreClear ?? b.dataset.corePick)];
    if (b.dataset.coreConfirm !== undefined) mark(c.ips, c.role);
    else if (b.dataset.coreReject !== undefined) mark(c.ips, 'none');
    else if (b.dataset.coreClear !== undefined) mark(c.ips, null);
    else {
      openModal(`Mark ${c.label} as core service`, html`<label class="field">Role<select name="role">${roleOpts('')}</select></label>`, {
        onSubmit: (form) => mark(c.ips, form.elements.role.value),
      });
    }
  };
}

/* ---------------- Labels ---------------- */
let lastSuggestions = [];

async function renderLabels(body) {
  let res;
  try { res = await api.get('/labels'); } catch (e) { setHTML(body, emptyState('Could not load labels', e.message)); toastError(e); return; }
  const keys = res.keys || [];
  setHTML(body, html`<div class="grid side">
    <div class="stack">
      <div class="card">
        <h2>Set labels</h2>
        <p class="small muted">Key/value labels such as <code>role=db</code>, <code>tier=frontend</code> or <code>location=hel</code>. <code>app</code>, <code>env</code>, <code>zone</code> and <code>type</code> are the built-in fields. Label-based firewall rules (Recommendations → export “Label-based policy”) and deny-first boundaries use them.</p>
        <form id="lbl-set">
          <label class="field">IP addresses<textarea name="ips" rows="3" placeholder="10.0.0.5, 10.0.0.6"></textarea></label>
          <div class="form-grid" style="margin-top:8px"><label class="field">Key<input type="text" name="key" required placeholder="role" list="lbl-keys"></label>
          <label class="field">Value<input type="text" name="value" placeholder="empty = remove"></label></div>
          <div class="form-actions"><button class="btn primary" type="submit">Apply</button></div>
        </form>
        <datalist id="lbl-keys">${keys.map((k) => html`<option value="${k.key}">`)}</datalist>
      </div>
      <div class="card">
        <h2>Import from CMDB</h2>
        <p class="small muted">Works with an export from any CMDB: CSV (comma or semicolon separated), JSON or NDJSON with a header such as <code>name</code>, <code>ip_address</code>, <code>application</code>, <code>environment</code>. ServiceNow <code>cmdb_ci_server</code> lists and Table API answers work as is.</p>
        <p class="small muted">Rows match servers already in Lohkaus by IP address, else by host name; every other column becomes a label. Rows that match no server are skipped as “unmatched” unless you create the missing servers.</p>
        <form id="lbl-import"><input type="file" name="file" accept=".csv,.json,.ndjson,.jsonl,text/csv,application/json" required>
          <label class="check" style="margin-top:10px"><input type="checkbox" name="create_missing"> Create missing servers (needs an IP address)</label>
          <label class="check" style="margin-top:6px"><input type="checkbox" name="skip_existing"> Skip servers that are already in Lohkaus</label>
          <div class="form-actions"><button class="btn" type="submit">Preview changes</button></div></form>
        <div id="lbl-import-result" class="small"></div>
      </div>
    </div>
    <div class="stack">
      <div class="card flush"><div class="card-head" style="padding:12px 16px"><h2>${fmtNum(keys.length)} label keys</h2><span class="muted small">on ${fmtNum(res.endpoint_count)} internal endpoints</span></div>
        ${keys.length ? html`<div class="table-wrap" style="max-height:360px"><table class="tbl" id="lbl-table"><thead><tr><th>Key</th><th class="num">Endpoints</th><th>Values</th></tr></thead>
          <tbody>${keys.map((k) => html`<tr><td class="nowrap"><b>${k.key}</b>${k.builtin ? html` <span class="badge">built-in</span>` : ''}</td><td class="num">${fmtNum(k.endpoints)}</td>
            <td><div class="chips">${k.values.slice(0, 12).map((v) => html`<a class="badge" href="#/inventory/endpoints" data-lbl-filter="${k.key}=${v.value}" title="${fmtNum(v.count)} endpoints">${v.value} <span class="faint">${fmtNum(v.count)}</span></a>`)}${k.value_count > 12 ? html`<span class="faint small">+${k.value_count - 12} more</span>` : ''}</div></td></tr>`)}</tbody></table></div>`
          : emptyState('No labels yet', 'Import a server list or a CMDB export, or accept suggestions below.')}
      </div>
      <div class="card flush">
        <div class="card-head" style="padding:12px 16px"><h2>Suggestions</h2><span class="spacer"></span></div>
        <form id="lbl-suggest" class="toolbar" style="padding:0 16px 12px">
          <label class="field" style="flex:1">Host name pattern (optional)<input type="text" name="pattern" placeholder="(?P<location>[a-z]{3})-(?P<env>[a-z]+)-(?P<role>[a-z]+)\d*" style="width:100%"></label>
          <label class="check"><input type="checkbox" name="naming" checked> names</label>
          <label class="check"><input type="checkbox" name="traffic" checked> traffic</label>
          <button class="btn" type="submit">Suggest</button>
        </form>
        <p class="small muted" style="padding:0 16px">Without a pattern, host name tokens are recognised (<code>prd</code> → <code>env=prod</code>, <code>web01</code> → <code>role=web</code>, <code>sql</code> → <code>role=db</code>…). Traffic: an endpoint without an application that talks mostly (≥ 80%) to one application gets <code>app</code>.</p>
        <div id="lbl-sugg"></div>
      </div>
    </div></div>`);
  body.onclick = (e) => {
    const a = e.target.closest('[data-lbl-filter]');
    if (a) { epFilter.label = a.dataset.lblFilter; epFilter.offset = 0; }
  };
  body.querySelector('#lbl-set').onsubmit = async (e) => {
    e.preventDefault();
    const d = formData(e.target);
    const ips = (d.ips || '').split(/[\s,;]+/).filter(Boolean);
    if (!ips.length) { toast('Enter at least one IP address', 'error'); return; }
    const payload = d.value ? { ips, set: { [d.key]: d.value } } : { ips, remove: [d.key] };
    try { const r = await api.put('/labels', payload); toast(`Updated ${fmtNum(r.updated)} of ${fmtNum(r.matched)} endpoints`, 'success'); invalidate('apps'); renderLabels(body); } catch (err) { toastError(err); }
  };
  body.querySelector('#lbl-import').onsubmit = async (e) => {
    e.preventDefault();
    const file = e.target.elements.file.files[0];
    if (!file) { toast('Choose a file', 'error'); return; }
    try {
      const create = e.target.elements.create_missing.checked;
      await previewImport({
        path: '/labels/import', file, query: { create_missing: create, skip_existing: e.target.elements.skip_existing.checked },
        onDone: async (r) => {
          toast(`CMDB imported: ${fmtNum(r.created)} servers created, ${fmtNum(r.updated)} updated, ${fmtNum(r.unmatched)} rows unmatched`, r.created || r.updated ? 'success' : 'info');
          invalidate('apps');
          await renderLabels(body);
          const box = body.querySelector('#lbl-import-result');
          if (box) setHTML(box, html`<p>${fmtNum(r.rows)} rows · ${fmtNum(r.created)} created · ${fmtNum(r.updated)} updated · ${fmtNum(r.unchanged)} unchanged · ${fmtNum(r.skipped)} skipped · ${fmtNum(r.unmatched)} unmatched</p>${rowsNote(r)}${ignoredNote(r)}`);
        },
      });
    } catch (err) { toastError(err); }
  };
  body.querySelector('#lbl-suggest').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const sources = ['naming', 'traffic'].filter((k) => f.elements[k].checked);
    const box = body.querySelector('#lbl-sugg');
    setHTML(box, loading());
    try {
      const r = await api.post('/labels/suggest', { pattern: f.elements.pattern.value.trim() || null, sources });
      lastSuggestions = r.items || [];
      if (!lastSuggestions.length) { setHTML(box, emptyState('No suggestions', 'Everything already carries the labels the names and traffic suggest.')); return; }
      setHTML(box, html`<div class="table-wrap" style="max-height:420px"><table class="tbl" id="lbl-sugg-table"><thead><tr><th><input type="checkbox" id="lbl-all" checked aria-label="Select all"></th><th>Endpoint</th><th>Suggested labels</th></tr></thead>
        <tbody>${lastSuggestions.map((sg, i) => html`<tr><td><input type="checkbox" data-sg="${i}" checked aria-label="Select"></td>
          <td class="nowrap"><span class="mono">${sg.ip}</span>${sg.hostname ? html`<div class="small muted">${sg.hostname}</div>` : ''}</td>
          <td><div class="chips">${Object.entries(sg.labels).map(([k, v]) => html`<span class="badge ${sg.sources[k] === 'traffic' ? 'warn' : 'accent'}" title="from ${sg.sources[k]}${sg.current[k] ? `; now ${sg.current[k]}` : ''}">${k}=${v}</span>`)}</div></td></tr>`)}</tbody></table></div>
        <div class="pager"><span>${fmtNum(r.total)} endpoints</span><span class="spacer"></span><button class="btn primary small" id="lbl-apply">Apply selected</button></div>`);
      box.querySelector('#lbl-all').onchange = (ev) => box.querySelectorAll('[data-sg]').forEach((c) => { c.checked = ev.target.checked; });
      box.querySelector('#lbl-apply').onclick = async () => {
        const items = Array.from(box.querySelectorAll('[data-sg]:checked')).map((c) => lastSuggestions[Number(c.dataset.sg)]).map((sg) => ({ ip: sg.ip, labels: sg.labels }));
        if (!items.length) { toast('Nothing selected', 'error'); return; }
        try { const res2 = await api.post('/labels/apply', { items }); toast(`Labelled ${fmtNum(res2.updated)} endpoints`, 'success'); invalidate('apps'); renderLabels(body); } catch (err) { toastError(err); }
      };
    } catch (err) { setHTML(box, ''); toastError(err); }
  };
}
