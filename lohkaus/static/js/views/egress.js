// Internet egress: outgoing connections by destination FQDN, checked against an allowlist, with
// admin-defined network ranges and FQDN rule export. API: /api/v1/egress (see analysis/egress.py).
import { api, getApplications, hasRole } from '../api.js';
import { html, setHTML, fmtNum, fmtBytes, fmtDate, loading, emptyState, toast, toastError, openModal, confirmDialog, formData, download, copyText, debounce } from '../util.js';

const TABS = [['destinations', 'Destinations'], ['categories', 'Categories'], ['rules', 'Allowlist'], ['ranges', 'Network ranges'], ['dns', 'DNS names'], ['export', 'Export rules']];
const STATUS = { allowed: ['allowed', 'good'], denied: ['denied by allowlist', 'bad'], unapproved: ['not approved', 'warn'] };
const FLAGS = { new: ['new', 'accent'], ip_only: ['no name', 'warn'], nonstandard_port: ['non-web port', ''], blocked: ['firewall blocked', 'bad'] };
const FORMATS = [['azure', 'Azure Firewall policy (application + network rules)'], ['paloalto', 'Palo Alto PAN-OS (URL categories, FQDN objects)'],
  ['fortigate', 'FortiGate (FQDN / wildcard addresses)'], ['squid', 'Squid proxy allowlist'], ['csv', 'CSV'], ['json', 'JSON']];
const MAX_ROWS = 500;

let root = null;
const st = { tab: 'destinations', data: null, filters: { application: '', scope: '', category: '', status: '', flag: '', q: '', days_new: 1 }, selected: new Set(), rules: [], ranges: [], exportFmt: 'azure' };

export function update(args) {
  if (!root) return false;
  const tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'destinations';
  if (tab !== st.tab) { st.tab = tab; renderTab(); }
  return true;
}

export async function render(el, args) {
  root = el;
  st.tab = TABS.some(([k]) => k === args[0]) ? args[0] : 'destinations';
  st.selected = new Set();
  setHTML(el, html`<div class="page-head"><h1>Internet egress</h1><span class="sub">Outgoing connections by destination name, checked against your allowlist</span>
      <span class="spacer"></span><button class="btn" type="button" id="eg-refresh">↻ Refresh</button></div>
    <div id="eg-tiles" class="tiles">${loading()}</div>
    <div class="tabs" role="tablist" id="eg-tabs">${TABS.map(([k, l]) => html`<button type="button" role="tab" data-tab="${k}">${l}</button>`)}</div>
    <div id="eg-body"></div>`);
  el.querySelector('#eg-tabs').onclick = (e) => {
    const b = e.target.closest('[data-tab]');
    if (b) location.hash = `#/egress/${b.dataset.tab}`;
  };
  el.querySelector('#eg-refresh').onclick = () => { st.data = null; renderTab(); };
  st.data = null;
  await renderTab();
  return () => { root = null; };
}

async function renderTab() {
  if (!root) return;
  root.querySelectorAll('#eg-tabs [data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === st.tab));
  const body = root.querySelector('#eg-body');
  body.onclick = null;  // tab handlers attach to this shared container
  setHTML(body, loading());
  try {
    if (!st.data) await loadDestinations();
    renderTiles();
    if (st.tab === 'destinations') renderDestinations(body);
    else if (st.tab === 'categories') await renderCategories(body);
    else if (st.tab === 'rules') await renderRules(body);
    else if (st.tab === 'ranges') await renderRanges(body);
    else if (st.tab === 'dns') await renderDns(body);
    else await renderExport(body);
  } catch (e) {
    setHTML(body, emptyState('Could not load the egress view', e.message));
    toastError(e);
  }
}

async function loadDestinations() {
  const f = st.filters;
  st.data = await api.get('/egress/destinations', { ...f, limit: 5000 });
}

function renderTiles() {
  const box = root && root.querySelector('#eg-tiles');
  if (!box || !st.data) return;
  const s = st.data.summary;
  const t = (label, value, title, cls = '') => html`<div class="tile ${cls}" title="${title}"><div class="label">${label}</div><div class="value">${value}</div></div>`;
  setHTML(box, html`
    ${t('Destinations', fmtNum(s.destinations), 'Application × destination × port combinations seen leaving your ranges')}
    ${t('Not approved', fmtNum(s.by_status.unapproved), 'No allowlist rule matches', s.by_status.unapproved ? 'warn' : '')}
    ${t('Denied by allowlist', fmtNum(s.by_status.denied), 'A deny rule matches', s.by_status.denied ? 'bad' : '')}
    ${t('New', fmtNum(s.new), `First seen in the last ${s.days_new} day(s) of the data`)}
    ${t('Named', `${fmtNum(s.named)} / ${fmtNum(s.destinations)}`, 'Destinations with an FQDN (from SNI / Host / proxy / URL logs or DNS)')}
    ${t('Connections', fmtNum(s.connections), fmtBytes(s.bytes))}`);
}

/* ---------------- destinations ---------------- */
function catBadge(r) {
  if (r.category === 'uncategorized') return html`<span class="badge eg-cat faint" title="No category matches. Add one on the Categories tab.">uncategorized</span>`;
  return html`<span class="badge eg-cat ${r.category_source === 'custom' ? 'accent' : ''}" title="${r.category_source === 'custom' ? 'your category' : 'built-in category'}">${r.category}</span>`;
}

function destCell(r) {
  return html`${destName(r)}<div style="margin-top:3px">${catBadge(r)}</div>`;
}

function destName(r) {
  if (r.fqdn) {
    const how = r.resolved_by === 'dns' ? html` <span class="badge" title="Named from DNS evidence">dns</span>` : '';
    return html`<b>${r.fqdn}</b>${how}${r.dst_ip_count ? html`<div class="faint small">${r.dst_ips.slice(0, 3).join(', ')}${r.dst_ip_count > 3 ? ` +${r.dst_ip_count - 3}` : ''}</div>` : ''}`;
  }
  return html`<b>${r.destination}</b>${r.dns_names.length ? html`<div class="faint small" title="${r.dns_names.join(', ')}">shared by ${r.dns_names.length} names: ${r.dns_names.slice(0, 3).join(', ')}${r.dns_names.length > 3 ? '…' : ''}</div>` : html`<div class="faint small">no name known</div>`}`;
}

function renderDestinations(body) {
  const d = st.data;
  const f = st.filters;
  const apps = d.summary.applications.map((a) => a.application);
  const opt = (v, label, cur) => html`<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${label}</option>`;
  setHTML(body, html`<div class="card flush">
    <div class="toolbar" style="padding:12px 14px" id="eg-filters">
      <label class="field">Application<select name="application">${opt('', 'all', f.application)}${apps.map((a) => opt(a ?? '-', a ?? '(no application)', f.application))}</select></label>
      <label class="field">Destination scope<select name="scope">${opt('', 'all', f.scope)}${d.summary.scopes.map((s) => opt(s, s, f.scope))}</select></label>
      <label class="field">Category<select name="category">${opt('', 'all', f.category)}${[...d.summary.categories, 'uncategorized'].map((c) => opt(c, c, f.category))}</select></label>
      <label class="field">Status<select name="status">${opt('', 'all', f.status)}${Object.entries(STATUS).map(([k, [l]]) => opt(k, l, f.status))}</select></label>
      <label class="field">Flag<select name="flag">${opt('', 'any', f.flag)}${Object.entries(FLAGS).map(([k, [l]]) => opt(k, l, f.flag))}</select></label>
      <label class="field">New = first seen in last<select name="days_new">${[1, 2, 7, 30].map((n) => opt(n, `${n} day${n > 1 ? 's' : ''}`, f.days_new))}</select></label>
      <label class="field" style="flex:1;min-width:180px">Search<input type="search" name="q" value="${f.q}" placeholder="domain, IP or application"></label>
    </div>
    <div class="chips eg-cats" id="eg-cat-chips" style="padding:0 14px 12px" aria-label="Destinations by category">
      ${d.summary.by_category.map((c) => html`<button type="button" class="chip ${f.category === c.category ? 'active' : ''}" data-cat="${c.category}" title="${c.destinations} destinations, ${c.unapproved} not approved">${c.category} <span class="faint">${fmtNum(c.connections)}</span>${c.unapproved ? html` <span class="eg-dot" aria-label="${c.unapproved} not approved"></span>` : ''}</button>`)}
    </div>
    <div class="toolbar write-only" style="padding:0 14px 12px">
      <button class="btn small primary" type="button" id="eg-approve-sel" disabled>✓ Approve selected</button>
      <button class="btn small" type="button" id="eg-approve-all" title="Approve every not-approved destination in this list for its application">Approve all shown</button>
      <span class="faint small" id="eg-sel-count"></span>
    </div>
    <div id="eg-table"></div></div>`);
  const fbox = body.querySelector('#eg-filters');
  const apply = async () => {
    Object.assign(st.filters, collect(fbox));
    st.selected.clear();
    try { await loadDestinations(); renderTiles(); renderTable(body); } catch (e) { toastError(e); }
  };
  fbox.querySelectorAll('select').forEach((s) => (s.onchange = apply));
  body.querySelector('#eg-cat-chips').onclick = (e) => {
    const b = e.target.closest('[data-cat]');
    if (!b) return;
    st.filters.category = st.filters.category === b.dataset.cat ? '' : b.dataset.cat;
    st.selected.clear();
    st.data = null;
    renderTab();
  };
  fbox.querySelector('input[name=q]').oninput = debounce(apply, 300);
  body.querySelector('#eg-approve-sel').onclick = () => approveRows(d.items.filter((r) => st.selected.has(key(r))));
  body.querySelector('#eg-approve-all').onclick = async () => {
    const rows = st.data.items.filter((r) => r.status === 'unapproved' && r.suggested_pattern);
    if (!rows.length) return toast('Nothing to approve in this list', 'info');
    if (!(await confirmDialog(`Add ${rows.length} allowlist rules, one per application and destination shown?`, { okLabel: 'Approve', danger: false }))) return;
    approveRows(rows);
  };
  renderTable(body);
}

function collect(box) {
  const out = {};
  box.querySelectorAll('select, input').forEach((el) => { out[el.name] = el.name === 'days_new' ? Number(el.value) : el.value.trim(); });
  return out;
}

const key = (r) => `${r.application ?? ''}|${r.scope}|${r.destination}|${r.protocol}|${r.port ?? ''}`;

function renderTable(body) {
  const box = body.querySelector('#eg-table');
  const items = st.data.items;
  if (!items.length) {
    const hint = st.data.summary.destinations
      ? 'No destination matches these filters.'
      : html`No traffic leaves your ranges yet. Import firewall flows, proxy / URL logs with <code>dst_fqdn</code> or <code>url</code>, and check <a href="#/egress/ranges">Network ranges</a>.`;
    setHTML(box, emptyState('No egress destinations', hint));
    return;
  }
  const rows = items.slice(0, MAX_ROWS);
  const canWrite = hasRole('analyst');
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="eg-dest-table"><thead><tr>
      ${canWrite ? html`<th style="width:28px"><input type="checkbox" id="eg-all" aria-label="Select all"></th>` : ''}
      <th>Status</th><th>Application</th><th>Destination</th><th>Scope</th><th>Port</th><th class="right">Connections</th><th class="right">Bytes</th>
      <th class="right">Sources</th><th>Seen</th><th>Flags</th>${canWrite ? html`<th></th>` : ''}</tr></thead>
    <tbody>${rows.map((r, i) => html`<tr data-i="${i}">
      ${canWrite ? html`<td><input type="checkbox" data-sel="${i}" ${st.selected.has(key(r)) ? 'checked' : ''} aria-label="Select"></td>` : ''}
      <td><span class="badge ${STATUS[r.status][1]}" ${r.rule_id ? html`title="allowlist rule #${r.rule_id}"` : ''}>${STATUS[r.status][0]}</span></td>
      <td>${r.application || html`<span class="faint">(no application)</span>`}</td>
      <td>${destCell(r)}</td>
      <td class="small">${r.scope}</td>
      <td class="nowrap">${r.protocol}/${r.port ?? 'any'}</td>
      <td class="right">${fmtNum(r.connections)}</td><td class="right nowrap">${fmtBytes(r.bytes)}</td>
      <td class="right" title="${r.source_ips.join(', ')}">${fmtNum(r.source_ip_count)}</td>
      <td class="small nowrap">${fmtDate(r.first_seen)}<div class="faint">${fmtDate(r.last_seen)}</div></td>
      <td><div class="chips">${r.flags.map((fl) => html`<span class="badge ${FLAGS[fl][1]}">${FLAGS[fl][0]}</span>`)}</div></td>
      ${canWrite ? html`<td class="nowrap right">${r.status !== 'allowed' && r.suggested_pattern ? html`<button class="btn small" data-approve="${i}" title="Allow ${r.suggested_pattern} for ${r.application || 'sources without an application'}">Approve</button> ` : ''}<button class="btn small" data-rule="${i}" title="Add a rule with your own pattern">Rule…</button></td>` : ''}
    </tr>`)}</tbody></table></div>
    ${items.length > MAX_ROWS ? html`<p class="faint small" style="padding:8px 14px">Showing ${MAX_ROWS} of ${fmtNum(items.length)}, narrow the filters to see the rest.</p>` : ''}`);
  const updateSel = () => {
    body.querySelector('#eg-approve-sel').disabled = !st.selected.size;
    setHTML(body.querySelector('#eg-sel-count'), st.selected.size ? `${st.selected.size} selected` : '');
  };
  box.onclick = (e) => {
    const a = e.target.closest('[data-approve]'), r = e.target.closest('[data-rule]');
    if (a) approveRows([rows[Number(a.dataset.approve)]]);
    if (r) ruleForm(null, rows[Number(r.dataset.rule)]);
  };
  box.onchange = (e) => {
    const cb = e.target.closest('[data-sel]');
    if (cb) { const k = key(rows[Number(cb.dataset.sel)]); if (cb.checked) st.selected.add(k); else st.selected.delete(k); updateSel(); }
    if (e.target.id === 'eg-all') {
      rows.forEach((row) => (e.target.checked ? st.selected.add(key(row)) : st.selected.delete(key(row))));
      box.querySelectorAll('[data-sel]').forEach((c) => (c.checked = e.target.checked));
      updateSel();
    }
  };
  updateSel();
}

function ruleFromRow(r, action = 'allow') {
  return { application: r.application || null, pattern: r.suggested_pattern, ports: r.port != null ? String(r.port) : '',
    scope: r.scope === 'internet' ? '' : r.scope, action, description: 'approved from observed traffic' };
}

async function approveRows(rows) {
  const rules = rows.filter((r) => r.suggested_pattern).map((r) => ruleFromRow(r));
  if (!rules.length) return toast('These destinations have no name or single IP to allow — use “Rule…”', 'info');
  try {
    const res = await api.post('/egress/rules/bulk', { rules });
    toast(`${res.created} rule${res.created === 1 ? '' : 's'} added${res.skipped ? `, ${res.skipped} already existed` : ''}`, 'success');
    st.selected.clear();
    st.data = null;
    renderTab();
  } catch (e) { toastError(e); }
}

/* ---------------- categories ---------------- */
function categoryForm(entry, names) {
  const c = entry || {};
  openModal(entry ? 'Edit category entry' : 'Add to a category', html`
    <div class="form-grid">
      <label class="field">Category *<input type="text" name="name" required list="eg-cat-names" value="${c.name || ''}" placeholder="e.g. business-partners"><datalist id="eg-cat-names">${names.map((n) => html`<option value="${n}">`)}</datalist></label>
      <label class="field">Pattern *<input type="text" name="pattern" required value="${c.pattern || ''}" placeholder="example.com, *.example.com or 203.0.113.0/24"></label>
      <div class="span-2 hint"><code>example.com</code> covers the domain and every subdomain, <code>*.example.com</code> only subdomains; an IP / CIDR categorises destinations without a name. Your entries beat the built-in list.</div>
      <label class="field span-2">Description<input type="text" name="description" value="${c.description || ''}"></label>
    </div>`, {
    onSubmit: async (form) => {
      const v = formData(form);
      if (entry) await api.patch(`/egress/categories/${entry.id}`, v); else await api.post('/egress/categories', v);
      toast(entry ? 'Entry updated' : 'Entry added', 'success');
      st.data = null;
      renderTab();
    },
  });
}

function bulkCategoryForm() {
  openModal('Import category entries', html`
    <p class="muted small">One entry per line: <code>category,pattern[,description]</code>, for example a block list exported from a web filter.</p>
    <label class="field"><textarea name="lines" rows="10" class="code-like" placeholder="file-sharing,dropbox.com&#10;business-partners,*.partner.example,logistics partner&#10;vpn-partners,145.40.12.0/24"></textarea></label>`, {
    submitLabel: 'Import',
    onSubmit: async (form) => {
      const categories = form.elements.lines.value.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => {
        const [name, pattern, ...rest] = l.split(',').map((x) => x.trim());
        return { name, pattern, description: rest.join(',') || null };
      });
      if (!categories.length) throw new Error('Nothing to import');
      const res = await api.post('/egress/categories/bulk', { categories });
      toast(`${res.created} entries added${res.skipped ? `, ${res.skipped} already existed` : ''}`, 'success');
      st.data = null;
      renderTab();
    },
  });
}

async function renderCategories(body) {
  const cats = await api.get('/egress/categories');
  const stats = new Map(st.data.summary.by_category.map((c) => [c.category, c]));
  const custom = cats.custom;
  setHTML(body, html`<div class="stack">
    <div class="card flush">
      <div class="card-head" style="padding:12px 14px 0"><p class="muted small" style="margin:0;flex:1">Every destination gets a category: from your entries first, then the built-in list, else <b>uncategorized</b>.
        Filter the Destinations tab by category, or allow / deny a whole category with an allowlist rule <code>category:&lt;name&gt;</code>.</p>
        <button class="btn write-only" type="button" id="eg-cat-bulk">⇧ Import list</button>
        <button class="btn primary write-only" type="button" id="eg-cat-new">+ Add entry</button></div>
      <div id="eg-cat-custom">${custom.length ? html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Category</th><th>Pattern</th><th>Description</th><th>Added by</th><th></th></tr></thead>
        <tbody>${custom.map((c) => html`<tr><td><span class="badge accent">${c.name}</span></td><td><code>${c.pattern}</code></td><td class="small muted">${c.description || ''}</td>
          <td class="small faint">${c.created_by || ''}</td>
          <td class="nowrap right"><button class="btn small write-only" data-edit="${c.id}">Edit</button> <button class="btn small danger" data-del="${c.id}">Delete</button></td></tr>`)}</tbody></table></div>`
        : emptyState('No entries of your own yet', 'Add partner domains, internal SaaS or anything the built-in list does not know.')}</div>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 14px 0"><h2>Categories in use</h2></div>
      <div class="table-wrap"><table class="tbl"><thead><tr><th>Category</th><th class="right">Destinations</th><th class="right">Not approved</th><th class="right">Connections</th><th>Built-in domains</th><th></th></tr></thead>
        <tbody>${[...cats.names, cats.uncategorized].map((n) => {
          const s = stats.get(n);
          const builtin = cats.builtin[n] || [];
          return html`<tr class="${s ? '' : 'faint'}"><td><b>${n}</b>${custom.some((c) => c.name === n) ? html` <span class="badge accent">custom</span>` : ''}</td>
            <td class="right">${fmtNum(s ? s.destinations : 0)}</td><td class="right">${s && s.unapproved ? html`<span class="badge warn">${fmtNum(s.unapproved)}</span>` : '0'}</td>
            <td class="right">${fmtNum(s ? s.connections : 0)}</td>
            <td class="small muted" title="${builtin.join(', ')}">${builtin.slice(0, 6).join(', ')}${builtin.length > 6 ? ` +${builtin.length - 6}` : ''}</td>
            <td class="right nowrap">${s ? html`<a class="btn small" href="#/egress" data-show="${n}">Show</a>` : ''}</td></tr>`;
        })}</tbody></table></div>
    </div></div>`);
  body.querySelector('#eg-cat-new').onclick = () => categoryForm(null, cats.names);
  body.querySelector('#eg-cat-bulk').onclick = bulkCategoryForm;
  body.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]'), show = e.target.closest('[data-show]');
    if (ed) categoryForm(custom.find((c) => String(c.id) === ed.dataset.edit), cats.names);
    if (show) { st.filters.category = show.dataset.show; st.data = null; }
    if (del) {
      const c = custom.find((x) => String(x.id) === del.dataset.del);
      if (!c || !(await confirmDialog(`Remove ${c.pattern} from ${c.name}?`))) return;
      try { await api.del(`/egress/categories/${c.id}`); toast('Entry removed', 'success'); st.data = null; renderTab(); } catch (err) { toastError(err); }
    }
  };
}

/* ---------------- allowlist rules ---------------- */
async function ruleForm(rule, fromRow) {
  let apps = [];
  try { apps = (await getApplications()).map((a) => a.name).sort(); } catch { /* free text */ }
  const r = rule || (fromRow ? ruleFromRow(fromRow) : { action: 'allow', ports: '443', pattern: '', application: null, scope: '' });
  const domain = fromRow && fromRow.domain;
  const cat = fromRow && fromRow.category !== 'uncategorized' ? fromRow.category : null;
  const scopes = st.data ? st.data.summary.scopes.filter((s) => s !== 'internet') : [];
  openModal(rule ? 'Edit allowlist rule' : 'New allowlist rule', html`
    <div class="form-grid">
      <label class="field span-2">Destination pattern *<input type="text" name="pattern" required value="${r.pattern || ''}" placeholder="api.example.com, *.example.com, category:file-sharing, * or 203.0.113.0/24">
        <span class="hint">Exact name, <code>*.domain</code> for any subdomain (not the domain itself), <code>category:&lt;name&gt;</code> for every destination in a category, <code>*</code> for anything, or an IP / CIDR for destinations without a name.${domain ? html` Whole domain: <a href="#" data-use="*.${domain}">*.${domain}</a>.` : ''}${cat ? html` Whole category: <a href="#" data-use="category:${cat}">category:${cat}</a>.` : ''}</span></label>
      <label class="field">Application<input type="text" name="application" list="eg-apps" value="${r.application || ''}" placeholder="empty = every source"><datalist id="eg-apps">${apps.map((a) => html`<option value="${a}">`)}</datalist></label>
      <label class="field">Ports<input type="text" name="ports" value="${r.ports || ''}" placeholder="443, 8443 (empty = any)"></label>
      <label class="field">Scope<select name="scope"><option value="">any egress destination</option><option value="internet" ${r.scope === 'internet' ? 'selected' : ''}>internet only</option>${scopes.map((s) => html`<option ${r.scope === s ? 'selected' : ''}>${s}</option>`)}</select></label>
      <label class="field">Action<select name="action"><option value="allow">allow</option><option value="deny" ${r.action === 'deny' ? 'selected' : ''}>deny</option></select></label>
      <label class="field span-2">Description<input type="text" name="description" value="${r.description || ''}"></label>
    </div>`, {
    onSubmit: async (form) => {
      const v = formData(form);
      const payload = { ...v, application: v.application || null };
      if (rule) await api.patch(`/egress/rules/${rule.id}`, payload);
      else await api.post('/egress/rules', payload);
      toast(rule ? 'Rule updated' : 'Rule added', 'success');
      st.data = null;
      renderTab();
    },
  });
  document.querySelectorAll('#modal [data-use]').forEach((a) => {
    a.onclick = (e) => { e.preventDefault(); document.querySelector('#modal input[name=pattern]').value = a.dataset.use; };
  });
}

async function renderRules(body) {
  st.rules = (await api.get('/egress/rules')) || [];
  const hits = new Map();
  for (const r of st.data.items) if (r.rule_id) hits.set(r.rule_id, (hits.get(r.rule_id) || 0) + r.connections);
  setHTML(body, html`<div class="card flush">
    <div class="card-head" style="padding:12px 14px 0"><p class="muted small" style="margin:0;flex:1">A rule for the application beats a rule for every source; among equal rules a deny beats an allow. Approve destinations on the Destinations tab or add rules here.</p>
      <button class="btn primary write-only" type="button" id="eg-rule-new">+ New rule</button></div>
    <div id="eg-rules"></div></div>`);
  body.querySelector('#eg-rule-new').onclick = () => ruleForm(null);
  const box = body.querySelector('#eg-rules');
  if (!st.rules.length) { setHTML(box, emptyState('The allowlist is empty', 'Every egress destination shows as “not approved” until a rule matches it.')); return; }
  setHTML(box, html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Action</th><th>Application</th><th>Pattern</th><th>Ports</th><th>Scope</th><th class="right">Matched connections</th><th>Description</th><th>Added by</th><th></th></tr></thead>
    <tbody>${st.rules.map((r) => html`<tr>
      <td><span class="badge ${r.action === 'deny' ? 'bad' : 'good'}">${r.action}</span></td>
      <td>${r.application || html`<span class="faint">every source</span>`}</td><td><code>${r.pattern}</code></td>
      <td>${r.ports || html`<span class="faint">any</span>`}</td><td class="small">${r.scope || html`<span class="faint">any</span>`}</td>
      <td class="right">${fmtNum(hits.get(r.id) || 0)}</td>
      <td class="small muted">${r.description || ''}</td><td class="small faint">${r.created_by || ''}<div>${fmtDate(r.created_at)}</div></td>
      <td class="nowrap right"><button class="btn small write-only" data-edit="${r.id}">Edit</button> <button class="btn small danger" data-del="${r.id}">Delete</button></td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]');
    if (ed) ruleForm(st.rules.find((r) => String(r.id) === ed.dataset.edit));
    if (del) {
      const r = st.rules.find((x) => String(x.id) === del.dataset.del);
      if (!r || !(await confirmDialog(`Delete the rule for ${r.pattern}?`))) return;
      try { await api.del(`/egress/rules/${r.id}`); toast('Rule deleted', 'success'); st.data = null; renderTab(); } catch (err) { toastError(err); }
    }
  };
}

/* ---------------- network ranges ---------------- */
function rangeForm(range) {
  const r = range || { kind: 'internal' };
  openModal(range ? 'Edit network range' : 'New network range', html`
    <div class="form-grid">
      <label class="field">Name *<input type="text" name="name" required value="${r.name || ''}" placeholder="e.g. datacenter, partner-x"></label>
      <label class="field">CIDR *<input type="text" name="cidr" required value="${r.cidr || ''}" placeholder="203.0.113.0/24"></label>
      <label class="field span-2">Kind<select name="kind">
        <option value="internal" ${r.kind === 'internal' ? 'selected' : ''}>internal: our own address space, traffic to it is not egress</option>
        <option value="managed" ${r.kind === 'managed' ? 'selected' : ''}>managed: apply the FQDN allowlist to traffic going here</option></select></label>
      <label class="field span-2">Description<input type="text" name="description" value="${r.description || ''}"></label>
    </div>`, {
    onSubmit: async (form) => {
      const v = formData(form);
      if (range) await api.patch(`/egress/ranges/${range.id}`, v); else await api.post('/egress/ranges', v);
      toast(range ? 'Range updated' : 'Range added', 'success');
      st.data = null;
      renderTab();
    },
  });
}

async function renderRanges(body) {
  st.ranges = (await api.get('/egress/ranges')) || [];
  setHTML(body, html`<div class="card flush">
    <div class="card-head" style="padding:12px 14px 0"><div class="muted small" style="flex:1">
      <p style="margin:0 0 4px">Where a connection goes decides whether it is egress:</p>
      <ol style="margin:0;padding-left:18px">
        <li>inside a <b>managed</b> range: egress, with the range name as its scope (most specific range wins);</li>
        <li>a private / non-global address (RFC 1918, CGNAT, link-local, ULA…) or inside an <b>internal</b> range: not egress;</li>
        <li>anything else: <b>internet</b>.</li></ol>
      <p style="margin:4px 0 0">Only admins can change ranges.</p></div>
      <button class="btn primary admin-only" type="button" id="eg-range-new">+ New range</button></div>
    <div id="eg-ranges"></div></div>`);
  body.querySelector('#eg-range-new').onclick = () => rangeForm(null);
  const box = body.querySelector('#eg-ranges');
  if (!st.ranges.length) { setHTML(box, emptyState('No ranges defined', 'Private addresses count as internal; every global address is internet. Add your public ranges as internal, and partner or cloud ranges as managed.')); return; }
  setHTML(box, html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Name</th><th>CIDR</th><th>Kind</th><th>Description</th><th>Added by</th><th></th></tr></thead>
    <tbody>${st.ranges.map((r) => html`<tr><td><b>${r.name}</b></td><td><code>${r.cidr}</code></td>
      <td><span class="badge ${r.kind === 'managed' ? 'accent' : ''}">${r.kind}</span></td><td class="small muted">${r.description || ''}</td>
      <td class="small faint">${r.created_by || ''}</td>
      <td class="nowrap right"><button class="btn small admin-only" data-edit="${r.id}">Edit</button> <button class="btn small danger" data-del="${r.id}">Delete</button></td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]');
    if (ed) rangeForm(st.ranges.find((r) => String(r.id) === ed.dataset.edit));
    if (del) {
      const r = st.ranges.find((x) => String(x.id) === del.dataset.del);
      if (!r || !(await confirmDialog(`Delete range ${r.name} (${r.cidr})?`))) return;
      try { await api.del(`/egress/ranges/${r.id}`); toast('Range deleted', 'success'); st.data = null; renderTab(); } catch (err) { toastError(err); }
    }
  };
}

/* ---------------- DNS evidence ---------------- */
async function renderDns(body) {
  setHTML(body, html`<div class="card">
    <div class="card-head"><h2>DNS names</h2><span class="spacer"></span>
      <label class="btn write-only" style="cursor:pointer">⇧ Import DNS log<input type="file" id="eg-dns-file" hidden></label></div>
    <p class="muted small">Flows that carry only an IP get their name from here. Every proxy / SNI record that also has the IP adds a pair automatically.
      Import CSV / JSON / NDJSON with a name column (<code>fqdn</code>, <code>query</code>, <code>name</code>) and an IP column (<code>ip</code>, <code>answer</code>, <code>address</code>),
      or text lines <code>name ip</code> and dnsmasq <code>reply name is ip</code> logs. An IP used by many names (CDNs) is shown with its candidates instead of a guess.</p>
    <div class="toolbar" style="margin-bottom:10px"><label class="field" style="flex:1">Search name<input type="search" id="eg-dns-q" placeholder="example.com"></label>
      <label class="field">IP<input type="search" id="eg-dns-ip" placeholder="203.0.113.10"></label></div>
    <div id="eg-dns-list">${loading()}</div></div>`);
  const load = async () => {
    const box = body.querySelector('#eg-dns-list');
    try {
      const res = await api.get('/egress/dns', { fqdn: body.querySelector('#eg-dns-q').value, ip: body.querySelector('#eg-dns-ip').value, limit: 500 });
      if (!res.items.length) { setHTML(box, emptyState('No DNS names yet', 'Import a DNS log, or import records with dst_fqdn and dst_ip.')); return; }
      setHTML(box, html`<div class="table-wrap"><table class="tbl"><thead><tr><th>Name</th><th>IP</th><th class="right">Hits</th><th>From</th><th>Last seen</th></tr></thead>
        <tbody>${res.items.map((r) => html`<tr><td>${r.fqdn}</td><td><code>${r.ip}</code></td><td class="right">${fmtNum(r.hits)}</td><td class="small">${r.origin === 'observed' ? 'flow records' : 'DNS log'}</td><td class="small">${fmtDate(r.last_seen)}</td></tr>`)}</tbody></table></div>
        ${res.total > res.items.length ? html`<p class="faint small">Showing ${res.items.length} of ${fmtNum(res.total)}</p>` : ''}`);
    } catch (e) { setHTML(box, emptyState('Could not load DNS names', e.message)); }
  };
  body.querySelector('#eg-dns-q').oninput = debounce(load, 300);
  body.querySelector('#eg-dns-ip').oninput = debounce(load, 300);
  body.querySelector('#eg-dns-file').onchange = async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    try {
      const res = await api.upload('/egress/dns/import', f);
      toast(`${fmtNum(res.pairs)} name / IP pairs imported${res.errors.length ? `, ${res.errors.length} rows skipped` : ''}`, 'success');
      st.data = null;
      await loadDestinations();
      renderTiles();
      load();
    } catch (err) { toastError(err); }
    e.target.value = '';
  };
  load();
}

/* ---------------- export ---------------- */
async function renderExport(body) {
  setHTML(body, html`<div class="card">
    <div class="toolbar" style="margin-bottom:10px">
      <label class="field" style="min-width:320px">Format<select id="eg-fmt">${FORMATS.map(([k, l]) => html`<option value="${k}" ${k === st.exportFmt ? 'selected' : ''}>${l}</option>`)}</select></label>
      <span class="spacer" style="flex:1"></span>
      <button class="btn" type="button" id="eg-copy">Copy</button>
      <button class="btn primary" type="button" id="eg-download">⇩ Download</button></div>
    <p class="muted small">Generated from the allowlist: one rule per application, action, scope and port set, deny rules first. Sources are each application's mapped ranges and known addresses.
      Names on ports 80/443 become application / URL rules; other ports use FQDN address objects (no wildcards there). Review before applying.</p>
    <pre class="eg-code" id="eg-preview">${loading()}</pre></div>`);
  let text = '';
  const load = async () => {
    st.exportFmt = body.querySelector('#eg-fmt').value;
    try {
      text = await api.get('/egress/export', { format: st.exportFmt }, { text: true });
      setHTML(body.querySelector('#eg-preview'), html`${text}`);
    } catch (e) { setHTML(body.querySelector('#eg-preview'), html`${e.message}`); }
  };
  body.querySelector('#eg-fmt').onchange = load;
  body.querySelector('#eg-copy').onclick = async () => toast((await copyText(text)) ? 'Copied' : 'Copy failed', 'info');
  body.querySelector('#eg-download').onclick = () => {
    const ext = { azure: 'json', json: 'json', csv: 'csv', paloalto: 'txt', fortigate: 'conf', squid: 'conf' }[st.exportFmt];
    download(`egress-allowlist-${st.exportFmt}.${ext}`, text);
  };
  load();
}
