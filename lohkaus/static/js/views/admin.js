// Admin: API tokens (create / revoke, value shown once), IP ranges the server imports ignore, AI chat links (MCP) and the audit log.
import { api, session, hasRole } from '../api.js';
import { html, setHTML, fmtDate, fmtNum, loading, emptyState, toast, toastError, openModal, confirmDialog, formData } from '../util.js';

const PAGE = 50;
let root = null;
let auditFilter = { action: '', actor: '', offset: 0 };

export async function render(el) {
  root = el;
  const authOff = session.mode !== 'oidc';
  if (!authOff && !hasRole('admin')) {
    setHTML(el, emptyState('Admins only', `Your role (${session.role || 'none'}) can't open the admin view.`));
    return null;
  }
  setHTML(el, html`<div class="page-head"><h1>Admin</h1><span class="sub">API tokens, ignored IP ranges, SQL Server and RPC ports, AI chat links and audit log</span></div>
    ${authOff ? html`<div class="card note" id="auth-off-note" style="margin-bottom:16px"><b>Authentication is off</b> (<code>LOHKAUS_AUTH_MODE=none</code>).
      Reads are open${session.api_key_required ? ' and writes need the API key' : ' and so are writes'}. API tokens still work for exporters; set
      <code>LOHKAUS_AUTH_MODE=oidc</code> to require sign-in (see README → Authentication).</div>` : ''}
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 16px"><h2>API tokens</h2><span class="sub small muted">for exporters and scripts: <code>X-API-Key: nfv_…</code></span>
        <span class="spacer"></span><button class="btn primary" id="tok-new">+ New token</button></div>
      <div id="tok-list">${loading()}</div>
    </div>
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 16px"><h2>Ignored IP ranges</h2><span class="sub small muted">the server list and CMDB imports leave these addresses out; servers already in Lohkaus stay as they are</span>
        <span class="spacer"></span><button class="btn primary" id="ign-new">+ Add range</button></div>
      <div id="ign-list">${loading()}</div>
    </div>
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 16px"><h2>SQL Server ports</h2><span class="sub small muted">ports of the core service SQL Server; add the static ports of named instances</span>
        <span class="spacer"></span><button class="btn primary" id="sql-new">+ Add port</button></div>
      <div id="sql-list">${loading()}</div>
    </div>
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 16px"><h2>Dynamic RPC ports</h2><span class="sub small muted">MSDTC from a SQL server to an application server uses tcp/135 and this range of the application server's environment</span>
        <span class="spacer"></span><button class="btn primary" id="rpc-new">Set range</button></div>
      <div id="rpc-list">${loading()}</div>
    </div>
    <div class="card flush" style="margin-bottom:16px">
      <div class="card-head" style="padding:12px 16px"><h2>AI chat links</h2><span class="sub small muted">short-lived MCP links for reviewing recommendations in an AI chat or coding agent: create one from a recommendation (✦ Review in AI chat)</span></div>
      <div id="chat-links">${loading()}</div>
    </div>
    <div class="card flush">
      <div class="card-head" style="padding:12px 16px"><h2>Audit log</h2><span class="spacer"></span>
        <form id="audit-flt" class="toolbar" autocomplete="off" style="margin:0">
          <input type="search" name="action" placeholder="Action (e.g. flows.import)" value="${auditFilter.action}" style="width:200px">
          <input type="search" name="actor" placeholder="Actor" value="${auditFilter.actor}" style="width:160px">
          <button class="btn" type="submit">Filter</button></form></div>
      <div id="audit-list">${loading()}</div>
    </div>`);
  el.querySelector('#tok-new').onclick = tokenForm;
  el.querySelector('#ign-new').onclick = ignoredForm;
  el.querySelector('#sql-new').onclick = sqlPortForm;
  el.querySelector('#rpc-new').onclick = rpcRangeForm;
  el.querySelector('#audit-flt').onsubmit = (e) => {
    e.preventDefault();
    const f = formData(e.target);
    auditFilter = { action: f.action, actor: f.actor, offset: 0 };
    loadAudit();
  };
  await Promise.all([loadTokens(), loadIgnored(), loadSqlPorts(), loadRpcRanges(), loadChatLinks(), loadAudit()]);
  return () => { root = null; };
}

async function loadTokens() {
  const box = root && root.querySelector('#tok-list');
  if (!box) return;
  let list;
  try { list = (await api.get('/tokens')) || []; } catch (e) { setHTML(box, emptyState('Could not load tokens', e.message)); return; }
  if (!list.length) {
    setHTML(box, emptyState('No API tokens', 'Create one per exporter, scoped to its source.'));
    return;
  }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="tok-table"><thead><tr><th>Name</th><th>Token</th><th>Role</th><th>Source scope</th><th>Created</th><th>Last used</th><th></th></tr></thead>
    <tbody>${list.map((t) => html`<tr>
      <td><b>${t.name}</b>${t.created_by ? html`<div class="small muted">by ${t.created_by}</div>` : ''}</td>
      <td><code class="small">${t.prefix}…</code></td>
      <td><span class="badge ${t.role === 'admin' ? 'warn' : 'accent'}">${t.role}</span></td>
      <td>${t.source_scope ? html`<span class="badge">${t.source_scope}</span>` : html`<span class="faint">any</span>`}</td>
      <td class="small nowrap">${fmtDate(t.created_at)}</td><td class="small nowrap">${t.last_used_at ? fmtDate(t.last_used_at) : html`<span class="faint">never</span>`}</td>
      <td class="right"><button class="btn small danger" data-revoke="${t.id}">Revoke</button></td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-revoke]');
    if (!b) return;
    const t = list.find((x) => String(x.id) === b.dataset.revoke);
    if (!t || !(await confirmDialog(`Revoke token “${t.name}”? Exporters using it stop working immediately.`, { okLabel: 'Revoke' }))) return;
    try { await api.del(`/tokens/${t.id}`); toast('Token revoked', 'success'); loadTokens(); loadAudit(); } catch (err) { toastError(err); }
  };
}

async function loadIgnored() {
  const box = root && root.querySelector('#ign-list');
  if (!box) return;
  let list;
  try { list = (await api.get('/settings/ignored-ranges')) || []; } catch (e) { setHTML(box, emptyState('Could not load ignored ranges', e.message)); return; }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="ign-table"><thead><tr><th>Range</th><th>Description</th><th>Added</th><th></th></tr></thead>
    <tbody>${list.map((r) => html`<tr><td class="mono">${r.cidr}</td><td>${r.description || html`<span class="faint">–</span>`}</td>
      <td class="small nowrap">${r.builtin ? html`<span class="badge">built-in</span>` : html`${fmtDate(r.created_at)}${r.created_by ? html`<span class="muted"> by ${r.created_by}</span>` : ''}`}</td>
      <td class="right">${r.builtin ? '' : html`<button class="btn small danger" data-ign="${r.id}">Remove</button>`}</td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-ign]');
    if (!b) return;
    const r = list.find((x) => String(x.id) === b.dataset.ign);
    if (!r || !(await confirmDialog(`Stop ignoring ${r.cidr}? The next import can add servers in this range.`, { okLabel: 'Remove' }))) return;
    try { await api.del(`/settings/ignored-ranges/${r.id}`); toast('Range removed', 'success'); loadIgnored(); loadAudit(); } catch (err) { toastError(err); }
  };
}

function ignoredForm() {
  openModal('Ignore an IP range', html`<div class="form-grid">
    <label class="field">Range or address *<input type="text" name="cidr" required placeholder="192.168.122.0/24"></label>
    <label class="field">Description<input type="text" name="description" maxlength="500" placeholder="e.g. backup network"></label></div>`, {
    submitLabel: 'Add range',
    onSubmit: async (form) => {
      const r = await api.post('/settings/ignored-ranges', formData(form));
      toast(`${r.cidr} is now ignored by server imports`, 'success');
      loadIgnored();
      loadAudit();
    },
  });
}

async function loadSqlPorts() {
  const box = root && root.querySelector('#sql-list');
  if (!box) return;
  let list;
  try { list = (await api.get('/settings/sql-ports')) || []; } catch (e) { setHTML(box, emptyState('Could not load SQL Server ports', e.message)); return; }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="sql-table"><thead><tr><th>Port</th><th>Description</th><th>Added</th><th></th></tr></thead>
    <tbody>${list.map((p) => html`<tr><td class="mono">${p.protocol}/${p.port}</td><td>${p.description || html`<span class="faint">–</span>`}</td>
      <td class="small nowrap">${p.builtin ? html`<span class="badge">built-in</span>` : html`${fmtDate(p.created_at)}${p.created_by ? html`<span class="muted"> by ${p.created_by}</span>` : ''}`}</td>
      <td class="right">${p.builtin ? '' : html`<button class="btn small danger" data-sql="${p.id}">Remove</button>`}</td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-sql]');
    if (!b) return;
    const p = list.find((x) => String(x.id) === b.dataset.sql);
    if (!p || !(await confirmDialog(`Remove tcp/${p.port}? Servers are no longer detected as SQL Server by this port.`, { okLabel: 'Remove' }))) return;
    try { await api.del(`/settings/sql-ports/${p.id}`); toast('Port removed', 'success'); loadSqlPorts(); loadAudit(); } catch (err) { toastError(err); }
  };
}

function sqlPortForm() {
  openModal('Add a SQL Server port', html`<div class="form-grid">
    <label class="field">TCP port *<input type="number" name="port" required min="1" max="65535" placeholder="14330"></label>
    <label class="field">Description<input type="text" name="description" maxlength="500" placeholder="e.g. SQL01\\FINANCE"></label></div>`, {
    submitLabel: 'Add port',
    onSubmit: async (form) => {
      const d = formData(form);
      const p = await api.post('/settings/sql-ports', { port: Number(d.port), description: d.description || null });
      toast(`tcp/${p.port} is now a SQL Server port`, 'success');
      loadSqlPorts();
      loadAudit();
    },
  });
}

async function loadRpcRanges() {
  const box = root && root.querySelector('#rpc-list');
  if (!box) return;
  let list;
  try { list = (await api.get('/settings/rpc-ranges')) || []; } catch (e) { setHTML(box, emptyState('Could not load RPC ranges', e.message)); return; }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="rpc-table"><thead><tr><th>Environment</th><th>Ports</th><th>Set</th><th></th></tr></thead>
    <tbody>${list.map((r) => html`<tr><td>${r.environment || html`<span class="muted">Default (all other environments)</span>`}</td><td class="mono">tcp/${r.port_from}-${r.port_to}</td>
      <td class="small nowrap">${r.builtin ? html`<span class="badge">Windows default</span>` : html`${fmtDate(r.created_at)}${r.created_by ? html`<span class="muted"> by ${r.created_by}</span>` : ''}`}</td>
      <td class="right">${r.builtin ? '' : html`<button class="btn small danger" data-rpc="${r.id}">Remove</button>`}</td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-rpc]');
    if (!b) return;
    const r = list.find((x) => String(x.id) === b.dataset.rpc);
    if (!r || !(await confirmDialog(`Remove the RPC range of ${r.environment || 'the default'}? ${r.environment ? 'The default range' : 'The Windows default'} applies again.`, { okLabel: 'Remove' }))) return;
    try { await api.del(`/settings/rpc-ranges/${r.id}`); toast('Range removed', 'success'); loadRpcRanges(); loadAudit(); } catch (err) { toastError(err); }
  };
}

async function rpcRangeForm() {
  let envs = [];
  try { envs = (await api.get('/endpoints/names')).environments || []; } catch (e) { toastError(e); }
  openModal('Set the dynamic RPC range', html`<div class="form-grid">
    <label class="field span-2">Environment<select name="environment"><option value="">Default (all other environments)</option>${envs.map((v) => html`<option value="${v}">${v}</option>`)}</select></label>
    <label class="field">First port *<input type="number" name="port_from" required min="1024" max="65535" placeholder="50000"></label>
    <label class="field">Last port *<input type="number" name="port_to" required min="1024" max="65535" placeholder="50500"></label>
    <p class="span-2 hint">Use the range set in Windows (Component Services, or netsh int ipv4 show dynamicport tcp). It replaces the range the environment has now.</p></div>`, {
    submitLabel: 'Set range',
    onSubmit: async (form) => {
      const d = formData(form);
      await api.put('/settings/rpc-ranges', { environment: d.environment || null, port_from: Number(d.port_from), port_to: Number(d.port_to) });
      toast('RPC range set. New recommendations use it.', 'success');
      loadRpcRanges();
      loadAudit();
    },
  });
}

async function loadChatLinks() {
  const box = root && root.querySelector('#chat-links');
  if (!box) return;
  let list;
  try { list = (await api.get('/ai/chat-links')) || []; } catch (e) { setHTML(box, emptyState('Could not load chat links', e.message)); return; }
  if (!list.length) {
    setHTML(box, emptyState('No active chat links', 'Open a recommendation and choose “Review in AI chat”.'));
    return;
  }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="chat-link-table"><thead><tr><th>Name</th><th>Token</th><th>Recommendation</th><th>Expires</th><th>Last used</th><th class="num">Reviews</th><th></th></tr></thead>
    <tbody>${list.map((t) => html`<tr>
      <td><b>${t.name}</b>${t.created_by ? html`<div class="small muted">by ${t.created_by}</div>` : ''}</td>
      <td><code class="small">${t.prefix}…</code></td>
      <td>${t.recommendation_id ? html`<a href="#/recommendations/${t.recommendation_id}">#${t.recommendation_id}</a>` : html`<span class="faint">defaults</span>`}</td>
      <td class="small nowrap">${fmtDate(t.expires_at)}</td><td class="small nowrap">${t.last_used_at ? fmtDate(t.last_used_at) : html`<span class="faint">never</span>`}</td>
      <td class="num">${fmtNum(t.submissions)}</td>
      <td class="right"><button class="btn small danger" data-revoke-link="${t.id}">Revoke</button></td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-revoke-link]');
    if (!b) return;
    const t = list.find((x) => String(x.id) === b.dataset.revokeLink);
    if (!t || !(await confirmDialog(`Revoke chat link “${t.name}”? Clients using it stop working.`, { okLabel: 'Revoke' }))) return;
    try { await api.del(`/ai/chat-links/${t.id}`); toast('Chat link revoked', 'success'); loadChatLinks(); loadAudit(); } catch (err) { toastError(err); }
  };
}

function tokenForm() {
  openModal('New API token', html`
    <label class="field">Name<input type="text" name="name" required placeholder="fw-dc1 syslog exporter" maxlength="200"></label>
    <label class="field">Role<select name="role">
      <option value="analyst" selected>analyst — import, edit, run analyses</option>
      <option value="viewer">viewer — read only</option>
      <option value="admin">admin — everything</option></select></label>
    <label class="field">Source scope (optional)<input type="text" name="source_scope" placeholder="fw-dc1"></label>
    <p class="small muted">A scoped token can only import flows into that source — recommended for exporters.</p>`, {
    submitLabel: 'Create',
    onSubmit: async (form) => {
      const f = formData(form);
      const t = await api.post('/tokens', { name: f.name, role: f.role, source_scope: f.source_scope || null });
      showTokenOnce(t);
      loadTokens();
      loadAudit();
      return false;
    },
  });
}

function showTokenOnce(t) {
  const { dlg } = openModal('Token created', html`<p>Copy the token now — it is shown <b>only once</b>.</p>
    <div class="token-once"><code id="token-value">${t.token}</code><button type="button" class="btn" id="token-copy">Copy</button></div>
    <p class="small muted" style="margin-top:10px">Exporter: <code>--api-key ${t.prefix}…</code> · HTTP: <code>X-API-Key</code> or <code>Authorization: Bearer</code>.</p>`);
  dlg.querySelector('#token-copy').onclick = async () => {
    try { await navigator.clipboard.writeText(t.token); toast('Copied', 'success'); } catch { toast('Copy failed — select the text manually', 'error'); }
  };
}

async function loadAudit() {
  const box = root && root.querySelector('#audit-list');
  if (!box) return;
  let data;
  try {
    data = await api.get('/audit', { action: auditFilter.action, actor: auditFilter.actor, limit: PAGE, offset: auditFilter.offset });
  } catch (e) { setHTML(box, emptyState('Could not load audit log', e.message)); return; }
  const { total, items } = data;
  if (!items.length) { setHTML(box, emptyState('No audit entries', auditFilter.action || auditFilter.actor ? 'Nothing matches the filter.' : 'Imports, changes and logins appear here.')); return; }
  const off = auditFilter.offset;
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="audit-table"><thead><tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Details</th><th>IP</th></tr></thead>
    <tbody>${items.map((a) => html`<tr>
      <td class="small nowrap">${fmtDate(a.at)}</td><td>${a.actor || ''}</td><td>${a.role ? html`<span class="badge">${a.role}</span>` : ''}</td>
      <td><span class="badge accent">${a.action}</span></td><td>${a.target || ''}</td>
      <td class="small muted audit-details" title="${JSON.stringify(a.details)}">${Object.entries(a.details || {}).filter(([k]) => k !== 'path' && k !== 'method').map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ') || (a.details && a.details.path) || ''}</td>
      <td class="small muted">${a.ip || ''}</td></tr>`)}</tbody></table></div>
    <div class="pager"><span>${fmtNum(off + 1)}–${fmtNum(off + items.length)} of ${fmtNum(total)}</span><span class="spacer"></span>
      <button class="btn small" id="audit-prev" ${off <= 0 ? 'disabled' : ''}>‹ Prev</button>
      <button class="btn small" id="audit-next" ${off + items.length >= total ? 'disabled' : ''}>Next ›</button></div>`);
  box.querySelector('#audit-prev').onclick = () => { auditFilter.offset = Math.max(0, off - PAGE); loadAudit(); };
  box.querySelector('#audit-next').onclick = () => { auditFilter.offset = off + PAGE; loadAudit(); };
}
