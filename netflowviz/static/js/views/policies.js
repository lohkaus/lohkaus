// Segmentation requirements (policies) CRUD with a kind-adaptive form.
import { api, getApplications, invalidate } from '../api.js';
import { html, setHTML, loading, emptyState, toast, toastError, openModal, confirmDialog } from '../util.js';

export const KINDS = {
  zone_isolation: { label: 'Zone isolation', help: 'Apps in each selected zone get dedicated subnets that never contain apps from another zone. Select none = all zones.' },
  separate: { label: 'Keep apart', help: 'None of the selected applications may share a subnet.' },
  together: { label: 'Keep together', help: 'The selected applications must share one subnet.' },
  max_hosts: { label: 'Max hosts per subnet', help: 'Upper bound of endpoints per subnet.' },
  deny_flow: { label: 'Deny flow between zones', help: 'Traffic that must never be allowed from one zone to another. Matching observed flows are reported as violations and get no allow rule.' },
  isolate_application: { label: 'Isolate application', help: 'The application gets a subnet of its own.' },
  environment_isolation: { label: 'Environment isolation', help: 'Subnets never mix environments: systems of each selected environment (e.g. prod vs test) only share subnets with the same environment. Select none = all environments.' },
};

export function describeParams(kind, p = {}) {
  switch (kind) {
    case 'zone_isolation': return p.zones && p.zones.length ? `zones: ${p.zones.join(', ')}` : 'all zones';
    case 'separate': case 'together': return (p.applications || []).join(', ');
    case 'max_hosts': return `≤ ${p.max_hosts} hosts`;
    case 'deny_flow': return `${p.src_zone || '*'} ✕→ ${p.dst_zone || '*'}`;
    case 'isolate_application': return p.application || '';
    case 'environment_isolation': return p.environments && p.environments.length ? `environments: ${p.environments.join(', ')}` : 'all environments';
    default: return JSON.stringify(p);
  }
}

let root = null;

export async function render(el) {
  root = el;
  setHTML(el, html`<div class="page-head"><h1>Segmentation requirements</h1><span class="sub">Constraints the recommended subnet design must satisfy</span>
    <span class="spacer"></span><button class="btn primary" id="pol-new">+ New requirement</button></div>
    <div class="card flush" id="pol-list">${loading()}</div>`);
  el.querySelector('#pol-new').onclick = () => policyForm(null);
  await load();
  return () => { root = null; };
}

async function load() {
  const box = root && root.querySelector('#pol-list');
  if (!box) return;
  let list;
  try { list = (await api.get('/policies')) || []; } catch (e) { setHTML(box, emptyState('Could not load policies', e.message)); toastError(e); return; }
  if (!list.length) {
    setHTML(box, emptyState('No segmentation requirements yet', html`Add e.g. “PCI zone isolation” or “DMZ must not reach PCI”. The optimizer honours them when you run a <a href="#/recommendations">recommendation</a>.`));
    return;
  }
  setHTML(box, html`<div class="table-wrap"><table class="tbl" id="pol-table"><thead><tr><th style="width:70px">Enabled</th><th>Name</th><th>Kind</th><th>Parameters</th><th>Description</th><th></th></tr></thead>
    <tbody>${list.map((p) => html`<tr class="${p.enabled ? '' : 'faint'}">
      <td><label class="check"><input type="checkbox" data-toggle="${p.id}" ${p.enabled ? 'checked' : ''} aria-label="Enabled"></label></td>
      <td><b>${p.name}</b></td><td><span class="badge accent">${KINDS[p.kind]?.label || p.kind}</span></td>
      <td class="small">${describeParams(p.kind, p.params)}</td><td class="small muted">${p.description || ''}</td>
      <td class="nowrap right"><button class="btn small" data-edit="${p.id}">Edit</button> <button class="btn small danger" data-del="${p.id}">Delete</button></td></tr>`)}</tbody></table></div>`);
  box.onclick = async (e) => {
    const ed = e.target.closest('[data-edit]'), del = e.target.closest('[data-del]');
    if (ed) policyForm(list.find((p) => String(p.id) === ed.dataset.edit));
    if (del) {
      const p = list.find((x) => String(x.id) === del.dataset.del);
      if (!p || !(await confirmDialog(`Delete requirement “${p.name}”?`))) return;
      try { await api.del(`/policies/${p.id}`); toast('Requirement deleted', 'success'); load(); } catch (err) { toastError(err); }
    }
  };
  box.querySelectorAll('[data-toggle]').forEach((cb) => {
    cb.onchange = async () => {
      try { await api.patch(`/policies/${cb.dataset.toggle}`, { enabled: cb.checked }); toast(cb.checked ? 'Enabled' : 'Disabled', 'success'); load(); }
      catch (err) { cb.checked = !cb.checked; toastError(err); }
    };
  });
}

function paramsFields(kind, p, apps, zones, envs = []) {
  const appChecks = (sel) => html`<input type="search" class="chk-filter" placeholder="Filter applications…" style="margin-bottom:6px;width:100%">
    <div class="checklist">${apps.length ? apps.map((a) => html`<label title="${a.name}"><input type="checkbox" name="applications" data-multi value="${a.name}" ${sel.includes(a.name) ? 'checked' : ''}>${a.name}${a.zone ? html` <span class="faint small">· ${a.zone}</span>` : ''}</label>`) : html`<span class="faint small">No applications known yet.</span>`}</div>`;
  const zoneInput = (name, val) => html`<input type="text" name="${name}" list="pol-zones" value="${val || ''}" placeholder="zone name">`;
  switch (kind) {
    case 'zone_isolation': {
      const sel = p.zones || [];
      const all = Array.from(new Set([...zones, ...sel])).sort();
      return html`<label class="field">Zones</label><div class="checklist">${all.length ? all.map((z) => html`<label><input type="checkbox" name="zones" data-multi value="${z}" ${sel.includes(z) ? 'checked' : ''}>${z}</label>`) : html`<span class="faint small">No zones known — set zones on applications in Inventory.</span>`}</div>
        <label class="field" style="margin-top:8px">Additional zones (comma separated)<input type="text" name="zones_extra" placeholder="pci, dmz"></label>`;
    }
    case 'environment_isolation': {
      const sel = p.environments || [];
      const all = Array.from(new Set([...envs, ...sel])).sort();
      return html`<label class="field">Environments</label><div class="checklist" id="env-checks">${all.length ? all.map((z) => html`<label><input type="checkbox" name="environments" data-multi value="${z}" ${sel.includes(z) ? 'checked' : ''}>${z}</label>`) : html`<span class="faint small">No environments known — import a server list or set environments on applications.</span>`}</div>
        <label class="field" style="margin-top:8px">Additional environments (comma separated)<input type="text" name="environments_extra" placeholder="prod, test"></label>`;
    }
    case 'separate':
    case 'together':
      return html`<label class="field">Applications (select at least two)</label>${appChecks(p.applications || [])}`;
    case 'max_hosts':
      return html`<label class="field">Max hosts per subnet<input type="number" name="max_hosts" min="1" required value="${p.max_hosts ?? 200}"></label>`;
    case 'deny_flow':
      return html`<div class="form-grid"><label class="field">From zone${zoneInput('src_zone', p.src_zone)}</label><label class="field">To zone${zoneInput('dst_zone', p.dst_zone)}</label></div>`;
    case 'isolate_application':
      return html`<label class="field">Application<select name="application" required><option value="">— choose —</option>${apps.map((a) => html`<option ${a.name === p.application ? 'selected' : ''}>${a.name}</option>`)}</select></label>`;
    default:
      return '';
  }
}

function collectParams(kind, form) {
  const checked = (name) => Array.from(form.querySelectorAll(`input[name="${name}"]:checked`)).map((i) => i.value);
  switch (kind) {
    case 'zone_isolation': {
      const extra = (form.elements.zones_extra?.value || '').split(',').map((s) => s.trim()).filter(Boolean);
      return { zones: Array.from(new Set([...checked('zones'), ...extra])) };
    }
    case 'environment_isolation': {
      const extra = (form.elements.environments_extra?.value || '').split(',').map((s) => s.trim()).filter(Boolean);
      return { environments: Array.from(new Set([...checked('environments'), ...extra])) };
    }
    case 'separate':
    case 'together': {
      const a = checked('applications');
      if (a.length < 2) throw new Error('Select at least two applications');
      return { applications: a };
    }
    case 'max_hosts': return { max_hosts: Number(form.elements.max_hosts.value) };
    case 'deny_flow': {
      const s = form.elements.src_zone.value.trim(), d = form.elements.dst_zone.value.trim();
      if (!s || !d) throw new Error('Both zones are required');
      return { src_zone: s, dst_zone: d };
    }
    case 'isolate_application': {
      const a = form.elements.application.value;
      if (!a) throw new Error('Choose an application');
      return { application: a };
    }
    default: return {};
  }
}

async function policyForm(policy) {
  let apps = [];
  try { invalidate('apps'); apps = await getApplications(); } catch (e) { toastError(e); }
  apps = apps.slice().sort((a, b) => a.name.localeCompare(b.name));
  const zones = Array.from(new Set(apps.map((a) => a.zone).filter(Boolean))).sort();
  const envs = new Set(apps.map((a) => a.environment).filter(Boolean));
  try {
    const eps = await api.get('/endpoints', { limit: 2000 });
    for (const e of eps.items || []) { if (e.effective_environment) envs.add(e.effective_environment); if (e.effective_zone && !zones.includes(e.effective_zone)) zones.push(e.effective_zone); }
  } catch { /* app values only */ }
  zones.sort();
  const p = policy || { kind: 'zone_isolation', params: {}, enabled: true };
  const { form } = openModal(policy ? `Edit requirement` : 'New segmentation requirement', html`
    <div class="form-grid">
      <label class="field">Name *<input type="text" name="name" required value="${p.name || ''}" placeholder="e.g. PCI isolation"></label>
      <label class="field">Kind<select name="kind">${Object.entries(KINDS).map(([k, v]) => html`<option value="${k}" ${k === p.kind ? 'selected' : ''}>${v.label}</option>`)}</select></label>
      <div class="span-2 hint" id="kind-help"></div>
      <div class="span-2" id="params"></div>
      <label class="field span-2">Description<input type="text" name="description" value="${p.description || ''}"></label>
      <label class="check span-2"><input type="checkbox" name="enabled" ${p.enabled !== false ? 'checked' : ''}> Enabled</label>
    </div>
    <datalist id="pol-zones">${zones.map((z) => html`<option value="${z}">`)}</datalist>`, {
    wide: true,
    onSubmit: async (f) => {
      const kind = f.elements.kind.value;
      const payload = {
        name: f.elements.name.value.trim(), kind, params: collectParams(kind, f),
        description: f.elements.description.value.trim() || null, enabled: f.elements.enabled.checked,
      };
      if (policy) await api.patch(`/policies/${policy.id}`, payload);
      else await api.post('/policies', payload);
      toast(policy ? 'Requirement updated' : 'Requirement created', 'success');
      invalidate();
      load();
    },
  });
  const kindSel = form.elements.kind;
  const drawParams = () => {
    const k = kindSel.value;
    form.querySelector('#kind-help').textContent = KINDS[k]?.help || '';
    setHTML(form.querySelector('#params'), paramsFields(k, k === p.kind ? p.params || {} : {}, apps, zones, Array.from(envs)));
    const flt = form.querySelector('.chk-filter');
    if (flt) flt.oninput = () => form.querySelectorAll('.checklist label').forEach((l) => l.classList.toggle('hidden', !l.textContent.toLowerCase().includes(flt.value.toLowerCase())));
  };
  kindSel.onchange = drawParams;
  drawParams();
}
