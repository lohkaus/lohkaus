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
  server_type_access: { label: 'Server type access', help: 'One-way access by server type, e.g. WEB may connect to SQL but SQL never to WEB. The two sides never share a subnet, matching observed traffic in the forbidden direction gets no allow rule, and the rulebase starts with explicit deny rules. If one application has servers of both types, run the recommendation at level “endpoint”.' },
  boundary: { label: 'Boundary (deny-first)', help: 'Traffic that must never be allowed, by label: e.g. no RDP / SMB between environments, or prod never talks to dev. The two sides never share a subnet, matching observed traffic gets no allow rule, and the rulebase starts with explicit deny rules.' },
};

/* "env=prod, zone=dmz|pci" <-> {"env": ["prod"], "zone": ["dmz", "pci"]} */
const selText = (sel) => Object.entries(sel || {}).map(([k, v]) => `${k}=${(Array.isArray(v) ? v : [v]).join('|')}`).join(', ');
function parseSel(text) {
  const out = {};
  for (const part of String(text || '').split(',').map((x) => x.trim()).filter(Boolean)) {
    const i = part.indexOf('=');
    if (i <= 0) throw new Error(`Selector “${part}” must be key=value`);
    out[part.slice(0, i).trim()] = part.slice(i + 1).split('|').map((x) => x.trim()).filter(Boolean);
  }
  return out;
}
function describeBoundary(p) {
  const parts = [];
  if (p.src && Object.keys(p.src).length || p.dst && Object.keys(p.dst).length) parts.push(`${selText(p.src) || 'anything else'} ${p.bidirectional === false ? '✕→' : '✕↔'} ${selText(p.dst) || 'anything else'}`);
  if (p.across) parts.push(`across different ${p.across}`);
  parts.push(p.services && p.services.length ? p.services.join(', ') : 'all traffic');
  return parts.join(' · ');
}

export function describeParams(kind, p = {}) {
  switch (kind) {
    case 'zone_isolation': return p.zones && p.zones.length ? `zones: ${p.zones.join(', ')}` : 'all zones';
    case 'separate': case 'together': return (p.applications || []).join(', ');
    case 'max_hosts': return `≤ ${p.max_hosts} hosts`;
    case 'deny_flow': return `${p.src_zone || '*'} ✕→ ${p.dst_zone || '*'}`;
    case 'isolate_application': return p.application || '';
    case 'environment_isolation': return p.environments && p.environments.length ? `environments: ${p.environments.join(', ')}` : 'all environments';
    case 'server_type_access': return `${(p.from || []).join(', ')} → ${(p.to || []).join(', ')} allowed, never the other way`;
    case 'boundary': return describeBoundary(p);
    default: return JSON.stringify(p);
  }
}

let root = null;

export async function render(el) {
  root = el;
  setHTML(el, html`<div class="page-head"><h1>Segmentation requirements</h1><span class="sub">Constraints the recommended subnet design must satisfy</span>
    <span class="spacer"></span><button class="btn primary" id="pol-new">+ New requirement</button></div>
    <div class="card flush" id="pol-list">${loading()}</div>
    <div id="pol-dedicated"></div>`);
  el.querySelector('#pol-new').onclick = () => policyForm(null);
  await Promise.all([load(), loadDedicated()]);
  return () => { root = null; };
}

/** Applications marked in the inventory; they count as a requirement too. */
async function loadDedicated() {
  let apps;
  try { invalidate('apps'); apps = (await getApplications()).filter((a) => a.dedicated_zone); } catch (e) { toastError(e); return; }
  const box = root && root.querySelector('#pol-dedicated');
  if (!box) return;
  setHTML(box, html`<div class="card" style="margin-top:16px"><h2>Dedicated zones</h2>
    ${apps.length ? html`<p class="muted small">Each of these applications gets a zone with no other application in it.</p>
      <div class="chips">${apps.map((a) => html`<span class="badge accent">${a.name}</span>`)}</div>` : html`<p class="muted small">No application requires a dedicated zone.</p>`}
    <p class="small"><a href="#/inventory/applications">Change this per application in Inventory →</a></p></div>`);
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

function paramsFields(kind, p, apps, zones, envs = [], types = []) {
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
    case 'server_type_access': {
      const all = Array.from(new Set([...types, ...(p.from || []), ...(p.to || [])])).sort();
      const side = (name, title) => html`<div><label class="field">${title}</label><div class="checklist">${all.length ? all.map((t) => html`<label><input type="checkbox" name="${name}" data-multi value="${t}" ${(p[name] || []).includes(t) ? 'checked' : ''}>${t}</label>`)
        : html`<span class="faint small">No server types known. Set them on CIDR mappings or endpoints in Inventory.</span>`}</div>
        <label class="field" style="margin-top:8px">Other types (comma separated)<input type="text" name="${name}_extra" placeholder="${name === 'from' ? 'WEB' : 'SQL'}"></label></div>`;
      return html`<div class="form-grid">${side('from', 'These server types')}${side('to', 'may connect to')}</div>`;
    }
    case 'boundary':
      return html`<div class="chips" id="bnd-presets" style="margin-bottom:8px"></div>
        <div class="form-grid">
        <label class="field">From (labels)<input type="text" name="b_src" value="${selText(p.src)}" placeholder="env=prod"><span class="hint">empty = anything else</span></label>
        <label class="field">To (labels)<input type="text" name="b_dst" value="${selText(p.dst)}" placeholder="env=dev|test"><span class="hint">key=value, | for alternatives, * any value, !x not x</span></label>
        <label class="field">Across label<input type="text" name="b_across" list="bnd-keys" value="${p.across || ''}" placeholder="env"><span class="hint">only between different values, e.g. env or zone</span></label>
        <label class="field">Services<input type="text" name="b_services" value="${(p.services || []).join(', ')}" placeholder="tcp/445, tcp/3389, tcp/5985-5986"><span class="hint">empty = all traffic</span></label>
        <label class="check span-2"><input type="checkbox" name="b_bidir" ${p.bidirectional === false ? '' : 'checked'}> Both directions</label></div>
        <datalist id="bnd-keys"><option value="env"><option value="zone"><option value="app"><option value="type"><option value="role"><option value="location"></datalist>`;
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
    case 'server_type_access': {
      const side = (name) => Array.from(new Set([...checked(name), ...form.elements[`${name}_extra`].value.split(',').map((s) => s.trim()).filter(Boolean)]));
      const out = { from: side('from'), to: side('to') };
      if (!out.from.length || !out.to.length) throw new Error('Choose at least one server type on both sides');
      return out;
    }
    case 'boundary': {
      const out = {
        src: parseSel(form.elements.b_src.value), dst: parseSel(form.elements.b_dst.value),
        across: form.elements.b_across.value.trim() || null,
        services: form.elements.b_services.value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean),
        bidirectional: form.elements.b_bidir.checked,
      };
      if (!Object.keys(out.src).length && !Object.keys(out.dst).length && !out.across) throw new Error('Set From / To labels or an Across label');
      return out;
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
  let zones = [], envs = [], types = [];
  try { ({ zones, environments: envs, server_types: types } = await api.get('/endpoints/names')); } catch (e) { toastError(e); }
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
    setHTML(form.querySelector('#params'), paramsFields(k, k === p.kind ? p.params || {} : {}, apps, zones, envs, types));
    const presetBox = form.querySelector('#bnd-presets');
    if (presetBox) {
      api.get('/policies/boundary-presets').then((presets) => {
        setHTML(presetBox, html`<span class="small muted">Presets:</span> ${(presets || []).map((pr, i) => html`<button type="button" class="btn small" data-preset="${i}">${pr.name}</button>`)}`);
        presetBox.onclick = (ev) => {
          const b = ev.target.closest('[data-preset]');
          if (!b) return;
          const pr = presets[Number(b.dataset.preset)];
          if (!form.elements.name.value) form.elements.name.value = pr.name;
          form.elements.b_src.value = selText(pr.params.src); form.elements.b_dst.value = selText(pr.params.dst);
          form.elements.b_across.value = pr.params.across || ''; form.elements.b_services.value = (pr.params.services || []).join(', ');
          form.elements.b_bidir.checked = pr.params.bidirectional !== false;
        };
      }).catch(() => {});
    }
    const flt = form.querySelector('.chk-filter');
    if (flt) flt.oninput = () => form.querySelectorAll('.checklist label').forEach((l) => l.classList.toggle('hidden', !l.textContent.toLowerCase().includes(flt.value.toLowerCase())));
  };
  kindSel.onchange = drawParams;
  drawParams();
}
