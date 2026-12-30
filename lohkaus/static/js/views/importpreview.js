// Shared by the server list and CMDB imports: shows what a file would change and imports only after a confirmation.
import { api } from '../api.js';
import { html, setHTML, fmtNum, openModal } from '../util.js';

const PAGE = 100;
const text = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
const plural = (n, word) => `${fmtNum(n)} ${word}${n === 1 ? '' : 's'}`;

/** Ignored addresses of an import result, or ''. */
export const ignoredNote = (r) => (r.ignored_ips ? html`<p class="small" data-ignored>${fmtNum(r.ignored_ips)} IP address${r.ignored_ips === 1 ? '' : 'es'} ignored (0.0.0.0, 169.254.x.x or a range an admin ignores):
  <span class="muted">${r.ignored_examples.slice(0, 5).join(', ')}${r.ignored_ips > 5 ? ' …' : ''}</span></p>` : '');

/** Why a file gives fewer servers than it has rows, or ''. */
export function rowsNote(r) {
  const servers = (r.matched ?? r.updated + r.unchanged) + r.created + r.skipped;
  const why = [
    [r.repeated_rows, 'the IP address or server is on an earlier row too (each one is imported once)'],
    [r.failed, 'no valid IP address, or another error'],
    [r.ignored_rows, 'only ignored IP addresses'],
    [r.unmatched, 'matched no server'],
  ].filter(([n]) => n);
  return why.length ? html`<div class="small" data-rows><b>${plural(r.received, 'row')}</b> in the file, <b>${plural(servers, 'server')}</b>. Rows that do not add a server:
    <ul>${why.map(([n, reason]) => html`<li>${plural(n, 'row')}: ${reason}</li>`)}</ul></div>` : '';
}

const fieldLine = (f) => html`<div class="diff-line"><span class="muted">${f.field}</span>
  ${f.old === null || f.old === undefined ? '' : html`<del>${text(f.old)}</del> → `}<ins>${text(f.new)}</ins></div>`;

/**
 * Ask the server what importing `file` would do, show it, and import the ticked servers once confirmed.
 * `onDone(result)` runs after the import.
 */
export async function previewImport({ path, file, query = {}, onDone }) {
  const r = await api.upload(path, file, { ...query, dry_run: true });
  const errors = r.errors || [];
  const off = new Set();  // unticked addresses
  let filter = '';
  // A server on several differing rows: `rows` has the choices, `fields` what the chosen one (default: all combined) does.
  const items = new Map(r.changes.map((c) => [c.ip, c]));
  for (const d of r.repeated || []) items.set(d.ip, { fields: [], ...d, ...items.get(d.ip), pick: '' });
  const changes = [...items.values()];
  const repeated = changes.filter((c) => c.rows);
  for (const c of repeated) c.combined = { name: c.name, fields: c.fields };
  const imports = (c) => c.action === 'create' || c.fields.length > 0;
  let action = r.updated ? 'update' : r.created || !repeated.length ? 'create' : 'repeated';
  let page = 0;

  const pick = (c, value) => {
    c.pick = value;
    const { name, fields } = c.rows.find((x) => String(x.row) === value) || c.combined;
    Object.assign(c, { name: name || c.combined.name, fields });
  };

  const { form } = openModal('Preview import', html`
    <p id="pv-summary"><b id="pv-updated">${plural(r.updated, 'server')}</b> would be updated, <b>${fmtNum(r.created)}</b> created. <span id="pv-unchanged">${fmtNum(r.unchanged)}</span> already up to date.
      ${r.skipped ? html`${fmtNum(r.skipped)} skipped because they are already in Lohkaus.` : ''} Nothing has been saved yet.</p>
    ${rowsNote(r)}
    ${r.unmatched ? html`<p class="small" data-unmatched>${plural(r.unmatched, 'row')} matched no server by IP address or host name and will be left out${query.create_missing ? ', because they have no usable IP address' : '. To add them, tick “Create missing servers”'}:
      <span class="muted">${r.unmatched_examples.slice(0, 5).join(', ')}${r.unmatched > 5 ? ' …' : ''}</span></p>` : ''}
    ${repeated.length ? html`<div class="callout small" id="pv-repeated"><b>${fmtNum(repeated.length)} IP address${repeated.length === 1 ? '' : 'es'}</b> ${repeated.length === 1 ? 'is' : 'are'} on several rows with different values. The rows are combined and the last row wins, unless you choose one row.
      <button type="button" class="btn small">Choose rows</button></div>` : ''}
    ${ignoredNote(r)}
    ${r.new_applications.length ? html`<p class="small">New applications: <span class="muted">${r.new_applications.slice(0, 10).join(', ')}${r.new_applications.length > 10 ? ` and ${fmtNum(r.new_applications.length - 10)} more` : ''}</span></p>` : ''}
    ${errors.length ? html`<details class="small"><summary>${fmtNum(r.failed || errors.length)} rows or addresses with errors</summary><div class="errors">${errors.map((x) => `${x}\n`)}</div></details>` : ''}
    ${changes.length ? html`<div class="toolbar" style="margin:12px 0 8px">
      <label class="field">Show<select id="pv-action"><option value="update">Updated servers</option><option value="create">New servers (${fmtNum(r.created)})</option>${repeated.length ? html`<option value="repeated">On several rows (${fmtNum(repeated.length)})</option>` : ''}</select></label>
      <label class="field" style="flex:1">Search<input type="search" id="pv-search" placeholder="Name, IP address, field or value"></label></div>
      <p class="small muted">Untick a server to leave it out of the import.</p>
      <div id="pv-table"></div>` : html`<p class="muted">There is nothing to import.</p>`}`, {
    wide: true,
    submitLabel: 'Import',
    onSubmit: changes.length ? async () => {
      const rows = repeated.filter((c) => c.pick).map((c) => `${c.ip}=${c.pick}`);
      onDone(await api.upload(path, file, query, { ...(off.size ? { skip: [...off].join(' ') } : {}), ...(rows.length ? { rows: rows.join(' ') } : {}) }));
    } : undefined,
  });
  if (!changes.length) return;

  const haystack = new Map(changes.map((c) => [c, [c.ip, c.name, ...(c.rows || []).map((x) => x.name), ...[c, ...(c.rows || [])].flatMap((x) => x.fields).flatMap((f) => [f.field, f.old, f.new])]
    .filter((v) => v !== null && v !== undefined).map(text).join('\n').toLowerCase()]));
  const box = form.querySelector('#pv-table');
  const submit = form.querySelector('button[type=submit]');
  const shown = () => changes.filter((c) => (action === 'repeated' ? c.rows : c.action === action && imports(c)) && haystack.get(c).includes(filter));
  const count = () => {
    const n = changes.filter((c) => imports(c) && !off.has(c.ip)).length;
    const updated = changes.filter((c) => c.action === 'update' && imports(c)).length;
    form.querySelector('#pv-action option').textContent = `Updated servers (${fmtNum(updated)})`;
    form.querySelector('#pv-updated').textContent = plural(updated, 'server');
    form.querySelector('#pv-unchanged').textContent = fmtNum(r.unchanged + r.updated - updated);
    submit.textContent = `Import ${plural(n, 'server')}`;
    submit.disabled = !n;
  };
  const choice = (c, value, label, x) => html`<label class="check pick"><input type="radio" name="pick-${c.ip}" data-pick="${c.ip}" value="${value}" ${c.pick === value ? 'checked' : ''}>
    <span><b>${label}</b>${x.name ? ` ${x.name}` : ''}${x.fields.length ? x.fields.map(fieldLine) : html`<div class="muted">No changes</div>`}</span></label>`;
  const choices = (c) => html`${choice(c, '', 'All rows combined', c.combined)}${c.rows.map((x) => choice(c, String(x.row), `Row ${x.row}`, x))}`;
  const draw = () => {
    const list = shown();
    page = Math.min(page, Math.max(0, Math.ceil(list.length / PAGE) - 1));
    const from = page * PAGE;
    const rows = list.slice(from, from + PAGE);
    setHTML(box, html`${action === 'repeated' ? html`<label class="field inline" style="margin-bottom:8px">Choose for all listed<select id="pv-pick-all"><option value="" selected disabled>…</option><option value="combined">All rows combined</option><option value="first">First row</option><option value="last">Last row</option></select></label>` : ''}
      <div class="table-wrap" style="max-height:46vh"><table class="tbl"><thead><tr>
        <th><input type="checkbox" id="pv-all" aria-label="Select all listed servers" ${list.length && list.every((c) => !off.has(c.ip)) ? 'checked' : ''}></th><th>Server</th><th>${{ update: 'Changes', create: 'Values', repeated: 'Row to import (row 1 is the first after the header)' }[action]}</th></tr></thead>
      <tbody>${rows.map((c) => html`<tr><td><input type="checkbox" data-ip="${c.ip}" aria-label="Import ${c.name || c.ip}" ${off.has(c.ip) ? '' : 'checked'}></td>
        <td class="nowrap">${c.name ? html`<div>${c.name}</div>` : ''}<span class="mono small muted">${c.ip}</span></td><td>${action === 'repeated' ? choices(c) : c.fields.map(fieldLine)}</td></tr>`)}</tbody></table></div>
      <div class="pager"><span>${list.length ? `${fmtNum(from + 1)}–${fmtNum(from + rows.length)} of ${fmtNum(list.length)}` : 'No servers match'}</span><span class="spacer"></span>
        <button type="button" class="btn small" data-page="-1" ${page ? '' : 'disabled'}>← Prev</button>
        <button type="button" class="btn small" data-page="1" ${from + PAGE < list.length ? '' : 'disabled'}>Next →</button></div>`);
    count();
  };
  const set = (ip, on) => (on ? off.delete(ip) : off.add(ip));
  box.onchange = (e) => {
    if (e.target.id === 'pv-all') { for (const c of shown()) set(c.ip, e.target.checked); draw(); return; }
    if (e.target.id === 'pv-pick-all') {
      for (const c of shown()) pick(c, { first: String(c.rows[0].row), last: String(c.rows[c.rows.length - 1].row) }[e.target.value] || '');
      draw();
      return;
    }
    if (e.target.dataset.pick) {
      pick(items.get(e.target.dataset.pick), e.target.value);
      count();
      return;
    }
    if (e.target.dataset.ip) {
      set(e.target.dataset.ip, e.target.checked);
      box.querySelector('#pv-all').checked = shown().every((c) => !off.has(c.ip));
      count();
    }
  };
  box.onclick = (e) => {
    const b = e.target.closest('[data-page]');
    if (b) { page += Number(b.dataset.page); draw(); }
  };
  const sel = form.querySelector('#pv-action');
  sel.value = action;
  sel.onchange = () => { action = sel.value; page = 0; draw(); };
  const choose = form.querySelector('#pv-repeated button');
  if (choose) choose.onclick = () => { action = sel.value = 'repeated'; page = 0; draw(); };
  const search = form.querySelector('#pv-search');
  search.oninput = () => { filter = search.value.trim().toLowerCase(); page = 0; draw(); };
  search.onkeydown = (e) => { if (e.key === 'Enter') e.preventDefault(); };  // would submit the import
  draw();
}
