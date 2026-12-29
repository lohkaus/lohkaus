// Small DOM / formatting helpers. Every dynamic value goes through esc() via the html`` tag.

export class Raw {
  constructor(s) { this.s = s; }
  toString() { return this.s; }
}
export const raw = (s) => new Raw(String(s));

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
export function esc(v) {
  if (v === null || v === undefined) return '';
  return String(v).replace(/[&<>"'`]/g, (c) => ESC[c]);
}

function render(v) {
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(render).join('');
  if (v === null || v === undefined || v === false) return '';
  return esc(v);
}

/** Tagged template: interpolations are escaped unless they are Raw (or arrays of Raw from html``). */
export function html(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += render(vals[i]) + strings[i + 1];
  return new Raw(out);
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function setHTML(el, content) { el.innerHTML = String(content); return el; }

export function fmtNum(n) {
  if (n === null || n === undefined || n === '') return '–';
  const x = Number(n);
  if (!isFinite(x)) return String(n);
  return x.toLocaleString('en-US');
}
export function fmtCompact(n) {
  const x = Number(n || 0);
  if (Math.abs(x) < 1000) return String(Math.round(x));
  const units = ['k', 'M', 'G', 'T'];
  let v = x, i = -1;
  while (Math.abs(v) >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return (v >= 100 ? v.toFixed(0) : v.toFixed(1)).replace(/\.0$/, '') + units[i];
}
export function fmtBytes(n) {
  let x = Number(n || 0);
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return (i === 0 ? String(x) : x.toFixed(x >= 100 ? 0 : 1)) + ' ' + units[i];
}
export function fmtPct(r, digits = 1) {
  if (r === null || r === undefined || !isFinite(Number(r))) return '–';
  return (Number(r) * 100).toFixed(digits) + '%';
}
export function fmtDate(s) {
  if (!s) return '–';
  const d = new Date(s);
  if (isNaN(d)) return String(s);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}
export function fmtPort(p, proto, end) {
  if (p === null || p === undefined || p === -1 || p === '') return proto ? String(proto) : 'any';
  const port = end !== null && end !== undefined && end !== p ? `${p}-${end}` : String(p);
  return proto ? `${proto}/${port}` : port;
}

export function debounce(fn, ms = 250) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

export function download(filename, content, mime = 'text/plain') {
  const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}

/* ---------- Toasts ---------- */
export function toast(message, kind = 'info', timeout = 5000) {
  const box = document.getElementById('toasts');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  setHTML(el, html`<div class="msg">${message}</div><button type="button" aria-label="Dismiss">×</button>`);
  el.querySelector('button').onclick = () => el.remove();
  box.appendChild(el);
  if (timeout) setTimeout(() => el.remove(), kind === 'error' ? timeout * 2 : timeout);
}
export const toastError = (e) => toast(e && e.message ? e.message : String(e), 'error');

/* ---------- Generic snippets ---------- */
export const loading = (text = 'Loading…') => html`<div class="loading"><div class="spinner"></div>${text}</div>`;
export function emptyState(title, hint) {
  return html`<div class="empty"><div class="big">∅</div><div><b>${title}</b></div>${hint ? html`<div class="small" style="margin-top:4px">${hint}</div>` : ''}</div>`;
}
export function actionBadge(a) {
  const k = ['allow', 'deny'].includes(a) ? a : 'unknown';
  return html`<span class="badge ${k}">${a || 'unknown'}</span>`;
}

/** Server name linked to its row in Inventory → Endpoints; plain text when only the address (or neither) is known. */
export const serverLink = (ip, name) => (ip && name && name !== ip
  ? html`<a href="#/inventory/endpoints?ip=${encodeURIComponent(ip)}" title="${ip}: open in Inventory → Endpoints">${name}</a>` : html`${name || ip}`);

/* ---------- Modal dialog ---------- */
export function openModal(title, bodyContent, { submitLabel = 'Save', onSubmit, wide = false } = {}) {
  const dlg = document.getElementById('modal');
  dlg.style.width = wide ? 'min(820px, calc(100vw - 32px))' : '';
  setHTML(dlg, html`<form method="dialog" class="modal-form">
    <div class="modal-head"><h2>${title}</h2><button type="button" class="btn ghost small" data-close aria-label="Close">✕</button></div>
    <div class="modal-body">${bodyContent}</div>
    <div class="form-actions"><button type="button" class="btn" data-close>Cancel</button>
      ${onSubmit ? html`<button type="submit" class="btn primary">${submitLabel}</button>` : ''}</div>
  </form>`);
  const form = dlg.querySelector('form');
  dlg.querySelectorAll('[data-close]').forEach((b) => (b.onclick = () => dlg.close()));
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    if (!onSubmit) return dlg.close();
    const btn = form.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const keep = await onSubmit(form);
      if (keep !== false) dlg.close();
    } catch (e) {
      toastError(e);
    } finally {
      btn.disabled = false;
    }
  };
  dlg.showModal();
  return { dlg, form };
}

export function confirmDialog(message, { okLabel = 'Delete', danger = true } = {}) {
  return new Promise((resolve) => {
    const dlg = document.getElementById('modal');
    dlg.style.width = 'min(440px, calc(100vw - 32px))';
    setHTML(dlg, html`<div class="modal-head"><h2>Please confirm</h2></div>
      <div class="modal-body"><p>${message}</p></div>
      <div class="form-actions"><button type="button" class="btn" data-no>Cancel</button>
      <button type="button" class="btn ${danger ? 'danger' : 'primary'}" data-yes>${okLabel}</button></div>`);
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } dlg.close(); };
    dlg.querySelector('[data-no]').onclick = () => finish(false);
    dlg.querySelector('[data-yes]').onclick = () => finish(true);
    dlg.addEventListener('close', () => finish(false), { once: true });
    dlg.showModal();
  });
}

/** Read a <form> into a plain object (checkboxes → booleans, number inputs → numbers / null). */
export function formData(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name || el.disabled) continue;
    if (el.type === 'checkbox') {
      if (el.dataset.multi !== undefined) {
        (out[el.name] ||= []);
        if (el.checked) out[el.name].push(el.value);
      } else out[el.name] = el.checked;
    } else if (el.type === 'number') out[el.name] = el.value === '' ? null : Number(el.value);
    else if (el.tagName === 'SELECT' && el.multiple) out[el.name] = Array.from(el.selectedOptions).map((o) => o.value);
    else out[el.name] = el.value.trim();
  }
  return out;
}

/* ---------- Colour helpers ---------- */
export function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
export const SERIES_VARS = ['--series-1', '--series-2', '--series-3', '--series-4', '--series-5', '--series-6', '--series-7', '--series-8'];

/**
 * Stable categorical colouring: keys sorted, first 8 get fixed palette slots in order, rest fold to "other".
 * Returns {colorOf(key), entries: [[key, color]], other: bool}
 */
export function categoricalScale(keys) {
  const uniq = Array.from(new Set(keys.filter((k) => k !== null && k !== undefined && k !== ''))).sort((a, b) => String(a).localeCompare(String(b)));
  const palette = SERIES_VARS.map(cssVar);
  const other = cssVar('--series-other');
  const map = new Map();
  uniq.forEach((k, i) => map.set(k, i < palette.length ? palette[i] : other));
  return {
    colorOf: (k) => (map.has(k) ? map.get(k) : other),
    entries: uniq.slice(0, palette.length).map((k) => [k, map.get(k)]),
    folded: Math.max(0, uniq.length - palette.length),
    other,
  };
}

/* Tags are a JSON object on the API ({"pci": true, "team": "shop"}); tolerate lists/strings too. */
export function tagList(tags) {
  if (!tags) return [];
  if (Array.isArray(tags)) return tags.map(String);
  if (typeof tags === 'object') return Object.entries(tags).map(([k, v]) => (v === true || v === '' || v === null ? k : `${k}=${v}`));
  return String(tags).split(',').map((s) => s.trim()).filter(Boolean);
}
export function parseTags(text) {
  const out = {};
  for (const part of String(text || '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    else out[part] = true;
  }
  return out;
}
