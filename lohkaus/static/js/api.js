// Thin client for the Lohkaus REST API (/api/v1). See docs/API.md.

const BASE = '/api/v1';
const KEY_STORAGE = 'lohkaus.apiKey';

export function getApiKey() { return localStorage.getItem(KEY_STORAGE) || ''; }
export function setApiKey(k) { if (k) localStorage.setItem(KEY_STORAGE, k); else localStorage.removeItem(KEY_STORAGE); }

/* Who is signed in: filled from GET /api/v1/auth/me on start (see app.js). */
export const session = { mode: 'none', authenticated: false, role: 'admin', user: null };
const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
export function setSession(me) { Object.assign(session, me || {}); }
/** Optional features the server has turned on (GET /auth/me "features"); an old server has none. */
export function featureOn(name) { return Boolean(session.features && session.features[name]); }
/** True when the current user has at least `role` (viewer < analyst < admin). */
export function hasRole(role) { return session.role != null && ROLE_RANK[session.role] >= ROLE_RANK[role]; }

export class ApiError extends Error {
  constructor(message, status, body) { super(message); this.status = status; this.body = body; }
}

function qs(query) {
  if (!query) return '';
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue;
    p.append(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

export function url(path, query) { return BASE + path + qs(query); }

function describeError(status, body) {
  if (body && typeof body === 'object') {
    const d = body.detail ?? body.message ?? body.error;
    if (typeof d === 'string') return d;
    if (Array.isArray(d)) {
      return d.map((x) => (x && x.msg ? `${(x.loc || []).filter((l) => l !== 'body').join('.')}: ${x.msg}` : JSON.stringify(x))).join('\n');
    }
    if (d && typeof d.message === 'string') return [d.message, ...(d.warnings || []).slice(0, 3)].join('\n');
    if (d) return JSON.stringify(d);
  }
  if (typeof body === 'string' && body.trim()) return body.slice(0, 300);
  return `HTTP ${status}`;
}

/**
 * request(method, path, {query, json, form, body, text, blob})
 * Returns parsed JSON, text (if text:true or non-JSON response), a Blob (blob:true) or null for 204.
 */
export async function request(method, path, opts = {}) {
  const headers = {};
  let body;
  if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
  else if (opts.form) body = opts.form;
  else if (opts.body !== undefined) body = opts.body;
  const key = getApiKey();  // legacy key or an nfv_ API token
  if (key && (method !== 'GET' || session.mode === 'oidc')) headers['X-API-Key'] = key;
  let res;
  try {
    res = await fetch(url(path, opts.query), { method, headers, body });
  } catch (e) {
    throw new ApiError(`Network error: cannot reach the API (${e.message})`, 0, null);
  }
  if (res.status === 204) return null;
  if (opts.blob && res.ok) return res.blob();
  const ctype = res.headers.get('content-type') || '';
  const payload = ctype.includes('application/json') && !opts.text ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    const msg = describeError(res.status, payload);
    if (res.status === 401 && session.mode === 'oidc') {
      window.dispatchEvent(new CustomEvent('auth:required'));  // app.js shows the sign-in screen
      throw new ApiError(session.authenticated ? 'Your session has expired — please sign in again' : 'Sign in to make changes', 401, payload);
    }
    if (res.status === 403 && session.mode === 'oidc') {
      throw new ApiError(`Your role (${session.role || 'none'}) can't do this: ${msg}`, 403, payload);
    }
    const hint = res.status === 401 || res.status === 403 ? ' — set an API key (sidebar → API key)' : '';
    throw new ApiError(`${method} ${path}: ${msg}${hint}`, res.status, payload);
  }
  return payload;
}

export const api = {
  get: (p, query, o = {}) => request('GET', p, { ...o, query }),
  post: (p, json, query) => request('POST', p, { json, query }),
  patch: (p, json) => request('PATCH', p, { json }),
  put: (p, json) => request('PUT', p, { json }),
  del: (p, query) => request('DELETE', p, { query }),
  upload: (p, file, query, fields = {}) => {
    const fd = new FormData();
    for (const [k, v] of Object.entries(fields)) fd.append(k, v);
    for (const f of Array.isArray(file) ? file : [file]) fd.append('file', f, f.relPath || f.name);
    return request('POST', p, { form: fd, query });
  },
};

/* Small cache for lists many views need (apps, sources). Invalidate after writes. */
const cache = new Map();
export async function cached(key, loader, ttl = 15000) {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.t < ttl) return hit.p;
  const p = loader();
  cache.set(key, { t: Date.now(), p });
  p.catch(() => cache.delete(key));
  return p;
}
export function invalidate(...keys) { if (!keys.length) cache.clear(); else keys.forEach((k) => cache.delete(k)); }

export const getApplications = () => cached('apps', () => api.get('/applications'));
export const getSources = () => cached('sources', () => api.get('/sources'));
