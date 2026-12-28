// Entry point: hash router, theme + API key handling.
import { $, $$, html, setHTML, toast, toastError, openModal } from './util.js';
import { api, getApiKey, setApiKey, featureOn } from './api.js';
import * as summary from './views/summary.js';
import * as overview from './views/overview.js';
import * as flowmap from './views/flowmap.js';
import * as flows from './views/flows.js';
import * as importer from './views/import.js';
import * as inventory from './views/inventory.js';
import * as policies from './views/policies.js';
import * as recommendations from './views/recommendations.js';
import * as admin from './views/admin.js';
import * as rulesView from './views/rules.js';
import * as plansView from './views/plans.js';
import * as egressView from './views/egress.js';
import * as lbView from './views/loadbalancers.js';
import * as exposureView from './views/exposure.js';
import * as regionsView from './views/regions.js';
import * as riskView from './views/risk.js';
import { initAuth } from './auth.js';

const VIEWS = { summary, overview, map: flowmap, flows, import: importer, inventory, policies, recommendations };
VIEWS.admin = admin;  // API tokens + audit log (admins; see auth.js)
VIEWS.rules = rulesView;  // existing firewall ruleset analysis (views/rules.js)
VIEWS.plans = plansView;  // user-driven re-subnetting (views/plans.js)
VIEWS.loadbalancers = lbView;  // load balancer / reverse proxy configs (views/loadbalancers.js)
VIEWS.regions = regionsView;  // data centres / cloud regions and region migration (views/regions.js)
VIEWS.risk = riskView;  // risky ports crossing borders, host scores, vulnerability scans, blast radius (views/risk.js)
VIEWS.exposure = exposureView;  // internet exposure mapped to load balancer rules (views/exposure.js)
VIEWS.egress = egressView;  // internet egress by FQDN (views/egress.js); hidden when the server turns it off
let cleanup = null;
let current = null;

function parseHash() {
  const h = location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart] = h.split('?');
  const parts = pathPart.split('/').filter(Boolean).map(decodeURIComponent);
  const query = Object.fromEntries(new URLSearchParams(queryPart || ''));
  return { name: parts[0] || 'summary', args: parts.slice(1), query };
}

async function route() {
  const { name, args, query } = parseHash();
  const enabled = name in VIEWS && !(name === 'egress' && !featureOn('egress'));
  const view = enabled ? VIEWS[name] : summary;
  const key = enabled ? name : 'summary';
  $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === key));
  // views may handle sub-route changes in place (e.g. recommendation id)
  if (current === view && view.update && view.update(args, query) !== false) return;
  if (cleanup) { try { cleanup(); } catch (e) { console.warn(e); } cleanup = null; }
  current = view;
  const el = $('#view');
  el.className = 'view' + (view.fullBleed ? ' full' : '');
  setHTML(el, '');
  try {
    cleanup = (await view.render(el, args, query)) || null;
  } catch (e) {
    console.warn(e);
    toastError(e);
  }
}

/* Theme: follows OS unless the user toggled; stored in localStorage. */
function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
  window.dispatchEvent(new CustomEvent('themechange'));
}
function effectiveTheme() {
  return document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
}

/* Server version at the bottom of the sidebar; stays hidden if it can't be read. */
async function showVersion() {
  try {
    const { version } = await api.get('/health');
    if (!version) return;
    const el = $('#app-version');
    el.textContent = `v${version}`;
    el.hidden = false;
  } catch (e) { console.warn('version not available', e); }
}

function init() {
  applyTheme(localStorage.getItem('lohkaus.theme'));
  $('#theme-toggle').onclick = () => {
    const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
    localStorage.setItem('lohkaus.theme', next);
    applyTheme(next);
  };
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => window.dispatchEvent(new CustomEvent('themechange')));
  $('#apikey-btn').onclick = () => {
    openModal('API key', html`<p class="muted">Only needed when the server sets <code>LOHKAUS_API_KEY</code>.
      It is sent as <code>X-API-Key</code> on write requests and stored in this browser only.</p>
      <label class="field">API key<input type="password" name="key" autocomplete="off" value="${getApiKey()}"></label>`, {
      onSubmit: (form) => { setApiKey(form.elements.key.value.trim()); toast('API key saved', 'success'); },
    });
  };
  if (typeof window.cytoscape !== 'function') toast('Graph library failed to load (static/vendor/cytoscape.min.js)', 'error');
  window.addEventListener('hashchange', route);
  showVersion();
  initAuth().then((ok) => { if (ok) route(); });
}

init();
