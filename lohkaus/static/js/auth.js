// Sign-in state: GET /api/v1/auth/me on start, sign-in screen (oidc mode), user box in the sidebar.
import { $, html, setHTML } from './util.js';
import { api, session, setSession, hasRole, featureOn } from './api.js';

function showSignIn(reason) {
  document.body.classList.add('signed-out');
  const el = $('#view');
  el.className = 'view';
  setHTML(el, html`<div class="signin card" id="signin">
    <img src="/static/favicon.svg" alt="" width="48" height="48">
    <h1>Lohkaus</h1>
    <p class="muted">${reason || 'Sign in with your organisation account to continue.'}</p>
    <a class="btn primary" id="signin-btn" href="/auth/login?next=${encodeURIComponent('/' + location.hash)}">Sign in</a>
  </div>`);
}

function renderUserBox() {
  const foot = document.querySelector('.sidebar-foot');
  if (!foot) return;
  let box = $('#userbox');
  if (!box) {
    box = document.createElement('div');
    box.id = 'userbox';
    box.className = 'userbox small';
    foot.prepend(box);
  }
  if (session.mode !== 'oidc') {
    setHTML(box, html`<span class="muted" title="LOHKAUS_AUTH_MODE=none">Auth off${session.api_key_required ? ' · API key for writes' : ''}</span>`);
    return;
  }
  setHTML(box, session.authenticated
    ? html`<div class="user" title="${session.email || ''}"><b>${session.user || session.email}</b> <span class="badge accent" id="user-role">${session.role || 'no role'}</span></div>
      <a class="btn ghost small" id="signout-btn" href="/auth/logout">Sign out</a>`
    : html`<a class="btn ghost small" href="/auth/login">Sign in</a>`);
}

function applyRoleClasses() {
  const b = document.body;
  ['viewer', 'analyst', 'admin'].forEach((r) => b.classList.toggle(`role-${r}`, session.role === r));
  b.classList.toggle('can-write', hasRole('analyst'));
  b.classList.toggle('can-admin', hasRole('admin'));
  // Admin view: admins only; in "none" mode always visible (it explains that auth is off).
  const adminLink = document.querySelector('#nav a[data-view="admin"]');
  if (adminLink) adminLink.hidden = Boolean(session.read_only) || !(session.mode === 'none' || hasRole('admin'));
  const egressLink = document.querySelector('#nav a[data-view="egress"]');
  if (egressLink) egressLink.hidden = !featureOn('egress');
}

/** Read-only server (public demo): say so above every view. */
function renderReadOnlyBanner() {
  document.body.classList.toggle('read-only', Boolean(session.read_only));
  if (!session.read_only || $('#readonly-banner')) return;
  const main = $('#view');
  if (!main || !main.parentNode) return;
  const el = document.createElement('div');
  el.id = 'readonly-banner';
  el.className = 'readonly-banner small';
  el.setAttribute('role', 'note');
  setHTML(el, html`<b>Read-only demo.</b> Explore the sample environment; changes are turned off.`);
  main.parentNode.insertBefore(el, main);
}

/** Resolves true when the app may render views, false when the sign-in screen is shown. */
export async function initAuth() {
  try {
    setSession(await api.get('/auth/me'));
  } catch (e) {
    console.warn('auth/me failed', e);  // old server without auth: behave like mode "none"
  }
  renderUserBox();
  applyRoleClasses();
  renderReadOnlyBanner();
  window.addEventListener('auth:required', () => showSignIn(session.authenticated
    ? 'Your session has expired. Please sign in again.' : 'Sign in to make changes.'));
  // Not signed in: sign-in screen, unless the server gives anonymous visitors a role (LOHKAUS_OIDC_ANONYMOUS_ROLE).
  if (session.mode === 'oidc' && !session.authenticated && !session.role) {
    showSignIn();
    return false;
  }
  if (session.mode === 'oidc' && !session.role) {
    showSignIn(`${session.user || 'You'} have no Lohkaus role. Ask an administrator for access.`);
    return false;
  }
  return true;
}
