// Sign-in state: GET /api/v1/auth/me on start, sign-in screen (oidc mode), user box in the sidebar.
import { $, html, setHTML } from './util.js';
import { api, session, setSession, hasRole, featureOn } from './api.js';

function showSignIn(reason) {
  document.body.classList.add('signed-out');
  const el = $('#view');
  el.className = 'view';
  setHTML(el, html`<div class="signin card" id="signin">
    <img src="/static/favicon.svg" alt="" width="48" height="48">
    <h1>Netflow Visualizer</h1>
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
    setHTML(box, html`<span class="muted" title="NETFLOWVIZ_AUTH_MODE=none">Auth off${session.api_key_required ? ' · API key for writes' : ''}</span>`);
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
  if (adminLink) adminLink.hidden = !(session.mode === 'none' || hasRole('admin'));
  const egressLink = document.querySelector('#nav a[data-view="egress"]');
  if (egressLink) egressLink.hidden = !featureOn('egress');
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
  window.addEventListener('auth:required', () => showSignIn('Your session has expired. Please sign in again.'));
  if (session.mode === 'oidc' && !session.authenticated) {
    showSignIn();
    return false;
  }
  if (session.mode === 'oidc' && !session.role) {
    showSignIn(`${session.user || 'You'} have no Netflow Visualizer role. Ask an administrator for access.`);
    return false;
  }
  return true;
}
