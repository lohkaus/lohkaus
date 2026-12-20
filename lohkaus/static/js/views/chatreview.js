// Review a recommendation in a Claude chat or a coding agent instead of with a server-side API key.
// Two ways: a short-lived MCP link (admin) that Claude, Claude Code, Codex, OpenCode, ... connect to, or
// copy the prompt into any chat and paste the JSON answer back. Both end as a new recommendation.
import { api, hasRole } from '../api.js';
import { html, setHTML, openModal, toast, toastError, copyText, fmtDate } from '../util.js';

const TTLS = [[30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [480, '8 hours'], [1440, '24 hours']];

/** Setup commands for one chat link, per client. */
export function linkSnippets(link) {
  const u = link.mcp_url;
  return [
    ['claude.ai / Claude Desktop', `Settings → Connectors → Add custom connector → URL:\n${u}`],
    ['Claude Code', `claude mcp add --transport http lohkaus "${u}"`],
    ['Codex (~/.codex/config.toml)', `[mcp_servers.lohkaus]\nurl = "${u}"`],
    ['OpenCode (opencode.json)', JSON.stringify({ mcp: { lohkaus: { type: 'remote', url: u, oauth: false } } }, null, 2)],
    ['Any MCP client (Streamable HTTP)', `URL: ${link.mcp_endpoint}\nHeader: Authorization: Bearer ${link.token}`],
  ];
}

const ASK = 'Review the Lohkaus subnet recommendation with the lohkaus tools and submit your review.';

export function openChatReview(rec, onCreated) {
  const admin = hasRole('admin');
  const { dlg } = openModal(`Review “${rec.name}” in Claude chat`, html`
    <p class="small muted" style="margin-top:0">No API key on the server needed. The review goes through the same constraint checks as the built-in AI review and is saved as a new recommendation.</p>
    <h3>1. Connect Claude or a coding agent (MCP)</h3>
    ${admin ? html`<p class="small">Creates a link that only reads this review context and submits reviews, and stops working when it expires.
      Claude in the browser needs a URL its servers can reach; a coding agent (Claude Code, Codex, OpenCode, …) running inside your network can use an internal URL.</p>
      <div class="toolbar"><label class="field">Valid for<select id="cr-ttl">${TTLS.map(([v, l]) => html`<option value="${v}" ${v === 60 ? 'selected' : ''}>${l}</option>`)}</select></label>
        <button type="button" class="btn primary" id="cr-link">Create link</button></div>
      <div id="cr-link-out"></div>`
    : html`<p class="small muted">An admin can create an MCP link for this recommendation (Admin → Chat links, or this dialog).</p>`}
    <h3 style="margin-top:16px">2. Or copy and paste</h3>
    <p class="small">For a chat that can't reach this server: copy the prompt into any Claude chat, then paste Claude's JSON answer here.</p>
    <div class="toolbar"><button type="button" class="btn" id="cr-copy">⧉ Copy prompt</button><span class="small muted" id="cr-copy-info"></span></div>
    <textarea class="rules-text write-only" id="cr-answer" spellcheck="false" placeholder="Paste Claude's answer (the JSON object) here" style="min-height:120px"></textarea>
    <div class="toolbar write-only" style="margin-top:8px"><span class="spacer"></span><button type="button" class="btn primary" id="cr-submit">Save as recommendation</button></div>`, { wide: true });

  const linkBtn = dlg.querySelector('#cr-link');
  if (linkBtn) linkBtn.onclick = async () => {
    linkBtn.disabled = true;
    try {
      const link = await api.post('/ai/chat-links', { recommendation_id: rec.id, ttl_minutes: Number(dlg.querySelector('#cr-ttl').value) });
      showLink(dlg.querySelector('#cr-link-out'), link);
    } catch (e) { toastError(e); } finally { linkBtn.disabled = false; }
  };

  let prompt = null;
  dlg.querySelector('#cr-copy').onclick = async () => {
    const info = dlg.querySelector('#cr-copy-info');
    try {
      if (!prompt) { info.textContent = 'Preparing…'; prompt = (await api.get('/ai/chat-prompt', { recommendation_id: rec.id })).prompt; }
      const ok = await copyText(prompt);
      info.textContent = ok ? `Copied (${Math.round(prompt.length / 1024)} KB). Paste it into a new chat.` : 'Copy failed';
    } catch (e) { info.textContent = ''; toastError(e); }
  };

  dlg.querySelector('#cr-submit').onclick = async (ev) => {
    const text = dlg.querySelector('#cr-answer').value.trim();
    if (!text) { toast('Paste Claude\'s answer first', 'error'); return; }
    ev.target.disabled = true;
    try {
      const out = await api.post('/ai/chat-review', { recommendation_id: rec.id, response: text });
      toast(out.status === 'failed' ? `Review failed: ${out.error}` : 'Review saved as a new recommendation', out.status === 'failed' ? 'error' : 'success');
      dlg.close();
      if (onCreated) onCreated(out.id);
    } catch (e) { toastError(e); } finally { ev.target.disabled = false; }
  };
}

function showLink(box, link) {
  const snippets = linkSnippets(link);
  setHTML(box, html`<div class="card note" style="margin-top:10px">
    <p class="small" style="margin-top:0">Copy it now: the link is shown <b>only once</b>. Expires ${fmtDate(link.expires_at)}.</p>
    <div class="token-once"><code>${link.mcp_url}</code><button type="button" class="btn" data-copy="-1">Copy</button></div>
    ${snippets.map(([label, text], i) => html`<div style="margin-top:10px"><div class="small"><b>${label}</b></div>
      <div class="token-once"><code style="white-space:pre-wrap">${text}</code><button type="button" class="btn small" data-copy="${i}">Copy</button></div></div>`)}
    <p class="small" style="margin-bottom:0;margin-top:10px">Then ask: <i>“${ASK}”</i></p></div>`);
  box.onclick = async (e) => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    const i = Number(b.dataset.copy);
    toast((await copyText(i < 0 ? link.mcp_url : snippets[i][1])) ? 'Copied' : 'Copy failed', 'success');
  };
}
