// Migration plan card (Recommendations view): phased waves from the current to the proposed subnets.
import { api } from '../api.js';
import { html, setHTML, fmtNum, fmtCompact, fmtDate, fmtPort, emptyState, toast, toastError, download } from '../util.js';

const OPTS_KEY = 'netflowviz.migration.opts';

function loadOpts() {
  try { return { max_apps_per_wave: 5, max_endpoints_per_wave: 50, infrastructure_last: true, use_ai: false, ...JSON.parse(localStorage.getItem(OPTS_KEY) || '{}') }; } catch { return { max_apps_per_wave: 5, max_endpoints_per_wave: 50, infrastructure_last: true, use_ai: false }; }
}

/** Render the migration plan card for recommendation `rec` into `el`. */
export function renderMigration(el, rec) {
  const state = { plan: (rec.result || {}).migration_plan || null, wave: 0 };
  const o = loadOpts();
  setHTML(el, html`<div class="card mig-card" id="migration-plan">
    <div class="card-head"><h2>Migration plan</h2><span class="muted small">phased waves from today's subnets to this design</span><span class="spacer"></span>
      <span id="mig-badge"></span>
      <div class="btn-group" id="mig-dl" hidden><button class="btn small" id="mig-md">⇩ Markdown</button><button class="btn small" id="mig-csv">⇩ CSV</button></div></div>
    <form id="mig-form" class="toolbar mig-form" autocomplete="off">
      <label class="field">Max apps / wave<input type="number" name="max_apps_per_wave" min="1" max="1000" value="${o.max_apps_per_wave}"></label>
      <label class="field">Max endpoints / wave<input type="number" name="max_endpoints_per_wave" min="1" max="100000" value="${o.max_endpoints_per_wave}"></label>
      <label class="check" title="DNS, LDAP, syslog, monitoring and other shared services move in dedicated final waves"><input type="checkbox" name="infrastructure_last" ${o.infrastructure_last ? 'checked' : ''}> Shared infrastructure last</label>
      <label class="check" title="Ask the configured AI backend to review the wave order; applied only if every flow stays permitted"><input type="checkbox" name="use_ai" ${o.use_ai ? 'checked' : ''}> Review with AI</label>
      <button class="btn primary" type="submit" id="mig-run">Generate plan</button>
    </form>
    <div id="mig-body"></div>
  </div>`);

  const body = el.querySelector('#mig-body');
  const draw = () => {
    const plan = state.plan;
    el.querySelector('#mig-dl').hidden = !plan;
    setHTML(el.querySelector('#mig-badge'), plan ? validationBadge(plan.validation) : '');
    if (!plan) {
      setHTML(body, emptyState('No migration plan yet', 'Generate an ordered, dependency-aware plan: waves of applications to re-address, the temporary firewall rules each wave needs and rollback notes.'));
      return;
    }
    setHTML(body, planView(plan, state.wave));
    body.querySelectorAll('.mig-step').forEach((b) => { b.onclick = () => { state.wave = Number(b.dataset.wave); draw(); }; });
    const more = body.querySelector('#mig-warn-more');
    if (more) more.onclick = () => { body.querySelectorAll('.mig-warn.hidden').forEach((x) => x.classList.remove('hidden')); more.remove(); };
  };

  el.querySelector('#mig-form').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const opts = {
      max_apps_per_wave: Number(f.elements.max_apps_per_wave.value) || 5,
      max_endpoints_per_wave: Number(f.elements.max_endpoints_per_wave.value) || 50,
      infrastructure_last: f.elements.infrastructure_last.checked,
      use_ai: f.elements.use_ai.checked,
    };
    localStorage.setItem(OPTS_KEY, JSON.stringify(opts));
    const btn = f.querySelector('#mig-run');
    btn.disabled = true;
    setHTML(btn, html`<span class="spinner" style="width:14px;height:14px"></span> Generating…`);
    try {
      state.plan = await api.post(`/recommendations/${rec.id}/migration-plan`, opts);
      state.wave = state.plan.waves && state.plan.waves.length > 1 ? 1 : 0;
      toast(`Migration plan ready: ${state.plan.totals.waves} waves`, 'success');
      draw();
    } catch (err) { toastError(err); } finally {
      btn.disabled = false;
      setHTML(btn, 'Generate plan');
    }
  };
  const dl = async (ext, mime) => {
    try {
      const text = await api.get(`/recommendations/${rec.id}/migration-plan.${ext}`, null, { text: true });
      download(`migration-plan-${rec.id}.${ext}`, typeof text === 'string' ? text : JSON.stringify(text), mime);
    } catch (err) { toastError(err); }
  };
  el.querySelector('#mig-md').onclick = () => dl('md', 'text/markdown');
  el.querySelector('#mig-csv').onclick = () => dl('csv', 'text/csv');
  draw();
}

function validationBadge(v) {
  if (!v) return '';
  return v.ok
    ? html`<span class="badge good" title="${v.states_checked} states checked">✓ all observed flows permitted</span>`
    : html`<span class="badge bad" title="${(v.errors || []).slice(0, 5).map((x) => `wave ${x.wave}: ${x.flow}`).join('\n')}">✗ ${fmtNum(v.error_count)} unpermitted flow checks</span>`;
}

function tile(label, value, sub, cls = '') {
  return html`<div class="tile ${cls}"><div class="label">${label}</div><div class="value">${value}</div>${sub ? html`<div class="delta">${sub}</div>` : ''}</div>`;
}

function planView(plan, active) {
  const t = plan.totals || {};
  const warnings = plan.warnings || [];
  const ai = plan.ai || null;
  const waves = plan.waves || [];
  const w = waves.find((x) => x.index === active) || waves[0];
  const rules = new Map((plan.temp_rules || []).map((r) => [r.id, r]));
  return html`
    <div class="tiles mig-tiles">
      ${tile('Moving waves', fmtNum(t.waves), '+ prepare, cleanup')}
      ${tile('Applications moved', fmtNum(t.units), `${fmtNum(t.endpoints)} endpoints`)}
      ${tile('Temporary rules', fmtNum(t.temp_rules), `peak ${fmtNum(t.temp_rules_peak)} active at once`)}
      ${tile('Target rules', fmtNum(t.target_rules), 'installed in wave 0')}
      ${tile('Blocked by policy', fmtNum(t.blocked_flows), t.blocked_flows ? 'as in the target design' : 'none', t.blocked_flows ? 'warn' : '')}
    </div>
    ${ai && (ai.used || (plan.options || {}).use_ai) ? html`<div class="mig-ai ${ai.used && ai.accepted ? 'on' : ''}"><b>AI review</b>
      ${ai.used ? html`<span class="badge ${ai.accepted ? 'good' : ''}">${ai.accepted ? 'applied' : 'kept deterministic plan'}</span> <span class="badge accent">${ai.model || 'AI'}</span>
        <div class="small">${ai.summary || ''}</div>${(ai.changes || []).length ? html`<ul class="small">${ai.changes.map((c) => html`<li>${c}</li>`)}</ul>` : ''}`
        : html`<span class="muted small">${ai.error || 'not used'}</span>`}</div>` : ''}
    ${warnings.length ? html`<div class="mig-warnings">${warnings.map((x, i) => html`<div class="violation mig-warn ${i >= 2 ? 'hidden' : ''}">${x}</div>`)}
      ${warnings.length > 2 ? html`<button class="btn small ghost" id="mig-warn-more" type="button">Show ${warnings.length - 2} more warnings</button>` : ''}</div>` : ''}
    <div class="mig-steps" role="tablist" aria-label="Migration waves">${waves.map((x) => html`<button type="button" role="tab" class="mig-step ${x.index === w.index ? 'active' : ''} ${x.kind}" data-wave="${x.index}" aria-selected="${x.index === w.index}">
      <span class="num">${x.index}</span><span class="txt"><b>${x.kind === 'prepare' ? 'Prepare' : x.kind === 'cleanup' ? 'Cleanup' : `Wave ${x.index}`}</b>
      <span class="small muted">${x.kind === 'move' ? `${(x.applications || []).length} apps` : x.kind === 'prepare' ? `${(x.subnets_created || []).length} subnets` : `${(x.decommission || []).length} old subnets`}</span>
      <span class="small rules" title="temporary rules added / removed">${x.kind === 'move' ? html`<span class="add">+${x.temp_rules_added.length}</span> <span class="rem">−${x.temp_rules_removed.length}</span>` : x.kind === 'prepare' ? `${(x.target_rules_activated || []).length} rules` : 'legacy rules'}</span></span>
      ${x.validation && !x.validation.ok ? html`<span class="badge bad">!</span>` : ''}</button>`)}</div>
    ${w ? wavePanel(w, rules) : ''}
    <div class="small faint" style="margin-top:10px">Generated ${fmtDate(plan.generated_at)} · ${(plan.assumptions || [])[0] || ''}</div>`;
}

function ruleTable(ids, rules, empty) {
  if (!ids || !ids.length) return html`<div class="small muted">${empty}</div>`;
  return html`<div class="table-wrap" style="max-height:220px"><table class="tbl compact"><thead><tr><th>ID</th><th>Source</th><th>Destination</th><th>Service</th><th class="num">Conns</th></tr></thead>
    <tbody>${ids.map((id) => { const r = rules.get(id) || {}; return html`<tr title="${r.reason || ''}"><td class="mono">${id}</td>
      <td><b>${r.src_name}</b><div class="mono small muted">${addrs(r.src)}</div></td><td><b>${r.dst_name}</b><div class="mono small muted">${addrs(r.dst)}</div></td>
      <td class="mono nowrap">${fmtPort(r.port, r.protocol, r.port_end)}</td><td class="num">${fmtCompact(r.connections)}</td></tr>`; })}</tbody></table></div>`;
}

function addrs(list) {
  const a = list || [];
  return a.slice(0, 3).join(', ') + (a.length > 3 ? ` +${a.length - 3}` : '');
}

function movesByApp(moves) {
  const by = new Map();
  for (const m of moves || []) {
    const k = `${m.application}|${m.new_subnet}`;
    const g = by.get(k) || { application: m.application, unit: m.unit, new_subnet: m.new_subnet, new_cidr: m.new_cidr, old: new Set(), ips: [], suggested: [] };
    if (m.old_subnet) g.old.add(m.old_subnet);
    if (m.ip) g.ips.push(m.ip);
    if (m.suggested_ip) g.suggested.push(`${m.ip || m.application} → ${m.suggested_ip}`);
    by.set(k, g);
  }
  return Array.from(by.values());
}

function wavePanel(w, rules) {
  const v = w.validation || {};
  const head = html`<div class="mig-wave-head"><h3>${w.title}</h3><span class="spacer"></span>
    ${w.kind === 'move' ? html`<span class="badge" title="Highest unit risk score in this wave">risk ${w.risk}</span>
      <span class="badge" title="Peers outside this wave that talk to it / connections touching it">blast radius: ${fmtNum(w.blast_radius.peers)} peers · ${fmtCompact(w.blast_radius.connections)} conns</span>` : ''}
    <span class="badge ${v.ok ? 'good' : 'bad'}" title="State after this wave: every observed flow checked against legacy, target and temporary rules">${v.ok ? '✓ flows permitted' : `✗ ${v.violations} unpermitted`}</span>
    <span class="badge accent">${fmtNum(v.active_temp_rules || 0)} temp rules active after</span></div>`;
  let main;
  if (w.kind === 'prepare') {
    main = html`<div><h4>Subnets to create</h4><div class="table-wrap" style="max-height:260px"><table class="tbl compact"><thead><tr><th>Subnet</th><th>CIDR</th><th>Zone</th><th>Env</th><th class="num">Endpoints</th></tr></thead>
      <tbody>${(w.subnets_created || []).map((s) => html`<tr><td><b>${s.name}</b></td><td class="mono">${s.cidr}</td><td>${s.zone ? html`<span class="badge accent">${s.zone}</span>` : ''}</td><td>${s.environment || ''}</td><td class="num">${fmtNum(s.endpoint_count)}</td></tr>`)}</tbody></table></div>
      <p class="small muted" style="margin-top:8px">Install all ${fmtNum((w.target_rules_activated || []).length)} target firewall rules of the recommendation now — they only reference the new CIDRs. No application moves in this wave.</p></div>`;
  } else if (w.kind === 'cleanup') {
    main = html`<div><h4>Cleanup</h4><ul class="small"><li>${w.legacy_rules || ''}</li>
      ${(w.temp_rules_removed || []).length ? html`<li>Remove remaining temporary rules: ${w.temp_rules_removed.join(', ')}</li>` : html`<li>All temporary rules were already removed in the moving waves.</li>`}</ul>
      ${(w.decommission || []).length ? html`<h4>Old subnets to decommission</h4><div class="chips">${w.decommission.map((s) => html`<span class="badge mono">${s}</span>`)}</div>` : ''}</div>`;
  } else {
    const groups = movesByApp(w.moves);
    main = html`<div><h4>Moves <span class="muted small">${fmtNum(w.endpoint_count)} endpoints</span></h4>
      <div class="table-wrap" style="max-height:300px"><table class="tbl compact" id="mig-moves"><thead><tr><th>Application</th><th>Old subnet</th><th></th><th>New subnet</th></tr></thead>
      <tbody>${groups.map((g) => html`<tr title="${g.suggested.join('\n')}"><td><b>${g.application}</b>
        <div class="mono small muted" title="${g.ips.join(', ')}">${g.ips.length === 1 ? g.ips[0] : `${fmtNum(g.ips.length)} endpoints`}</div></td>
        <td class="mono small">${Array.from(g.old).join(', ') || '–'}</td><td class="faint">→</td>
        <td><b>${g.new_subnet}</b><div class="mono small muted">${g.new_cidr}</div></td></tr>`)}</tbody></table></div>
      <h4>Temporary rules to add <span class="badge">${w.temp_rules_added.length}</span></h4>${ruleTable(w.temp_rules_added, rules, 'None — no flows to applications still on old addresses.')}
      <h4>Temporary rules to remove after the move <span class="badge">${w.temp_rules_removed.length}</span></h4>${ruleTable(w.temp_rules_removed, rules, 'None.')}</div>`;
  }
  return html`<div class="mig-wave">${head}<div class="mig-wave-grid">${main}
    <div class="mig-notes"><h4>Pre-checks</h4><ul class="small">${(w.pre_checks || []).map((c) => html`<li>${c}</li>`)}</ul>
      <h4>Rollback</h4><ul class="small">${(w.rollback || []).map((c) => html`<li>${c}</li>`)}</ul></div></div></div>`;
}
