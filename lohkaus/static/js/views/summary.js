// Management summary (front page): how well today's network and the planned target (a re-subnet plan or
// a recommendation) meet the segmentation requirements, their security posture side by side, and hygiene
// numbers from the other views. The server calculates it in the background; this page shows the last result and polls
// while a calculation runs. API: GET /api/v1/summary, POST /api/v1/summary/recalculate (see services/summary.py).
import { api, hasRole, session } from '../api.js';
import { html, raw, setHTML, fmtNum, fmtPct, fmtDate, loading, emptyState, toastError } from '../util.js';

const STORE = 'lohkaus.summary.target';
const ENV = 'lohkaus.summary.environment'; // auto = production
const STATUS = {
  good: ['good', '✓', 'Meets all requirements'],
  warning: ['warn', '!', 'Partly meets requirements'],
  bad: ['bad', '✕', 'Does not meet requirements'],
  unknown: ['', '?', 'No requirements defined'],
};
const POLL = 5000;
let root = null;
let timer = null;
let latest = 0; // the newest request; older answers are dropped

export async function render(el, _args, query) {
  root = el;
  setHTML(el, html`
    <div class="page-head"><h1>Security summary</h1>
      <span class="spacer"></span>
      <label class="field inline" for="sm-env">Environment <select id="sm-env" aria-label="Environment"><option>Loading…</option></select></label>
      <label class="field inline" for="sm-target">Planned target <select id="sm-target" aria-label="Planned target"><option>Loading…</option></select></label>
      <button class="btn" type="button" id="sm-recalc" hidden title="Calculate the summary again from the current data, in the background">↻ Recalculate</button>
      <button class="btn" type="button" id="sm-print" title="Print or save as PDF">⎙ Print</button></div>
    <p class="small muted" id="sm-job" role="status"></p>
    <div id="sm-body">${loading()}</div>`);
  el.querySelector('#sm-print').onclick = () => window.print();
  el.querySelector('#sm-target').onchange = (e) => {
    localStorage.setItem(STORE, e.target.value);
    load(e.target.value);
  };
  el.querySelector('#sm-env').onchange = (e) => {
    localStorage.setItem(ENV, e.target.value);
    load(el.querySelector('#sm-target').value);
  };
  const pick = query && query.target ? query.target : localStorage.getItem(STORE) || 'auto';
  await load(pick);
  return () => { root = null; clearTimeout(timer); };
}

function jobLine(j) {
  const busy = j.status === 'queued' || j.status === 'running';
  if (busy) return `${j.calculated_at ? `Calculated ${fmtDate(j.calculated_at)}. ` : ''}${j.status === 'running' ? `Calculating since ${fmtDate(j.started_at)}` : 'Waiting to be calculated'}. You can leave this page.`;
  const more = j.flows_calculated == null ? 0 : j.flows - j.flows_calculated;
  return [j.calculated_at ? `Calculated ${fmtDate(j.calculated_at)}.` : '',
    j.calculated_at && more ? `${fmtNum(Math.abs(more))} flows ${more > 0 ? 'added' : 'removed'} since.` : '',
    j.error ? `The last calculation failed: ${j.error}` : ''].filter(Boolean).join(' ');
}

/** When the result was calculated, the Recalculate button, and polling while a calculation runs. */
function renderJob(j, pick, params) {
  const busy = j.status === 'queued' || j.status === 'running';
  root.querySelector('#sm-job').textContent = jobLine(j);
  const btn = root.querySelector('#sm-recalc');
  btn.hidden = Boolean(session.read_only) || !hasRole('admin') || !j.flows;
  btn.disabled = busy;
  btn.onclick = async () => {
    btn.disabled = true;
    try { await api.post(`/summary/recalculate?${new URLSearchParams(params)}`); } catch (e) { toastError(e); }
    load(pick, true);
  };
  if (busy) timer = setTimeout(() => load(pick, true), POLL);
}

async function load(pick, quiet = false) {
  if (!root) return;
  clearTimeout(timer);
  const body = root.querySelector('#sm-body');
  if (!quiet) setHTML(body, loading());
  const [type, id] = String(pick || 'auto').split(':');
  const params = type === 'plan' || type === 'recommendation' ? { target: type, target_id: id } : { target: type === 'none' ? 'none' : 'auto' };
  params.environment = localStorage.getItem(ENV) || 'auto';
  let d;
  const ticket = ++latest;
  try {
    d = await api.get('/summary', params);
  } catch (e) {
    if (!root || ticket !== latest) return;
    if (quiet) { timer = setTimeout(() => load(pick, true), POLL); return; }  // e.g. the server restarts
    if (pick !== 'auto' || params.environment !== 'auto') {  // the stored target or environment was deleted
      const env = e.message.includes(': environment ');
      localStorage.removeItem(env ? ENV : STORE);
      if (!env && pick === 'auto') localStorage.removeItem(ENV);  // not again and again
      return load(env ? pick : 'auto');
    }
    setHTML(body, emptyState('Could not load the summary'));
    toastError(e);
    return;
  }
  if (!root || ticket !== latest) return;
  renderTargets(d, pick);
  renderEnvironments(d);
  renderJob(d.job, pick, params);
  if (d.job.flows && !d.current) {
    const busy = d.job.status === 'queued' || d.job.status === 'running';
    setHTML(body, html`<div class="card">${emptyState(busy ? 'Calculating the summary' : 'Not calculated yet', busy
      ? 'This can take some minutes on a large network. The result appears here when it is ready.'
      : 'An administrator can start the calculation with Recalculate. It runs in the background.')}</div>`);
    return;
  }
  if (!d.endpoints && d.environment && d.job.flows) {
    setHTML(body, html`<div class="card">${emptyState(`No traffic in ${d.environment}`, 'No flows to or from its endpoints. Choose another environment above.')}</div>`);
    return;
  }
  if (!d.endpoints) {
    setHTML(body, html`<div class="card">${emptyState('No flows yet', html`Import flows on the <a href="#/import">Import</a> page (or run <code>lohkaus sample</code>) to see how today's network meets your requirements.`)}</div>`);
    return;
  }
  const where = d.environment ? `${fmtNum(d.endpoints)} endpoints in ${d.environment}` : 'All environments';
  const unknown = d.environment && d.without_environment;
  setHTML(body, html`
    ${unknown ? html`<p class="small muted" id="sm-unknown">${fmtNum(unknown)} endpoints have no environment, so they are only in All environments. Set it on the <a href="#/inventory">Inventory</a> page.</p>` : ''}
    <div class="grid cols-2 sm-sides">
      ${sideCard('Current network', `${where} · observed traffic and today's subnets`, d.current, null, d)}
      ${d.target ? sideCard('Planned target', targetLabel(d.target_info), d.target, d.current, d) : noTargetCard()}
    </div>
    ${d.target ? changeStrip(d) : ''}
    ${requirementsCard(d)}
    ${hygieneCard(d.hygiene)}
    ${d.notes && d.notes.length ? html`<p class="faint small">${d.notes.join(' · ')}</p>` : ''}`);
}

function renderEnvironments(d) {
  const sel = root.querySelector('#sm-env');
  setHTML(sel, html`<option value="all">All environments</option>${d.environments.map((e) => html`<option value="${e}">${e}</option>`)}`);
  sel.value = d.environment || 'all';
}

function renderTargets(d, pick) {
  const sel = root.querySelector('#sm-target');
  const chosen = d.target_info ? `${d.target_info.type}:${d.target_info.id}` : 'none';
  const plans = d.targets.filter((t) => t.type === 'plan');
  const recs = d.targets.filter((t) => t.type === 'recommendation');
  setHTML(sel, html`
    <option value="auto">Automatic (newest plan)</option>
    ${plans.length ? html`<optgroup label="Re-subnet plans">${plans.map((t) => html`<option value="plan:${t.id}">${t.name}</option>`)}</optgroup>` : ''}
    ${recs.length ? html`<optgroup label="Recommendations">${recs.map((t) => html`<option value="recommendation:${t.id}">${t.name}${t.approved ? ' (approved)' : ''}</option>`)}</optgroup>` : ''}
    <option value="none">No target (today only)</option>`);
  sel.value = pick === 'auto' ? 'auto' : chosen;
}

function targetLabel(t) {
  if (!t) return '';
  const link = t.type === 'plan' ? `#/plans/${t.id}` : `#/recommendations/${t.id}`;
  return html`<a href="${link}">${t.name}</a> <span class="faint">· ${t.type === 'plan' ? 're-subnet plan' : 'recommendation'}${t.approved ? ', approved' : ''}${t.updated_at ? `, ${fmtDate(t.updated_at)}` : ''}</span>`;
}

function ring(score, status) {
  const [cls] = STATUS[status] || STATUS.unknown;
  const r = 44, c = 2 * Math.PI * r, frac = score == null ? 0 : Math.max(0, Math.min(1, score));
  return html`<svg class="sm-ring ${cls}" viewBox="0 0 108 108" role="img" aria-label="${score == null ? 'no score' : `${Math.round(frac * 100)} percent of requirements met`}">
    <circle cx="54" cy="54" r="${r}" class="track"/>
    <circle cx="54" cy="54" r="${r}" class="fill" stroke-dasharray="${(c * frac).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 54 54)"/>
    <text x="54" y="52" text-anchor="middle" class="pct">${score == null ? '–' : `${Math.round(frac * 100)}%`}</text>
    <text x="54" y="70" text-anchor="middle" class="cap">met</text></svg>`;
}

// lower is better for every metric below except none; delta shows the change against today
function metric(label, value, hint, base, fmt = fmtNum, unit = '') {
  let delta = '';
  if (base != null && value != null && base !== value) {
    const better = value < base;
    const pct = base ? Math.round(((value - base) / base) * 100) : null;
    delta = html`<span class="sm-delta ${better ? 'good' : 'bad'}">${better ? '▼' : '▲'} ${pct != null ? `${Math.abs(pct)}%` : ''}</span>`;
  }
  return html`<div class="sm-metric" title="${hint}"><span class="k">${label}</span><span class="v">${value == null ? '–' : fmt(value)}${unit}${delta}</span></div>`;
}

function sideCard(title, sub, s, base, d) {
  const [cls, icon, text] = STATUS[s.status] || STATUS.unknown;
  const sec = s.security, b = base ? base.security : null;
  return html`<div class="card sm-side">
    <div class="card-head"><h2>${title}</h2><span class="spacer"></span><span class="badge ${cls}">${icon} ${text}</span></div>
    <div class="muted small sm-sub">${sub}</div>
    <div class="sm-hero">${ring(s.score, s.status)}
      <div><div class="sm-big">${fmtNum(s.requirements_met)} <span class="faint">of ${fmtNum(s.requirements_total)}</span></div>
        <div class="muted">requirements met</div>
        <div class="small ${s.findings ? '' : 'faint'}">${fmtNum(s.findings)} open finding${s.findings === 1 ? '' : 's'}${d.disabled_requirements ? html` <span class="faint">· ${d.disabled_requirements} disabled</span>` : ''}</div></div></div>
    <div class="sm-metrics">
      ${metric('Risky paths', sec.risky_paths, base ? 'Allow rules on risky ports (SMB, RDP, WinRM, SSH, Telnet…) in the target rulebase' : 'Observed flows on risky ports (SMB, RDP, WinRM, SSH, Telnet…) between subnets, zones, environments or from the internet', b && b.risky_paths)}
      ${metric('Blast radius (avg. hosts reachable)', sec.mean_reach.lateral_hosts, 'Average number of hosts a compromised host can reach by lateral movement on risky ports', b && b.mean_reach.lateral_hosts, (v) => v.toFixed(1))}
      ${metric('Traffic crossing subnets', sec.crossing_ratio, `${fmtNum(sec.crossing_flows)} of ${fmtNum(sec.total_flows)} flows pass a firewall boundary`, null, (v) => fmtPct(v))}
      ${metric('Firewall rules needed', sec.firewall_rules, 'Subnet-to-subnet allow rules the layout needs for the observed traffic', null)}
      ${metric('Subnets', sec.subnets, 'Subnets with endpoints', null)}
      ${base ? metric('Endpoints re-addressed', sec.endpoints_moved, 'Servers that get a new IP address in the target', null) : ''}
    </div>
    ${s.warnings && s.warnings.length ? html`<div class="faint small">${s.warnings.join(' · ')}</div>` : ''}
  </div>`;
}

function noTargetCard() {
  return html`<div class="card sm-side">${emptyState('No planned target', html`Design one on the <a href="#/plans">Re-subnet</a> page or run a <a href="#/recommendations">recommendation</a>, then pick it above to compare it with today.`)}</div>`;
}

function changeStrip(d) {
  const ch = d.changes, c = d.current.security, t = d.target.security;
  const reach = c.mean_reach.lateral_hosts ? Math.round((1 - t.mean_reach.lateral_hosts / c.mean_reach.lateral_hosts) * 100) : null;
  const item = (cls, icon, value, label) => html`<div class="sm-change ${cls}"><span class="ico" aria-hidden="true">${icon}</span><span class="n">${value}</span><span class="l">${label}</span></div>`;
  return html`<div class="card sm-changes"><h3>What the target changes</h3><div class="sm-change-row">
    ${item(ch.fixed ? 'good' : '', '✓', fmtNum(ch.fixed), `requirement${ch.fixed === 1 ? '' : 's'} fixed`)}
    ${item(ch.still_open ? 'warn' : '', '!', fmtNum(ch.still_open), 'still not met')}
    ${item(ch.broken ? 'bad' : '', '✕', fmtNum(ch.broken), 'newly broken')}
    ${reach != null ? item(reach > 0 ? 'good' : reach < 0 ? 'bad' : '', reach >= 0 ? '▼' : '▲', `${Math.abs(reach)}%`, `${reach >= 0 ? 'smaller' : 'larger'} blast radius`) : ''}
    ${item(t.risky_paths < c.risky_paths ? 'good' : '', '⇄', `${fmtNum(c.risky_paths)} → ${fmtNum(t.risky_paths)}`, 'risky paths')}
    ${item('', '↻', fmtNum(t.endpoints_moved), 'endpoints re-addressed')}
  </div></div>`;
}

function cell(x, kind) {
  if (!x) return html`<td class="faint">–</td>`;
  const extra = kind === 'target' && x.blocked_flows ? html`<div class="faint small">${fmtNum(x.blocked_flows)} forbidden flow(s) denied by the target rules</div>` : '';
  const detail = x.details && x.details.length ? html`<div class="faint small sm-detail" title="${x.details.join('\n')}">${x.details[0]}${x.findings > 1 ? ` (+${x.findings - 1} more)` : ''}</div>` : '';
  return html`<td>${x.met ? html`<span class="badge good">✓ Met</span>` : html`<span class="badge bad">✕ Not met · ${fmtNum(x.findings)}</span>`}${detail}${extra}</td>`;
}

const CHANGE = { fixed: ['good', '✓ Fixed'], broken: ['bad', '✕ Broken'], still_open: ['warn', '! Still open'], kept: ['', '= Kept'] };

function requirementsCard(d) {
  const reqs = d.requirements;
  return html`<div class="card flush sm-reqs"><div class="card-head" style="padding:14px 16px 0"><h2>Requirements</h2><span class="spacer"></span><a class="small" href="#/policies">Edit requirements →</a></div>
    ${reqs.length ? html`<div class="table-wrap"><table class="tbl">
      <thead><tr><th>Requirement</th><th>Current network</th>${d.target ? html`<th>Planned target</th>` : ''}${d.target ? html`<th>Change</th>` : ''}</tr></thead>
      <tbody>${reqs.map((r) => html`<tr>
        <td><div><b>${r.name}</b></div><div class="faint small">${r.kind_label}${r.description ? ` · ${r.description}` : ''}</div></td>
        ${cell(r.current, 'current')}${d.target ? cell(r.target, 'target') : ''}
        ${d.target ? html`<td class="nowrap">${r.change ? html`<span class="badge ${CHANGE[r.change][0]}">${CHANGE[r.change][1]}</span>` : ''}</td>` : ''}</tr>`)}</tbody></table></div>`
      : emptyState('No requirements defined', html`Add segmentation requirements (zone or environment isolation, deny rules, boundaries…) on the <a href="#/policies">Segmentation</a> page.`)}</div>`;
}

function hygieneCard(h) {
  const tile = (label, value, sub, href, cls = '') => html`<a class="tile sm-tile ${cls}" href="${href}"><div class="label">${label}</div><div class="value">${value}</div><div class="delta">${sub}</div></a>`;
  const none = (label, href, what) => tile(label, '–', what, href);
  const inv = h.inventory, rk = h.risk, ex = h.exposure, eg = h.egress, ru = h.rules;
  return html`<div class="card sm-hygiene"><h3>Hygiene <span class="faint small">all environments</span></h3><div class="tiles">
    ${inv && inv.mapped_ratio != null ? tile('Inventory coverage', fmtPct(inv.mapped_ratio, 0), `${fmtNum(inv.unmapped)} of ${fmtNum(inv.endpoints)} servers without an application`, '#/inventory', inv.unmapped ? 'warn' : '') : none('Inventory coverage', '#/inventory', 'no servers yet')}
    ${rk ? tile('High-risk hosts', fmtNum(rk.hosts_high_risk), `${fmtNum(rk.vulnerable_hosts)} hosts with known vulnerabilities`, '#/risk/hosts', rk.hosts_high_risk ? 'bad' : '') : none('High-risk hosts', '#/risk', 'not available')}
    ${ex ? tile('Internet exposure', fmtNum(ex.open_vulns), raw(`open CVEs · ${fmtNum(ex.findings_high)} high findings on ${fmtNum(ex.public_ips)} public IPs`), '#/exposure', ex.open_vulns || ex.findings_high ? 'bad' : '') : none('Internet exposure', '#/exposure', 'no exposure data imported')}
    ${eg ? tile('Internet egress', fmtNum(eg.unapproved), `of ${fmtNum(eg.destinations)} destinations not approved`, '#/egress', eg.unapproved ? 'warn' : '') : ''}
    ${ru ? tile('Existing firewall rules', fmtNum(ru.broad_high), `overly broad · ${fmtNum(ru.unused)} unused · ${fmtNum(ru.shadowed)} shadowed of ${fmtNum(ru.rules)} rules`, '#/rules', ru.broad_high ? 'bad' : '') : none('Existing firewall rules', '#/rules', 'no rulesets analysed')}
  </div></div>`;
}
