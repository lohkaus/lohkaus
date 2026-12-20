import { api } from '../api.js';
import { html, setHTML, fmtNum, fmtBytes, fmtCompact, fmtDate, loading, emptyState, toastError } from '../util.js';

export async function render(el) {
  setHTML(el, html`
    <div class="page-head"><h1>Collected data</h1><span class="sub">Flows, endpoints and imports collected so far</span>
      <span class="spacer"></span><a class="btn" href="#/import">⇧ Import flows</a><a class="btn primary" href="#/map">Open flow map</a></div>
    <div id="ov-tiles" class="tiles">${loading()}</div>
    <div class="grid cols-2">
      <div class="card flush"><div class="card-head" style="padding:14px 16px 0"><h2>Sources</h2></div><div id="ov-sources">${loading()}</div></div>
      <div class="card flush"><div class="card-head" style="padding:14px 16px 0"><h2>Recent imports</h2><span class="spacer"></span><a class="small" href="#/import">Import →</a></div><div id="ov-imports">${loading()}</div></div>
    </div>`);

  const [stats, sources, imports] = await Promise.allSettled([api.get('/stats'), api.get('/sources'), api.get('/imports')]);

  const tiles = el.querySelector('#ov-tiles');
  if (stats.status === 'fulfilled') {
    const s = stats.value || {};
    const t = (label, value, title, extra = '') => html`<div class="tile ${extra}" title="${title || ''}"><div class="label">${label}</div><div class="value">${value}</div></div>`;
    setHTML(tiles, html`
      ${t('Flows (aggregated)', fmtNum(s.flows))}
      ${t('Connections', fmtCompact(s.total_connections), fmtNum(s.total_connections))}
      ${t('Traffic', fmtBytes(s.total_bytes))}
      ${t('Endpoints', fmtNum(s.endpoints))}
      ${t('Unmapped endpoints', fmtNum(s.unmapped_endpoints), 'Endpoints not assigned to an application', s.unmapped_endpoints ? 'warn' : '')}
      ${t('Zone crossings', fmtCompact(s.zone_crossing_connections || 0), `${fmtNum(s.zone_crossing_connections || 0)} connections in ${fmtNum(s.zone_crossing_pairs || 0)} zone pairs cross a security zone border`)}
      ${t('Environment crossings', fmtCompact(s.environment_crossing_connections || 0), `${fmtNum(s.environment_crossing_connections || 0)} connections in ${fmtNum(s.environment_crossing_pairs || 0)} environment pairs (e.g. test → prod)`, s.environment_crossing_connections ? 'warn' : '')}
      ${t('Applications', fmtNum(s.applications))}
      ${t('Sources', fmtNum(s.sources))}
      ${t('Policies', fmtNum(s.policies))}
      ${t('Recommendations', fmtNum(s.recommendations))}`);
    if (!s.flows) {
      tiles.insertAdjacentHTML('afterend', String(html`<div class="card" style="margin-bottom:16px">${emptyState('No flows yet', html`Import a file on the <a href="#/import">Import</a> page, send records to <code>POST /api/v1/flows/import</code>, or run <code>lohkaus sample</code> to load demo data.`)}</div>`));
    }
  } else {
    setHTML(tiles, '');
    toastError(stats.reason);
  }

  const srcEl = el.querySelector('#ov-sources');
  if (sources.status === 'fulfilled') {
    const list = sources.value || [];
    setHTML(srcEl, list.length ? html`<div class="table-wrap"><table class="tbl">
      <thead><tr><th>Name</th><th>Kind</th><th class="num">Flows</th><th>Created</th></tr></thead>
      <tbody>${list.map((s) => html`<tr><td><a href="#/flows?source=${encodeURIComponent(s.name)}">${s.name}</a>${s.description ? html`<div class="faint small">${s.description}</div>` : ''}</td>
        <td><span class="badge">${s.kind || 'generic'}</span></td><td class="num">${fmtNum(s.flow_count)}</td><td class="nowrap muted">${fmtDate(s.created_at)}</td></tr>`)}</tbody></table></div>`
      : emptyState('No sources', 'A source is created automatically on the first import.'));
  } else { setHTML(srcEl, emptyState('Could not load sources')); toastError(sources.reason); }

  const impEl = el.querySelector('#ov-imports');
  if (imports.status === 'fulfilled') {
    const list = (imports.value || []).slice(0, 12);
    setHTML(impEl, list.length ? html`<div class="table-wrap"><table class="tbl">
      <thead><tr><th>When</th><th>Source</th><th>Format</th><th class="num">Imported</th><th class="num">Failed</th></tr></thead>
      <tbody>${list.map((b) => html`<tr><td class="nowrap muted">${fmtDate(b.created_at)}</td><td>${b.source}</td><td>${b.format || '–'}</td>
        <td class="num">${fmtNum(b.imported)} <span class="faint">/ ${fmtNum(b.received)}</span></td>
        <td class="num">${b.failed ? html`<span class="badge bad">${fmtNum(b.failed)}</span>` : '0'}</td></tr>`)}</tbody></table></div>`
      : emptyState('No imports yet', html`Upload a CSV/JSON/NDJSON file on the <a href="#/import">Import</a> page.`));
  } else { setHTML(impEl, emptyState('Could not load imports')); toastError(imports.reason); }
}
