// Cytoscape helpers shared by the flow map and the proposed-topology view.
import { cssVar, categoricalScale, fmtCompact, fmtNum, fmtBytes, esc } from './util.js';

export const hasCytoscape = () => typeof window.cytoscape === 'function';
const hasFcose = () => {
  try { return hasCytoscape() && !!window.cytoscape('layout', 'fcose'); } catch { return false; }
};

export const nodeSize = (c) => Math.min(72, 20 + 9 * Math.log10(1 + (c || 0)));
export const edgeWidth = (c) => Math.min(14, 1 + 1.6 * Math.log10(1 + (c || 0)));

export function edgeKind(actions) {
  const a = new Set(actions || []);
  if (a.has('deny') && a.has('allow')) return 'mixed';
  if (a.has('deny') && !a.has('allow')) return 'deny';
  return 'allow';
}

/**
 * Merge all `external` nodes into one "external" node (edges and services aggregated).
 * Keeps maps readable when firewalls log hundreds of Internet addresses.
 */
export function collapseExternal(graph) {
  const ext = new Map((graph.nodes || []).filter((n) => n.type === 'external').map((n) => [n.id, n]));
  if (ext.size < 2) return graph;
  const ips = Array.from(ext.values()).map((n) => n.ip || n.label).filter(Boolean);
  const node = { id: 'external', label: `external (${ext.size})`, type: 'external', application: null, zone: null, subnet: null,
    endpoint_count: ext.size, ip: null, ips, collapsed: true, connections: 0, bytes: 0 };
  for (const n of ext.values()) { node.connections += n.connections || 0; node.bytes += n.bytes || 0; }
  const map = (id) => (ext.has(id) ? 'external' : id);
  const edges = new Map();
  for (const e of graph.edges || []) {
    const source = map(e.source), target = map(e.target);
    const id = `${source}->${target}`;
    let m = edges.get(id);
    if (!m) { m = { id, source, target, connections: 0, bytes: 0, flow_count: 0, actions: [], services: [] }; edges.set(id, m); }
    m.connections += e.connections || 0; m.bytes += e.bytes || 0; m.flow_count += e.flow_count || 0;
    m.actions = Array.from(new Set([...m.actions, ...(e.actions || [])]));
    for (const k of ['crosses_zone', 'crosses_environment', 'border_unknown']) m[k] = !!(m[k] || e[k]);
    for (const k of ['src_zone', 'dst_zone', 'src_environment', 'dst_environment']) if (m[k] === undefined) m[k] = e[k];
    for (const sv of e.services || []) {
      const hit = m.services.find((x) => x.protocol === sv.protocol && x.port === sv.port);
      if (hit) hit.connections += sv.connections || 0; else m.services.push({ ...sv });
    }
  }
  return { ...graph, nodes: [...graph.nodes.filter((n) => !ext.has(n.id)), node], edges: Array.from(edges.values()) };
}

/** Group/colour key of a graph node for 'zone', 'environment' or 'subnet'. */
export function keyOf(node, by) {
  if (by === 'zone') return node.zone || null;
  if (by === 'environment') return node.environment || null;
  if (by === 'subnet') return node.subnet || null;
  return null;
}

/**
 * Border-crossing class of an edge for highlight mode 'zone' | 'environment' | 'both':
 * 'x-zone', 'x-env', 'x-both' for crossing edges, 'x-dim' for the rest ('' when mode is 'none').
 */
export function borderClass(edge, mode) {
  if (!mode || mode === 'none') return '';
  const z = !!edge.crosses_zone && (mode === 'zone' || mode === 'both');
  const e = !!edge.crosses_environment && (mode === 'environment' || mode === 'both');
  if (z && e) return 'x-both';
  if (z) return 'x-zone';
  if (e) return 'x-env';
  return 'x-dim';
}

/**
 * Convert API /graph payload into Cytoscape elements.
 * opts: {colorBy: 'zone'|'subnet'|fn, groupBy: 'none'|'zone'|'subnet'|fn, groupLabel?: fn(key)}
 * Self-loops become a node badge (data.intra) instead of an edge.
 */
export function buildElements(graph, opts = {}) {
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  const colorKey = typeof opts.colorBy === 'function' ? opts.colorBy : (n) => keyOf(n, opts.colorBy || 'zone');
  const groupKey = typeof opts.groupBy === 'function' ? opts.groupBy : (n) => keyOf(n, opts.groupBy);
  const intra = new Map();
  for (const e of edges) if (e.source === e.target) intra.set(e.source, (intra.get(e.source) || 0) + (e.connections || 0));

  const isGroupNode = (n) => n.type === 'group';
  const ckOf = (n) => (isGroupNode(n) && n.group_by && n.group_by === (opts.colorBy || 'zone') ? n.label : colorKey(n));
  // colorDomain (all known values) keeps colours stable when filters hide some of them
  const scale = categoricalScale([...(opts.colorDomain || []), ...nodes.filter((n) => n.type !== 'external').map(ckOf)]);
  const externalColor = cssVar('--text-3');
  const els = [];
  const groups = new Map();
  for (const n of nodes) {
    const g = opts.groupBy && opts.groupBy !== 'none' ? groupKey(n) : null;
    if (g) groups.set(g, (groups.get(g) || 0) + 1);
  }
  for (const [g] of groups) {
    els.push({ group: 'nodes', data: { id: `grp:${g}`, label: opts.groupLabel ? opts.groupLabel(g) : g, isGroup: true }, classes: 'group' });
  }
  for (const n of nodes) {
    const ic = intra.get(n.id) || n.internal_connections || 0;
    const label = n.label || n.id;
    const grp = isGroupNode(n);
    const display = grp ? `${label} (${fmtNum(n.member_count || 0)})` : ic ? `${label}\n⟲ ${fmtCompact(ic)}` : label;
    const g = opts.groupBy && opts.groupBy !== 'none' ? groupKey(n) : null;
    const ck = ckOf(n);
    const classes = [n.type || 'application'];
    if (ic && !grp) classes.push('has-intra');
    els.push({
      group: 'nodes',
      data: {
        id: n.id, label, display, raw: n, intra: ic, type: n.type,
        color: n.type === 'external' ? externalColor : scale.colorOf(ck),
        size: grp ? Math.min(120, 40 + 22 * Math.log10(1 + (n.member_count || 1))) : nodeSize(n.connections),
        parent: g ? `grp:${g}` : undefined,
      },
      classes: classes.join(' '),
    });
  }
  const ids = new Set(nodes.map((n) => n.id));
  const pairs = new Map();
  for (const e of edges) {
    if (e.source === e.target) continue;
    if (!ids.has(e.source) || !ids.has(e.target)) continue;
    const k = e.source < e.target ? `${e.source}\u0000${e.target}` : `${e.target}\u0000${e.source}`;
    if (!pairs.has(k)) pairs.set(k, []);
    pairs.get(k).push(e);
  }
  for (const list of pairs.values()) {
    // one visual edge per node pair; direction kept in raw.parts for the side panel
    const e = list.length === 1 ? list[0] : mergeEdges(list);
    const cls = [edgeKind(e.actions)];
    if (list.length > 1) cls.push('bidir');
    if (opts.edgeClass) cls.push(opts.edgeClass(e));
    els.push({ group: 'edges', data: { id: e.id || `${e.source}->${e.target}`, source: e.source, target: e.target, width: edgeWidth(e.connections), raw: e }, classes: cls.filter(Boolean).join(' ') });
  }
  return { elements: els, scale, groups };
}

/** Merge A->B and B->A into one edge (sums, union of actions/services, crossing flags OR-ed). */
function mergeEdges(list) {
  const [a] = list.slice().sort((x, y) => (y.connections || 0) - (x.connections || 0));
  const m = { ...a, id: `${a.source}<->${a.target}`, connections: 0, bytes: 0, flow_count: 0, actions: [], services: [], parts: list, bidirectional: true };
  for (const e of list) {
    m.connections += e.connections || 0; m.bytes += e.bytes || 0; m.flow_count += e.flow_count || 0;
    m.actions = Array.from(new Set([...m.actions, ...(e.actions || [])]));
    for (const k of ['crosses_zone', 'crosses_environment', 'border_unknown']) m[k] = !!(m[k] || e[k]);
    for (const sv of e.services || []) {
      const hit = m.services.find((x) => x.protocol === sv.protocol && x.port === sv.port);
      if (hit) hit.connections += sv.connections || 0; else m.services.push({ ...sv });
    }
  }
  m.services.sort((x, y) => (y.connections || 0) - (x.connections || 0));
  return m;
}

export function stylesheet() {
  const v = (n) => cssVar(n);
  const text = v('--text'), surface = v('--surface-2');
  return [
    { selector: 'node[size]', style: { 'background-color': 'data(color)', width: 'data(size)', height: 'data(size)', label: 'data(display)' } },
    { selector: 'node', style: {
      'font-size': 12, color: text, 'text-valign': 'bottom', 'text-halign': 'center', 'text-margin-y': 5,
      'text-wrap': 'wrap', 'text-max-width': 140, 'min-zoomed-font-size': 5,
      'text-background-color': surface, 'text-background-opacity': 0.85, 'text-background-padding': 2, 'text-background-shape': 'roundrectangle',
      'border-width': 2, 'border-color': surface,
      'transition-property': 'opacity', 'transition-duration': '120ms',
    } },
    { selector: 'node.has-intra', style: { 'border-width': 3, 'border-color': v('--edge-hi'), 'border-style': 'double' } },
    { selector: 'node.unmapped', style: { 'border-style': 'dashed', 'border-color': v('--text-3'), 'border-width': 2, shape: 'round-rectangle' } },
    { selector: 'node.external', style: { shape: 'diamond', 'border-style': 'dashed', 'border-color': v('--text-3'), 'background-opacity': 0.55 } },
    { selector: 'node.endpoint', style: { 'font-size': 10 } },
    { selector: 'node.group', style: {
      shape: 'round-rectangle', 'background-opacity': 0.9, 'font-size': 14, 'font-weight': 600,
      'text-valign': 'center', 'text-halign': 'center', 'text-margin-y': 0, color: '#fff', 'text-background-opacity': 0,
      'text-outline-width': 2, 'text-outline-color': 'data(color)', 'text-wrap': 'none',
      width: (n) => Math.max(n.data('size') * 1.6, 20 + 8.8 * String(n.data('display') || '').length), height: (n) => Math.max(36, n.data('size') * 0.7),
      'border-width': 2, 'border-color': surface,
    } },
    { selector: ':parent', style: {
      'background-color': v('--group-bg'), 'background-opacity': 0.85, 'border-color': v('--group-border'), 'border-width': 1.5,
      shape: 'round-rectangle', label: 'data(label)', 'text-valign': 'top', 'text-halign': 'center', 'text-margin-y': -4,
      'font-size': 14, 'font-weight': 600, color: v('--text-2'), padding: 18, 'text-outline-width': 0, 'text-max-width': 600, 'text-wrap': 'none',
      'corner-radius': 10,
    } },
    { selector: 'edge', style: {
      width: 'data(width)', 'line-color': v('--edge'), 'target-arrow-color': v('--edge'), 'target-arrow-shape': 'triangle',
      'arrow-scale': 0.7, 'curve-style': 'bezier', 'control-point-step-size': 30, opacity: 0.5,
      'transition-property': 'opacity', 'transition-duration': '120ms',
    } },
    { selector: 'edge.bidir', style: { 'source-arrow-shape': 'triangle', 'source-arrow-color': v('--edge') } },
    { selector: '.hfade', style: { opacity: 0.08 } },
    { selector: 'edge.hfocus', style: { opacity: 0.95, 'z-index': 15 } },
    { selector: 'edge.deny', style: { 'line-color': v('--edge-deny'), 'target-arrow-color': v('--edge-deny'), 'line-style': 'dashed' } },
    { selector: 'edge.mixed', style: { 'line-color': v('--edge-mixed'), 'target-arrow-color': v('--edge-mixed') } },
    { selector: 'edge.intra-subnet', style: { opacity: 0.28, 'line-style': 'dotted' } },
    { selector: 'edge.inter-subnet', style: { 'line-color': v('--edge-hi'), 'target-arrow-color': v('--edge-hi'), opacity: 0.95, 'z-index': 5 } },
    { selector: 'edge.inter-subnet.deny', style: { 'line-color': v('--edge-deny'), 'target-arrow-color': v('--edge-deny') } },
    { selector: 'edge.x-dim', style: { opacity: 0.13 } },
    { selector: 'edge.x-zone', style: { 'line-color': v('--edge-zone'), 'target-arrow-color': v('--edge-zone'), opacity: 0.95, 'z-index': 6 } },
    { selector: 'edge.x-env', style: { 'line-color': v('--edge-env'), 'target-arrow-color': v('--edge-env'), opacity: 0.95, 'z-index': 7 } },
    { selector: 'edge.x-both', style: {
      'line-color': v('--edge-both'), 'target-arrow-color': v('--edge-both'), opacity: 1, 'z-index': 8,
      'line-style': 'dashed', 'line-dash-pattern': [9, 4], width: (e) => (e.data('width') || 1) * 1.35 + 2.5,
    } },
    { selector: '.faded', style: { opacity: 0.1 } },
    { selector: 'edge.xsel', style: { opacity: 1, 'z-index': 20, 'underlay-color': v('--accent'), 'underlay-opacity': 0.22, 'underlay-padding': 5 } },
    { selector: 'node.hl', style: { 'border-color': v('--accent'), 'border-width': 3, 'border-style': 'solid' } },
    { selector: 'edge.hl', style: { 'line-color': v('--edge-hi'), 'target-arrow-color': v('--edge-hi'), opacity: 1, 'z-index': 10 } },
    { selector: 'node:selected', style: { 'border-color': v('--accent'), 'border-width': 4, 'border-style': 'solid', 'overlay-opacity': 0 } },
    { selector: 'edge:selected', style: { 'line-color': v('--accent'), 'target-arrow-color': v('--accent'), opacity: 1, 'overlay-opacity': 0 } },
  ];
}

export function layoutOptions(cy, { randomize = true } = {}) {
  const n = cy.nodes().length;
  if (hasFcose()) {
    return {
      name: 'fcose', quality: n > 600 ? 'draft' : 'default', randomize, animate: n < 200, animationDuration: 450,
      fit: true, padding: 70, nodeDimensionsIncludeLabels: true, packComponents: true,
      nodeRepulsion: () => 9000 + 40 * Math.min(n, 300), idealEdgeLength: () => 110 + Math.min(60, n), edgeElasticity: () => 0.2,
      nodeSeparation: 90, uniformNodeDimensions: false,
      nestingFactor: 0.12, gravity: 0.25, gravityCompound: 1.2, gravityRangeCompound: 1.5, numIter: 2500,
      tile: true, tilingPaddingVertical: 24, tilingPaddingHorizontal: 24,
    };
  }
  return { name: 'cose', animate: false, fit: true, padding: 40, nodeDimensionsIncludeLabels: true };
}

export function createCy(container) {
  const cy = window.cytoscape({
    container, elements: [], style: stylesheet(), minZoom: 0.05, maxZoom: 4,
    boxSelectionEnabled: false, autoungrabify: false,
  });
  container._cy = cy; // handle for tests / debugging
  attachTooltip(cy, container);
  const onTheme = () => cy.style(stylesheet());
  window.addEventListener('themechange', onTheme);
  cy.on('destroy', () => window.removeEventListener('themechange', onTheme));
  return cy;
}

export function runLayout(cy, opts = {}) {
  if (!cy.nodes().length) return;
  if (cy.nodes(':parent').length) return groupedLayout(cy, opts);
  const l = cy.layout(layoutOptions(cy, opts));
  l.run();
  return l;
}

/**
 * Two-phase layout for compound (grouped) graphs, which force-directed layouts render as
 * overlapping boxes when many edges cross groups:
 *  1. children of each group are placed on a compact grid (busiest first),
 *  2. groups (+ ungrouped nodes) are laid out as sized boxes with fcose on a headless meta-graph
 *     whose edges are weighted by the traffic between groups.
 */
export function groupedLayout(cy, { animate } = {}) {
  const CELL_W = 130, CELL_H = 100;
  const conns = (n) => (n.data('raw') && n.data('raw').connections) || 0;
  const local = new Map();
  const meta = [];
  cy.nodes(':parent').forEach((g) => {
    const kids = g.children().sort((a, b) => conns(b) - conns(a));
    const n = kids.length;
    const cols = Math.max(1, Math.ceil(Math.sqrt(n * 1.6)));
    const rows = Math.ceil(n / cols);
    kids.forEach((k, i) => {
      const c = i % cols, r = Math.floor(i / cols);
      const inRow = r === rows - 1 ? n - r * cols : cols; // centre the last row
      local.set(k.id(), { x: (c - (inRow - 1) / 2) * CELL_W, y: (r - (rows - 1) / 2) * CELL_H });
    });
    meta.push({ group: 'nodes', data: { id: g.id(), w: cols * CELL_W + 30, h: rows * CELL_H + 70 } });
  });
  const orphans = cy.nodes().orphans().filter((n) => !n.isParent());
  orphans.forEach((n) => meta.push({ group: 'nodes', data: { id: n.id(), w: 110, h: 80 } }));
  const topId = (n) => (n.isChild() ? n.parent().id() : n.id());
  const weights = new Map();
  cy.edges().forEach((e) => {
    const a = topId(e.source()), b = topId(e.target());
    if (a === b) return;
    const k = a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`;
    weights.set(k, (weights.get(k) || 0) + ((e.data('raw') && e.data('raw').connections) || 1));
  });
  let ei = 0;
  weights.forEach((w, k) => {
    const [a, b] = k.split('\u0000');
    meta.push({ group: 'edges', data: { id: `m${ei++}`, source: a, target: b, w } });
  });
  const mcy = window.cytoscape({
    headless: true, styleEnabled: true, elements: meta,
    style: [{ selector: 'node', style: { width: 'data(w)', height: 'data(h)', shape: 'rectangle' } }],
  });
  const maxW = Math.max(1, ...Array.from(weights.values()));
  mcy.layout(hasFcose() ? {
    name: 'fcose', quality: 'proof', randomize: true, animate: false, fit: false, nodeDimensionsIncludeLabels: false,
    nodeRepulsion: () => 45000, idealEdgeLength: (e) => 90 + 120 * (1 - Math.log1p(e.data('w')) / Math.log1p(maxW)),
    edgeElasticity: () => 0.25, gravity: 0.6, numIter: 4000, nodeSeparation: 80, tile: true, packComponents: false,
  } : { name: 'cose', animate: false, fit: false, nodeRepulsion: () => 400000, idealEdgeLength: () => 150 }).run();
  removeOverlaps(mcy.nodes().map((m) => ({ id: m.id(), p: { ...m.position() }, w: m.data('w') + 40, h: m.data('h') + 40 })), mcy);
  const positions = {};
  mcy.nodes().forEach((m) => {
    const p = m.position();
    const node = cy.getElementById(m.id());
    if (node.isParent()) node.children().forEach((k) => { const o = local.get(k.id()); positions[k.id()] = { x: p.x + o.x, y: p.y + o.y }; });
    else positions[m.id()] = { x: p.x, y: p.y };
  });
  mcy.destroy();
  const leaves = cy.nodes().not(':parent');
  const l = leaves.layout({ name: 'preset', positions: (n) => positions[n.id()], animate: animate ?? leaves.length < 200, animationDuration: 400, fit: true, padding: 30 });
  l.run();
  return l;
}

/** Push apart overlapping rectangles (centre positions) along the axis of least overlap. */
function removeOverlaps(boxes, mcy) {
  for (let iter = 0; iter < 200; iter++) {
    let moved = false;
    for (let i = 0; i < boxes.length; i++) {
      for (let j = i + 1; j < boxes.length; j++) {
        const a = boxes[i], b = boxes[j];
        const dx = b.p.x - a.p.x, dy = b.p.y - a.p.y;
        const ox = (a.w + b.w) / 2 - Math.abs(dx), oy = (a.h + b.h) / 2 - Math.abs(dy);
        if (ox <= 0 || oy <= 0) continue;
        moved = true;
        if (ox < oy) { const s = (dx >= 0 ? 1 : -1) * (ox / 2 + 1); a.p.x -= s; b.p.x += s; }
        else { const s = (dy >= 0 ? 1 : -1) * (oy / 2 + 1); a.p.y -= s; b.p.y += s; }
      }
    }
    if (!moved) break;
  }
  for (const b of boxes) mcy.getElementById(b.id).position(b.p);
}

/** Light hover tooltip (HTML-escaped). */
function attachTooltip(cy, container) {
  const tip = document.createElement('div');
  tip.style.cssText = 'position:absolute;pointer-events:none;z-index:20;display:none;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;box-shadow:var(--shadow-lg);max-width:280px;';
  container.parentElement.appendChild(tip);
  const show = (evt, content) => {
    tip.innerHTML = content;
    tip.style.display = 'block';
    const p = evt.renderedPosition || { x: 0, y: 0 };
    const w = container.clientWidth;
    tip.style.left = Math.min(p.x + 14, w - 290) + 'px';
    tip.style.top = p.y + 14 + 'px';
  };
  cy.on('mouseover', 'node', (evt) => {
    const d = evt.target.data();
    if (d.isGroup) {
      show(evt, `<b>${esc(d.label)}</b><br><span style="color:var(--text-2)">${evt.target.children().length} members</span>`);
      return;
    }
    const r = d.raw || {};
    const lines = [`<b>${esc(d.label)}</b>`];
    if (r.type === 'group') lines.push(`${esc(fmtNum(r.member_count))} members · ${esc(fmtNum(r.endpoint_count))} endpoints`, `internal: ${esc(fmtNum(r.internal_connections || 0))} conns`);
    else if (r.zone) lines.push(`zone: ${esc(r.zone)}`);
    if (r.environment) lines.push(`environment: ${esc(r.environment)}`);
    if (r.server_type) lines.push(`type: ${esc(r.server_type)}`);
    if (r.subnet) lines.push(`subnet: ${esc(r.subnet)}`);
    if (r.connections !== undefined) lines.push(`connections: ${esc(fmtNum(r.connections))}`);
    if (d.intra) lines.push(`intra-app: ${esc(fmtNum(d.intra))}`);
    show(evt, lines.join('<br>'));
  });
  cy.on('mouseover', 'edge', (evt) => {
    const d = evt.target.data();
    const r = d.raw || {};
    const svc = (r.services || []).slice(0, 4).map((s) => `${esc(s.protocol)}/${esc(s.port ?? 'any')} · ${esc(fmtCompact(s.connections))}`).join('<br>');
    const src = evt.target.source().data('label'), dst = evt.target.target().data('label');
    const borders = [];
    if (r.crosses_zone) borders.push(`<span style="color:var(--edge-zone)">zone ${esc(r.src_zone)} → ${esc(r.dst_zone)}</span>`);
    if (r.crosses_environment) borders.push(`<span style="color:var(--edge-env)">env ${esc(r.src_environment)} → ${esc(r.dst_environment)}</span>`);
    show(evt, `<b>${esc(src)} → ${esc(dst)}</b><br>${esc(fmtNum(r.connections))} conns · ${esc(fmtBytes(r.bytes))}${borders.length ? '<br>' + borders.join('<br>') : ''}${svc ? '<br><span style="color:var(--text-2)">' + svc + '</span>' : ''}`);
  });
  cy.on('mouseover', 'node', (evt) => {
    if (evt.target.data('isGroup') || cy.$('.faded').length) return; // search / selection highlight wins
    const hood = evt.target.closedNeighborhood();
    cy.elements().not(hood).addClass('hfade');
    hood.edges().addClass('hfocus');
  });
  cy.on('mouseout', 'node', () => cy.elements().removeClass('hfade hfocus'));
  cy.on('mouseout', 'node, edge', () => (tip.style.display = 'none'));
  cy.on('pan zoom drag', () => (tip.style.display = 'none'));
}

/** Highlight nodes matching a query plus their neighbourhood; returns number of matches. */
export function highlight(cy, query) {
  cy.elements().removeClass('faded hl');
  const q = (query || '').trim().toLowerCase();
  if (!q) return 0;
  const matches = cy.nodes().filter((n) => {
    if (n.data('isGroup')) return false;
    const r = n.data('raw') || {};
    return [n.data('label'), r.ip, r.application, r.zone, r.subnet].some((x) => x && String(x).toLowerCase().includes(q));
  });
  if (!matches.length) return 0;
  const hood = matches.closedNeighborhood();
  cy.elements().not(hood).not(hood.ancestors()).addClass('faded');
  matches.addClass('hl');
  hood.edges().addClass('hl');
  cy.animate({ fit: { eles: hood, padding: 60 }, duration: 300 });
  return matches.length;
}

export function exportPng(cy, filename) {
  const bg = cssVar('--surface-2') || '#ffffff';
  const blob = cy.png({ full: true, scale: 2, bg, output: 'blob', maxWidth: 8000, maxHeight: 8000 });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
