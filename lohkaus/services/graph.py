"""Build the flow graph used by the UI and by the subnet optimizer.

``build_graph`` returns exactly the ``GET /api/v1/graph`` JSON shape (see docs/API.md).
Node ids: ``app:<name>`` for applications, ``ip:<addr>`` for single endpoints.
Every node additionally carries ``ips`` (member IP addresses).
"""

from __future__ import annotations

import copy
import hashlib
import heapq
import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from operator import itemgetter
from typing import Any

from sqlalchemy import Select, and_, false, func, or_, select
from sqlalchemy.orm import Session

from ..models import Application, Endpoint, Flow, FlowSource, ImportBatch, RpcRange, SqlPort
from ..dbcompat import dialect_name, row_chunks, row_in
from .flows import seen_by
from .flowsql import AddressGroups, flow_only_ips
from ..analysis import core_services, labels as label_model

LEVELS = ("application", "endpoint")
CROSSINGS = ("zone", "environment", "any")
ACTIONS = ("allow", "deny", "unknown", "all")
INFRA_MODES = ("show", "hide")
MAX_SERVICES = 20


def build_graph(
    db: Session,
    level: str = "application",
    action: str = "allow",
    min_flows: int = 0,
    source: str | None = None,
    include_external: bool = True,
    crossing: str | None = None,
    *,
    environment: str | list[str] | None = None,
    env_mode: str = "either",
    zone: str | list[str] | None = None,
    zone_mode: str = "either",
    applications: str | list[str] | None = None,
    app_mode: str = "either",
    neighbors: bool = True,
    group_by: str | None = None,
    facets: bool = True,
    include_idle: bool = False,
    infra: str | None = None,
    detection: core_services.Thresholds | None = None,
    services: set[tuple[str, int]] | None = None,
    hosts: Iterable[str] | None = None,
    index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    group_external: bool = False,
    max_edges: int = 0,
    max_nodes: int = 0,
) -> dict:
    """Build the flow graph.

    ``crossing`` in {"zone", "environment", "any"} keeps only border-crossing edges (and the nodes they
    touch); empty/None keeps everything. Keyword-only filters (``environment``, ``zone``,
    ``applications``) are applied per flow on the endpoints' effective values; ``group_by`` in
    {"zone", "environment", "subnet"} aggregates nodes into group nodes (``application`` == level
    application). ``facets`` adds ``available`` (environments / zones / applications in the unfiltered data).
    ``include_idle`` (endpoint level, no filters) also adds the inventory's endpoints without matching flows
    as nodes without edges, see :func:`_known_server`.
    ``infra``: ``hide`` drops the traffic of infrastructure servers (:func:`load_infra`) unless their application is
    selected in ``applications``, ``show`` keeps it; both flag infra nodes (``infra`` = role) and add ``infra`` to
    the result. None skips the detection.
    ``max_nodes`` leaves out the smallest nodes without a shown edge above this number (``hidden_nodes``).
    ``group_external`` puts all external addresses into one node ``external``. ``max_edges`` keeps only the biggest edges
    (and those inside a node); ``hidden_edges`` of the result says how many are left out. Nodes count all of their flows.
    The database does the work that would otherwise read every flow. These need the endpoint level and one ``action``:
    ``detection`` builds the graph for ``core_services.detect`` with these thresholds (internal traffic, no filters): all
    nodes, but only the flows of possible core services. ``services`` keeps only flows on these (protocol, port), plus
    nodes for those of ``hosts`` (None = all) that are in any flow. ``index``: the :func:`load_endpoint_index` result, when at hand.
    """
    infra = infra or None
    if infra is not None and infra not in INFRA_MODES:
        raise ValueError(f"infra must be one of {INFRA_MODES}")
    if include_idle and level != "endpoint":
        raise ValueError("include_idle needs level='endpoint'")
    if level not in LEVELS:
        raise ValueError(f"level must be one of {LEVELS}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    crossing = crossing or None
    if crossing is not None and crossing not in CROSSINGS:
        raise ValueError(f"crossing must be one of {CROSSINGS}")
    group_by = group_by or None
    if group_by == "none":
        group_by = None
    if group_by is not None and group_by not in GROUP_BY:
        raise ValueError(f"group_by must be one of {GROUP_BY}")
    if group_by == "application":
        level = "application"
    flt = FlowFilter(environment, env_mode, zone, zone_mode, applications, app_mode, neighbors)

    # --- endpoints & applications -------------------------------------------------
    endpoints, app_info = index or load_endpoint_index(db)
    infra_roles = load_infra(db, endpoints) if infra else {}
    # picking an infra application in the filter is an explicit request to see it
    hidden_ips = {ip for ip in infra_roles
                  if infra == "hide" and endpoints.get(ip, {}).get("app") not in flt.applications}
    infra_seen: set[str] = set()
    infra_flows = 0
    app_members: dict[str, list[str]] = defaultdict(list)
    app_subnets: dict[str, Counter] = defaultdict(Counter)
    for ip, ep in endpoints.items():
        app_name = ep["app"]
        if app_name:
            app_members[app_name].append(ip)
            if ep["subnet"]:
                app_subnets[app_name][ep["subnet"]] += 1

    def node_key(ip: str) -> str:
        ep = endpoints.get(ip)
        if level == "application" and ep and ep["app"]:
            return f"app:{ep['app']}"
        return f"ip:{ip}"

    external_ips = {ip for ip, ep in endpoints.items() if ep["external"] and not ep["app"]}

    # --- flows -> edges -------------------------------------------------------------
    stmt = select(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action)
    if action != "all":
        stmt = stmt.where(Flow.action == action)
    if source:
        stmt = stmt.where(seen_by(source))
    sql_ports = sorted(db.scalars(select(SqlPort.port)))
    extra_ips: set[str] = set()
    more: dict[tuple[str, str], int] = {}
    rows: Iterable[Any] | None = None
    all_services = bool(detection) or services is not None
    # each row is one service of one edge; else the database adds the flows up
    single = all_services or (level == "endpoint" and action != "all" and not group_external and not max_edges)
    if detection:
        extra_ips = _internal_flow_ips(db, stmt, bool(external_ips))
        rows = _detection_flows(db, stmt, sql_ports, detection, len(extra_ips))
    elif services is not None:
        extra_ips = _ips_in_flows(db, stmt, hosts) if hosts is not None else _all_flow_ips(db, stmt)
        stmt = stmt.where(_on_services(services))
    elif single:
        stmt, more = _first_services(db, stmt)
    shared: dict[tuple[str, int], dict[str, Any]] = {}  # the same services on many edges: one object each

    facet_acc = FacetCounter() if facets else None
    empty: dict[str, Any] = {}
    keys = {ip: node_key(ip) for ip in endpoints}
    edges: dict[tuple[str, str], dict[str, Any]] = {}

    def count(se: dict[str, Any], de: dict[str, Any], infra_ips: list[str], n: int) -> bool:
        """Count ``n`` flows between two endpoints; whether they are on the map."""
        nonlocal infra_flows
        if facet_acc is not None:
            facet_acc.add(se, de, n)
        if flt.active and not flt.matches(se, de):
            return False
        infra_seen.update(infra_ips)
        if any(ip in hidden_ips for ip in infra_ips):
            infra_flows += n
            return False
        return True

    every = facet_acc is None and not flt.active and not infra_roles  # nothing to count or to leave out
    for src_ip, dst_ip, proto, port, act in () if not single else db.execute(stmt) if rows is None else rows:
        if not include_external and (src_ip in external_ips or dst_ip in external_ips):
            continue
        n = 1 + more.pop((src_ip, dst_ip), 0) if more else 1
        if not every and not count(endpoints.get(src_ip, empty), endpoints.get(dst_ip, empty),
                     [ip for ip in (src_ip, dst_ip) if ip in infra_roles] if infra_roles else [], n):
            continue
        sv = shared.get((proto, port))
        if sv is None:
            sv = shared[(proto, port)] = {"protocol": proto, "port": port, "flows": 1}
        e = edges.get((src_ip, dst_ip))
        if e is None:
            edges[(src_ip, dst_ip)] = {"flows": n, "actions": {act}, "services": [sv]}
        else:
            e["flows"] += n
            e["actions"].add(act)
            e["services"].append(sv)

    # Not ``single``: addresses that the filters, the facets and the map treat the same are one group (``cls``)
    node_ids: dict[str, int] = {}
    outside: list[str] = []  # the addresses behind the node ``external``
    groups = None
    if not single:
        classes: dict[tuple, int] = {}
        members: list[tuple[str, dict[str, Any], list[str]]] = []  # cls -> node, any of its endpoints, infra address
        table = []
        for ip in [*endpoints, *flow_only_ips(db)]:
            external = ip in external_ips
            if external and not include_external:
                continue
            ep = endpoints.get(ip, empty)
            node = EXTERNAL_NODE if external and group_external else keys.get(ip) or node_key(ip)
            role_ip = [ip] if ip in infra_roles else []
            key = (node, ep.get("environment"), ep.get("zone"), ep.get("app"), *role_ip)
            cls = classes.setdefault(key, len(classes))
            if cls == len(members):
                members.append((node, ep, role_ip))
            table.append((ip, cls, node_ids.setdefault(node, len(node_ids)), int(ip in hidden_ips), *flt.hits(ep)))
        groups = AddressGroups(db, ["cls", "node", "hidden", *flt.HITS], table)
        flow_where = [c for c in (Flow.action == action if action != "all" else None, seen_by(source) if source else None) if c is not None]
        shown = [*flow_where, groups.src.c.hidden == 0, groups.dst.c.hidden == 0, *flt.conditions(groups.src.c, groups.dst.c)]
        for a, b, act, n in groups.sums("cls", flow_where):
            (s, se, si), (d, de, di) = members[a], members[b]
            if not count(se, de, [*si, *di], n):
                continue
            e = edges.get((s, d))
            if e is None:
                e = edges[(s, d)] = {"flows": 0, "actions": set(), "services": []}
            e["flows"] += n
            e["actions"].add(act)
            if EXTERNAL_NODE in (s, d):  # external addresses can have a zone, too
                flags = border_flags(se.get("zone"), de.get("zone"), se.get("environment"), de.get("environment"))
                e["flags"] = {k: v or e.get("flags", flags)[k] for k, v in flags.items()}
        if any(EXTERNAL_NODE in pair for pair in edges):
            outside = groups.addresses("node", node_ids[EXTERNAL_NODE], shown)
            if len(outside) == 1:  # shown as itself
                keys[outside[0]] = own = f"ip:{outside[0]}"
                node_ids[own] = node_ids[EXTERNAL_NODE]
                edges = {(own if s == EXTERNAL_NODE else s, own if d == EXTERNAL_NODE else d): e for (s, d), e in edges.items()}

    def add_services(wanted: list[dict[str, Any]], every: bool) -> None:
        ids = {(node_ids[e["source"]], node_ids[e["target"]]): e for e in wanted}
        for pair, found in groups.top_services("node", MAX_SERVICES, shown, None if every else ids).items():
            if pair in ids:
                ids[pair]["services"] = [{"protocol": p, "port": port, "flows": n} for p, port, n in found]

    # --- nodes ----------------------------------------------------------------------
    nodes: dict[str, dict[str, Any]] = {}

    def ensure_node(key: str) -> dict[str, Any]:
        node = nodes.get(key)
        if node is not None:
            return node
        if key == EXTERNAL_NODE:
            node = {"id": key, "label": f"external ({len(outside)})", "type": "external", "application": None, "zone": None,
                    "environment": None, "server_type": None, "subnet": None, "endpoint_count": len(outside), "ip": None,
                    "flows": 0, "ips": outside[:MAX_MEMBERS], "ips_truncated": len(outside) > MAX_MEMBERS, "collapsed": True}
        elif key.startswith("app:"):
            name = key[4:]
            members = sorted(app_members.get(name, []))
            subnet = app_subnets[name].most_common(1)[0][0] if app_subnets.get(name) else None
            node = {"id": key, "label": name, "type": "application", "application": name,
                    "subnet": subnet, "endpoint_count": len(members), "ip": None, "flows": 0, "ips": members}
            node.update(_app_attributes(app_info.get(name, {}), [endpoints[ip] for ip in members]))
            node["labels"] = label_model.common(endpoints[ip].get("labels") or {} for ip in members) or {"app": name}
        else:
            ip = key[3:]
            ep = endpoints.get(ip) or {}
            if ep.get("app"):
                ntype = "endpoint"
            elif ep.get("external"):
                ntype = "external"
            else:
                ntype = "unmapped"
            label = ep.get("hostname") or ip
            node = {"id": key, "label": label, "type": ntype, "application": ep.get("app"), "zone": ep.get("zone"),
                    "environment": ep.get("environment"), "server_type": ep.get("server_type"),
                    "subnet": ep.get("subnet"), "endpoint_count": 1, "ip": ip, "flows": 0, "ips": [ip]}
            if ep.get("core_service"):
                node["core_service"] = ep["core_service"]
            if ep.get("labels"):
                node["labels"] = ep["labels"]
        # like the core_service mark: an application is infra when at least half of its servers are
        roles = Counter(infra_roles[ip] for ip in node["ips"] if ip in infra_roles)
        if roles and 2 * sum(roles.values()) >= len(node["ips"]):
            node["infra"] = min(roles, key=lambda r: (-roles[r], r))
        nodes[key] = node
        return node

    grouped = group_by if group_by in GROUP_KINDS else None
    all_edges, node_flows, hidden_edges = len(edges), Counter(), 0
    if max_edges and not grouped and not crossing:  # most edges can go before any work is done on them
        kept = {pair: e for pair, e in edges.items() if e["flows"] >= max(min_flows, 1)}
        for (s, d), e in kept.items():
            for key in {s, d}:
                node_flows[key] += e["flows"]
        edges = {pair: e for pair, e in kept.items() if pair[0] == pair[1]}
        biggest = heapq.nsmallest(max_edges, (p for p in kept if p[0] != p[1]), key=lambda p: (-kept[p]["flows"], f"{p[0]}->{p[1]}"))
        hidden_edges = len(kept) - len(edges) - len(biggest)
        edges.update((p, kept[p]) for p in biggest)

    member_edges = []
    while edges:  # taken apart while the graph grows: both hold every edge
        (s, t), e = edges.popitem()
        if single:
            s, t = keys.get(s) or node_key(s), keys.get(t) or node_key(t)
        if group_by in GROUP_KINDS:
            pass  # threshold applies to the aggregated group edges
        elif e["flows"] < min_flows:
            continue
        edge_services = e["services"]
        if len(edge_services) > 1:
            edge_services.sort(key=lambda sv: (sv["protocol"], sv["port"]))
        sn, tn = ensure_node(s), ensure_node(t)
        edge = {
            "id": f"{s}->{t}", "source": s, "target": t, "flows": e["flows"], "actions": sorted(e["actions"]), "services": edge_services if all_services or len(edge_services) <= MAX_SERVICES else edge_services[:MAX_SERVICES],
            **(e.get("flags") or border_flags(sn.get("zone"), tn.get("zone"), sn.get("environment"), tn.get("environment"))),
        }
        if s == t:  # intra-node traffic never crosses a border
            edge["crosses_zone"] = edge["crosses_environment"] = edge["border_unknown"] = False
        if crossing and not _matches_crossing(edge, crossing):
            continue
        member_edges.append(edge)

    if groups is not None and grouped:  # groups add up the services of their members
        add_services(member_edges, True)
    out = finalize_graph(level, nodes, member_edges, min_flows=min_flows, group_by=grouped)
    if max_edges:
        out["hidden_edges"] = hidden_edges + _keep_biggest(out, max_edges)
    if node_flows:
        for key, n in node_flows.items():
            ensure_node(key)["flows"] = n
        out["nodes"] = sorted(nodes.values(), key=lambda n: (n["type"], n["id"]))
    if max_nodes:
        out["hidden_nodes"] = _keep_biggest_nodes(out, max_nodes)
    if groups is not None:
        if not grouped and out["edges"]:
            add_services(out["edges"], 2 * len(out["edges"]) > all_edges)
        groups.drop()
    if extra_ips:
        for ip in extra_ips:
            ensure_node(f"ip:{ip}")
        out["nodes"] = sorted(nodes.values(), key=lambda n: (n["type"], n["id"]))
    if include_idle:
        present = {n["id"] for n in out["nodes"]}
        in_flows = set(db.scalars(select(Flow.src_ip).union(select(Flow.dst_ip))))
        idle = [ensure_node(f"ip:{ip}") for ip, ep in endpoints.items()
                if f"ip:{ip}" not in present and _known_server(ep, ip in in_flows)
                and (include_external or ip not in external_ips)]
        out["nodes"] = sorted(out["nodes"] + idle, key=lambda n: (n["type"], n["id"]))
    out["group_by"] = group_by
    out["filters"] = flt.describe()
    if infra:
        out["infra"] = {"mode": infra, "servers": len(infra_seen), "hidden_servers": len(infra_seen & hidden_ips),
                        "hidden_flows": infra_flows}
    if sql_ports:
        out["sql_ports"] = sql_ports  # for the core service detection
    rpc = [{"environment": r.environment or None, "port_from": r.port_from, "port_to": r.port_to}
           for r in db.scalars(select(RpcRange).order_by(RpcRange.environment))]
    if rpc:
        out["rpc_ranges"] = rpc  # for the MSDTC firewall rules
    if facet_acc is not None:
        out["available"] = facet_acc.result(endpoints)
    return out


# --------------------------------------------------------------------------- filters / grouping
# Pure helpers (no DB access): also used by the mock API in tests/e2e/mock_server.py.

EXTERNAL_NODE = "external"  # all external addresses in one node
GROUP_KINDS = ("zone", "environment", "subnet")
GROUP_BY = GROUP_KINDS + ("application",)
MODES = ("either", "both")
MAX_MEMBERS = 200


def parse_list(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """``"a, b"`` / ``["a", "b,c"]`` -> ``["a", "b", "c"]`` (stripped, de-duplicated, order kept)."""
    if not value:
        return []
    items = [value] if isinstance(value, str) else list(value)
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


class FlowFilter:
    """Per-flow filter on the endpoints' effective environment / zone / application.

    Endpoint dicts need the keys ``environment``, ``zone`` and ``app`` (missing = unknown).
    """

    def __init__(self, environment=None, env_mode: str = "either", zone=None, zone_mode: str = "either",
                 applications=None, app_mode: str = "either", neighbors: bool = True) -> None:
        for name, mode in (("env_mode", env_mode), ("zone_mode", zone_mode), ("app_mode", app_mode)):
            if mode not in MODES:
                raise ValueError(f"{name} must be one of {MODES}")
        self.environments = parse_list(environment)
        self.zones = parse_list(zone)
        self.applications = parse_list(applications)
        self._env, self._zone, self._apps = set(self.environments), set(self.zones), set(self.applications)
        self.env_both = env_mode == "both"
        self.zone_both = zone_mode == "both"
        self.neighbors = bool(neighbors)
        # neighbors=false: only traffic among the selected applications (same as app_mode=both)
        self.app_both = app_mode == "both" or not self.neighbors
        self.env_mode, self.zone_mode, self.app_mode = env_mode, zone_mode, app_mode
        self.active = bool(self._env or self._zone or self._apps)

    @staticmethod
    def _hit(values: set[str], a: Any, b: Any, both: bool) -> bool:
        if both:
            return a in values and b in values
        return a in values or b in values

    def matches(self, se: dict[str, Any], de: dict[str, Any]) -> bool:
        if self._env and not self._hit(self._env, se.get("environment"), de.get("environment"), self.env_both):
            return False
        if self._zone and not self._hit(self._zone, se.get("zone"), de.get("zone"), self.zone_both):
            return False
        if self._apps and not self._hit(self._apps, se.get("app"), de.get("app"), self.app_both):
            return False
        return True

    # The same in SQL, on a table with ``hits`` of each address
    HITS = ("in_env", "in_zone", "in_app")

    def hits(self, ep: dict[str, Any]) -> tuple[int, int, int]:
        return int(ep.get("environment") in self._env), int(ep.get("zone") in self._zone), int(ep.get("app") in self._apps)

    def conditions(self, src: Any, dst: Any) -> list[Any]:
        out = []
        for name, values, both in zip(self.HITS, (self._env, self._zone, self._apps), (self.env_both, self.zone_both, self.app_both)):
            if values:
                out.append((and_ if both else or_)(src[name] == 1, dst[name] == 1))
        return out

    def describe(self) -> dict[str, Any]:
        return {"environment": self.environments, "env_mode": self.env_mode, "zone": self.zones,
                "zone_mode": self.zone_mode, "applications": self.applications, "app_mode": self.app_mode,
                "neighbors": self.neighbors}


class FacetCounter:
    """Collect environments / zones / applications (+ number of flows) seen in the unfiltered flows."""

    KEYS = (("environments", "environment"), ("zones", "zone"), ("applications", "app"))

    def __init__(self) -> None:
        self.flows: dict[str, Counter] = {k: Counter() for k, _ in self.KEYS}

    def add(self, se: dict[str, Any], de: dict[str, Any], n: int = 1) -> None:
        for facet, attr in self.KEYS:
            for v in {se.get(attr), de.get(attr)}:
                if v:
                    self.flows[facet][v] += n

    def result(self, endpoints: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for facet, attr in self.KEYS:
            eps = Counter(ep.get(attr) for ep in endpoints.values() if ep.get(attr))
            names = sorted(set(eps) | set(self.flows[facet]))
            out[facet] = [{"name": n, "endpoints": eps.get(n, 0), "flows": self.flows[facet].get(n, 0)}
                          for n in names]
        return out


def finalize_graph(level: str, nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]], *,
                   min_flows: int = 0, group_by: str | None = None) -> dict[str, Any]:
    """Optionally aggregate into groups, apply ``min_flows`` and compute node totals.

    ``nodes``: id -> node dict; ``edges``: member-level edges (crossing flags already set).
    """
    if group_by:
        if group_by not in GROUP_KINDS:
            raise ValueError(f"group_by must be one of {GROUP_KINDS}")
        node_list, edges = aggregate_groups(nodes, edges, group_by)
        nodes = {n["id"]: n for n in node_list}
    for n in nodes.values():
        n["flows"] = 0
    out_edges = [e for e in edges if e["flows"] >= min_flows]
    for e in out_edges:
        for key in {e["source"], e["target"]}:
            nodes[key]["flows"] += e["flows"]
    out_edges.sort(key=itemgetter("id"))
    out_edges.sort(key=itemgetter("flows"), reverse=True)  # keeps the order by id
    used = {e["source"] for e in out_edges} | {e["target"] for e in out_edges}
    for n in nodes.values():  # a group with only internal traffic is still worth showing
        if n.get("type") == "group" and n.get("internal_flows", 0) >= max(min_flows, 1):
            used.add(n["id"])
    return {
        "level": level,
        "nodes": sorted((n for k, n in nodes.items() if k in used), key=lambda n: (n["type"], n["id"])),
        "edges": out_edges,
    }


def _keep_biggest(graph: dict[str, Any], limit: int) -> int:
    """Keep the ``limit`` biggest edges (they are sorted) and the edges inside a node; returns how many are gone."""
    kept, n = [], 0
    for e in graph["edges"]:
        inside = e["source"] == e["target"]
        if inside or n < limit:
            kept.append(e)
            n += not inside
    hidden = len(graph["edges"]) - len(kept)
    graph["edges"] = kept
    return hidden


def _keep_biggest_nodes(graph: dict[str, Any], limit: int) -> int:
    """Keep the nodes with an edge and, up to ``limit`` nodes, the biggest others; returns how many are gone."""
    nodes = graph["nodes"]
    if len(nodes) <= limit:
        return 0
    keep = {e[side] for e in graph["edges"] for side in ("source", "target")}
    others = (n for n in nodes if n["id"] not in keep)
    keep.update(n["id"] for n in heapq.nsmallest(max(0, limit - len(keep)), others, key=lambda n: (-n["flows"], n["id"])))
    graph["nodes"] = [n for n in nodes if n["id"] in keep]
    return len(nodes) - len(graph["nodes"])


def _single(values: set[Any]) -> Any:
    return next(iter(values)) if len(values) == 1 else None


def aggregate_groups(nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]],
                     kind: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collapse member nodes into ``grp:<kind>:<value>`` nodes; members without a value stay individual.

    Traffic inside a group becomes ``internal_flows`` on the group node.
    """
    used = {e["source"] for e in edges} | {e["target"] for e in edges}
    gid_of: dict[str, str] = {}
    members: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for nid in sorted(used):
        n = nodes[nid]
        value = n.get(kind) if n.get("type") != "external" else None
        if value:
            gid = f"grp:{kind}:{value}"
            gid_of[nid] = gid
            members[gid].append(n)
        else:
            gid_of[nid] = nid
    traffic: Counter = Counter()
    internal: Counter = Counter()
    acc: dict[tuple[str, str], dict[str, Any]] = {}
    for e in edges:
        traffic[e["source"]] += e["flows"]
        if e["target"] != e["source"]:
            traffic[e["target"]] += e["flows"]
        s, t = gid_of[e["source"]], gid_of[e["target"]]
        if s == t and s.startswith("grp:"):
            internal[s] += e["flows"]
            continue
        a = acc.get((s, t))
        if a is None:
            a = acc[(s, t)] = {"flows": 0, "actions": set(), "services": Counter(),
                               "crosses_zone": False, "crosses_environment": False, "border_unknown": False,
                               "src_zone": set(), "dst_zone": set(), "src_environment": set(),
                               "dst_environment": set(), "member_edges": 0}
        a["flows"] += e["flows"]
        a["actions"].update(e.get("actions") or [])
        for sv in e.get("services") or []:
            a["services"][(sv["protocol"], sv["port"])] += sv.get("flows") or 0
        for flag in ("crosses_zone", "crosses_environment", "border_unknown"):
            a[flag] = a[flag] or bool(e.get(flag))
        for k in ("src_zone", "dst_zone", "src_environment", "dst_environment"):
            a[k].add(e.get(k))
        a["member_edges"] += 1
    out_edges = []
    for (s, t), a in acc.items():
        services = sorted(a["services"].items(), key=lambda kv: (-kv[1], str(kv[0][0]), kv[0][1] if kv[0][1] is not None else -1))
        edge = {"id": f"{s}->{t}", "source": s, "target": t, "flows": a["flows"], "actions": sorted(a["actions"]),
                "services": [{"protocol": p, "port": port, "flows": c} for (p, port), c in services[:MAX_SERVICES]],
                **{k: _single(a[k]) for k in ("src_zone", "dst_zone", "src_environment", "dst_environment")},
                "crosses_zone": a["crosses_zone"], "crosses_environment": a["crosses_environment"],
                "border_unknown": a["border_unknown"] and not (a["crosses_zone"] or a["crosses_environment"]),
                "member_edges": a["member_edges"]}
        if s == t:
            edge["crosses_zone"] = edge["crosses_environment"] = edge["border_unknown"] = False
        out_edges.append(edge)
    out_nodes = [dict(nodes[nid]) for nid in sorted(used) if gid_of[nid] == nid]
    for gid, mem in members.items():
        value = gid.split(":", 2)[2]
        mem_sorted = sorted(mem, key=lambda m: (-traffic[m["id"]], m["id"]))
        ips = sorted({ip for m in mem for ip in (m.get("ips") or [])})
        node: dict[str, Any] = {
            "id": gid, "label": value, "type": "group", "group_by": kind, "application": None, "ip": None,
            "member_count": len(mem), "endpoint_count": sum(m.get("endpoint_count") or 0 for m in mem),
            "internal_flows": internal[gid],
            "flows": 0, "ips": ips[:MAX_MEMBERS], "ips_truncated": len(ips) > MAX_MEMBERS,
            "members": [{"id": m["id"], "label": m.get("label"), "type": m.get("type"),
                         "application": m.get("application"), "zone": m.get("zone"),
                         "environment": m.get("environment"), "subnet": m.get("subnet"),
                         "endpoint_count": m.get("endpoint_count"), "flows": traffic[m["id"]]}
                        for m in mem_sorted[:MAX_MEMBERS]],
            "members_truncated": len(mem) > MAX_MEMBERS,
        }
        for attr, plural in (("zone", "zones"), ("environment", "environments"), ("subnet", "subnets")):
            if attr == kind:
                node[attr] = value
                continue
            top, distinct = _dominant([m.get(attr) for m in mem])
            node[attr] = top
            if len(distinct) > 1:
                node[plural] = distinct
        top, _ = _dominant([m.get("server_type") for m in mem])
        node["server_type"] = top
        out_nodes.append(node)
    return out_nodes, out_edges


# --------------------------------------------------------------------------- helpers


def load_endpoint_index(db: Session) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Return (ip -> endpoint info with *effective* zone/environment, app name -> app info)."""
    apps: dict[int, dict[str, Any]] = {}
    for app_id, name, zone, env, app_tags in db.execute(
        select(Application.id, Application.name, Application.zone, Application.environment, Application.tags)
    ):
        apps[app_id] = {"name": name, "zone": zone, "environment": env,
                        "tags": app_tags if isinstance(app_tags, dict) else {}}
    endpoints: dict[str, dict[str, Any]] = {}
    for ip, hostname, app_id, subnet, external, stype, env, zone, tags in db.execute(
        select(Endpoint.ip, Endpoint.hostname, Endpoint.application_id, Endpoint.current_subnet, Endpoint.external,
               Endpoint.server_type, Endpoint.environment, Endpoint.zone, Endpoint.tags)
    ):
        app = apps.get(app_id) if app_id is not None else None
        tags = tags if isinstance(tags, dict) else {}
        endpoints[ip] = {
            "hostname": hostname, "app": app["name"] if app else None, "subnet": subnet, "external": bool(external),
            "server_type": stype,
            "zone": zone or (app["zone"] if app else None),
            "environment": env or (app["environment"] if app else None),
            "core_service": str(tags["core_service"]) if tags.get("core_service") else None,
            "tags": tags,
            "described": bool(hostname or stype or env or zone or tags),
        }
        endpoints[ip]["labels"] = label_model.effective(endpoints[ip], app["tags"] if app else None)
    return endpoints, {a["name"]: a for a in apps.values()}


_remembered: dict[tuple, Any] = {}  # the last results, newest last
_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)


def remember(db: Session, index: tuple[dict, dict], name: str, params: tuple, calculate: Callable[[], Any]) -> Any:
    """The result of ``calculate``, kept until the flows, the inventory or the settings change. Do not change it.

    Pages that ask for the same thing at the same time wait for one calculation."""
    flows = (*db.execute(select(func.count(), func.max(Flow.id))).one(), db.scalar(select(func.max(ImportBatch.id))))
    seen = db.scalar(select(func.count()).select_from(FlowSource))
    settings = [sorted(tuple(r) for r in db.execute(select(*cols))) for cols in
                ((SqlPort.port,), (RpcRange.environment, RpcRange.port_from, RpcRange.port_to))]
    data = hashlib.sha256(repr((settings, *(sorted(part.items()) for part in index))).encode()).hexdigest()
    key = (name, params, str(db.get_bind().url), flows, seen, data)
    with _locks[name]:
        if key not in _remembered:
            _remembered[key] = calculate()
            while len(_remembered) > 16:
                _remembered.pop(next(iter(_remembered)), None)
        return _remembered[key]


def detect_core_services(db: Session, endpoints: dict[str, dict[str, Any]], limits: core_services.Thresholds | None = None,
                         source: str | None = None) -> list[dict[str, Any]]:
    """``core_services.detect`` on the internal endpoints, for Core services, Risk, the flow map and the crossings."""
    limits = limits or core_services.Thresholds()

    def calculate() -> list[dict[str, Any]]:
        graph = build_graph(db, level="endpoint", action="allow", source=source, include_external=False, facets=False,
                            detection=limits, index=(endpoints, {}))
        return core_services.detect(graph, limits)

    return copy.deepcopy(remember(db, (endpoints, {}), "core services", (limits, source), calculate))


def load_infra(db: Session, endpoints: dict[str, dict[str, Any]]) -> dict[str, str]:
    """ip -> role of the infrastructure servers; same detection as Inventory -> Core services."""
    return core_services.infra_ips(endpoints, detect_core_services(db, endpoints))


def grouped_graph(db: Session, group: Callable[[dict[str, Any]], Any], *, include_idle: bool = False,
                  only: Iterable[tuple[str, int]] | None = None) -> dict[str, Any]:
    """The endpoint-level graph of the allowed flows for callers that only need totals between groups of nodes: every
    node, but one edge from group to group (``group(node)``), between any node of each. ``edges`` of an edge says how many
    pairs of endpoints it stands for, ``services`` are the biggest ones. ``only``: look only for these services, the
    edges have no others and no ``edges``."""
    graph = build_graph(db, level="endpoint", action="allow", facets=False, services=(), include_idle=include_idle)
    ids: dict[Any, int] = {}
    first: list[str] = []
    table = []
    for n in graph["nodes"]:
        cls = ids.setdefault(group(n), len(ids))
        if cls == len(first):
            first.append(n["id"])
        table.append((n["ip"], cls))
    groups = AddressGroups(db, ["cls"], table)
    allowed = [Flow.action == "allow"]
    if only is None:
        services, pairs = groups.top_services("cls", MAX_SERVICES, allowed), groups.pairs("cls", allowed)
    else:
        services, pairs = groups.top_services("cls", 1, [*allowed, _on_services(only)]), {}
    graph["edges"] = [{"source": first[a], "target": first[b], "flows": n, "edges": pairs.get((a, b), 1), "actions": ["allow"],
                       "services": [{"protocol": p, "port": port, "flows": c} for p, port, c in services.get((a, b), ())]
                       or [{"protocol": "other", "port": 0, "flows": n}]}
                      for a, b, _action, n in groups.sums("cls", allowed)]
    groups.drop()
    return graph


def _internal_flow_ips(db: Session, flows: Select, has_external: bool) -> set[str]:
    """Addresses in ``flows`` whose both ends are internal."""
    if has_external:
        ext = select(Endpoint.ip).where(Endpoint.external == True, Endpoint.application_id.is_(None))  # noqa: E712
        flows = flows.where(Flow.src_ip.not_in(ext), Flow.dst_ip.not_in(ext))
    return _all_flow_ips(db, flows)


def _all_flow_ips(db: Session, flows: Select) -> set[str]:
    return {ip for col in (Flow.src_ip, Flow.dst_ip) for ip in db.scalars(flows.with_only_columns(col).distinct())}


def _ips_in_flows(db: Session, flows: Select, ips: Iterable[str]) -> set[str]:
    """Those of ``ips`` that are in any of ``flows``."""
    dialect, rows, out = dialect_name(db), [(ip,) for ip in sorted(ips)], set()
    for part in row_chunks(rows, dialect):
        for col in (Flow.src_ip, Flow.dst_ip):
            out.update(db.scalars(flows.with_only_columns(col).where(row_in([col], part, dialect)).distinct()))
    return out


def _on_services(services: Iterable[tuple[str, int]]) -> Any:
    ports: dict[str, list[int]] = defaultdict(list)
    for proto, port in sorted(services):
        ports[proto].append(port)
    return or_(false(), *(and_(Flow.protocol == proto, Flow.dst_port.in_(p)) for proto, p in ports.items()))


def _first_services(db: Session, flows: Select) -> tuple[Select, dict[tuple[str, str], int]]:
    """``flows`` with only the MAX_SERVICES services per edge that the graph shows, and (source, destination) -> number
    of flows left out. Two hosts can have hundreds of dynamic ports, which would be most of the rows."""
    pair = (Flow.src_ip, Flow.dst_ip)
    more = {(s, d): n - MAX_SERVICES for s, d, n in db.execute(
        flows.with_only_columns(*pair, func.count()).group_by(*pair).having(func.count() > MAX_SERVICES))}
    if not more:
        return flows, more
    nr = func.row_number().over(partition_by=pair, order_by=(Flow.protocol, Flow.dst_port)).label("nr")
    q = flows.add_columns(nr).subquery()
    return select(q.c.src_ip, q.c.dst_ip, q.c.protocol, q.c.dst_port, q.c.action).where(q.c.nr <= MAX_SERVICES), more


def _detection_flows(db: Session, flows: Select, sql_ports: list[int], limits: core_services.Thresholds,
                     hosts: int) -> set[tuple]:
    """The ``flows`` that can make one of ``hosts`` internal servers a core service. The database counts the clients
    (one flow per client and service), so only the flows of servers with enough of them are read."""
    need, need_generic = limits.need(hosts), limits.need_generic(hosts)
    clients: Counter = Counter()
    fan_in, fan_out = core_services.role_services(sql_ports)
    service = (Flow.dst_ip, Flow.protocol, Flow.dst_port)
    out = (Flow.src_ip, Flow.protocol, Flow.dst_port)
    popular = []
    for ip, proto, port, n in db.execute(flows.with_only_columns(*service, func.count()).group_by(*service)
                                         .having(or_(func.count() >= need_generic, _on_services(fan_in)))):
        if (proto, port) in fan_in:
            clients[(ip, "dst_ip", fan_in[(proto, port)])] += n
        if n >= need_generic:
            popular.append((ip, proto, port))
    for ip, proto, port, n in db.execute(flows.with_only_columns(*out, func.count()).where(_on_services(fan_out)).group_by(*out)):
        clients[(ip, "src_ip", fan_out[(proto, port)])] += n
    servers = {(ip, side) for (ip, side, _role), n in clients.items() if n >= need}
    ins, outs = ([ip for ip, side in sorted(servers) if side == col.key] for col in (Flow.dst_ip, Flow.src_ip))
    dialect = dialect_name(db)
    # who is a domain controller, for MSDTC: any Kerberos client will do
    parts = [flows.where(_on_services(core_services.KERBEROS))]
    for cols, keys, services in (
        (service, popular, None),
        ([Flow.dst_ip], [(ip,) for ip in ins], {*fan_in, *core_services.SHARED}),
        ([Flow.src_ip], [(ip,) for ip in outs], fan_out),
        ([Flow.src_ip], [(ip,) for ip in ins], [core_services.MSDTC]),
    ):
        for chunk in row_chunks(keys, dialect):
            part = flows.where(row_in(cols, chunk, dialect))
            parts.append(part if services is None else part.where(_on_services(services)))
    return {tuple(row) for part in parts for row in db.execute(part)}


def _known_server(ep: dict[str, Any], in_flows: bool) -> bool:
    """A server from the inventory, not just an address in someone's denied traffic.

    Imported servers are in no flow at all or carry their own attributes (name, type, environment,
    zone, tags). Bare addresses that only appear in flows (e.g. the targets of a blocked port scan) do not
    count; an application alone does not either, because CIDR mappings assign one to every address.
    """
    return not in_flows or ep["described"]


def _dominant(values: list[str | None]) -> tuple[str | None, list[str]]:
    known = Counter(v for v in values if v)
    if not known:
        return None, []
    top = sorted(known.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    return top, sorted(known)


def _app_attributes(app: dict[str, Any], members: list[dict[str, Any]]) -> dict[str, Any]:
    """zone / environment / server_type of an application node (+ lists when members are mixed)."""
    out: dict[str, Any] = {}
    for attr, plural in (("zone", "zones"), ("environment", "environments")):
        top, distinct = _dominant([m[attr] for m in members])
        out[attr] = app.get(attr) or top
        if len(distinct) > 1:
            out[plural] = distinct
    top, distinct = _dominant([m["server_type"] for m in members])
    out["server_type"] = top
    if len(distinct) > 1:
        out["server_types"] = distinct
    # core service mark (label ``core_service``): set when at least half of the members carry the same value
    marks = Counter(m.get("core_service") for m in members if m.get("core_service"))
    if marks:
        mark, n = sorted(marks.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        if 2 * n >= len(members):
            out["core_service"] = mark
    return out


def border_flags(src_zone: str | None, dst_zone: str | None, src_env: str | None, dst_env: str | None) -> dict:
    """Crossing flags for one edge. Unknown (None) on either side never counts as a crossing."""
    return {
        "src_zone": src_zone, "dst_zone": dst_zone, "src_environment": src_env, "dst_environment": dst_env,
        "crosses_zone": bool(src_zone and dst_zone and src_zone != dst_zone),
        "crosses_environment": bool(src_env and dst_env and src_env != dst_env),
        "border_unknown": not (src_zone and dst_zone and src_env and dst_env),
    }


def _matches_crossing(edge: dict, crossing: str) -> bool:
    if crossing == "zone":
        return edge["crosses_zone"]
    if crossing == "environment":
        return edge["crosses_environment"]
    return edge["crosses_zone"] or edge["crosses_environment"]


CROSSING_TYPES = ("zone", "environment", "any")


def crossing_summary(
    db: Session,
    type: str = "any",
    action: str = "allow",
    source: str | None = None,
    limit: int = 200,
    infra: str | None = None,
    details: bool = True,
) -> dict[str, Any]:
    """Aggregate border-crossing traffic per (src, dst) zone and/or environment pair.

    Computed per flow on the endpoints' *effective* zone / environment. ``infra="hide"`` leaves out the
    traffic of infrastructure servers (also from the totals). Without ``details`` (only the number of flows, no
    services and applications) it is faster.
    """
    if type not in CROSSING_TYPES:
        raise ValueError(f"type must be one of {CROSSING_TYPES}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    if infra and infra not in INFRA_MODES:
        raise ValueError(f"infra must be one of {INFRA_MODES}")
    endpoints, _ = load_endpoint_index(db)
    hidden_ips = load_infra(db, endpoints) if infra == "hide" else {}
    kinds = ("zone", "environment") if type == "any" else (type,)
    ids = {k: {None: 0} for k in kinds}  # value -> number; 0 = unknown
    classes: dict[tuple, int] = {}  # addresses with the same zone, environment and name count as one
    members: list[tuple[dict[str, Any], str]] = []
    table = []
    for ip in [*endpoints, *flow_only_ips(db)]:
        if ip in hidden_ips:
            continue
        ep = endpoints.get(ip, {})
        name = (ep.get("app") or ep.get("hostname") or ip) if details else ""
        cls = classes.setdefault((*(ep.get(k) or None for k in kinds), name), len(classes))
        if cls == len(members):
            members.append((ep, name))
        table.append((ip, cls, *(ids[k].setdefault(ep.get(k) or None, len(ids[k])) for k in kinds)))
    groups = AddressGroups(db, ["cls", *kinds], table)
    where = [c for c in (Flow.action == action if action != "all" else None, seen_by(source) if source else None) if c is not None]
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    total = 0
    crossing_flows = {k: 0 for k in kinds}
    unknown = {k: 0 for k in kinds}
    for s, d, _action, n in groups.sums("cls", where):
        (se, sa), (de, da) = members[s], members[d]
        total += n
        for kind in kinds:
            a, b = se.get(kind), de.get(kind)
            if not a or not b:
                unknown[kind] += n
                continue
            if a == b:
                continue
            crossing_flows[kind] += n
            r = rows.get((kind, a, b))
            if r is None:
                r = rows[(kind, a, b)] = {"kind": kind, "src": a, "dst": b, "flows": 0, "services": [], "applications": Counter()}
            r["flows"] += n
            r["applications"][f"{sa}->{da}"] += n
    if details:
        for kind in kinds:
            names = {i: name for name, i in ids[kind].items()}
            src, dst = groups.src.c[kind], groups.dst.c[kind]
            for (s, d), services in groups.top_services(kind, 5, [*where, src != 0, dst != 0, src != dst]).items():
                rows[(kind, names[s], names[d])]["services"] = services
    groups.drop()
    out = []
    for r in sorted(rows.values(), key=lambda x: (-x["flows"], x["kind"], x["src"], x["dst"]))[:limit]:
        apps = sorted(r["applications"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        out.append({
            "kind": r["kind"], "src": r["src"], "dst": r["dst"],
            "flows": r["flows"], 
            "services": [{"protocol": p, "port": port, "flows": c} for p, port, c in r["services"]],
            "applications": [a for a, _ in apps],
            "application_pairs": len(r["applications"]),
        })
    return {
        "type": type,
        "action": action,
        "total_flows": total,
        "crossing_flows": crossing_flows,
        "unknown_flows": unknown,
        "rows": out,
    }
