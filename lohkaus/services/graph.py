"""Build the flow graph used by the UI and by the subnet optimizer.

``build_graph`` returns exactly the ``GET /api/v1/graph`` JSON shape (see docs/API.md).
Node ids: ``app:<name>`` for applications, ``ip:<addr>`` for single endpoints.
Every node additionally carries ``ips`` (member IP addresses).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.orm import Session

from ..models import Application, Endpoint, Flow, RpcRange, SqlPort
from .flows import seen_by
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
    detection: bool = False,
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
    ``detection`` (endpoint level, no filters) builds the graph for ``core_services.detect``: all nodes, but only the
    services the detection looks at. The database leaves out the rest, which is most of the flows.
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
    endpoints, app_info = load_endpoint_index(db)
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
    flow_ips: set[str] = set()
    if detection:
        flow_ips = _internal_flow_ips(db, stmt, bool(external_ips))
        stmt = _detection_flows(stmt, sql_ports)

    facet_acc = FacetCounter() if facets else None
    empty: dict[str, Any] = {}
    keys = {ip: node_key(ip) for ip in endpoints}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for src_ip, dst_ip, proto, port, act in db.execute(stmt):
        if not include_external and (src_ip in external_ips or dst_ip in external_ips):
            continue
        se, de = endpoints.get(src_ip, empty), endpoints.get(dst_ip, empty)
        if facet_acc is not None:
            facet_acc.add(se, de)
        if flt.active and not flt.matches(se, de):
            continue
        if infra_roles:
            infra_seen.update(ip for ip in (src_ip, dst_ip) if ip in infra_roles)
            if src_ip in hidden_ips or dst_ip in hidden_ips:
                infra_flows += 1
                continue
        s, t = keys.get(src_ip) or node_key(src_ip), keys.get(dst_ip) or node_key(dst_ip)
        e = edges.get((s, t))
        if e is None:
            e = edges[(s, t)] = {"flows": 0, "actions": set(),
                                 "services": Counter()}
        e["flows"] += 1
        e["actions"].add(act)
        e["services"][(proto, port)] += 1

    # --- nodes ----------------------------------------------------------------------
    nodes: dict[str, dict[str, Any]] = {}

    def ensure_node(key: str) -> dict[str, Any]:
        node = nodes.get(key)
        if node is not None:
            return node
        if key.startswith("app:"):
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

    member_edges = []
    for (s, t), e in edges.items():
        if group_by in GROUP_KINDS:
            pass  # threshold applies to the aggregated group edges
        elif e["flows"] < min_flows:
            continue
        services = [{"protocol": p, "port": port, "flows": c}
                    for (p, port), c in (sorted(e["services"].items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
                                         if len(e["services"]) > 1 else e["services"].items())]
        sn, tn = ensure_node(s), ensure_node(t)
        edge = {
            "id": f"{s}->{t}", "source": s, "target": t, "flows": e["flows"], "actions": sorted(e["actions"]), "services": services if detection else services[:MAX_SERVICES],
            **border_flags(sn.get("zone"), tn.get("zone"), sn.get("environment"), tn.get("environment")),
        }
        if s == t:  # intra-node traffic never crosses a border
            edge["crosses_zone"] = edge["crosses_environment"] = edge["border_unknown"] = False
        if crossing and not _matches_crossing(edge, crossing):
            continue
        member_edges.append(edge)

    out = finalize_graph(level, nodes, member_edges, min_flows=min_flows,
                         group_by=group_by if group_by in GROUP_KINDS else None)
    if detection:
        for ip in flow_ips:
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

    def describe(self) -> dict[str, Any]:
        return {"environment": self.environments, "env_mode": self.env_mode, "zone": self.zones,
                "zone_mode": self.zone_mode, "applications": self.applications, "app_mode": self.app_mode,
                "neighbors": self.neighbors}


class FacetCounter:
    """Collect environments / zones / applications (+ number of flows) seen in the unfiltered flows."""

    KEYS = (("environments", "environment"), ("zones", "zone"), ("applications", "app"))

    def __init__(self) -> None:
        self.flows: dict[str, Counter] = {k: Counter() for k, _ in self.KEYS}

    def add(self, se: dict[str, Any], de: dict[str, Any]) -> None:
        for facet, attr in self.KEYS:
            for v in {se.get(attr), de.get(attr)}:
                if v:
                    self.flows[facet][v] += 1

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
    out_edges.sort(key=lambda x: (-x["flows"], x["id"]))
    used = {e["source"] for e in out_edges} | {e["target"] for e in out_edges}
    for n in nodes.values():  # a group with only internal traffic is still worth showing
        if n.get("type") == "group" and n.get("internal_flows", 0) >= max(min_flows, 1):
            used.add(n["id"])
    return {
        "level": level,
        "nodes": sorted((n for k, n in nodes.items() if k in used), key=lambda n: (n["type"], n["id"])),
        "edges": out_edges,
    }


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


def load_infra(db: Session, endpoints: dict[str, dict[str, Any]]) -> dict[str, str]:
    """ip -> role of the infrastructure servers; same detection as Inventory -> Core services."""
    graph = build_graph(db, level="endpoint", action="allow", include_external=False, facets=False, detection=True)
    return core_services.infra_ips(endpoints, graph)


def _internal_flow_ips(db: Session, flows: Select, has_external: bool) -> set[str]:
    """Addresses in ``flows`` whose both ends are internal."""
    if has_external:
        ext = select(Endpoint.ip).where(Endpoint.external == True, Endpoint.application_id.is_(None))  # noqa: E712
        flows = flows.where(Flow.src_ip.not_in(ext), Flow.dst_ip.not_in(ext))
    return {ip for col in (Flow.src_ip, Flow.dst_ip) for ip in db.scalars(flows.with_only_columns(col).distinct())}


def _detection_flows(flows: Select, sql_ports: list[int]) -> Select:
    """The ``flows`` that matter for the core service detection: known services, and services with several clients."""
    service = (Flow.dst_ip, Flow.protocol, Flow.dst_port)
    popular = (flows.with_only_columns(*service).group_by(*service)
               .having(func.count() >= core_services.GENERIC_MIN_CLIENTS).subquery())
    ports: dict[str, list[int]] = defaultdict(list)
    for proto, port in core_services.known_services(sql_ports):
        ports[proto].append(port)
    known = [and_(Flow.protocol == proto, Flow.dst_port.in_(p)) for proto, p in ports.items()]
    return flows.outerjoin(popular, and_(*(c == popular.c[c.key] for c in service))).where(
        or_(popular.c.dst_ip.is_not(None), *known))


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
) -> dict[str, Any]:
    """Aggregate border-crossing traffic per (src, dst) zone and/or environment pair.

    Computed per flow on the endpoints' *effective* zone / environment. ``infra="hide"`` leaves out the
    traffic of infrastructure servers (also from the totals).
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
    stmt = select(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port)
    if action != "all":
        stmt = stmt.where(Flow.action == action)
    if source:
        stmt = stmt.where(seen_by(source))
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    total = 0
    crossing_flows = {k: 0 for k in kinds}
    unknown = {k: 0 for k in kinds}
    empty: dict[str, Any] = {}
    for src_ip, dst_ip, proto, port in db.execute(stmt):
        if src_ip in hidden_ips or dst_ip in hidden_ips:
            continue
        total += 1
        se, de = endpoints.get(src_ip, empty), endpoints.get(dst_ip, empty)
        for kind in kinds:
            a, b = se.get(kind), de.get(kind)
            if not a or not b:
                unknown[kind] += 1
                continue
            if a == b:
                continue
            crossing_flows[kind] += 1
            r = rows.get((kind, a, b))
            if r is None:
                r = rows[(kind, a, b)] = {"kind": kind, "src": a, "dst": b, "flows": 0, "services": Counter(), "applications": Counter()}
            r["flows"] += 1
            r["services"][(proto, port)] += 1
            sa = se.get("app") or (se.get("hostname") or src_ip)
            da = de.get("app") or (de.get("hostname") or dst_ip)
            r["applications"][f"{sa}->{da}"] += 1
    out = []
    for r in sorted(rows.values(), key=lambda x: (-x["flows"], x["kind"], x["src"], x["dst"]))[:limit]:
        services = sorted(r["services"].items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:5]
        apps = sorted(r["applications"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        out.append({
            "kind": r["kind"], "src": r["src"], "dst": r["dst"],
            "flows": r["flows"], 
            "services": [{"protocol": p, "port": port, "flows": c} for (p, port), c in services],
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
