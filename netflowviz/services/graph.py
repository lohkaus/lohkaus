"""Build the flow graph used by the UI and by the subnet optimizer.

``build_graph`` returns exactly the ``GET /api/v1/graph`` JSON shape (see docs/API.md).
Node ids: ``app:<name>`` for applications, ``ip:<addr>`` for single endpoints.
Every node additionally carries ``ips`` (member IP addresses).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Application, Endpoint, Flow, Source

LEVELS = ("application", "endpoint")
CROSSINGS = ("zone", "environment", "any")
ACTIONS = ("allow", "deny", "unknown", "all")
MAX_SERVICES = 20


def build_graph(
    db: Session,
    level: str = "application",
    action: str = "allow",
    min_connections: int = 0,
    source: str | None = None,
    include_external: bool = True,
    crossing: str | None = None,
) -> dict:
    """Build the flow graph. ``crossing`` in {"zone", "environment", "any"} keeps only border-crossing
    edges (and the nodes they touch); empty/None keeps everything."""
    if level not in LEVELS:
        raise ValueError(f"level must be one of {LEVELS}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    crossing = crossing or None
    if crossing is not None and crossing not in CROSSINGS:
        raise ValueError(f"crossing must be one of {CROSSINGS}")

    # --- endpoints & applications -------------------------------------------------
    endpoints, app_info = load_endpoint_index(db)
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

    def is_external(ip: str) -> bool:
        ep = endpoints.get(ip)
        return bool(ep and ep["external"] and not ep["app"])

    # --- flows -> edges -------------------------------------------------------------
    stmt = select(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action,
                  Flow.connections, Flow.bytes)
    if action != "all":
        stmt = stmt.where(Flow.action == action)
    if source:
        stmt = stmt.join(Source, Source.id == Flow.source_id).where(Source.name == source)

    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for src_ip, dst_ip, proto, port, act, conns, nbytes in db.execute(stmt):
        if not include_external and (is_external(src_ip) or is_external(dst_ip)):
            continue
        s, t = node_key(src_ip), node_key(dst_ip)
        e = edges.get((s, t))
        if e is None:
            e = edges[(s, t)] = {"connections": 0, "bytes": 0, "flow_count": 0, "actions": set(),
                                 "services": Counter()}
        e["connections"] += conns or 0
        e["bytes"] += nbytes or 0
        e["flow_count"] += 1
        e["actions"].add(act)
        e["services"][(proto, port)] += conns or 0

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
                    "subnet": subnet, "endpoint_count": len(members), "ip": None, "connections": 0, "bytes": 0,
                    "ips": members}
            node.update(_app_attributes(app_info.get(name, {}), [endpoints[ip] for ip in members]))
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
                    "subnet": ep.get("subnet"), "endpoint_count": 1, "ip": ip, "connections": 0, "bytes": 0,
                    "ips": [ip]}
        nodes[key] = node
        return node

    out_edges = []
    for (s, t), e in edges.items():
        if e["connections"] < min_connections:
            continue
        services = [{"protocol": p, "port": port, "connections": c}
                    for (p, port), c in sorted(e["services"].items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))]
        sn, tn = ensure_node(s), ensure_node(t)
        edge = {
            "id": f"{s}->{t}", "source": s, "target": t, "connections": e["connections"], "bytes": e["bytes"],
            "flow_count": e["flow_count"], "actions": sorted(e["actions"]), "services": services[:MAX_SERVICES],
            **border_flags(sn.get("zone"), tn.get("zone"), sn.get("environment"), tn.get("environment")),
        }
        if s == t:  # intra-node traffic never crosses a border
            edge["crosses_zone"] = edge["crosses_environment"] = edge["border_unknown"] = False
        if crossing and not _matches_crossing(edge, crossing):
            continue
        out_edges.append(edge)
        for key in {s, t}:
            node = ensure_node(key)
            node["connections"] += e["connections"]
            node["bytes"] += e["bytes"]

    out_edges.sort(key=lambda x: -x["connections"])
    used = {e["source"] for e in out_edges} | {e["target"] for e in out_edges}
    return {
        "level": level,
        "nodes": sorted((n for k, n in nodes.items() if k in used), key=lambda n: (n["type"], n["id"])),
        "edges": out_edges,
    }


# --------------------------------------------------------------------------- helpers


def load_endpoint_index(db: Session) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Return (ip -> endpoint info with *effective* zone/environment, app name -> app info)."""
    apps: dict[int, dict[str, Any]] = {}
    for app_id, name, zone, env in db.execute(
        select(Application.id, Application.name, Application.zone, Application.environment)
    ):
        apps[app_id] = {"name": name, "zone": zone, "environment": env}
    endpoints: dict[str, dict[str, Any]] = {}
    for ip, hostname, app_id, subnet, external, stype, env, zone in db.execute(
        select(Endpoint.ip, Endpoint.hostname, Endpoint.application_id, Endpoint.current_subnet, Endpoint.external,
               Endpoint.server_type, Endpoint.environment, Endpoint.zone)
    ):
        app = apps.get(app_id) if app_id is not None else None
        endpoints[ip] = {
            "hostname": hostname, "app": app["name"] if app else None, "subnet": subnet, "external": bool(external),
            "server_type": stype,
            "zone": zone or (app["zone"] if app else None),
            "environment": env or (app["environment"] if app else None),
        }
    return endpoints, {a["name"]: a for a in apps.values()}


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
) -> dict[str, Any]:
    """Aggregate border-crossing traffic per (src, dst) zone and/or environment pair.

    Computed per flow on the endpoints' *effective* zone / environment.
    """
    if type not in CROSSING_TYPES:
        raise ValueError(f"type must be one of {CROSSING_TYPES}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    endpoints, _ = load_endpoint_index(db)
    kinds = ("zone", "environment") if type == "any" else (type,)
    stmt = select(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.connections, Flow.bytes)
    if action != "all":
        stmt = stmt.where(Flow.action == action)
    if source:
        stmt = stmt.join(Source, Source.id == Flow.source_id).where(Source.name == source)
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    total = 0
    crossing_conns = {k: 0 for k in kinds}
    unknown = {k: 0 for k in kinds}
    empty: dict[str, Any] = {}
    for src_ip, dst_ip, proto, port, conns, nbytes in db.execute(stmt):
        conns = conns or 0
        total += conns
        se, de = endpoints.get(src_ip, empty), endpoints.get(dst_ip, empty)
        for kind in kinds:
            a, b = se.get(kind), de.get(kind)
            if not a or not b:
                unknown[kind] += conns
                continue
            if a == b:
                continue
            crossing_conns[kind] += conns
            r = rows.get((kind, a, b))
            if r is None:
                r = rows[(kind, a, b)] = {"kind": kind, "src": a, "dst": b, "connections": 0, "bytes": 0,
                                          "flow_count": 0, "services": Counter(), "applications": Counter()}
            r["connections"] += conns
            r["bytes"] += nbytes or 0
            r["flow_count"] += 1
            r["services"][(proto, port)] += conns
            sa = se.get("app") or (se.get("hostname") or src_ip)
            da = de.get("app") or (de.get("hostname") or dst_ip)
            r["applications"][f"{sa}->{da}"] += conns
    out = []
    for r in sorted(rows.values(), key=lambda x: (-x["connections"], x["kind"], x["src"], x["dst"]))[:limit]:
        services = sorted(r["services"].items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:5]
        apps = sorted(r["applications"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        out.append({
            "kind": r["kind"], "src": r["src"], "dst": r["dst"],
            "connections": r["connections"], "bytes": r["bytes"], "flow_count": r["flow_count"],
            "services": [{"protocol": p, "port": port, "connections": c} for (p, port), c in services],
            "applications": [a for a, _ in apps],
            "application_pairs": len(r["applications"]),
        })
    return {
        "type": type,
        "action": action,
        "total_connections": total,
        "crossing_connections": crossing_conns,
        "unknown_connections": unknown,
        "rows": out,
    }
