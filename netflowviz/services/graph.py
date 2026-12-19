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
ACTIONS = ("allow", "deny", "unknown", "all")
MAX_SERVICES = 20


def build_graph(
    db: Session,
    level: str = "application",
    action: str = "allow",
    min_connections: int = 0,
    source: str | None = None,
    include_external: bool = True,
) -> dict:
    if level not in LEVELS:
        raise ValueError(f"level must be one of {LEVELS}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")

    # --- endpoints & applications -------------------------------------------------
    apps: dict[int, tuple[str, str | None]] = {
        app_id: (name, zone) for app_id, name, zone in db.execute(select(Application.id, Application.name, Application.zone))
    }
    app_zones = {name: zone for name, zone in apps.values()}
    endpoints: dict[str, dict[str, Any]] = {}
    app_members: dict[str, list[str]] = defaultdict(list)
    app_subnets: dict[str, Counter] = defaultdict(Counter)
    for ip, hostname, app_id, subnet, external in db.execute(
        select(Endpoint.ip, Endpoint.hostname, Endpoint.application_id, Endpoint.current_subnet, Endpoint.external)
    ):
        app_name, zone = apps.get(app_id, (None, None)) if app_id is not None else (None, None)
        endpoints[ip] = {"hostname": hostname, "app": app_name, "zone": zone, "subnet": subnet,
                         "external": bool(external)}
        if app_name:
            app_members[app_name].append(ip)
            if subnet:
                app_subnets[app_name][subnet] += 1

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
            zone = app_zones.get(name)
            members = sorted(app_members.get(name, []))
            subnet = app_subnets[name].most_common(1)[0][0] if app_subnets.get(name) else None
            node = {"id": key, "label": name, "type": "application", "application": name, "zone": zone,
                    "subnet": subnet, "endpoint_count": len(members), "ip": None, "connections": 0, "bytes": 0,
                    "ips": members}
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
        out_edges.append({
            "id": f"{s}->{t}", "source": s, "target": t, "connections": e["connections"], "bytes": e["bytes"],
            "flow_count": e["flow_count"], "actions": sorted(e["actions"]), "services": services[:MAX_SERVICES],
        })
        for key in {s, t}:
            node = ensure_node(key)
            node["connections"] += e["connections"]
            node["bytes"] += e["bytes"]

    out_edges.sort(key=lambda x: -x["connections"])
    return {
        "level": level,
        "nodes": sorted(nodes.values(), key=lambda n: (n["type"], n["id"])),
        "edges": out_edges,
    }
