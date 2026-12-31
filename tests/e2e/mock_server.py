"""Mock Lohkaus API for UI development and the Playwright smoke test.

Serves ``lohkaus/static`` exactly like the real backend (``/`` and ``/static``) and an
in-memory implementation of the ``/api/v1`` contract in ``docs/API.md`` with deterministic
demo data (a small shop with dmz / app / data / pci / mgmt zones), including a computed
recommendation result.

Run:  python tests/e2e/mock_server.py [--port 8765]
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

STATIC = Path(__file__).resolve().parents[2] / "lohkaus" / "static"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

# name, zone, current subnet, host count
APPS = [
    ("web-portal", "dmz", "10.1.0.0/24", 4), ("api-gateway", "dmz", "10.1.0.0/24", 3), ("reverse-proxy", "dmz", "10.1.0.0/24", 2),
    ("orders", "app", "10.2.0.0/24", 4), ("catalog", "app", "10.2.1.0/24", 3), ("customers", "app", "10.2.2.0/24", 3),
    ("auth", "app", "10.2.2.0/24", 2), ("notifications", "app", "10.4.0.0/24", 2), ("search", "app", "10.2.0.0/24", 3),
    ("reporting", "app", "10.2.1.0/24", 2),
    ("orders-db", "data", "10.2.1.0/24", 2), ("catalog-db", "data", "10.2.0.0/24", 2), ("customers-db", "data", "10.4.0.0/24", 2),
    ("redis-cache", "data", "10.2.2.0/24", 3), ("kafka", "data", "10.2.1.0/24", 3), ("elastic", "data", "10.2.2.0/24", 3),
    ("payments", "pci", "10.3.0.0/24", 3), ("card-vault", "pci", "10.3.0.0/24", 2),
    ("monitoring", "mgmt", "10.9.0.0/24", 2), ("backup", "mgmt", "10.9.0.0/24", 2), ("jumphost", "mgmt", "10.9.0.0/24", 1),
    ("ldap", "mgmt", "10.9.0.0/24", 2),
    ("orders-test", "app", "10.2.0.0/24", 2), ("orders-db-test", "data", "10.2.1.0/24", 1),
]
APP_ENV = {"orders-test": "test", "orders-db-test": "test"}  # everything else: prod


def server_type_of(name: str) -> str:
    if name.endswith("-db") or "-db-" in name:
        return "db"
    if name in ("reverse-proxy",):
        return "lb"
    if name in ("web-portal",):
        return "web"
    if name in ("redis-cache", "kafka", "elastic"):
        return "middleware"
    if name in ("jumphost",):
        return "bastion"
    if name in ("monitoring", "backup", "ldap"):
        return "infra"
    return "app"
REL = [  # src, dst, proto, port, action
    ("reverse-proxy", "web-portal", "tcp", 443, "allow"), ("reverse-proxy", "api-gateway", "tcp", 443, "allow"),
    ("web-portal", "api-gateway", "tcp", 8443, "allow"), ("api-gateway", "orders", "tcp", 8080, "allow"),
    ("api-gateway", "catalog", "tcp", 8080, "allow"), ("api-gateway", "customers", "tcp", 8080, "allow"),
    ("api-gateway", "auth", "tcp", 8080, "allow"), ("api-gateway", "search", "tcp", 8080, "allow"),
    ("api-gateway", "payments", "tcp", 8443, "allow"), ("orders", "orders-db", "tcp", 5432, "allow"),
    ("catalog", "catalog-db", "tcp", 5432, "allow"), ("customers", "customers-db", "tcp", 5432, "allow"),
    ("orders", "redis-cache", "tcp", 6379, "allow"), ("catalog", "redis-cache", "tcp", 6379, "allow"),
    ("orders", "kafka", "tcp", 9092, "allow"), ("notifications", "kafka", "tcp", 9092, "allow"),
    ("reporting", "kafka", "tcp", 9092, "allow"), ("search", "elastic", "tcp", 9200, "allow"),
    ("catalog", "elastic", "tcp", 9200, "allow"), ("orders", "payments", "tcp", 8443, "allow"),
    ("payments", "card-vault", "tcp", 443, "allow"), ("auth", "ldap", "tcp", 636, "allow"),
    ("customers", "auth", "tcp", 8080, "allow"), ("reporting", "orders-db", "tcp", 5432, "allow"),
    ("reporting", "customers-db", "tcp", 5432, "allow"), ("monitoring", "orders", "tcp", 9100, "allow"),
    ("monitoring", "catalog", "tcp", 9100, "allow"), ("monitoring", "payments", "tcp", 9100, "allow"),
    ("monitoring", "kafka", "tcp", 9100, "allow"), ("backup", "orders-db", "tcp", 5432, "allow"),
    ("backup", "customers-db", "tcp", 5432, "allow"), ("jumphost", "orders", "tcp", 22, "allow"),
    ("jumphost", "payments", "tcp", 22, "allow"), ("web-portal", "card-vault", "tcp", 443, "deny"),
    ("notifications", "unmapped:10.2.3.50", "tcp", 25, "allow"), ("orders", "unmapped:10.2.3.61", "udp", 514, "allow"),
    ("external:203.0.113.10", "reverse-proxy", "tcp", 443, "allow"), ("external:198.51.100.23", "reverse-proxy", "tcp", 443, "allow"),
    ("external:192.0.2.77", "jumphost", "tcp", 22, "deny"), ("payments", "external:203.0.113.200", "tcp", 443, "allow"),
    # intra-app
    ("kafka", "kafka", "tcp", 9093, "allow"), ("elastic", "elastic", "tcp", 9300, "allow"), ("redis-cache", "redis-cache", "tcp", 6379, "allow"),
    # test environment (and a few test <-> prod leaks)
    ("orders-test", "orders-db-test", "tcp", 5432, "allow"), ("orders-test", "orders-db", "tcp", 5432, "allow"),
    ("orders-test", "kafka", "tcp", 9092, "allow"), ("orders-test", "catalog", "tcp", 8080, "allow"), ("jumphost", "orders-test", "tcp", 22, "allow"),
    ("monitoring", "orders-test", "tcp", 9100, "allow"),
]

APP_ZONE = {a[0]: a[1] for a in APPS}
APP_PREFIX = {"dmz": "10.1.0.", "app": "10.2.0.", "data": "10.2.1.", "pci": "10.3.0.", "mgmt": "10.9.0."}
# Proposed design (what the optimizer would return)
DESIGN = [
    ("dmz-edge", "dmz", ["reverse-proxy", "web-portal", "api-gateway"], "Internet-facing tier; grouped because most of their traffic is between them."),
    ("app-commerce", "app", ["orders", "catalog", "redis-cache"], "Orders and catalog are the main clients of the cache; co-locating removes the busiest crossing."),
    ("app-services", "app", ["customers", "auth", "search", "notifications", "reporting"], "Lower-volume services sharing the app zone."),
    ("data-db", "data", ["orders-db", "catalog-db", "customers-db"], "Relational databases kept in the data zone as required."),
    ("data-streaming", "data", ["kafka", "elastic"], "Cluster traffic (kafka 9093, elastic 9300) stays intra-subnet."),
    ("pci-cde", "pci", ["payments", "card-vault"], "PCI zone isolation: cardholder-data environment on its own subnet."),
    ("mgmt", "mgmt", ["monitoring", "backup", "jumphost", "ldap"], "Management tooling."),
    ("test-app-orders", "app", ["orders-test", "orders-db-test"], "Environment isolation: test systems never share a subnet with prod."),
]


class Store:
    def __init__(self) -> None:
        rnd = random.Random(42)
        self.sources = [
            {"id": 1, "name": "fw-dc1-paloalto", "kind": "paloalto", "description": "DC1 edge + core", "created_at": (NOW - timedelta(days=6)).isoformat()},
            {"id": 2, "name": "fw-dc1-fortigate", "kind": "fortigate", "description": "PCI segment firewall", "created_at": (NOW - timedelta(days=5)).isoformat()},
        ]
        self.apps: list[dict[str, Any]] = []
        self.endpoints: list[dict[str, Any]] = []
        counters: dict[str, int] = defaultdict(lambda: 10)
        for i, (name, zone, subnet, n) in enumerate(APPS, start=1):
            self.apps.append({"id": i, "name": name, "description": None, "owner": rnd.choice(["team-shop", "team-platform", "team-sec"]),
                              "environment": APP_ENV.get(name, "prod"), "criticality": "critical" if zone == "pci" else rnd.choice(["low", "medium", "high"]),
                              "zone": zone, "tags": {"tier": zone} if zone != "pci" else {"pci": True}})
            for _ in range(n):
                counters[zone] += 1
                ip = APP_PREFIX[zone] + str(counters[zone])
                self._add_ep(ip, f"{name}-{len([e for e in self.endpoints if e['application_id'] == i]) + 1:02d}", i, subnet,
                             server_type=server_type_of(name))
        # endpoint-level override from the server list: one monitoring collector sits in the app zone
        next(e for e in self.endpoints if e["hostname"] == "monitoring-02")["zone"] = "app"
        for ip in ["10.2.3.50", "10.2.3.61"]:
            self._add_ep(ip, None, None, "10.2.0.0/22")
        for ip in ["203.0.113.10", "198.51.100.23", "192.0.2.77", "203.0.113.200"]:
            self._add_ep(ip, None, None, None, external=True)
        self.flows: list[dict[str, Any]] = []
        for src, dst, proto, port, action in REL:
            s_eps, d_eps = self._eps_for(src), self._eps_for(dst)
            pairs = [(a, b) for a in s_eps for b in d_eps if a["ip"] != b["ip"]]
            rnd.shuffle(pairs)
            pairs = pairs[: max(1, min(len(pairs), 4))]
            for a, b in pairs:
                self._add_flow(a["ip"], b["ip"], proto, port, action, source="fw-dc1-fortigate" if "pci" in (APP_ZONE.get(src), APP_ZONE.get(dst)) else "fw-dc1-paloalto",
                               rnd=rnd)
        self.mappings = [
            {"id": 1, "cidr": "10.3.0.0/24", "application_id": None, "application": None, "is_subnet": True, "external": False, "priority": 0, "description": "PCI segment"},
            {"id": 2, "cidr": "203.0.113.0/24", "application_id": None, "application": None, "is_subnet": False, "external": True, "priority": 0, "description": "Partner range"},
            {"id": 3, "cidr": "10.99.0.0/24", "application_id": None, "application": None, "is_subnet": True, "external": False, "priority": 0, "description": "Unused"},
        ]
        self.policies = [
            {"id": 1, "name": "PCI isolation", "kind": "zone_isolation", "params": {"zones": ["pci"]}, "enabled": True, "description": "PCI DSS 1.3"},
            {"id": 2, "name": "DMZ must not reach PCI", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "pci"}, "enabled": True, "description": None},
            {"id": 3, "name": "Max 200 hosts", "kind": "max_hosts", "params": {"max_hosts": 200}, "enabled": True, "description": None},
            {"id": 4, "name": "DBs apart from apps", "kind": "separate", "params": {"applications": ["orders", "orders-db"]}, "enabled": False, "description": "<b>not</b> html"},
            {"id": 5, "name": "Prod / test isolation", "kind": "environment_isolation", "params": {"environments": ["prod", "test"]}, "enabled": True, "description": None},
        ]
        self.imports = [
            {"id": 1, "source": "fw-dc1-paloalto", "format": "csv", "received": 412, "imported": 410, "failed": 2, "errors": ["row 17: invalid src_ip 'n/a'", "row 230: missing dst_ip"], "created_at": (NOW - timedelta(days=6)).isoformat()},
            {"id": 2, "source": "fw-dc1-fortigate", "format": "ndjson", "received": 96, "imported": 96, "failed": 0, "errors": [], "created_at": (NOW - timedelta(days=5)).isoformat()},
        ]
        self.recs: list[dict[str, Any]] = []
        self.next_ids: dict[str, int] = defaultdict(lambda: 100)
        self.create_recommendation({"name": "baseline proposal", "base_cidr": "10.0.0.0/16", "level": "application", "max_hosts_per_subnet": 250,
                                    "min_prefix": 28, "headroom": 0.5, "use_ai": True, "include_deny": False, "min_flows": 0},
                                   created=NOW - timedelta(hours=3))

    # -- data helpers --
    def _add_ep(self, ip, hostname, app_id, subnet, external=False, server_type=None, environment=None, zone=None):
        self.endpoints.append({"id": len(self.endpoints) + 1, "ip": ip, "hostname": hostname, "application_id": app_id, "current_subnet": subnet,
                               "external": external, "server_type": server_type, "environment": environment, "zone": zone,
                               "tags": {}, "first_seen": (NOW - timedelta(days=6)).isoformat(), "last_seen": NOW.isoformat()})

    def effective(self, e, attr):
        if e is None:
            return None
        a = self.app_by_id(e["application_id"]) if e.get("application_id") else None
        return e.get(attr) or (a.get(attr) if a else None)

    def _eps_for(self, ref: str):
        if ":" in ref:
            ip = ref.split(":", 1)[1]
            return [e for e in self.endpoints if e["ip"] == ip]
        app = next(a for a in self.apps if a["name"] == ref)
        return [e for e in self.endpoints if e["application_id"] == app["id"]]

    def _add_flow(self, src, dst, proto, port, action, source, rnd=None):
        r = rnd or random.Random(len(self.flows))
        self.flows.append({"id": len(self.flows) + 1, "source": source, "src_ip": src, "dst_ip": dst, "protocol": proto, "dst_port": port,
                           "action": action, "first_seen": (NOW - timedelta(days=6)).isoformat(), "last_seen": (NOW - timedelta(minutes=r.randint(1, 900))).isoformat(),
                           "device": "pa-dc1-01" if source.endswith("paloalto") else "fg-pci-01", "rule": f"rule-{r.randint(1, 60)}",
                           "src_zone": None, "dst_zone": None, "application_hint": None})

    def app_by_id(self, i):
        return next((a for a in self.apps if a["id"] == i), None)

    def ep_by_ip(self, ip):
        return next((e for e in self.endpoints if e["ip"] == ip), None)

    def app_of_ip(self, ip):
        e = self.ep_by_ip(ip)
        return self.app_by_id(e["application_id"]) if e and e["application_id"] else None

    def flow_out(self, f):
        sa, da = self.app_of_ip(f["src_ip"]), self.app_of_ip(f["dst_ip"])
        se, de = self.ep_by_ip(f["src_ip"]) or {}, self.ep_by_ip(f["dst_ip"]) or {}
        return {**f, "sources": [f["source"]], "src_hostname": se.get("hostname"), "dst_hostname": de.get("hostname"), "src_app": sa["name"] if sa else None, "dst_app": da["name"] if da else None,
                "src_zone": f.get("src_zone") or (sa["zone"] if sa else None), "dst_zone": f.get("dst_zone") or (da["zone"] if da else None)}

    def app_out(self, a):
        return {**a, "endpoint_count": sum(1 for e in self.endpoints if e["application_id"] == a["id"])}

    def ep_out(self, e):
        from lohkaus.analysis.regions import RegionMatcher
        from lohkaus.analysis import labels as label_model
        a = self.app_by_id(e["application_id"]) if e["application_id"] else None
        out = {**e, "application": a["name"] if a else None, "effective_zone": self.effective(e, "zone"),
               "effective_environment": self.effective(e, "environment")}
        out["labels"] = label_model.effective({"app": out["application"], "environment": out["effective_environment"],
                                               "zone": out["effective_zone"], "server_type": e.get("server_type"),
                                               "hostname": e.get("hostname"), "external": e.get("external"),
                                               "tags": e.get("tags")}, a.get("tags") if a else None)
        out["domain"] = out["labels"].get("domain")
        out["region"] = RegionMatcher(self.regions).region_of(e["ip"])
        return out

    def next_id(self, kind, items):
        return max([x["id"] for x in items] + [0]) + 1

    # -- graph --
    def node_for(self, ip, level):
        e = self.ep_by_ip(ip)
        a = self.app_of_ip(ip)
        if level == "endpoint" or not a:
            t = "endpoint" if a else ("external" if e and e["external"] else "unmapped")
            return {"id": f"ip:{ip}", "label": (e and e["hostname"]) or ip, "type": t if level == "endpoint" or not a else "endpoint",
                    "application": a["name"] if a else None, "zone": self.effective(e, "zone"), "environment": self.effective(e, "environment"),
                    "server_type": e.get("server_type") if e else None, "subnet": e["current_subnet"] if e else None,
                    "endpoint_count": 1, "ip": ip, "flows": 0,
                    "core_service": ((e or {}).get("tags") or {}).get("core_service")}
        members = [x for x in self.endpoints if x["application_id"] == a["id"]]
        subnets = {x["current_subnet"] for x in members}
        node = {"id": f"app:{a['name']}", "label": a["name"], "type": "application", "application": a["name"], "zone": a["zone"],
                "environment": a.get("environment"), "server_type": next((x["server_type"] for x in members if x.get("server_type")), None),
                "subnet": next(iter(subnets)) if len(subnets) == 1 else None, "endpoint_count": len(members),
                "ip": None, "flows": 0}
        zones = sorted({self.effective(x, "zone") for x in members} - {None})
        if len(zones) > 1:
            node["zones"] = zones
        return node

    def infra(self) -> dict[str, str]:
        from lohkaus.analysis.core_services import detect, infra_ips

        eps = {e["ip"]: {**e, "core_service": (e.get("tags") or {}).get("core_service")} for e in self.endpoints}
        return infra_ips(eps, detect(self.graph(level="endpoint", action="allow", include_external=False)))

    def graph(self, level="application", action="all", min_flows=0, source="", include_external=True, crossing="", flows=None):
        nodes: dict[str, dict] = {}
        edges: dict[tuple, dict] = {}
        for f in self.flows if flows is None else flows:
            if action != "all" and f["action"] != action:
                continue
            if source and f["source"] != source:
                continue
            s, d = self.node_for(f["src_ip"], level), self.node_for(f["dst_ip"], level)
            if not include_external and ("external" in (s["type"], d["type"])):
                continue
            for n in (s, d):
                nodes.setdefault(n["id"], n)
            k = (s["id"], d["id"])
            e = edges.setdefault(k, {"id": f"{s['id']}->{d['id']}", "source": s["id"], "target": d["id"], "flows": 0,
                                     "actions": set(), "services": defaultdict(int)})
            e["flows"] += 1
            e["actions"].add(f["action"])
            e["services"][(f["protocol"], f["dst_port"])] += 1
        out_edges = []
        for e in edges.values():
            if e["flows"] < min_flows:
                continue
            e["actions"] = sorted(e["actions"])
            e["services"] = [{"protocol": p, "port": port, "flows": c} for (p, port), c in sorted(e["services"].items(), key=lambda x: -x[1])]
            sn, tn = nodes[e["source"]], nodes[e["target"]]
            sz, tz, se, te = sn.get("zone"), tn.get("zone"), sn.get("environment"), tn.get("environment")
            e.update(src_zone=sz, dst_zone=tz, src_environment=se, dst_environment=te,
                     crosses_zone=bool(sz and tz and sz != tz), crosses_environment=bool(se and te and se != te),
                     border_unknown=not (sz and tz and se and te) and e["source"] != e["target"])
            if crossing == "zone" and not e["crosses_zone"]:
                continue
            if crossing == "environment" and not e["crosses_environment"]:
                continue
            if crossing == "any" and not (e["crosses_zone"] or e["crosses_environment"]):
                continue
            out_edges.append(e)
        used = {e["source"] for e in out_edges} | {e["target"] for e in out_edges}
        for e in out_edges:
            for nid in {e["source"], e["target"]}:
                nodes[nid]["flows"] += e["flows"]
        return {"level": level, "nodes": [n for n in nodes.values() if n["id"] in used], "edges": out_edges}

    def graph_v2(self, level="application", action="all", min_flows=0, source="", include_external=True, crossing="",
                 environment="", zone="", applications="", neighbors=True, group_by="", infra=""):
        roles = self.infra() if infra else {}
        hidden = {ip for ip in roles if (self.app_of_ip(ip) or {}).get("name") not in applications.split(",")} if infra == "hide" else set()
        flows = self.flows
        kept = [f for f in flows if f["src_ip"] not in hidden and f["dst_ip"] not in hidden]
        g = self.graph(level, action, min_flows, source, include_external, crossing, flows=kept)
        for n in g["nodes"]:
            ips = [n["ip"]] if n["ip"] else [e["ip"] for e in self.endpoints if (self.app_of_ip(e["ip"]) or {}).get("name") == n["application"]]
            n["ips"] = ips
            mine = [roles[ip] for ip in ips if ip in roles]
            if mine and 2 * len(mine) >= len(ips):
                n["infra"] = mine[0]
        seen = {ip for f in flows for ip in (f["src_ip"], f["dst_ip"]) if ip in roles}
        summary = {"mode": infra, "servers": len(seen), "hidden_servers": len(seen & hidden),
                   "hidden_flows": len(flows) - len(kept)}
        all_nodes = list(g["nodes"])
        facets = {}
        for key in ("environment", "zone"):
            c = defaultdict(int)
            for n in all_nodes:
                if n.get(key):
                    c[n[key]] += n.get("endpoint_count") or 1
            facets[key + "s"] = [{"name": k, "endpoints": v} for k, v in sorted(c.items())]
        facets["applications"] = sorted(({"name": n["application"]} for n in all_nodes if n.get("application")), key=lambda x: x["name"])
        envs = [x for x in environment.split(",") if x]
        zones = [x for x in zone.split(",") if x]
        apps = [x for x in applications.split(",") if x]
        byid = {n["id"]: n for n in all_nodes}
        edges = g["edges"]
        if envs:
            edges = [e for e in edges if byid[e["source"]].get("environment") in envs or byid[e["target"]].get("environment") in envs]
        if zones:
            edges = [e for e in edges if byid[e["source"]].get("zone") in zones or byid[e["target"]].get("zone") in zones]
        if apps:
            sel = lambda n: n.get("application") in apps
            edges = [e for e in edges if (sel(byid[e["source"]]) or sel(byid[e["target"]])) if neighbors or (sel(byid[e["source"]]) and sel(byid[e["target"]]))]
        used = {e["source"] for e in edges} | {e["target"] for e in edges}
        nodes = [n for n in all_nodes if n["id"] in used]
        if group_by in ("zone", "environment", "subnet"):
            gid = {}
            groups = {}
            out_nodes = []
            for n in nodes:
                v = n.get(group_by) if n["type"] != "external" else None
                if not v:
                    gid[n["id"]] = n["id"]; out_nodes.append(n); continue
                k = f"grp:{group_by}:{v}"
                gid[n["id"]] = k
                if k not in groups:
                    groups[k] = {"id": k, "label": v, "type": "group", "group_by": group_by, group_by: v, "member_count": 0, "endpoint_count": 0,
                                 "flows": 0, "internal_flows": 0, "members": []}
                    out_nodes.append(groups[k])
                gr = groups[k]
                gr["member_count"] += 1; gr["endpoint_count"] += n.get("endpoint_count") or 1
                gr["members"].append({"id": n["id"], "label": n["label"], "flows": n.get("flows", 0)})
            agg = {}
            for e in edges:
                a, b = gid[e["source"]], gid[e["target"]]
                if a == b:
                    if a in groups:
                        groups[a]["internal_flows"] += e["flows"]
                    continue
                m = agg.setdefault((a, b), {**e, "id": f"{a}->{b}", "source": a, "target": b, "flows": 0, "services": []})
                m["flows"] += e["flows"]
                m["crosses_zone"] = m.get("crosses_zone") or e.get("crosses_zone")
                m["crosses_environment"] = m.get("crosses_environment") or e.get("crosses_environment")
                m["services"] = (m["services"] + e["services"])[:20]
            for m in agg.values():
                for k in (m["source"], m["target"]):
                    if k in groups:
                        groups[k]["flows"] += m["flows"]
            nodes, edges = out_nodes, list(agg.values())
        return {"level": level, "nodes": nodes, "edges": edges, "group_by": group_by or None, "available": facets,
                **({"infra": summary} if infra else {})}

    def crossings(self, type="any", action="allow", source=""):
        kinds = ["zone", "environment"] if type == "any" else [type]
        rows: dict[tuple, dict] = {}
        total = 0
        cc = {k: 0 for k in kinds}
        unk = {k: 0 for k in kinds}
        for f in self.flows:
            if action != "all" and f["action"] != action:
                continue
            if source and f["source"] != source:
                continue
            total += 1
            se, de = self.ep_by_ip(f["src_ip"]), self.ep_by_ip(f["dst_ip"])
            for k in kinds:
                a, b = self.effective(se, k), self.effective(de, k)
                if not a or not b:
                    unk[k] += 1
                    continue
                if a == b:
                    continue
                cc[k] += 1
                r = rows.setdefault((k, a, b), {"kind": k, "src": a, "dst": b, "flows": 0,
                                                "services": defaultdict(int), "applications": defaultdict(int)})
                r["flows"] += 1
                r["services"][(f["protocol"], f["dst_port"])] += 1
                sa, da = self.app_of_ip(f["src_ip"]), self.app_of_ip(f["dst_ip"])
                r["applications"][f"{sa['name'] if sa else f['src_ip']}->{da['name'] if da else f['dst_ip']}"] += 1
        out = []
        for r in sorted(rows.values(), key=lambda r: -r["flows"]):
            svc = sorted(r["services"].items(), key=lambda kv: -kv[1])[:5]
            apps = sorted(r["applications"].items(), key=lambda kv: -kv[1])
            out.append({**r, "services": [{"protocol": p, "port": port, "flows": c} for (p, port), c in svc],
                        "applications": [a for a, _ in apps[:5]], "application_pairs": len(apps)})
        return {"type": type, "action": action, "total_flows": total, "crossing_flows": cc, "unknown_flows": unk, "rows": out}

    # -- recommendation --
    def create_recommendation(self, params: dict, created: datetime | None = None) -> dict:
        net = ipaddress.ip_network(params.get("base_cidr") or "10.0.0.0/16", strict=False)
        cursor = int(net.network_address)
        subnets, assignments = [], {}
        for name, zone, apps, why in DESIGN:
            eps = [e["ip"] for e in self.endpoints if e["application_id"] and self.app_by_id(e["application_id"])["name"] in apps]
            need = max(int(len(eps) * (1 + float(params.get("headroom") or 0.5))) + 3, 2 ** (32 - int(params.get("min_prefix") or 28)))
            prefix = 32 - max(2, (need - 1).bit_length())
            size = 2 ** (32 - prefix)
            cursor = (cursor + size - 1) // size * size
            cidr = f"{ipaddress.ip_address(cursor)}/{prefix}"
            cursor += size
            envs = sorted({APP_ENV.get(a, "prod") for a in apps})
            subnets.append({"name": name, "cidr": cidr, "zone": zone, "environment": envs[0], "applications": apps, "endpoints": eps, "endpoint_count": len(eps), "rationale": why})
            for a in apps:
                assignments[a] = name
        by_name = {s["name"]: s for s in subnets}

        def proposed(ip):
            a = self.app_of_ip(ip)
            return assignments.get(a["name"]) if a else None

        def current(ip):
            e = self.ep_by_ip(ip)
            return e["current_subnet"] if e else None

        total = inter = base_inter = 0
        rules: dict[tuple, dict] = {}
        violations = []
        denied: dict[tuple, int] = defaultdict(int)
        for f in self.flows:
            if f["action"] == "deny" and not params.get("include_deny"):
                if self.app_of_ip(f["src_ip"]) and self.app_of_ip(f["dst_ip"]):
                    sa, da = self.app_of_ip(f["src_ip"]), self.app_of_ip(f["dst_ip"])
                    if sa["zone"] == "dmz" and da["zone"] == "pci":
                        denied[(sa["name"], da["name"], f["protocol"], f["dst_port"])] += 1
                continue
            total += 1
            ps, pd = proposed(f["src_ip"]), proposed(f["dst_ip"])
            if ps != pd or ps is None:
                inter += 1
            if current(f["src_ip"]) != current(f["dst_ip"]) or current(f["src_ip"]) is None:
                base_inter += 1
            if ps == pd and ps is not None:
                continue
            src_name = ps or ("external" if (self.ep_by_ip(f["src_ip"]) or {}).get("external") else f["src_ip"])
            dst_name = pd or ("external" if (self.ep_by_ip(f["dst_ip"]) or {}).get("external") else f["dst_ip"])
            k = (src_name, dst_name, f["protocol"], f["dst_port"])
            sa, da = self.app_of_ip(f["src_ip"]), self.app_of_ip(f["dst_ip"])
            r = rules.setdefault(k, {"src_subnet": src_name, "src_cidr": by_name[ps]["cidr"] if ps else ("0.0.0.0/0" if src_name == "external" else f"{f['src_ip']}/32"),
                                     "dst_subnet": dst_name, "dst_cidr": by_name[pd]["cidr"] if pd else ("0.0.0.0/0" if dst_name == "external" else f"{f['dst_ip']}/32"),
                                     "protocol": f["protocol"], "port": f["dst_port"], "action": "allow", "flows": 0, "applications": set()})
            r["flows"] += 1
            r["applications"].add(f"{sa['name'] if sa else f['src_ip']}->{da['name'] if da else f['dst_ip']}")
        for (sa_n, da_n, proto, port), n in denied.items():
            violations.append({"policy": "DMZ must not reach PCI", "kind": "deny_flow",
                               "detail": f"Observed denied flow {sa_n} → {da_n} {proto}/{port} ({n} attempts); no allow rule generated."})
        fw = []
        for i, r in enumerate(sorted(rules.values(), key=lambda r: -r["flows"]), start=1):
            r["applications"] = sorted(r["applications"])
            r.update(id=i, name=f"{r['src_subnet']}_to_{r['dst_subnet']}_{r['protocol']}_{r['port']}".replace(".", "-"),
                     comment=f"{r['flows']} observed flows")
            fw.append(r)
        use_ai = bool(params.get("use_ai"))
        rid = max([x["id"] for x in self.recs] + [0]) + 1
        rec = {
            "id": rid, "name": params.get("name") or f"proposal {rid}", "status": "completed", "params": params, "error": None,
            "created_at": (created or datetime.now(timezone.utc)).isoformat(),
            "result": {
                "subnets": subnets, "assignments": assignments,
                "metrics": {"total_flows": total, "intra_subnet_flows": total - inter, "inter_subnet_flows": inter,
                            "crossing_ratio": inter / total if total else 0.0,
                            "baseline": {"crossing_ratio": base_inter / total if total else 0.0, "subnet_count": len({e["current_subnet"] for e in self.endpoints if e["current_subnet"]})},
                            "subnet_count": len(subnets), "firewall_rule_count": len(fw)},
                "violations": violations,
                "firewall_rules": fw,
                "ai": {"used": use_ai, "model": "claude-opus-5-5" if use_ai else None,
                       "summary": "Moved redis-cache next to orders and catalog, which removes the single largest cross-subnet flow; kept PCI on a dedicated subnet and split kafka/elastic into a streaming subnet so cluster replication stays local." if use_ai else None,
                       "changes": ["Moved redis-cache from data-platform to app-commerce (-24 crossing flows)",
                                   "Split data tier into data-db and data-streaming", "Kept <pci-cde> isolated per policy “PCI isolation”"] if use_ai else [],
                       "error": None if use_ai else "AI disabled for this run"},
            },
        }
        self.recs.append(rec)
        return rec


def render_rules(rules: list[dict], fmt: str) -> str:
    lines = []
    for r in rules:
        port = r["port"]
        if fmt == "iptables":
            lines.append(f"iptables -A FORWARD -s {r['src_cidr']} -d {r['dst_cidr']} -p {r['protocol']} --dport {port} -j ACCEPT  # {r['name']}")
        elif fmt == "nftables":
            lines.append(f"  ip saddr {r['src_cidr']} ip daddr {r['dst_cidr']} {r['protocol']} dport {port} accept comment \"{r['name']}\"")
        elif fmt == "paloalto":
            lines.append(f"set rulebase security rules {r['name']} source {r['src_cidr']} destination {r['dst_cidr']} service {r['protocol']}-{port} action allow")
        elif fmt == "fortigate":
            lines.append(f"    edit 0\n        set name \"{r['name'][:35]}\"\n        set srcaddr \"{r['src_cidr']}\"\n        set dstaddr \"{r['dst_cidr']}\"\n        set service \"{r['protocol'].upper()}/{port}\"\n        set action accept\n    next")
        elif fmt == "cisco-asa":
            s, d = ipaddress.ip_network(r["src_cidr"]), ipaddress.ip_network(r["dst_cidr"])
            lines.append(f"access-list NFV extended permit {r['protocol']} {s.network_address} {s.netmask} {d.network_address} {d.netmask} eq {port}")
    if fmt == "nftables":
        return "table inet lohkaus {\n chain forward {\n  type filter hook forward priority 0; policy drop;\n" + "\n".join(lines) + "\n }\n}\n"
    if fmt == "fortigate":
        return "config firewall policy\n" + "\n".join(lines) + "\nend\n"
    return "\n".join(lines) + "\n"


def create_app() -> FastAPI:
    app = FastAPI(title="lohkaus mock")
    st = Store()
    app.state.store = st
    V = "/api/v1"

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get(V + "/health")
    def health():
        return {"status": "ok", "version": "0.1.0-mock"}

    @app.get(V + "/stats")
    def stats():
        return {"flows": len(st.flows), "endpoints": len(st.endpoints), "applications": len(st.apps), "sources": len(st.sources),
                "policies": len(st.policies), "recommendations": len(st.recs),
                "unmapped_endpoints": sum(1 for e in st.endpoints if not e["application_id"] and not e["external"]),
                **(lambda c: {"zone_crossing_flows": c["crossing_flows"]["zone"],
                              "environment_crossing_flows": c["crossing_flows"]["environment"],
                              "zone_crossing_pairs": sum(1 for r in c["rows"] if r["kind"] == "zone"),
                              "environment_crossing_pairs": sum(1 for r in c["rows"] if r["kind"] == "environment")})(st.crossings("any", "all"))}

    @app.get(V + "/sources")
    def sources():
        return [{**s, "flow_count": sum(1 for f in st.flows if f["source"] == s["name"])} for s in st.sources]

    @app.get(V + "/akvorado/status")
    def akvorado_status():
        return {"configured": False}

    @app.get(V + "/imports")
    def imports():
        return sorted(st.imports, key=lambda b: b["created_at"], reverse=True)

    @app.post(V + "/flows/import/file")
    async def import_file(request: Request, source: str = "upload", source_kind: str = "", format: str = ""):
        ctype = request.headers.get("content-type", "")
        if "multipart" in ctype:
            form = await request.form()
            ups = form.getlist("file")
            if not ups:
                raise HTTPException(400, "missing file field")
            if (ups[0].filename or "").endswith(".jsonl.gz"):  # raw NSX logs: counts only
                batch = {"id": st.next_id("b", st.imports), "source": source, "format": "nsx", "received": 1, "imported": 1,
                         "failed": 0, "errors": [], "created_at": datetime.now(timezone.utc).isoformat()}
                st.imports.append(batch)
                return {"batch_id": batch["id"], **{k: batch[k] for k in ("source", "received", "imported", "failed", "errors")},
                        "files": len(ups), "log_lines": 10 * len(ups), "skipped_lines": 1, "skipped_examples": ["not a <firewall> line"]}
            raw, fname = await ups[0].read(), ups[0].filename or ""
        else:
            raw, fname = await request.body(), ""
        text = raw.decode("utf-8", "replace")
        fmt = format or ("csv" if fname.endswith(".csv") else "json" if fname.endswith(".json") else "ndjson" if fname.endswith((".ndjson", ".jsonl")) else "csv")
        if fmt == "csv":
            records = list(csv.DictReader(io.StringIO(text)))
        elif fmt == "json":
            data = json.loads(text)
            records = data.get("flows", []) if isinstance(data, dict) else data
        else:
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        errors, ok = [], 0
        if not any(s["name"] == source for s in st.sources):
            st.sources.append({"id": st.next_id("s", st.sources), "name": source, "kind": source_kind or "generic", "description": None, "created_at": datetime.now(timezone.utc).isoformat()})
        for i, r in enumerate(records, start=1):
            try:
                ipaddress.ip_address(r["src_ip"]); ipaddress.ip_address(r["dst_ip"])  # noqa: E702
            except (KeyError, ValueError):
                errors.append(f"record {i}: invalid or missing src_ip/dst_ip")
                continue
            for ip in (r["src_ip"], r["dst_ip"]):
                if not st.ep_by_ip(ip):
                    st._add_ep(ip, None, None, None)
            port = int(r["dst_port"]) if str(r.get("dst_port") or "").strip() else None
            st._add_flow(r["src_ip"], r["dst_ip"], (r.get("protocol") or "tcp").lower(), port,
                         "deny" if (r.get("action") or "").lower() in ("deny", "drop", "reject", "block") else "allow", source)
            ok += 1
        batch = {"id": st.next_id("b", st.imports), "source": source, "format": fmt, "received": len(records), "imported": ok, "failed": len(errors),
                 "errors": errors, "created_at": datetime.now(timezone.utc).isoformat()}
        st.imports.append(batch)
        return {"batch_id": batch["id"], "source": source, "received": len(records), "imported": ok, "failed": len(errors), "errors": errors}

    @app.get(V + "/flows/export")
    def export(format: str = "csv", source: str = ""):
        rows = [st.flow_out(f) for f in st.flows if not source or f["source"] == source]
        cols = ["src_ip", "dst_ip", "dst_port", "protocol", "action", "first_seen", "last_seen", "src_app", "dst_app", "source"]
        if format == "json":
            return [{k: r[k] for k in cols} for r in rows]
        if format == "ndjson":
            return PlainTextResponse("".join(json.dumps({k: r[k] for k in cols}) + "\n" for r in rows), media_type="application/x-ndjson")
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")

    @app.get(V + "/flows")
    def flows(src: str = "", dst: str = "", ip: str = "", port: int | None = None, protocol: str = "", action: str = "", application: str = "",
              source: str = "", limit: int = 100, offset: int = 0, sort: str = "last_seen"):
        rows = [st.flow_out(f) for f in st.flows]
        rows = [r for r in rows if (not src or r["src_ip"] == src) and (not dst or r["dst_ip"] == dst) and (not ip or ip in (r["src_ip"], r["dst_ip"]))
                and (port is None or r["dst_port"] == port) and (not protocol or r["protocol"] == protocol) and (not action or r["action"] == action)
                and (not application or application in (r["src_app"], r["dst_app"])) and (not source or r["source"] == source)]
        rows.sort(key=lambda r: r.get(sort) or 0, reverse=True)
        return {"total": len(rows), "items": rows[offset: offset + limit]}

    @app.get(V + "/graph")
    def graph(level: str = "application", action: str = "all", min_flows: int = 0, source: str = "", include_external: bool = True,
              crossing: str = "", environment: str = "", zone: str = "", applications: str = "", neighbors: bool = True, group_by: str = "",
              infra: str = "", external: str = "each", max_edges: int = 0, max_nodes: int = 0):
        g = st.graph_v2(level, action, min_flows, source, include_external, crossing, environment, zone, applications, neighbors, group_by, infra)
        if max_edges:  # (external=group is left to the page, which can do it, too)
            edges = sorted(g["edges"], key=lambda e: -e["flows"])
            g.update(edges=edges[:max_edges], hidden_edges=max(0, len(edges) - max_edges))
        return g

    @app.get(V + "/crossings")
    def crossings(type: str = "any", action: str = "allow", source: str = ""):
        return st.crossings(type, action, source)

    SERVER_ALIASES = {"hostname": "name", "server": "name", "server_name": "name", "ip_address": "ip", "address": "ip", "type": "server_type",
                      "role": "server_type", "env": "environment", "security_zone": "zone", "segment": "zone", "app": "application"}

    ignored = [{"id": None, "cidr": "0.0.0.0/32", "description": "No address", "builtin": True, "created_by": None, "created_at": None},
               {"id": None, "cidr": "169.254.0.0/16", "description": "Link-local: the server got no address from DHCP", "builtin": True,
                "created_by": None, "created_at": None}]

    @app.get(V + "/settings/ignored-ranges")
    def ignored_list():
        return ignored

    @app.post(V + "/settings/ignored-ranges", status_code=201)
    async def ignored_add(request: Request):
        body = await request.json()
        ignored.append({"id": len(ignored), "cidr": body["cidr"], "description": body.get("description") or None, "builtin": False,
                        "created_by": "anonymous", "created_at": datetime.now(timezone.utc).isoformat()})
        return ignored[-1]

    @app.delete(V + "/settings/ignored-ranges/{rid}", status_code=204)
    def ignored_delete(rid: int):
        ignored[:] = [r for r in ignored if r["id"] != rid]
        return Response(status_code=204)

    st.sql_ports = []

    @app.get(V + "/settings/sql-ports")
    def sql_list():
        return [{"id": None, "protocol": "tcp", "port": 1433, "description": "Default instance", "builtin": True, "created_by": None,
                 "created_at": None}, *st.sql_ports]

    @app.post(V + "/settings/sql-ports", status_code=201)
    async def sql_add(request: Request):
        body = await request.json()
        st.sql_ports.append({"id": body["port"], "protocol": "tcp", "port": body["port"], "description": body.get("description"),
                             "builtin": False, "created_by": "anonymous", "created_at": datetime.now(timezone.utc).isoformat()})
        return st.sql_ports[-1]

    @app.delete(V + "/settings/sql-ports/{pid}", status_code=204)
    def sql_delete(pid: int):
        st.sql_ports[:] = [p for p in st.sql_ports if p["id"] != pid]
        return Response(status_code=204)

    st.rpc = []

    @app.get(V + "/settings/rpc-ranges")
    def rpc_list():
        return [{"id": None, "environment": None, "port_from": 49152, "port_to": 65535, "builtin": True, "created_by": None,
                 "created_at": None}, *st.rpc]

    @app.put(V + "/settings/rpc-ranges")
    async def rpc_set(request: Request):
        st.rpc[:] = [{**await request.json(), "id": 1, "builtin": False, "created_by": "anonymous",
                      "created_at": datetime.now(timezone.utc).isoformat()}]
        return st.rpc[0]

    @app.delete(V + "/settings/rpc-ranges/{rid}", status_code=204)
    def rpc_delete(rid: int):
        st.rpc.clear()
        return Response(status_code=204)

    @app.post(V + "/servers/import")
    async def servers_import(request: Request, format: str = "", dry_run: bool = False, skip_existing: bool = False):
        form = await request.form()
        skip = str(form.get("skip") or "").split()
        picks = dict(x.split("=") for x in str(form.get("rows") or "").split())
        return await _previewable(st, dry_run, lambda: _servers_import(request, format, skip, skip_existing, picks))

    async def _servers_import(request: Request, format: str, skip: list, skip_existing: bool, picks: dict):
        ctype = request.headers.get("content-type", "")
        if "multipart" in ctype:
            up = (await request.form()).get("file")
            if up is None:
                raise HTTPException(422, "multipart field 'file' is required")
            raw, fname = await up.read(), up.filename or ""
        else:
            raw, fname = await request.body(), ""
        text = raw.decode("utf-8-sig", "replace")
        fmt = format or ("json" if fname.endswith(".json") else "ndjson" if fname.endswith((".ndjson", ".jsonl")) else "csv")
        if fmt == "csv":
            records = list(csv.DictReader(io.StringIO(text)))
        elif fmt == "json":
            data = json.loads(text)
            records = data.get("servers", []) if isinstance(data, dict) else data
        else:
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        created = skipped = 0
        touched = set()
        ignored_ips = []
        errors = []
        seen = defaultdict(list)
        start = {e["ip"]: dict(e) for e in st.endpoints}
        for i, r in enumerate(records, start=1):
            r = {SERVER_ALIASES.get(k.strip().lower().replace(" ", "_"), k.strip().lower().replace(" ", "_")): (v.strip() if isinstance(v, str) else v) for k, v in r.items() if k}
            ips = [x for x in str(r.get("ip") or "").replace("|", ";").split(";") if x.strip()]
            try:
                ips = [str(ipaddress.ip_address(x.strip())) for x in ips]
                if not ips:
                    raise ValueError
            except ValueError:
                errors.append(f"record {i}: invalid or missing ip")
                continue
            bad = [ip for ip in ips if any(ipaddress.ip_address(ip) in ipaddress.ip_network(x["cidr"]) for x in ignored)]
            ignored_ips += [f"{r.get('name')}: {ip}" for ip in bad]
            known = {e["ip"] for e in st.endpoints}
            left = [ip for ip in ips if ip not in bad and (ip in skip or (skip_existing and ip in known))]
            skipped += len(left)
            ips = [ip for ip in ips if ip not in bad and ip not in left]
            for ip in ips:
                old = start.get(ip, {})
                fields = [{"field": k, "old": old.get(o), "new": r[k]} for k, o in (("name", "hostname"), ("zone", "zone")) if r.get(k) and r[k] != old.get(o)]
                seen[ip].append({"row": i, "name": r.get("name"), "fields": fields})
            ips = [ip for ip in ips if picks.get(ip, str(i)) == str(i)]
            if not ips:
                continue
            app_id = None
            if r.get("application"):
                a = next((x for x in st.apps if x["name"] == r["application"]), None)
                if a is None:
                    a = {"id": st.next_id("a", st.apps), "name": r["application"], "description": None, "owner": r.get("owner") or None,
                         "environment": None, "criticality": None, "zone": None, "tags": {}}
                    st.apps.append(a)
                app_id = a["id"]
            for ip in ips:
                e = st.ep_by_ip(ip)
                if e is None:
                    st._add_ep(ip, None, None, None)
                    e = st.endpoints[-1]
                    created += 1
                else:
                    touched.add(ip)
                if r.get("name"):
                    e["hostname"] = r["name"]
                for k in ("server_type", "environment", "zone"):
                    if r.get(k):
                        e[k] = r[k]
                if app_id:
                    e["application_id"] = app_id
        return {"received": len(records), "created": created, "touched": len(touched), "skipped": skipped, "failed": len(errors), "errors": errors,
                "repeated_rows": sum(len(v) - 1 for v in seen.values()),
                "repeated": [{"ip": ip, "name": v[-1]["name"], "action": "update" if ip in start else "create", "rows": v}
                             for ip, v in seen.items() if any(x["fields"] != v[0]["fields"] for x in v)],
                "ignored_ips": len(ignored_ips), "ignored_examples": ignored_ips}

    @app.get(V + "/servers/export")
    def servers_export(format: str = "csv"):
        rows = [{"name": e["hostname"], "ip": e["ip"], "server_type": e.get("server_type"), "environment": e.get("environment"), "zone": e.get("zone"),
                 "application": st.ep_out(e)["application"]} for e in st.endpoints]
        if format == "json":
            return rows
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["name", "ip", "server_type", "environment", "zone", "application"])
        w.writeheader()
        w.writerows(rows)
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")

    # applications
    @app.get(V + "/applications")
    def apps():
        return [st.app_out(a) for a in st.apps]

    @app.post(V + "/applications", status_code=201)
    async def app_create(request: Request):
        body = await request.json()
        if not body.get("name"):
            raise HTTPException(422, "name is required")
        if any(a["name"] == body["name"] for a in st.apps):
            raise HTTPException(409, f"application {body['name']!r} already exists")
        a = {"id": st.next_id("a", st.apps), "description": None, "owner": None, "environment": None, "criticality": None, "zone": None, "dedicated_zone": False, "tags": {}, **body}
        st.apps.append(a)
        return st.app_out(a)

    @app.patch(V + "/applications/{aid}")
    async def app_patch(aid: int, request: Request):
        a = st.app_by_id(aid) or (_ for _ in ()).throw(HTTPException(404, "not found"))
        a.update(await request.json())
        return st.app_out(a)

    @app.delete(V + "/applications/{aid}", status_code=204)
    def app_delete(aid: int):
        st.apps[:] = [a for a in st.apps if a["id"] != aid]
        for e in st.endpoints:
            if e["application_id"] == aid:
                e["application_id"] = None
        return Response(status_code=204)

    # endpoints
    @app.get(V + "/endpoints")
    def endpoints(application: str = "", unmapped: bool = False, q: str = "", ip: str = "", environment: str = "", zone: str = "", label: str = "", limit: int = 100, offset: int = 0):
        rows = [st.ep_out(e) for e in st.endpoints]
        if label:
            k, _, v = label.partition("=")
            rows = [r for r in rows if r["labels"].get(k) == v or (v == "*" and k in r["labels"])]
        rows = [r for r in rows if (not application or r["application"] == application) and (not unmapped or not r["application_id"])
                and (not ip or r["ip"] == ip) and (not q or q in r["ip"] or q in (r["hostname"] or "")) and (not environment or r["effective_environment"] == environment)
                and (not zone or r["effective_zone"] == zone)]
        return {"total": len(rows), "items": rows[offset: offset + limit]}

    @app.get(V + "/endpoints/names")
    def endpoint_names():
        rows = [st.ep_out(e) for e in st.endpoints]
        return {k: sorted({r[f] for r in rows if r.get(f)} | {a[f2] for a in st.apps if f2 and a.get(f2)})
                for k, f, f2 in (("environments", "effective_environment", "environment"), ("zones", "effective_zone", "zone"),
                                 ("subnets", "current_subnet", ""), ("server_types", "server_type", ""))}

    @app.patch(V + "/endpoints/{eid}")
    async def ep_patch(eid: int, request: Request):
        e = next((x for x in st.endpoints if x["id"] == eid), None)
        if not e:
            raise HTTPException(404, "not found")
        body = await request.json()
        if "domain" in body:
            tags = {k: v for k, v in (e.get("tags") or {}).items() if k != "domain"}
            domain = body.pop("domain")
            e["tags"] = {**tags, **({"domain": domain} if domain else {})}
        e.update(body)
        return st.ep_out(e)

    @app.post(V + "/endpoints/bulk-assign")
    async def bulk(request: Request):
        b = await request.json()
        aid = b.get("application_id")
        n = 0
        for e in st.endpoints:
            hit = (b.get("cidr") and ipaddress.ip_address(e["ip"]) in ipaddress.ip_network(b["cidr"], strict=False)) or e["ip"] in (b.get("ips") or [])
            if hit:
                e["application_id"] = aid
                n += 1
        return {"updated": n}

    # mappings
    def mapping_out(m):
        net = ipaddress.ip_network(m["cidr"], strict=False)
        return {**m, "ip_count": sum(ipaddress.ip_address(e["ip"]) in net for e in st.endpoints)}

    @app.get(V + "/mappings")
    def mappings():
        return [mapping_out(m) for m in st.mappings]

    @app.post(V + "/mappings", status_code=201)
    async def mapping_create(request: Request):
        b = await request.json()
        try:
            ipaddress.ip_network(b.get("cidr", ""), strict=False)
        except ValueError:
            raise HTTPException(422, f"invalid CIDR {b.get('cidr')!r}")
        a = st.app_by_id(b.get("application_id")) if b.get("application_id") else None
        m = {"id": st.next_id("m", st.mappings), "is_subnet": False, "external": False, "priority": 0, "description": None, **b, "application": a["name"] if a else None}
        st.mappings.append(m)
        return mapping_out(m)

    @app.patch(V + "/mappings/{mid}")
    async def mapping_patch(mid: int, request: Request):
        m = next(x for x in st.mappings if x["id"] == mid)
        m.update(await request.json())
        a = st.app_by_id(m["application_id"]) if m.get("application_id") else None
        m["application"] = a["name"] if a else None
        return mapping_out(m)

    @app.delete(V + "/mappings/{mid}", status_code=204)
    def mapping_delete(mid: int):
        st.mappings[:] = [m for m in st.mappings if m["id"] != mid]
        return Response(status_code=204)

    @app.post(V + "/mappings/apply")
    def mapping_apply(overwrite: bool = False):
        return {"updated": 0}

    # policies
    @app.get(V + "/policies")
    def policies():
        return st.policies

    @app.post(V + "/policies", status_code=201)
    async def policy_create(request: Request):
        b = await request.json()
        if b.get("kind") not in ("zone_isolation", "separate", "together", "max_hosts", "deny_flow", "isolate_application",
                                 "environment_isolation", "server_type_access", "boundary"):
            raise HTTPException(422, f"unknown policy kind {b.get('kind')!r}")
        p = {"id": st.next_id("p", st.policies), "enabled": True, "description": None, "params": {}, **b}
        st.policies.append(p)
        return p

    @app.patch(V + "/policies/{pid}")
    async def policy_patch(pid: int, request: Request):
        p = next((x for x in st.policies if x["id"] == pid), None)
        if not p:
            raise HTTPException(404, "not found")
        p.update(await request.json())
        return p

    @app.delete(V + "/policies/{pid}", status_code=204)
    def policy_delete(pid: int):
        st.policies[:] = [p for p in st.policies if p["id"] != pid]
        return Response(status_code=204)

    # recommendations
    @app.get(V + "/recommendations")
    def recs():
        return [{k: r[k] for k in ("id", "name", "status", "created_at")} | {"metrics": r["result"].get("metrics")} for r in st.recs]

    @app.post(V + "/recommendations", status_code=201)
    async def rec_create(request: Request):
        return st.create_recommendation(await request.json())

    def _rec(rid):
        r = next((x for x in st.recs if x["id"] == rid), None)
        if not r:
            raise HTTPException(404, "recommendation not found")
        return r

    @app.get(V + "/recommendations/{rid}")
    def rec_get(rid: int):
        return _rec(rid)

    @app.delete(V + "/recommendations/{rid}", status_code=204)
    def rec_delete(rid: int):
        _rec(rid)
        st.recs[:] = [r for r in st.recs if r["id"] != rid]
        return Response(status_code=204)

    @app.get(V + "/recommendations/{rid}/firewall-rules")
    def rec_rules(rid: int, format: str = "json"):
        rules = _rec(rid)["result"]["firewall_rules"]
        if format == "json":
            return JSONResponse(rules)
        if format == "csv":
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=["id", "name", "src_subnet", "src_cidr", "dst_subnet", "dst_cidr", "protocol", "port", "action", "flows", "comment"], extrasaction="ignore")
            w.writeheader()
            w.writerows(rules)
            return PlainTextResponse(buf.getvalue(), media_type="text/csv")
        if format not in ("iptables", "nftables", "paloalto", "fortigate", "cisco-asa"):
            raise HTTPException(400, f"unknown format {format!r}")
        return PlainTextResponse(render_rules(rules, format))

    # --- auth (mode "none": everything open), API tokens, audit log, approvals -------------------
    tokens: list[dict] = [{"id": 1, "name": "fw-dc1 exporter", "prefix": "nfv_AbCd", "role": "analyst", "source_scope": "fw-dc1-paloalto",
                           "created_by": "admin@example.com", "created_at": "2026-12-01T08:00:00+00:00",
                           "last_used_at": "2026-12-18T23:55:00+00:00", "revoked": False}]
    audit: list[dict] = [
        {"id": 2, "at": "2026-12-18T09:12:00+00:00", "actor": "fw-dc1 exporter", "role": "analyst", "action": "flows.import",
         "target": "fw-dc1-paloalto", "details": {"format": "ndjson", "received": 5000, "imported": 4998, "failed": 2}, "ip": "10.9.0.4"},
        {"id": 1, "at": "2026-12-18T08:30:00+00:00", "actor": "ann@example.com", "role": "admin", "action": "policies.create",
         "target": None, "details": {"method": "POST", "path": "/api/v1/policies"}, "ip": "10.1.2.3"},
    ]

    def audit_add(action, target=None, details=None):
        audit.insert(0, {"id": max((a["id"] for a in audit), default=0) + 1, "at": datetime.now(timezone.utc).isoformat(),
                         "actor": "anonymous", "role": "admin", "action": action, "target": target, "details": details or {}, "ip": "127.0.0.1"})

    @app.get(V + "/auth/me")
    def auth_me():
        return {"mode": "none", "authenticated": False, "user": "anonymous", "email": None, "role": "admin", "kind": "anonymous",
                "source_scope": None, "api_key_required": False, "login_url": None, "logout_url": None}

    @app.get(V + "/tokens")
    def tokens_list():
        return [t for t in tokens if not t["revoked"]]

    @app.post(V + "/tokens", status_code=201)
    async def token_create(request: Request):
        body = await request.json()
        tid = max((t["id"] for t in tokens), default=0) + 1
        value = f"nfv_mock{tid:04d}secretvalue"
        t = {"id": tid, "name": body.get("name") or "token", "prefix": value[:8], "role": body.get("role") or "analyst",
             "source_scope": body.get("source_scope"), "created_by": "anonymous", "created_at": datetime.now(timezone.utc).isoformat(),
             "last_used_at": None, "revoked": False}
        tokens.append(t)
        audit_add("token.create", str(tid), {"name": t["name"], "role": t["role"], "source_scope": t["source_scope"]})
        return {**t, "token": value}

    @app.delete(V + "/tokens/{tid}", status_code=204)
    def token_revoke(tid: int):
        t = next((x for x in tokens if x["id"] == tid), None)
        if not t:
            raise HTTPException(404, "token not found")
        t["revoked"] = True
        audit_add("token.revoke", str(tid), {"name": t["name"]})
        return Response(status_code=204)

    # AI chat review: MCP links and the copy/paste fallback
    chat_links: list[dict] = []

    @app.get(V + "/ai/chat-links")
    def chat_links_list():
        return [x for x in chat_links if not x["revoked"]]

    @app.post(V + "/ai/chat-links", status_code=201)
    async def chat_link_create(request: Request):
        body = await request.json()
        lid = len(chat_links) + 1
        value = f"lhc_mock{lid:04d}secretvalue"
        now = datetime.now(timezone.utc)
        link = {"id": lid, "name": f"AI chat review of #{body.get('recommendation_id')}", "prefix": value[:8],
                "recommendation_id": body.get("recommendation_id"), "params": {}, "created_by": "anonymous",
                "created_at": now.isoformat(), "last_used_at": None, "submissions": 0, "revoked": False, "expired": False,
                "expires_at": (now + timedelta(minutes=int(body.get("ttl_minutes") or 60))).isoformat()}
        chat_links.append(link)
        audit_add("chat_link.create", str(lid), {"name": link["name"]})
        base = str(request.base_url).rstrip("/")
        return {**link, "token": value, "mcp_url": f"{base}/mcp/t/{value}", "mcp_endpoint": f"{base}/mcp"}

    @app.delete(V + "/ai/chat-links/{lid}", status_code=204)
    def chat_link_revoke(lid: int):
        link = next((x for x in chat_links if x["id"] == lid), None)
        if not link:
            raise HTTPException(404, "chat link not found")
        link["revoked"] = True
        return Response(status_code=204)

    @app.get(V + "/ai/chat-prompt")
    def chat_prompt(recommendation_id: int | None = None):
        return {"recommendation_id": recommendation_id, "name": "mock", "params": {},
                "prompt": "You are a senior network security architect. ... {\"subnets\":[]}"}

    @app.post(V + "/ai/chat-review", status_code=201)
    async def chat_review(request: Request):
        body = await request.json()
        try:
            json.loads(body["response"][body["response"].index("{"):body["response"].rindex("}") + 1])
        except ValueError:
            raise HTTPException(422, "could not parse pasted response")
        rec = st.create_recommendation({"name": "reviewed in AI chat", "use_ai": False})
        return {"id": rec["id"], "name": rec["name"], "status": rec["status"], "error": None, "metrics": None,
                "changes": [], "violations": 0}

    @app.get(V + "/audit")
    def audit_list(action: str = "", actor: str = "", limit: int = 100, offset: int = 0):
        items = [a for a in audit if (not action or a["action"] == action or a["action"].startswith(action + "."))
                 and (not actor or a["actor"] == actor)]
        return {"total": len(items), "items": items[offset:offset + limit]}

    @app.post(V + "/recommendations/{rid}/approve")
    def rec_approve(rid: int):
        r = _rec(rid)
        if not r.get("approved_at"):
            r["approved_by"] = "anonymous"
            r["approved_at"] = datetime.now(timezone.utc).isoformat()
            audit_add("recommendation.approve", str(rid), {"name": r["name"]})
        return r

    # migration plans: the real (pure) planner over the mock graph / recommendation
    def _migration():
        import sys
        sys.path.insert(0, str(STATIC.parents[1]))
        from lohkaus.analysis import migration
        return migration

    @app.post(V + "/recommendations/{rid}/migration-plan", status_code=201)
    async def rec_plan_create(rid: int, request: Request):
        r = _rec(rid)
        try:
            opts = await request.json()
        except Exception:  # noqa: BLE001 - empty body
            opts = {}
        g = st.graph(level="application", action="allow")
        for n in g["nodes"]:
            if n["type"] == "application":
                n["ips"] = sorted(e["ip"] for e in st.endpoints if e["application_id"] and st.app_by_id(e["application_id"])["name"] == n["application"])
        meta = {a["name"]: {"criticality": a.get("criticality"), "owner": a.get("owner")} for a in st.apps}
        info = {e["ip"]: {"hostname": e.get("hostname"), "subnet": e.get("current_subnet")} for e in st.endpoints}
        mig = _migration()
        pols = [p for p in st.policies if p.get("enabled", True)]
        plan = mig.generate(r["result"], g, pols, {**(opts or {}), "use_ai": False}, meta, info)
        if (opts or {}).get("use_ai"):
            plan["ai"] = {"used": True, "accepted": False, "provider": "anthropic", "model": "claude-opus-5-5",
                          "summary": "The deterministic order already moves coupled applications together; no change suggested.",
                          "reasons": [], "changes": ["AI kept the deterministic wave order"], "error": None}
        plan.update(recommendation_id=rid, generated_at=NOW.isoformat())
        r["result"]["migration_plan"] = plan
        return plan

    def _plan(rid):
        plan = _rec(rid)["result"].get("migration_plan")
        if not plan:
            raise HTTPException(404, "no migration plan yet")
        return plan

    @app.get(V + "/recommendations/{rid}/migration-plan")
    def rec_plan_get(rid: int):
        return _plan(rid)

    @app.get(V + "/recommendations/{rid}/migration-plan.md")
    def rec_plan_md(rid: int):
        return PlainTextResponse(_migration().render_markdown(_plan(rid), f"Migration plan #{rid}"), media_type="text/markdown")

    @app.get(V + "/recommendations/{rid}/migration-plan.csv")
    def rec_plan_csv(rid: int):
        return PlainTextResponse(_migration().render_csv(_plan(rid)), media_type="text/csv")

    _add_ruleset_routes(app, st, V)
    _add_plan_routes(app, st, V)
    _add_lb_routes(app, st, V)
    _add_exposure_routes(app, st, V)
    _add_region_routes(app, st, V)
    _add_core_routes(app, st, V)
    _add_label_routes(app, st, V)
    _add_risk_routes(app, st, V)
    _add_summary_routes(app, st, V)

    @app.get(V + "/policies/boundary-presets")
    def boundary_presets():
        from lohkaus.analysis.boundaries import PRESETS
        return PRESETS
    return app


def _add_label_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/labels: in-memory over the mock endpoints, using the real (pure) label helpers."""
    from collections import Counter

    from lohkaus.analysis import labels as core
    from lohkaus.services.formats import parse_csv

    def index():
        out = {}
        for e in st.endpoints:
            o = st.ep_out(e)
            out[e["ip"]] = {"hostname": e["hostname"], "app": o["application"], "external": e["external"], "labels": o["labels"]}
        return out

    def write(e, labels):
        for k, v in labels.items():
            k = core.norm_key(k)
            if k == "app":
                a = next((x for x in st.apps if x["name"] == v), None)
                e["application_id"] = a["id"] if a else e["application_id"]
            elif k in core.BUILTIN:
                e[core.FIELD_OF[k]] = v
            else:
                e["tags"] = {**(e.get("tags") or {}), k: v}

    @app.get(V + "/labels")
    def labels_list():
        counts = defaultdict(Counter)
        for ep in index().values():
            if not ep["external"]:
                for k, v in ep["labels"].items():
                    counts[k][v] += 1
        return {"endpoint_count": sum(1 for e in st.endpoints if not e["external"]),
                "keys": [{"key": k, "builtin": k in core.BUILTIN, "endpoints": sum(c.values()), "value_count": len(c),
                          "values": [{"value": v, "count": n} for v, n in c.most_common()]}
                         for k, c in sorted(counts.items(), key=lambda kv: (kv[0] not in core.BUILTIN, kv[0]))]}

    @app.put(V + "/labels")
    async def labels_set(request: Request):
        b = await request.json()
        n = 0
        for e in st.endpoints:
            if e["ip"] in (b.get("ips") or []):
                write(e, b.get("set") or {})
                for k in b.get("remove") or []:
                    (e.get("tags") or {}).pop(k, None)
                n += 1
        return {"matched": n, "updated": n, "missing": []}

    @app.post(V + "/labels/suggest")
    async def labels_suggest(request: Request):
        b = await request.json()
        pairs = [(f["src_ip"], f["dst_ip"], 1) for f in st.flows if f["action"] == "allow"]
        try:
            items = core.suggest(index(), pairs, pattern=b.get("pattern"), sources=b.get("sources") or ["naming", "traffic"])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {"total": len(items), "items": items}

    @app.post(V + "/labels/apply")
    async def labels_apply(request: Request):
        b = await request.json()
        by_ip = {i["ip"]: i["labels"] for i in b.get("items") or []}
        n = 0
        for e in st.endpoints:
            if e["ip"] in by_ip:
                write(e, by_ip[e["ip"]])
                n += 1
        return {"matched": n, "updated": n, "missing": []}

    @app.post(V + "/labels/import")
    async def labels_import(request: Request, create_missing: bool = False, dry_run: bool = False):
        return await _previewable(st, dry_run, lambda: _labels_import(request, create_missing))

    async def _labels_import(request: Request, create_missing: bool):
        form = await request.form()
        data = await form["file"].read()
        rows, errors = core.cmdb_rows(list(parse_csv(data)))
        matched, unmatched, created = 0, [], 0
        for row in rows:
            hit = False
            for e in st.endpoints:
                if e["ip"] in row["ips"] or (row["hostname"] and e["hostname"] == row["hostname"]):
                    write(e, row["labels"])
                    matched += 1
                    hit = True
            if not hit and create_missing and row["ips"]:
                st._add_ep(row["ips"][0], row["hostname"], None, None)
                created += 1
            elif not hit:
                unmatched.append(row["hostname"])
        return {"received": len(rows) + len(errors), "rows": len(rows), "failed": len(errors), "repeated_rows": 0, "created": created, "matched": matched, "touched": matched, "skipped": 0,
                "ignored_ips": 0, "ignored_examples": [],
                "unmatched": len(unmatched), "unmatched_examples": unmatched, "errors": errors, "keys": {}}


async def _previewable(st: Store, dry_run: bool, run) -> dict:
    """Run an import on the store and add what it changed; a dry run puts the store back."""
    import copy

    def view():
        return {e["ip"]: {"name": e["hostname"], **{k: e.get(k) for k in ("server_type", "environment", "zone")},
                          "application": st.ep_out(e)["application"], **(e.get("tags") or {})} for e in st.endpoints}

    endpoints, apps, before = copy.deepcopy(st.endpoints), copy.deepcopy(st.apps), view()
    result = await run()
    changes = []
    for ip, new in view().items():
        old = before.get(ip, {})
        fields = [{"field": k, "old": old.get(k), "new": v} for k, v in new.items() if v is not None and v != old.get(k)]
        if fields:
            changes.append({"ip": ip, "name": new["name"], "action": "update" if ip in before else "create", "fields": fields})
    changes.sort(key=lambda c: c["action"], reverse=True)
    result["updated"] = sum(c["action"] == "update" for c in changes)
    result["unchanged"] = result.pop("touched") - result["updated"]
    if dry_run:
        known = {a["name"] for a in apps}
        result.update(dry_run=True, changes=changes, new_applications=[a["name"] for a in st.apps if a["name"] not in known])
        st.endpoints[:], st.apps[:] = endpoints, apps
    return result


def _add_core_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/core-services: the real (pure) detector over the mock endpoint graph; marks live in endpoint tags."""
    from lohkaus.analysis import core_services as core

    @app.get(V + "/core-services")
    def core_list(min_clients: int = 3, min_share: float = 0.1):
        g = st.graph(level="endpoint", action="allow", include_external=False)
        return {"level": "endpoint", "items": core.detect(g, core.Thresholds(min_clients=min_clients, min_share=min_share)),
                "roles": [{"role": r, "label": d["label"], "in": [f"{p}/{x}" for p, x in core.role_ports(r)[0]],
                           "out": [f"{p}/{x}" for p, x in d["out"]]} for r, d in core.ROLES.items()]}

    @app.put(V + "/core-services")
    async def core_mark(request: Request):
        body = await request.json()
        role = body.get("role") or None
        if role is not None and role != core.NONE and role not in core.ROLES:
            raise HTTPException(422, f"unknown role {role!r}")
        n = 0
        for e in st.endpoints:
            if e["ip"] in set(body.get("ips") or []):
                tags = dict(e.get("tags") or {})
                if role is None:
                    tags.pop("core_service", None)
                else:
                    tags["core_service"] = role
                e["tags"] = tags
                n += 1
        return {"updated": n, "matched": n, "missing": [], "role": role}


def _add_plan_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/plans: in-memory, using the real (pure) plan evaluator over the mock endpoint graph."""
    from lohkaus.analysis import firewall
    from lohkaus.analysis.plans import PlanError, compare, seed_plan

    plans: list[dict[str, Any]] = []
    st.plans = plans  # region migrations save plans here too

    def graph():
        return st.graph(level="endpoint", action="allow")

    def pols():
        return [p for p in st.policies if p.get("enabled", True)]

    def rec_result(rid):
        r = next((x for x in st.recs if x["id"] == rid), None) if rid else None
        return r

    def _plan(pid):
        p = next((x for x in plans if x["id"] == pid), None)
        if p is None:
            raise HTTPException(404, f"plan {pid} not found")
        return p

    def run(plan, rid):
        r = rec_result(rid)
        try:
            out = compare(graph(), pols(), plan, r["result"] if r else None)
        except PlanError as exc:
            raise HTTPException(422, str(exc)) from exc
        out["recommendation"] = {"id": r["id"], "name": r["name"]} if r else None
        for label in ("current", "recommendation"):
            if out["layouts"].get(label):
                out["layouts"][label].pop("firewall_rules", None)
        return out

    @app.get(V + "/plans")
    def plan_list():
        return [{"id": p["id"], "name": p["name"], "recommendation_id": p["recommendation_id"], "seed": p["seed"],
                 "subnet_count": len(p["subnets"]), "assignment_count": len(p["assignments"]),
                 "created_by": None, "updated_at": p["updated_at"]} for p in sorted(plans, key=lambda x: -x["id"])]

    @app.post(V + "/plans", status_code=201)
    async def plan_create(request: Request):
        body = await request.json()
        seed = body.get("seed") or "current"
        r = rec_result(body.get("recommendation_id"))
        if seed == "recommendation" and not r:
            raise HTTPException(422, "seed 'recommendation' needs recommendation_id")
        seeded = seed_plan(graph(), seed, r["result"] if r else None)
        now = datetime.now(timezone.utc).isoformat()
        p = {"id": max([x["id"] for x in plans] + [0]) + 1, "name": body.get("name") or "my plan", "description": None,
             "base_cidr": body.get("base_cidr") or "10.0.0.0/16", "recommendation_id": body.get("recommendation_id"),
             "seed": seed, "subnets": seeded["subnets"], "assignments": seeded["assignments"], "created_by": None,
             "created_at": now, "updated_at": now}
        plans.append(p)
        return p

    @app.post(V + "/plans/compare")
    async def plan_compare_unsaved(request: Request):
        body = await request.json()
        plan = {"base_cidr": "10.0.0.0/16", "subnets": [], "assignments": {}, **(body.get("plan") or {})}
        return run(plan, body.get("recommendation_id") or plan.get("recommendation_id"))

    @app.get(V + "/plans/{pid}")
    def plan_get(pid: int):
        return _plan(pid)

    @app.put(V + "/plans/{pid}")
    async def plan_put(pid: int, request: Request):
        p = _plan(pid)
        body = await request.json()
        merged = {**p, **{k: v for k, v in body.items() if k in ("name", "description", "base_cidr", "recommendation_id", "subnets", "assignments")}}
        run(merged, None)  # validate
        p.update(merged, updated_at=datetime.now(timezone.utc).isoformat())
        return p

    @app.delete(V + "/plans/{pid}", status_code=204)
    def plan_delete(pid: int):
        _plan(pid)
        plans[:] = [x for x in plans if x["id"] != pid]
        return Response(status_code=204)

    @app.get(V + "/plans/{pid}/compare")
    def plan_compare(pid: int, recommendation_id: int | None = None):
        p = _plan(pid)
        return run(p, recommendation_id or p["recommendation_id"])

    @app.get(V + "/plans/{pid}/firewall-rules")
    def plan_rules(pid: int, format: str = "json"):
        rules = run(_plan(pid), None)["layouts"]["plan"]["firewall_rules"]
        if format == "json":
            return JSONResponse(rules)
        return PlainTextResponse(firewall.render(rules, format))


def _add_ruleset_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/rulesets: in-memory, using the real parsers and analysis engine (issue #6)."""
    from lohkaus.analysis.rule_analysis import FINDING_FIELDS, analyze, findings_rows
    from lohkaus.analysis.rulesets import Rule, RulesetError, parse_ruleset

    rulesets: list[dict[str, Any]] = []
    analyses: dict[int, dict[str, Any]] = {}

    def _rs(rid: int) -> dict:
        rs = next((r for r in rulesets if r["id"] == rid), None)
        if rs is None:
            raise HTTPException(404, f"ruleset {rid} not found")
        return rs

    def _out(rs: dict, with_rules: bool = False) -> dict:
        a = analyses.get(rs["id"])
        out = {k: v for k, v in rs.items() if k not in ("rules", "warnings")}
        out["warning_count"] = len(rs["warnings"])
        out["latest_analysis"] = {"id": a["id"], "created_at": a["created_at"], "summary": a["summary"]} if a else None
        if with_rules:
            out["rules"], out["warnings"] = rs["rules"], rs["warnings"]
        return out

    @app.post(V + "/rulesets/import", status_code=201)
    async def rs_import(request: Request, name: str = "", vendor: str = "auto", device: str = "", source: str = ""):
        filename = None
        if request.headers.get("content-type", "").startswith("multipart/form-data"):
            form = await request.form()
            up = form.get("file")
            if up is None or isinstance(up, str):
                raise HTTPException(422, "multipart field 'file' is required")
            filename, data = up.filename, await up.read()
        else:
            data = await request.body()
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "ruleset larger than 20 MB")
        try:
            parsed = parse_ruleset(data.decode("utf-8", "replace"), vendor or "auto", device or None)
        except RulesetError as exc:
            raise HTTPException(422, str(exc)) from exc
        rid = st.next_id("ruleset", rulesets)
        rs = {"id": rid, "name": name or filename or f"{parsed.vendor} ruleset", "vendor": parsed.vendor,
              "device": device or parsed.device, "source": source or None, "filename": filename, "size": len(data),
              "sha256": None, "rule_count": len(parsed.rules), "meta": parsed.meta, "created_at": NOW.isoformat(),
              "rules": [r.to_dict() for r in parsed.rules], "warnings": parsed.warnings}
        rulesets.insert(0, rs)
        return _out(rs, True)

    @app.get(V + "/rulesets")
    def rs_list():
        return [_out(r) for r in rulesets]

    @app.get(V + "/rulesets/{rid}")
    def rs_get(rid: int):
        return _out(_rs(rid), True)

    @app.delete(V + "/rulesets/{rid}", status_code=204)
    def rs_delete(rid: int):
        _rs(rid)
        rulesets[:] = [r for r in rulesets if r["id"] != rid]
        analyses.pop(rid, None)
        return Response(status_code=204)

    @app.post(V + "/rulesets/{rid}/analyze")
    def rs_analyze(rid: int, broad_port_threshold: int = 100, window_days: float | None = None, device: str = ""):
        rs = _rs(rid)
        flows = []
        for f in st.flows:
            fo = st.flow_out(f)
            s_ep, d_ep = st.ep_by_ip(f["src_ip"]), st.ep_by_ip(f["dst_ip"])
            fo["src_external"] = bool(s_ep and s_ep["external"])
            fo["dst_external"] = bool(d_ep and d_ep["external"])
            flows.append(fo)
        res = analyze([Rule.from_dict(d) for d in rs["rules"]], flows, broad_port_threshold=broad_port_threshold)
        res["params"].update({"window_days": window_days, "source": None, "device": device or None})
        res["ruleset"] = {"id": rid, "name": rs["name"], "vendor": rs["vendor"], "device": rs["device"]}
        res["id"], res["created_at"] = st.next_id("analysis", list(analyses.values())), NOW.isoformat()
        analyses[rid] = res
        return res

    @app.get(V + "/rulesets/{rid}/analysis")
    def rs_analysis(rid: int):
        _rs(rid)
        if rid not in analyses:
            raise HTTPException(404, f"ruleset {rid} has not been analysed yet")
        return analyses[rid]

    @app.get(V + "/rulesets/{rid}/analysis.csv")
    def rs_analysis_csv(rid: int):
        res = rs_analysis(rid)
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=FINDING_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(findings_rows(res))
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")



def _add_lb_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/loadbalancers: in-memory, using the real parsers and analysis engine."""
    from lohkaus.analysis.lb_analysis import DNS_FIELDS, RULE_FIELDS, analyze, csv_rows, dns_map
    from lohkaus.analysis.loadbalancers import LbError, ParsedLb, parse_lb

    configs: list[dict[str, Any]] = []
    st.lb_configs = configs  # the exposure routes map to these

    def _get(cid: int) -> dict:
        c = next((x for x in configs if x["id"] == cid), None)
        if c is None:
            raise HTTPException(404, f"load balancer config {cid} not found")
        return c

    def _out(c: dict, full: bool = False) -> dict:
        out = {k: v for k, v in c.items() if k not in ("config", "warnings")}
        out["warning_count"] = len(c["warnings"])
        out["pool_count"] = len(c["config"].get("pools") or {})
        if full:
            out["config"], out["warnings"] = c["config"], c["warnings"]
        return out

    def _analysis(c: dict) -> dict:
        eps = {}
        for e in st.endpoints:
            app_ = st.app_of_ip(e["ip"])
            eps[e["ip"]] = {"app": app_["name"] if app_ else None, "external": e.get("external", False)}
        res = analyze(ParsedLb.from_dict(c["config"]), eps, [st.flow_out(f) for f in st.flows])
        res["config"] = {"id": c["id"], "name": c["name"], "vendor": c["vendor"], "device": c["device"]}
        return res

    @app.post(V + "/loadbalancers/import", status_code=201)
    async def lb_import(request: Request, name: str = "", vendor: str = "auto", device: str = ""):
        filename = None
        if request.headers.get("content-type", "").startswith("multipart/form-data"):
            form = await request.form()
            up = form.get("file")
            if up is None or isinstance(up, str):
                raise HTTPException(422, "multipart field 'file' is required")
            filename, data = up.filename, await up.read()
        else:
            data = await request.body()
        try:
            parsed = parse_lb(data.decode("utf-8", "replace"), vendor or "auto", device or None)
        except LbError as exc:
            raise HTTPException(422, str(exc)) from exc
        cid = st.next_id("lbconfig", configs)
        c = {"id": cid, "name": name or filename or f"{parsed.vendor} config", "vendor": parsed.vendor,
             "device": device or parsed.device, "filename": filename, "size": len(data), "sha256": None,
             "virtual_server_count": len(parsed.virtual_servers), "dns_record_count": len(parsed.dns),
             "meta": parsed.meta, "created_by": None, "created_at": NOW.isoformat(),
             "config": parsed.to_dict(), "warnings": parsed.warnings}
        configs.insert(0, c)
        return _out(c, True)

    @app.get(V + "/loadbalancers")
    def lb_list():
        return [_out(c) for c in configs]

    @app.get(V + "/loadbalancers/{cid}")
    def lb_get(cid: int):
        return _out(_get(cid), True)

    @app.delete(V + "/loadbalancers/{cid}", status_code=204)
    def lb_delete(cid: int):
        _get(cid)
        configs[:] = [c for c in configs if c["id"] != cid]
        return Response(status_code=204)

    @app.get(V + "/loadbalancers/{cid}/analysis")
    def lb_analysis(cid: int):
        return _analysis(_get(cid))

    def _csv(rows, fields):
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(csv_rows(rows, fields))
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")

    @app.get(V + "/loadbalancers/{cid}/dns.csv")
    def lb_dns_csv(cid: int):
        return _csv(dns_map(ParsedLb.from_dict(_get(cid)["config"])), DNS_FIELDS)

    @app.get(V + "/loadbalancers/{cid}/rules.csv")
    def lb_rules_csv(cid: int):
        return _csv(_analysis(_get(cid))["rules"], RULE_FIELDS)

    @app.post(V + "/loadbalancers/{cid}/apply")
    def lb_apply(cid: int, body: dict):
        res = _analysis(_get(cid))
        return {"dns_records": len([r for r in res["dns"] if "*" not in r["fqdn"]]), "endpoints_tagged": 0,
                "vips_assigned": 0, "hostnames_set": 0}


def _add_exposure_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/exposure: in-memory, using the real parsers and analysis engine."""
    from lohkaus.analysis.exposure import analyze
    from lohkaus.analysis.exposure_import import KIND_LABELS, ExposureError, parse_exposure
    from lohkaus.analysis.loadbalancers import ParsedLb

    imports: list[dict[str, Any]] = []
    nat: list[dict[str, Any]] = []
    marks: dict[tuple[str, str], dict[str, Any]] = {}

    def _out(i: dict) -> dict:
        return {k: v for k, v in i.items() if k not in ("records", "warnings")}

    def _analysis() -> dict:
        data: dict[str, list] = {"internetdb": [], "scan": [], "dns": []}
        for i in imports:
            data[i["kind"]].extend(i["records"])
        lbs = [{"id": c["id"], "name": c["name"], "vendor": c["vendor"], "parsed": ParsedLb.from_dict(c["config"])}
               for c in getattr(st, "lb_configs", [])]
        eps = {e["ip"]: {"app": (st.app_of_ip(e["ip"]) or {}).get("name")} for e in st.endpoints}
        res = analyze(data["internetdb"], data["scan"], data["dns"], lbs, nat, eps, [st.flow_out(f) for f in st.flows],
                      marks)
        res["imports"] = [_out(i) for i in imports]
        res["load_balancers"] = [{"id": x["id"], "name": x["name"], "vendor": x["vendor"]} for x in lbs]
        res["fetch"] = {"internetdb": False, "dnsdumpster": False}
        return res

    @app.post(V + "/exposure/import", status_code=201)
    async def ex_import(request: Request, kind: str = "auto", name: str = ""):
        filename = None
        if request.headers.get("content-type", "").startswith("multipart/form-data"):
            form = await request.form()
            up = form.get("file")
            if up is None or isinstance(up, str):
                raise HTTPException(422, "multipart field 'file' is required")
            filename, data = up.filename, await up.read()
        else:
            data = await request.body()
        try:
            k, recs, warnings, fmt = parse_exposure(data.decode("utf-8", "replace"), kind or "auto")
        except ExposureError as exc:
            raise HTTPException(422, str(exc)) from exc
        i = {"id": st.next_id("exposure", imports), "kind": k, "kind_label": KIND_LABELS[k],
             "name": name or filename or KIND_LABELS[k], "format": fmt, "origin": "upload", "filename": filename,
             "record_count": len(recs), "warning_count": len(warnings), "created_by": None,
             "created_at": NOW.isoformat(), "records": recs, "warnings": warnings}
        imports.insert(0, i)
        return _out(i)

    @app.get(V + "/exposure")
    def ex_get():
        return _analysis()

    @app.put(V + "/exposure/vulns")
    def ex_vulns(body: dict):
        out = []
        for m in body["items"]:
            k = (m["ip"], m["cve"].upper())
            if m["status"] == "risk_accepted" and not (m.get("note") or "").strip():
                raise HTTPException(422, "give a reason for accepting the risk")
            if m["status"] == "open":
                marks.pop(k, None)
                out.append({"ip": k[0], "cve": k[1], "status": "open"})
            else:
                marks[k] = {"status": m["status"], "note": m.get("note"), "marked_by": "admin@example.com",
                            "marked_at": NOW.isoformat()}
                out.append({"ip": k[0], "cve": k[1], **marks[k]})
        return out

    @app.delete(V + "/exposure/imports/{iid}", status_code=204)
    def ex_delete(iid: int):
        imports[:] = [i for i in imports if i["id"] != iid]
        return Response(status_code=204)

    @app.post(V + "/exposure/nat", status_code=201)
    def ex_nat(body: dict):
        n = {"id": st.next_id("nat", nat), "public_ip": body["public_ip"], "public_port": body.get("public_port"),
             "private_ip": body["private_ip"], "private_port": body.get("private_port"),
             "description": body.get("description")}
        nat[:] = [x for x in nat if (x["public_ip"], x["public_port"]) != (n["public_ip"], n["public_port"])] + [n]
        return n

    @app.delete(V + "/exposure/nat/{nid}", status_code=204)
    def ex_nat_delete(nid: int):
        nat[:] = [x for x in nat if x["id"] != nid]
        return Response(status_code=204)

    @app.post(V + "/exposure/apply")
    def ex_apply(body: dict):
        res = _analysis()
        added = 0
        if body.get("accept_nat"):
            wanted = set(body.get("nat") or [])
            for n in res["nat"]:
                if n["kind"] == "inferred" and not n["ambiguous"] and (not wanted or n["public_ip"] in wanted):
                    nat.append({"id": st.next_id("nat", nat), "public_ip": n["public_ip"], "public_port": None,
                                "private_ip": n["private_ip"], "private_port": None, "description": n["description"]})
                    added += 1
        dns = sum(len(n["ips"]) for n in res["names"]) if body.get("dns_records", True) else 0
        return {"dns_records": dns, "nat_added": added}

if __name__ == "__main__":
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    uvicorn.run(create_app(), host=a.host, port=a.port, log_level="warning")


MOCK_REGIONS = [
    {"name": "helsinki-dc", "kind": "on-prem", "provider": "own", "location": "Helsinki DC1", "description": "primary data centre",
     "ranges": [{"cidr": "10.1.0.0/16", "description": "DMZ"}, {"cidr": "10.2.0.0/16", "description": "app servers"},
                {"cidr": "10.3.0.0/16", "description": "PCI"}, {"cidr": "10.9.0.0/16", "description": "management"}]},
    {"name": "espoo-vmware", "kind": "private-cloud", "provider": "vmware", "location": "Espoo", "description": "VMware private cloud",
     "ranges": [{"cidr": "10.2.1.0/24", "description": "data platform (carved out of the DC /16)"},
                {"cidr": "10.4.0.0/16", "description": "VCF workload domain"}]},
    {"name": "azure-swedencentral", "kind": "public-cloud", "provider": "azure", "location": "swedencentral",
     "description": "Azure landing zone", "ranges": [{"cidr": "10.120.0.0/16", "description": "spoke address space"}]},
    {"name": "aws-eu-north-1", "kind": "public-cloud", "provider": "aws", "location": "eu-north-1",
     "description": "AWS landing zone", "ranges": [{"cidr": "10.130.0.0/16", "description": "VPC CIDRs"}]},
]


def _add_region_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/regions: in-memory, using the real (pure) region analysis over the mock endpoint graph."""
    from lohkaus.analysis import regions as core

    regions: list[dict[str, Any]] = [{**r, "id": i + 1, "ranges": [{**x, "id": 10 * (i + 1) + j} for j, x in enumerate(r["ranges"])],
                                      "created_by": "sample", "created_at": NOW.isoformat()} for i, r in enumerate(MOCK_REGIONS)]

    st.regions = regions  # the endpoint list shows each endpoint's region

    def graph():
        g = st.graph(level="endpoint", action="allow")
        seen = {n["id"] for n in g["nodes"]}
        return {**g, "nodes": g["nodes"] + [st.node_for(e["ip"], "endpoint") for e in st.endpoints if f"ip:{e['ip']}" not in seen]}

    def _region(rid):
        r = next((x for x in regions if x["id"] == rid), None)
        if r is None:
            raise HTTPException(404, f"region {rid} not found")
        return r

    def _ranges(body):
        out = []
        for x in body.get("ranges") or []:
            try:
                out.append({"cidr": str(ipaddress.ip_network(str(x["cidr"]).strip(), strict=False)), "description": x.get("description")})
            except ValueError as exc:
                raise HTTPException(422, f"invalid CIDR {x.get('cidr')!r}") from exc
        return out

    def run(body):
        rec = None
        if body.get("strategy") == "recommendation":
            rec = next((x for x in st.recs if x["id"] == body.get("recommendation_id")), None)
        try:
            out = core.migrate(regions, graph(), body, rec["result"] if rec else None)
        except core.RegionError as exc:
            raise HTTPException(422, str(exc)) from exc
        out["recommendation"] = {"id": rec["id"], "name": rec["name"]} if rec else None
        return out

    @app.get(V + "/regions")
    def region_list():
        return sorted(regions, key=lambda r: r["name"])

    @app.get(V + "/regions/overview")
    def region_overview():
        return core.overview(sorted(regions, key=lambda r: r["name"]), graph())

    @app.get(V + "/regions/subnets/proposals")
    def subnet_proposals(prefix: int = 24):
        subnets = [{"cidr": f"10.77.{i}.0/{prefix}", "endpoints": 9 - i, "applications": ["crm"], "application_count": 1,
                    "environments": [{"environment": "prod", "endpoints": 2}], "overlaps": ["10.77.2.0/28"] if i == 2 else []}
                   for i in range(3)]
        return {"prefix": prefix, "prefix6": 64, "without_subnet": 27, "covered": 2, "skipped": 1, "subnets": subnets}

    @app.post(V + "/regions/subnets/proposals")
    async def accept_subnets(request: Request):
        n = len((await request.json())["cidrs"])
        return {"received": n, "created": n, "updated": 0, "failed": 0, "errors": [], "regions_created": [], "ranges_added": 0,
                "servers_updated": 19, "outside_regions": 0, "outside_examples": []}

    @app.post(V + "/regions", status_code=201)
    async def region_create(request: Request):
        body = await request.json()
        if any(r["name"].lower() == str(body.get("name", "")).lower() for r in regions):
            raise HTTPException(409, f"region {body.get('name')!r} already exists")
        r = {"id": max([x["id"] for x in regions] + [0]) + 1, "name": body["name"], "kind": body.get("kind") or "on-prem",
             "provider": body.get("provider") or None, "location": body.get("location") or None,
             "description": body.get("description") or None, "ranges": _ranges(body), "created_by": None, "created_at": NOW.isoformat()}
        regions.append(r)
        return r

    @app.patch(V + "/regions/{rid}")
    async def region_patch(rid: int, request: Request):
        r = _region(rid)
        body = await request.json()
        for k in ("name", "kind", "provider", "location", "description"):
            if k in body:
                r[k] = body[k] or (None if k != "name" else r[k])
        if "ranges" in body:
            r["ranges"] = _ranges(body)
        return r

    @app.delete(V + "/regions/{rid}", status_code=204)
    def region_delete(rid: int):
        _region(rid)
        regions[:] = [x for x in regions if x["id"] != rid]
        return Response(status_code=204)

    @app.post(V + "/regions/migration")
    async def region_migration(request: Request):
        return run(await request.json())

    @app.post(V + "/regions/migration.csv")
    async def region_migration_csv(request: Request):
        return Response(core.moves_csv(run(await request.json())), media_type="text/csv")

    @app.post(V + "/regions/migration/plan", status_code=201)
    async def region_migration_plan(request: Request):
        body = await request.json()
        p = run(body)["plan"]
        now = datetime.now(timezone.utc).isoformat()
        plan = {"id": max([x["id"] for x in st.plans] + [0]) + 1, "name": body.get("name") or p["name"], "description": p["description"],
                "base_cidr": p["base_cidr"], "recommendation_id": None, "seed": "region-migration", "subnets": p["subnets"],
                "assignments": p["assignments"], "created_by": None, "created_at": now, "updated_at": now}
        st.plans.append(plan)
        return {"id": plan["id"], "name": plan["name"], "subnets": len(plan["subnets"]), "assignments": len(plan["assignments"])}


def _add_risk_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/risk: the real (pure) risk scoring over the mock endpoint graph; scans kept in memory."""
    from lohkaus.analysis import risk as core
    from lohkaus.analysis import vuln_import

    scans: list[dict[str, Any]] = [{
        "id": 1, "name": "nessus-weekly.csv", "format": "tenable", "filename": "nessus-weekly.csv", "host_count": 2,
        "created_by": "sample", "created_at": NOW.isoformat(), "warnings": [],
        "findings": [{"ip": "10.3.0.11", "cve": "CVE-2024-6387", "cves": ["CVE-2024-6387"], "cvss": 8.1, "severity": "high",
                      "port": 22, "protocol": "tcp", "title": "OpenSSH regreSSHion", "plugin": "201194", "hostname": None},
                     {"ip": "10.9.0.11", "cve": "CVE-2023-21716", "cves": ["CVE-2023-21716"], "cvss": 9.8,
                      "severity": "critical", "port": 445, "protocol": "tcp", "title": "SMB RCE", "plugin": "1", "hostname": None}],
    }]
    for sc in scans:
        sc["finding_count"] = len(sc["findings"])

    def graph():
        return st.graph(level="endpoint", action="allow")

    def vulns():
        return core.vuln_summary([f for sc in scans for f in sc["findings"]])

    def out(sc):
        return {k: v for k, v in sc.items() if k != "findings"}

    @app.get(V + "/risk")
    def risk_overview(infra: str = "", crosses: str = ""):
        g, v = graph(), vulns()
        cr = core.risky_crossings(g, v)
        hosts = core.host_scores(g, v, cr)
        roles = st.infra() if infra == "hide" else {}
        kept = [c for c in cr if c["src"] not in roles and c["dst"] not in roles]
        hidden = {"hidden_crossings": len(cr) - len(kept), "hidden_servers": len({x for c in cr for x in (c["src"], c["dst"]) if x in roles})}
        types = {t: sum(t in core.crossing_types(c) for c in kept) for t in core.CROSSING_TYPES}
        cr = core.filter_crossings(kept, [t for t in crosses.split(",") if t])
        by: dict[str, dict[str, int]] = {}
        for c in cr:
            b = by.setdefault(c["service"], {"flows": 0})
            b["flows"] += 1
        return {"summary": {"risky_crossings": len(cr),
                            "from_internet": types["external"],
                            "across_environments": types["environment"],
                            "across_zones": types["zone"],
                            "hosts_scored": len(hosts), "hosts_high_risk": sum(1 for h in hosts if h["score"] >= 60),
                            "vulnerable_hosts": len(v), "by_service": by},
                "infra": hidden, "crosses": {"types": types, "hidden_crossings": len(kept) - len(cr)}, "crossings": cr, "hosts": hosts, "ports": []}

    @app.get(V + "/risk/crossings.csv")
    def risk_csv():
        rows = core.risky_crossings(graph(), vulns())
        return PlainTextResponse("score,service,src,dst\n" + "".join(f"{r['score']},{r['service']},{r['src']},{r['dst']}\n" for r in rows),
                                 media_type="text/csv")

    @app.get(V + "/risk/vulns")
    def risk_scans():
        return [out(sc) for sc in reversed(scans)]

    @app.get(V + "/risk/vulns/hosts")
    def risk_vuln_hosts():
        from lohkaus.analysis.exposure import vuln_url
        return sorted(({"ip": ip, **v, "cve_urls": {c: vuln_url(c) for c in v["cves"]}} for ip, v in vulns().items()),
                      key=lambda h: -h["max_cvss"])

    @app.post(V + "/risk/vulns/import", status_code=201)
    async def risk_import(request: Request, format: str = "auto"):
        form = await request.form()
        upload = form["file"]
        try:
            findings, warnings, used = vuln_import.parse(await upload.read(), format)
        except vuln_import.VulnImportError as exc:
            raise HTTPException(422, str(exc)) from exc
        sc = {"id": max([x["id"] for x in scans] + [0]) + 1, "name": upload.filename, "format": used, "filename": upload.filename,
              "finding_count": len(findings), "host_count": len({f["ip"] for f in findings}), "findings": findings,
              "warnings": warnings, "created_by": None, "created_at": NOW.isoformat()}
        scans.append(sc)
        return out(sc)

    @app.delete(V + "/risk/vulns/{sid}", status_code=204)
    def risk_delete(sid: int):
        scans[:] = [x for x in scans if x["id"] != sid]
        return Response(status_code=204)

    @app.get(V + "/risk/blast-radius")
    def risk_blast(ip: str, recommendation_id: int | None = None):
        rec = next((x for x in st.recs if x["id"] == recommendation_id), None) if recommendation_id else None
        o = core.blast_radius(ip, graph(), rec["result"] if rec else None)
        if o["current"]["subnet"] is None:
            raise HTTPException(404, f"{ip} is not an internal endpoint seen in flows")
        o["recommendation"] = {"id": rec["id"], "name": rec["name"]} if rec else None
        return o


def _add_summary_routes(app: FastAPI, st: Store, V: str) -> None:
    """/api/v1/summary: the real (pure) management summary over the mock endpoint graph, plans and recommendations."""
    from lohkaus.analysis.summary import summarize
    from lohkaus.services.summary import default_environment

    @app.get(V + "/summary")
    def summary(target: str = "auto", target_id: int | None = None, environment: str = "auto"):
        graph = st.graph(level="endpoint", action="allow")
        environments = sorted({n["environment"] for n in graph["nodes"] if n.get("environment")})
        env = default_environment(environments) if environment == "auto" else None if environment == "all" else environment
        if env and env not in environments:
            raise HTTPException(404, f"environment {env} not found")
        plans = sorted(getattr(st, "plans", []), key=lambda p: -p["id"])
        recs = [r for r in sorted(st.recs, key=lambda r: -r["id"]) if r.get("status", "completed") == "completed"]
        targets = ([{"type": "plan", "id": p["id"], "name": p["name"], "updated_at": None} for p in plans]
                   + [{"type": "recommendation", "id": r["id"], "name": r["name"], "approved": bool(r.get("approved_at")),
                       "updated_at": None} for r in recs])
        if target == "auto":
            chosen = targets[0] if targets else None
        elif target == "none":
            chosen = None
        else:
            chosen = next((t for t in targets if t["type"] == target and t["id"] == target_id), None)
            if chosen is None:
                raise HTTPException(404, f"{target} {target_id} not found")
        plan = rec = None
        if chosen and chosen["type"] == "plan":
            plan = next(p for p in plans if p["id"] == chosen["id"])
        elif chosen:
            rec = next(r for r in recs if r["id"] == chosen["id"])["result"]
        marked = [a["name"] for a in st.apps if a.get("dedicated_zone")]
        dedicated = [{"name": "Dedicated zones", "kind": "dedicated_zone", "params": {"applications": marked}}] if marked else []
        out = summarize(graph, st.policies + dedicated, plan=plan, recommendation=rec, environment=env)
        out.update(environment=env, environments=environments, disabled_requirements=sum(1 for p in st.policies if not p.get("enabled", True)), target_info=chosen,
                   targets=targets, hygiene={"inventory": {"endpoints": out["endpoints"], "unmapped": 0, "mapped_ratio": 1.0},
                                             "risk": None, "exposure": None, "egress": None, "rules": None})
        # a calculation is answered once as running, then as done
        busy = getattr(st, "summary_busy", False)
        st.summary_busy = False
        out["job"] = {"status": "running" if busy else "ok", "calculated_at": "2026-01-01T10:00:00Z", "started_at": "2026-01-01T09:59:00Z",
                      "seconds": 1.0, "error": None, "flows": out["endpoints"] + 7, "flows_calculated": out["endpoints"]}
        return out

    @app.post(V + "/summary/recalculate", status_code=202)
    def recalculate(target: str = "auto", target_id: int | None = None, environment: str = "auto"):
        st.summary_busy = True
        return {"status": "queued"}
