"""Phased migration plan: how to get from the current addressing to a recommendation's subnets.

Pure core (no DB access). Inputs are a recommendation ``result`` (subnets, assignments,
split_applications, firewall_rules), the flow graph it was computed from (``GET /api/v1/graph``
shape), the segmentation policies and optional inventory metadata (application criticality /
owner, endpoint hostname / current subnet).

Model
-----
* **Units of movement** are applications: every non-external graph node is mapped to its
  application (or to itself when unmapped); at endpoint level all endpoints of one application
  form one unit. Applications named in a ``together`` policy move as one unit. External nodes
  never move.
* **Risk** (lower moves first) combines criticality, zone (pci/data/dmz/mgmt are riskier),
  endpoint count, connection volume, number of distinct peers, shared-infrastructure role
  (DNS, LDAP, syslog, monitoring... detected by name, service ports or many inbound peers) and
  external exposure. See :func:`risk_score`.
* **Waves**: wave 0 *prepare* creates the target subnets and activates every target firewall rule
  (they only reference the new CIDRs, so they are harmless before anyone moves). Moving waves are
  packed greedily: the lowest-risk remaining unit seeds a wave, then units coupled to the wave by
  traffic or a shared target subnet are pulled in (within ``risk_window``), then the wave is
  filled in risk order, never exceeding ``max_apps_per_wave`` / ``max_endpoints_per_wave``
  (a single unit larger than a limit gets a wave of its own). Shared infrastructure goes into
  dedicated waves at the end when ``infrastructure_last``. The final wave *cleanup* removes
  legacy rules and decommissions the old subnets.
* **Rules per state**: after wave k a flow between two unmoved nodes is permitted by the legacy
  rules (assumed to stay in place until cleanup); a flow that touches a moved node must be
  permitted by a target rule or a *temporary* rule. Temporary rules are generated for every flow
  between a moved and an unmoved internal node (new subnet CIDR <-> old IPs of the peer, per
  protocol/port) and dropped in the wave in which the peer moves. Flows a ``deny_flow`` policy
  forbids never get a temporary rule: they are reported as blocked, exactly as in the target
  design. New<->new flows the recommendation's rules do not cover (the data changed since the
  recommendation) get a permanent *supplementary* rule and a warning.
* Units in one wave are cut over in the same change window (the intra-wave dependencies are listed
  as pre-checks), so states are validated at wave boundaries by :func:`validate_plan`, which
  re-derives each state from the plan and checks every observed flow against the rule set.

Everything is deterministic (stable sort keys, no randomness). The optional AI review
(:func:`ai_review`) may only re-order/re-group units across waves; it is applied when the
validator passes and the temporary-rule count does not grow beyond the tolerance.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

from pydantic import BaseModel, ValidationError

from .optimizer import DEFAULT_ZONE, EXTERNAL_ZONE, _node_ips, _node_key, _policy_dict, _port, _proto

log = logging.getLogger(__name__)

PLAN_VERSION = 1
DEFAULT_OPTIONS: dict[str, Any] = {
    "max_apps_per_wave": 5,
    "max_endpoints_per_wave": 50,
    "strategy": "risk",
    "infrastructure_last": True,
    "risk_window": 10.0,
    "order": [],
    "exclude": [],
    "use_ai": False,
    "ai_tolerance": 0.10,
    "ai_model": None,
}
STRATEGIES = ("risk",)

CRITICALITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ZONE_RISK = {"pci": 12.0, "data": 8.0, "dmz": 6.0, "mgmt": 5.0}
INFRA_KEYWORDS = (
    "dns", "ntp", "ldap", "kerberos", "active-directory", "syslog", "logging", "monitor", "siem", "proxy",
    "dhcp", "smtp", "backup", "snmp", "nms", "splunk", "elk", "prometheus", "grafana", "zabbix", "nagios",
)
INFRA_PORTS = {53, 67, 88, 123, 161, 162, 389, 514, 636, 3268, 3269, 6514, 5044, 9100, 9997}
LEGACY = "legacy"


# --------------------------------------------------------------------------- model


@dataclass
class MNode:
    nid: str
    key: str
    label: str
    external: bool
    zone: str
    environment: str | None
    application: str | None
    ips: list[str]
    endpoint_count: int
    old_subnets: list[str]
    targets: list[str]  # target subnet names
    ip_target: dict[str, str] = field(default_factory=dict)
    hostnames: dict[str, str] = field(default_factory=dict)
    unit: str | None = None


@dataclass
class MUnit:
    uid: str
    label: str
    applications: list[str]
    nodes: list[str]
    endpoints: int
    zone: str
    environment: str | None
    criticality: str | None
    owners: list[str]
    target_subnets: list[str]
    old_subnets: list[str]
    connections: float = 0.0
    peers: int = 0
    inbound_peers: int = 0
    external: bool = False
    infrastructure: bool = False
    infra_reason: str = ""
    risk: float = 0.0
    factors: dict[str, Any] = field(default_factory=dict)
    placed: bool = True  # False when the recommendation has no target for any of its nodes

    @property
    def app_count(self) -> int:
        return max(1, len(self.applications))


@dataclass
class MFlow:
    src: str  # node id
    dst: str
    protocol: str
    port: int | None
    connections: float
    denied: str | None = None  # deny_flow policy name
    zones: tuple[str, str] = ("", "")


@dataclass
class Model:
    nodes: dict[str, MNode]
    units: dict[str, MUnit]
    flows: list[MFlow]
    subnets: dict[str, dict]  # name -> subnet dict (name, cidr, zone, ...)
    target_rules: list[dict]
    warnings: list[str]
    pair_traffic: dict[str, dict[str, float]]
    level: str = "application"

    def cidr(self, subnet: str) -> str:
        return str((self.subnets.get(subnet) or {}).get("cidr") or subnet)


def _criticality_rank(value: str | None) -> int:
    return CRITICALITY.get(str(value or "").lower(), 0)


def build_model(
    result: dict[str, Any],
    graph: dict[str, Any],
    policies: Iterable[Any] | None = None,
    app_meta: dict[str, dict] | None = None,
    endpoint_info: dict[str, dict] | None = None,
) -> Model:
    """Join recommendation, graph, policies and inventory into the migration model."""
    app_meta = app_meta or {}
    endpoint_info = endpoint_info or {}
    warnings: list[str] = []
    subnets = {str(s["name"]): s for s in result.get("subnets") or []}
    ip_target: dict[str, str] = {}
    for name in sorted(subnets):
        for ip in subnets[name].get("endpoints") or []:
            ip_target.setdefault(str(ip), name)
    assignments = result.get("assignments") or {}
    split = result.get("split_applications") or {}
    pols = [_policy_dict(p) for p in policies or []]
    pols = [p for p in pols if p["enabled"]]
    deny = [
        (str(p["name"]), str(p["params"].get("src_zone")), str(p["params"].get("dst_zone")))
        for p in pols
        if p["kind"] == "deny_flow" and p["params"].get("src_zone") and p["params"].get("dst_zone")
    ]

    nodes: dict[str, MNode] = {}
    unplaced: list[str] = []
    for n in sorted(graph.get("nodes") or [], key=lambda x: str(x["id"])):
        nid = str(n["id"])
        ext = n.get("type") == "external"
        ips = _node_ips(n)
        key = _node_key(n)
        targets: list[str] = []
        per_ip: dict[str, str] = {}
        if not ext:
            for ip in ips:
                if ip in ip_target:
                    per_ip[ip] = ip_target[ip]
            if key in split:
                targets = [str(x) for x in split[key]]
            elif key in assignments:
                targets = [str(assignments[key])]
            targets = sorted(set(targets) | set(per_ip.values()), key=lambda t: (t not in targets, t))
            targets = [t for t in targets if t in subnets]
            if not targets:
                unplaced.append(str(n.get("label") or key))
        olds = sorted({
            str(s) for s in ([(endpoint_info.get(ip) or {}).get("subnet") for ip in ips] or [])
            + [n.get("subnet")] if s
        })
        nodes[nid] = MNode(
            nid=nid, key=key, label=str(n.get("label") or key), external=ext,
            zone=str(n.get("zone") or (EXTERNAL_ZONE if ext else DEFAULT_ZONE)),
            environment=str(n["environment"]) if n.get("environment") else None,
            application=str(n["application"]) if n.get("application") else None,
            ips=ips, endpoint_count=max(1, int(n.get("endpoint_count") or len(ips) or 1)),
            old_subnets=olds, targets=targets, ip_target=per_ip,
            hostnames={ip: str((endpoint_info.get(ip) or {})["hostname"]) for ip in ips
                       if (endpoint_info.get(ip) or {}).get("hostname")},
        )
    if unplaced:
        warnings.append(
            f"{len(unplaced)} node(s) have no target subnet in the recommendation and stay on their current "
            f"addresses (data changed since the recommendation?): {', '.join(sorted(unplaced)[:10])}"
            + (" ..." if len(unplaced) > 10 else "")
        )

    # --- units: application identity, merged by together policies (union-find)
    ident_nodes: dict[str, list[str]] = defaultdict(list)
    for nid, mn in nodes.items():
        if mn.external:
            continue
        ident_nodes[mn.application or mn.key].append(nid)
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for p in pols:
        if p["kind"] != "together":
            continue
        present = sorted(str(a) for a in p["params"].get("applications") or [] if str(a) in ident_nodes)
        for a in present[1:]:
            ra, rb = find(present[0]), find(a)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
    groups: dict[str, list[str]] = defaultdict(list)
    for ident in sorted(ident_nodes):
        groups[find(ident)].append(ident)

    units: dict[str, MUnit] = {}
    for root in sorted(groups):
        idents = sorted(groups[root])
        uid = "+".join(idents)
        nids = sorted(nid for i in idents for nid in ident_nodes[i])
        mns = [nodes[x] for x in nids]
        apps = sorted({m.application for m in mns if m.application})
        zones = Counter()
        envs = Counter()
        for m in mns:
            zones[m.zone] += m.endpoint_count
            if m.environment:
                envs[m.environment] += m.endpoint_count
        crits = [(app_meta.get(a) or {}).get("criticality") for a in apps]
        crit = max((c for c in crits if c), key=_criticality_rank, default=None)
        owners = sorted({str((app_meta.get(a) or {}).get("owner")) for a in apps if (app_meta.get(a) or {}).get("owner")})
        u = MUnit(
            uid=uid, label=uid if apps or len(mns) != 1 else mns[0].label, applications=apps, nodes=nids, endpoints=sum(m.endpoint_count for m in mns),
            zone=sorted(zones.items(), key=lambda kv: (-kv[1], kv[0]))[0][0],
            environment=sorted(envs.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] if envs else None,
            criticality=crit, owners=owners,
            target_subnets=sorted({t for m in mns for t in m.targets}),
            old_subnets=sorted({s for m in mns for s in m.old_subnets}),
            placed=all(m.targets for m in mns),
        )
        if not u.placed and any(m.targets for m in mns):
            warnings.append(f"{uid}: some nodes have no target subnet; the unit stays on its current addresses")
        for m in mns:
            m.unit = uid
        units[uid] = u

    # --- flows (observed allowed traffic), per service
    flows: list[MFlow] = []
    for e in graph.get("edges") or []:
        s, t = str(e["source"]), str(e["target"])
        if s not in nodes or t not in nodes:
            continue
        actions = e.get("actions")
        if actions and "allow" not in actions:
            continue
        if nodes[s].external and nodes[t].external:
            continue
        sz, tz = nodes[s].zone, nodes[t].zone
        dpol = next((name for name, a, b in deny if a == sz and b == tz), None)
        svcs: Counter = Counter()
        for sv in e.get("services") or []:
            svcs[(_proto(sv.get("protocol")), _port(sv.get("port")))] += float(sv.get("connections") or 0)
        if not svcs:
            svcs[("any", None)] += float(e.get("connections") or 0)
        for (proto, port), c in sorted(svcs.items(), key=lambda kv: (kv[0][0], -1 if kv[0][1] is None else kv[0][1])):
            flows.append(MFlow(s, t, proto, port, c, dpol, (sz, tz)))
    flows.sort(key=lambda f: (f.src, f.dst, f.protocol, -1 if f.port is None else f.port))

    # --- unit traffic statistics
    pair: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    peers: dict[str, set[str]] = defaultdict(set)
    inbound: dict[str, set[str]] = defaultdict(set)
    inbound_conns: Counter = Counter()
    inbound_infra: Counter = Counter()
    conns: Counter = Counter()
    for f in flows:
        su, du = nodes[f.src].unit, nodes[f.dst].unit
        sk = su or f"ext:{f.src}"
        dk = du or f"ext:{f.dst}"
        if su:
            conns[su] += f.connections
        if du and du != su:
            conns[du] += f.connections
        if sk == dk:
            continue
        if su:
            peers[su].add(dk)
            if not du:
                units[su].external = True
        if du:
            peers[du].add(sk)
            inbound[du].add(sk)
            inbound_conns[du] += f.connections
            if f.port in INFRA_PORTS:
                inbound_infra[du] += f.connections
            if not su:
                units[du].external = True
        if su and du:
            pair[su][du] += f.connections
            pair[du][su] += f.connections
    n_units = len(units)
    hub_threshold = max(4, math.ceil(0.25 * n_units))
    for uid, u in units.items():
        u.connections = float(conns[uid])
        # external peers (internet clients...) count as one peer; hubs are detected on internal peers only
        internal = {x for x in peers[uid] if not x.startswith("ext:")}
        u.peers = len(internal) + (1 if len(internal) < len(peers[uid]) else 0)
        u.inbound_peers = len({x for x in inbound[uid] if not x.startswith("ext:")})
        name = uid.lower()
        kw = next((k for k in INFRA_KEYWORDS if k in name), None)
        if kw:
            u.infrastructure, u.infra_reason = True, f"name matches '{kw}'"
        elif inbound_conns[uid] and inbound_infra[uid] / inbound_conns[uid] >= 0.6 and u.inbound_peers >= 3:
            u.infrastructure, u.infra_reason = True, "serves infrastructure ports (DNS/NTP/LDAP/syslog/SNMP...)"
        elif u.inbound_peers >= hub_threshold:
            u.infrastructure, u.infra_reason = True, f"shared service: {u.inbound_peers} inbound peers"
        u.risk, u.factors = risk_score(u)

    rules = [r for r in result.get("firewall_rules") or [] if r.get("action", "allow") == "allow"]
    return Model(nodes, units, flows, subnets, rules, warnings, {k: dict(v) for k, v in pair.items()},
                 str(graph.get("level") or "application"))


def risk_score(u: MUnit) -> tuple[float, dict[str, Any]]:
    """Risk of moving a unit (higher = riskier, moved later) and its factors."""
    crit = _criticality_rank(u.criticality) or 2
    zone_w = ZONE_RISK.get(u.zone.lower(), 0.0)
    factors = {
        "criticality": u.criticality or "unknown",
        "criticality_points": 10.0 * crit,
        "zone_points": zone_w,
        "endpoint_points": round(3.0 * math.log2(1 + u.endpoints), 2),
        "traffic_points": round(2.0 * math.log10(1 + u.connections), 2),
        "peer_points": float(u.peers),
        "infrastructure_points": 15.0 if u.infrastructure else 0.0,
        "external_points": 4.0 if u.external else 0.0,
    }
    total = sum(v for k, v in factors.items() if k.endswith("_points"))
    return round(total, 2), factors


# --------------------------------------------------------------------------- addresses & matching


def _collapse(ips: list[str]) -> list[str]:
    nets4, nets6, other = [], [], []
    for ip in ips:
        try:
            net = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            other.append(ip)
            continue
        (nets4 if net.version == 4 else nets6).append(net)
    out = [str(n) if n.num_addresses > 1 else str(n.network_address) for n in ipaddress.collapse_addresses(nets4)]
    out += [str(n) if n.num_addresses > 1 else str(n.network_address) for n in ipaddress.collapse_addresses(nets6)]
    return out + sorted(set(other))


def old_addresses(node: MNode) -> list[str]:
    return _collapse(node.ips) if node.ips else [f"old:{node.key}"]


def node_addresses(model: Model, nid: str, moved: set[str]) -> tuple[str, list[str]]:
    """(state, addresses) of a node: state is external | old | new."""
    n = model.nodes[nid]
    if n.external:
        return "external", (_collapse(n.ips) if n.ips else [f"ext:{n.key}"])
    if n.unit in moved and n.targets:
        return "new", [model.cidr(t) for t in n.targets]
    return "old", old_addresses(n)


@lru_cache(maxsize=65536)
def _net(addr: str):
    try:
        return ipaddress.ip_network(addr, strict=False)
    except ValueError:
        return None


def addr_covered(addr: str, rule_addrs: Iterable[str] | str) -> bool:
    if isinstance(rule_addrs, str):
        rule_addrs = [rule_addrs]
    a = _net(addr)
    for r in rule_addrs:
        r = str(r)
        if r in ("any", "*") or r == addr:
            return True
        rn = _net(r)
        if a is not None and rn is not None and a.version == rn.version and a.subnet_of(rn):
            return True
    return False


def service_covered(proto: str, port: int | None, rule: dict) -> bool:
    rp = str(rule.get("protocol") or "any").lower()
    if rp != "any" and rp != proto:
        return False
    if rule.get("port") is None:
        return True
    if port is None:
        return False
    hi = rule.get("port_end") if rule.get("port_end") is not None else rule["port"]
    return int(rule["port"]) <= port <= int(hi)


def _rule_src(rule: dict) -> list[str]:
    return rule["src"] if "src" in rule else [str(rule.get("src_cidr") or "any")]


def _rule_dst(rule: dict) -> list[str]:
    return rule["dst"] if "dst" in rule else [str(rule.get("dst_cidr") or "any")]


def _permitted(sa: str, da: str, proto: str, port: int | None, rules: list[dict]) -> bool:
    for r in rules:
        if service_covered(proto, port, r) and addr_covered(sa, _rule_src(r)) and addr_covered(da, _rule_dst(r)):
            return True
    return False


def flow_label(model: Model, f: MFlow) -> str:
    svc = f"{f.protocol}/{f.port}" if f.port is not None else f.protocol
    return f"{model.nodes[f.src].label} -> {model.nodes[f.dst].label} {svc}"


# --------------------------------------------------------------------------- options & packing


def normalize_options(options: dict[str, Any] | None) -> dict[str, Any]:
    o = {**DEFAULT_OPTIONS, **{k: v for k, v in dict(options or {}).items() if v is not None}}
    o["max_apps_per_wave"] = max(1, int(o["max_apps_per_wave"]))
    o["max_endpoints_per_wave"] = max(1, int(o["max_endpoints_per_wave"]))
    o["risk_window"] = max(0.0, float(o["risk_window"]))
    o["ai_tolerance"] = max(0.0, float(o["ai_tolerance"]))
    o["infrastructure_last"] = bool(o["infrastructure_last"])
    o["use_ai"] = bool(o["use_ai"])
    o["order"] = [str(x) for x in o.get("order") or []]
    o["exclude"] = [str(x) for x in o.get("exclude") or []]
    if o["strategy"] not in STRATEGIES:
        raise ValueError(f"strategy must be one of {STRATEGIES}")
    return o


def _resolve_names(model: Model, names: list[str]) -> list[str]:
    """Unit ids for application / unit names (an app of a together group resolves to the group)."""
    by_app = {a: uid for uid, u in model.units.items() for a in u.applications}
    out: list[str] = []
    for n in names:
        uid = n if n in model.units else by_app.get(n)
        if uid and uid not in out:
            out.append(uid)
    return out


def movable_units(model: Model, opts: dict[str, Any]) -> list[str]:
    excluded = set(_resolve_names(model, opts["exclude"]))
    return sorted(uid for uid, u in model.units.items() if u.placed and uid not in excluded)


def pack_waves(model: Model, opts: dict[str, Any]) -> list[list[str]]:
    """Deterministic, dependency-aware grouping of movable units into waves."""
    movable = movable_units(model, opts)
    pinned = {uid: i for i, uid in enumerate(_resolve_names(model, opts["order"]))}
    infra_last = opts["infrastructure_last"]
    normal = [u for u in movable if not (infra_last and model.units[u].infrastructure)]
    infra = [u for u in movable if infra_last and model.units[u].infrastructure]
    return _pack(model, opts, normal, pinned) + _pack(model, opts, infra, pinned)


def _pack(model: Model, opts: dict[str, Any], uids: list[str], pinned: dict[str, int]) -> list[list[str]]:
    U = model.units
    max_apps, max_eps, window = opts["max_apps_per_wave"], opts["max_endpoints_per_wave"], opts["risk_window"]
    remaining = sorted(uids, key=lambda u: (pinned.get(u, len(pinned)), U[u].risk, u))
    waves: list[list[str]] = []
    while remaining:
        seed = remaining.pop(0)
        wave = [seed]
        apps, eps = U[seed].app_count, U[seed].endpoints
        subnets = set(U[seed].target_subnets)

        def fits(c: str) -> bool:
            return apps + U[c].app_count <= max_apps and eps + U[c].endpoints <= max_eps

        while True:  # pull coupled units (traffic first, then shared target subnet)
            best, best_key = None, None
            for c in remaining:
                if not fits(c) or U[c].risk > U[seed].risk + window:
                    continue
                traffic = sum(model.pair_traffic.get(c, {}).get(m, 0.0) for m in wave)
                shared = bool(subnets & set(U[c].target_subnets))
                if traffic <= 0 and not shared:
                    continue
                key = (0 if traffic > 0 else 1, 0 if shared else 1, -traffic, U[c].risk, c)
                if best_key is None or key < best_key:
                    best, best_key = c, key
            if best is None:
                break
            remaining.remove(best)
            wave.append(best)
            apps += U[best].app_count
            eps += U[best].endpoints
            subnets |= set(U[best].target_subnets)
        for c in list(remaining):  # fill in risk order
            if fits(c):
                remaining.remove(c)
                wave.append(c)
                apps += U[c].app_count
                eps += U[c].endpoints
        waves.append(sorted(wave, key=lambda u: (U[u].risk, u)))
    return waves


# --------------------------------------------------------------------------- plan


def build_plan(
    model: Model,
    options: dict[str, Any] | None = None,
    waves: list[list[str]] | None = None,
) -> dict[str, Any]:
    """Generate the plan (``waves`` overrides the deterministic packing, e.g. from the AI review)."""
    opts = normalize_options(options)
    if waves is None:
        waves = pack_waves(model, opts)
    U, N = model.units, model.nodes
    movable = set(movable_units(model, opts))
    excluded = sorted(set(_resolve_names(model, opts["exclude"])) & set(U))
    unplaced = sorted(uid for uid, u in U.items() if not u.placed)
    warnings = list(model.warnings)
    moved_in: dict[str, int] = {}
    for k, w in enumerate(waves, start=1):
        for uid in w:
            moved_in[uid] = k
    K = len(waves)
    final = K + 1  # cleanup wave index

    target_rules = [
        {k: r.get(k) for k in ("id", "name", "src_subnet", "src_cidr", "dst_subnet", "dst_cidr", "protocol", "port",
                               "port_end", "connections", "applications")}
        for r in model.target_rules
    ]
    for r in target_rules:
        r["activated_in_wave"] = 0

    # --- temporary / supplementary rules per state
    temp: dict[tuple, dict] = {}  # key -> rule (current instance)
    temp_rules: list[dict] = []
    active: set[tuple] = set()
    peak = 0
    blocked: dict[tuple, dict] = {}
    per_wave_added: dict[int, list[str]] = defaultdict(list)
    per_wave_removed: dict[int, list[str]] = defaultdict(list)
    moved: set[str] = set()
    for k in range(1, K + 1):
        moved |= set(waves[k - 1])
        required: dict[tuple, dict] = {}
        for f in model.flows:
            ss, sa = node_addresses(model, f.src, moved)
            ds, da = node_addresses(model, f.dst, moved)
            if "new" not in (ss, ds):
                continue  # old<->old (legacy) or old<->external (legacy)
            if f.denied:
                bk = (f.src, f.dst, f.protocol, f.port)
                if bk not in blocked:
                    blocked[bk] = {"flow": flow_label(model, f), "policy": f.denied, "wave": k,
                                   "zones": f"{f.zones[0]} -> {f.zones[1]}", "connections": int(round(f.connections))}
                continue
            if ss == "new" and ds == "new" or "external" in (ss, ds):
                for a in sa:
                    for b in da:
                        if ss == "new" and ds == "new" and a == b:
                            continue
                        if _permitted(a, b, f.protocol, f.port, target_rules):
                            continue
                        key = ("supplementary", (a,), (b,), f.protocol, f.port)
                        _req(required, key, model, f, ss, ds, [a], [b])
                continue
            key = ("temporary", tuple(sa), tuple(da), f.protocol, f.port)
            _req(required, key, model, f, ss, ds, sa, da)
        for key in sorted(set(required) - active, key=_key_sort):
            rec = required[key]
            rid = f"{'S' if key[0] == 'supplementary' else 'T'}{len(temp_rules) + 1}"
            rule = {
                "id": rid, "kind": key[0], "src_name": rec["src_name"], "src": list(key[1]),
                "dst_name": rec["dst_name"], "dst": list(key[2]), "protocol": key[3], "port": key[4], "port_end": None,
                "connections": 0, "applications": [], "added_in_wave": k, "removed_in_wave": None,
                "reason": rec["reason"],
            }
            temp[key] = rule
            temp_rules.append(rule)
            per_wave_added[k].append(rid)
        for key in sorted(active - set(required), key=_key_sort):
            rule = temp[key]
            if rule["kind"] == "supplementary":
                required[key] = None  # type: ignore[assignment]  # permanent: keep active
                continue
            rule["removed_in_wave"] = k
            per_wave_removed[k].append(rule["id"])
        for key, rec in required.items():
            if rec is None:
                continue
            rule = temp[key]
            rule["connections"] = max(rule["connections"], int(round(rec["connections"])))
            rule["applications"] = sorted(set(rule["applications"]) | rec["applications"])[:20]
        active = set(required)
        peak = max(peak, sum(1 for key in active if key[0] == "temporary"))

    retained = [r for r in temp_rules if r["kind"] == "temporary" and r["removed_in_wave"] is None]
    for r in retained:
        r["kind"] = "retained"
        r["reason"] += " (kept after cleanup: one side stays on its current addresses)"
    supplementary = [r for r in temp_rules if r["kind"] == "supplementary"]
    if supplementary:
        warnings.append(
            f"{len(supplementary)} supplementary rule(s) cover observed flows the recommendation's firewall rules do "
            "not permit (data changed since the recommendation?). Regenerate the recommendation or keep them permanently."
        )
    for b in sorted(blocked.values(), key=lambda b: (b["wave"], b["flow"])):
        warnings.append(f"wave {b['wave']}: {b['flow']} ({b['zones']}) is blocked from this wave on, as in the target "
                        f"design (policy {b['policy']!r}); no temporary rule was added")

    # --- suggested new IPs, per target subnet in move order
    next_host: dict[str, int] = {}
    new_ip: dict[str, str] = {}

    def suggest(subnet: str) -> str | None:
        net = _net(model.cidr(subnet))
        if net is None:
            return None
        i = next_host.get(subnet, 4)  # network + 3 reserved
        if i >= net.num_addresses - 1:
            return None
        next_host[subnet] = i + 1
        return str(net.network_address + i)

    # --- waves
    target_effective: dict[int, list] = defaultdict(list)
    subnet_open: dict[str, int] = {}
    for k, w in enumerate(waves, start=1):
        for uid in w:
            for t in U[uid].target_subnets:
                subnet_open.setdefault(t, k)
    for r in target_rules:
        ks = [0 if r["src_subnet"] in ("external", "internal") else subnet_open.get(r["src_subnet"]),
              0 if r["dst_subnet"] in ("external", "internal") else subnet_open.get(r["dst_subnet"])]
        if None not in ks:
            target_effective[max(ks)].append(r["id"])

    old_subnets_in_use: Counter = Counter()
    for uid, u in U.items():
        for s in u.old_subnets:
            old_subnets_in_use[s] += 1
    overlaps = _overlaps(model, U)
    out_waves: list[dict] = []
    subnets_created = [
        {"name": n, "cidr": s.get("cidr"), "zone": s.get("zone"), "environment": s.get("environment"),
         "endpoint_count": s.get("endpoint_count")}
        for n, s in sorted(model.subnets.items(), key=lambda kv: (str(kv[1].get("cidr")), kv[0]))
    ]
    prepare_checks = [
        "Create the new subnets / VLANs, gateways and DHCP scopes listed below; announce the routes.",
        "Create address objects for the new subnets and import all target firewall rules (they only reference the "
        "new CIDRs, so they change nothing yet).",
        "Back up the current firewall and switch configurations.",
        "Lower DNS TTLs of records that will be re-addressed (at least one day before wave 1).",
        "Confirm the legacy rules that permit today's traffic stay in place until the cleanup wave.",
    ]
    prepare_checks += [f"Overlap: target subnet {a} overlaps {b}, which is still in use - re-plan the base CIDR or "
                       f"vacate it first." for a, b in overlaps]
    out_waves.append({
        "index": 0, "kind": "prepare", "title": "Prepare target subnets and rules", "units": [], "moves": [],
        "applications": [], "endpoint_count": 0, "subnets_created": subnets_created,
        "target_rules_activated": [r["id"] for r in target_rules], "target_rules_effective": target_effective.get(0, []),
        "temp_rules_added": [], "temp_rules_removed": [], "pre_checks": prepare_checks,
        "rollback": ["Nothing has been re-addressed: remove the new subnets and target rules if the plan is abandoned."],
        "blast_radius": {"peers": 0, "connections": 0}, "risk": 0.0,
    })
    for k, w in enumerate(waves, start=1):
        wset = set(w)
        moves = []
        for uid in w:
            u = U[uid]
            for nid in u.nodes:
                n = N[nid]
                ips = n.ips or [None]
                for ip in ips:
                    tgt = n.ip_target.get(ip) if ip else None
                    tgt = tgt or (n.targets[0] if n.targets else None)
                    if tgt is None:
                        continue
                    moves.append({
                        "unit": uid, "application": n.application or n.label, "ip": ip,
                        "hostname": n.hostnames.get(ip) if ip else None,
                        "old_subnet": _old_subnet_of(n, ip, model),
                        "new_subnet": tgt, "new_cidr": model.cidr(tgt), "suggested_ip": suggest(tgt),
                    })
        peers: set[str] = set()
        conns = 0.0
        intra: set[tuple[str, str]] = set()
        for f in model.flows:
            su, du = N[f.src].unit, N[f.dst].unit
            if su in wset or du in wset:
                conns += f.connections
                for x, y in ((su, f.dst), (du, f.src)):
                    if x in wset:
                        other = N[y].unit
                        if other not in wset:
                            peers.add(other or f"ext:{y}")
                if su in wset and du in wset and su != du:
                    intra.add(tuple(sorted((su, du))))  # type: ignore[arg-type]
        added = per_wave_added.get(k, [])
        removed = per_wave_removed.get(k, [])
        owners = sorted({o for uid in w for o in U[uid].owners})
        checks = [
            f"Install and verify temporary rules {_ids(added)} before re-addressing." if added
            else "No temporary rules needed for this wave.",
            "Verify the target subnets are reachable: " + ", ".join(sorted({t for uid in w for t in U[uid].target_subnets})) + ".",
            "Reserve the new IP addresses (DHCP/IPAM) and prepare DNS record updates.",
            f"Notify owners: {', '.join(owners)}." if owners else "Notify the application owners.",
        ]
        if intra:
            checks.append("Cut over together in one change window (mutual traffic): "
                          + "; ".join(f"{a} <-> {b}" for a, b in sorted(intra)[:10]) + ".")
        blocked_here = [b for b in blocked.values() if b["wave"] == k]
        if blocked_here:
            checks.append(f"{len(blocked_here)} flow(s) forbidden by policy stop working in this wave (as designed): "
                          + "; ".join(b["flow"] for b in sorted(blocked_here, key=lambda b: b["flow"])[:5]) + ".")
        rollback = [
            "Revert the moved hosts to their old IP addresses and DNS records: "
            + ", ".join(sorted({m["ip"] or m["application"] for m in moves})[:8])
            + (f" (+{len(moves) - 8} more)" if len(moves) > 8 else "") + ".",
        ]
        if removed:
            rollback.append(f"Re-enable the temporary rules removed in this wave: {_ids(removed)}.")
        if added:
            rollback.append(f"Temporary rules added in this wave ({_ids(added)}) may stay until the wave is retried.")
        rollback.append("Legacy rules stay in place until the cleanup wave, so traffic to the old addresses keeps working.")
        out_waves.append({
            "index": k, "kind": "move", "title": f"Wave {k}: " + ", ".join(U[u].label for u in w[:4])
            + (f" +{len(w) - 4}" if len(w) > 4 else ""),
            "units": list(w), "applications": sorted({a for uid in w for a in (U[uid].applications or [U[uid].label])}),
            "endpoint_count": sum(U[uid].endpoints for uid in w), "moves": moves,
            "subnets_opened": sorted(t for t, kk in subnet_open.items() if kk == k),
            "target_rules_activated": [], "target_rules_effective": target_effective.get(k, []),
            "temp_rules_added": added, "temp_rules_removed": removed, "pre_checks": checks, "rollback": rollback,
            "blast_radius": {"peers": len(peers), "connections": int(round(conns))},
            "risk": round(max((U[uid].risk for uid in w), default=0.0), 2),
        })

    # --- cleanup
    still_old = {s for uid, u in U.items() if uid not in movable for s in u.old_subnets}
    decommission = sorted(s for s in old_subnets_in_use if s not in still_old)
    cleanup_removed = [r["id"] for r in temp_rules if r["kind"] == "temporary" and r["removed_in_wave"] is None]
    cleanup_checks = [
        "Confirm no traffic hits the temporary and legacy rules (hit counters at zero for at least one business cycle).",
        "Confirm every moved host answers on its new address and DNS no longer returns old addresses.",
    ]
    if retained:
        cleanup_checks.append(f"Keep temporary rules {_ids([r['id'] for r in retained])}: they serve units that stay "
                              "on their current addresses.")
    if supplementary:
        cleanup_checks.append(f"Keep supplementary rules {_ids([r['id'] for r in supplementary])} or add them to the "
                              "target rule base.")
    out_waves.append({
        "index": final, "kind": "cleanup", "title": "Cleanup legacy rules and old subnets", "units": [], "moves": [],
        "applications": [], "endpoint_count": 0, "target_rules_activated": [], "target_rules_effective": [],
        "temp_rules_added": [], "temp_rules_removed": cleanup_removed,
        "legacy_rules": "Remove legacy rules that reference the old addresses of moved hosts"
        + (f" and the old subnets {', '.join(decommission)}." if decommission else "."),
        "decommission": decommission, "pre_checks": cleanup_checks,
        "rollback": ["Restore the legacy rules from the backup taken in wave 0 if anything still depends on them."],
        "blast_radius": {"peers": 0, "connections": 0}, "risk": 0.0,
    })
    units_out = []
    for uid in sorted(U, key=lambda x: (moved_in.get(x, 10**6), U[x].risk, x)):
        u = U[uid]
        units_out.append({
            "id": uid, "label": u.label, "applications": u.applications, "endpoints": u.endpoints, "zone": u.zone,
            "environment": u.environment, "criticality": u.criticality, "owners": u.owners,
            "infrastructure": u.infrastructure, "infrastructure_reason": u.infra_reason, "risk": u.risk,
            "risk_factors": u.factors, "peers": u.peers, "connections": int(round(u.connections)),
            "old_subnets": u.old_subnets, "target_subnets": u.target_subnets, "wave": moved_in.get(uid),
            "status": "moves" if uid in moved_in else ("excluded" if uid in excluded else "unplaced" if uid in unplaced else "stays"),
        })
    plan = {
        "version": PLAN_VERSION,
        "options": {k: v for k, v in opts.items()},
        "level": model.level,
        "assumptions": [
            "Legacy firewall rules that permit today's traffic between current addresses stay in place until the "
            "cleanup wave (old <-> old flows are permitted by them in every intermediate state).",
            "All target rules are installed in wave 0; they only reference the new subnets.",
            "Units of one wave are cut over in the same change window; states are validated at wave boundaries.",
            "Temporary rules allow new subnet <-> old addresses of the peers that have not moved yet, per protocol/port.",
        ],
        "units": units_out,
        "waves": out_waves,
        "temp_rules": temp_rules,
        "target_rules": target_rules,
        "excluded": excluded,
        "unplaced": unplaced,
        "decommission": decommission,
        "blocked_flows": sorted(blocked.values(), key=lambda b: (b["wave"], b["flow"])),
        "warnings": warnings,
        "totals": {
            "waves": K, "units": len(moved_in), "endpoints": sum(U[u].endpoints for u in moved_in),
            "temp_rules": sum(1 for r in temp_rules if r["kind"] in ("temporary", "retained")),
            "temp_rules_peak": peak, "supplementary_rules": len(supplementary), "retained_rules": len(retained),
            "target_rules": len(target_rules), "blocked_flows": len(blocked), "flows": len(model.flows),
        },
    }
    report = validate_plan(plan, model)
    plan["validation"] = {k: v for k, v in report.items() if k != "states"}
    by_state = {s["wave"]: s for s in report["states"]}
    for w in out_waves:
        s = by_state.get(w["index"], {})
        w["validation"] = {"ok": s.get("ok", True), "flows_checked": s.get("flows_checked", 0),
                           "violations": s.get("violations", 0), "active_temp_rules": s.get("active_temp_rules", 0)}
    return plan


def _old_subnet_of(n: MNode, ip: str | None, model: Model) -> str | None:
    if len(n.old_subnets) == 1:
        return n.old_subnets[0]
    a = _net(ip) if ip else None
    for s in n.old_subnets:
        sn = _net(s)
        if a is not None and sn is not None and a.version == sn.version and a.subnet_of(sn):
            return s
    return n.old_subnets[0] if n.old_subnets else None


def _overlaps(model: Model, U: dict[str, MUnit]) -> list[tuple[str, str]]:
    olds = sorted({s for u in U.values() for s in u.old_subnets})
    out = []
    for name, s in sorted(model.subnets.items()):
        tn = _net(str(s.get("cidr")))
        for o in olds:
            on = _net(o)
            if tn is not None and on is not None and tn.version == on.version and tn.overlaps(on):
                out.append((f"{name} ({tn})", o))
    return out


def _ids(ids: list[str], limit: int = 6) -> str:
    return ", ".join(ids[:limit]) + (f" (+{len(ids) - limit} more)" if len(ids) > limit else "")


def _key_sort(key: tuple) -> tuple:
    return (key[0], key[1], key[2], key[3], -1 if key[4] is None else key[4])


def _side_name(model: Model, nid: str, state: str) -> str:
    n = model.nodes[nid]
    if state == "new":
        return ", ".join(n.targets)
    if state == "external":
        return f"{n.label} (external)"
    return f"{n.unit or n.label} (old)"


def _req(required: dict, key: tuple, model: Model, f: MFlow, ss: str, ds: str, sa: list[str], da: list[str]) -> None:
    rec = required.get(key)
    if rec is None:
        if key[0] == "supplementary":
            reason = "observed flow not covered by the target rules"
        else:
            moved_side, other = (f.src, f.dst) if ss == "new" else (f.dst, f.src)
            reason = (f"{model.nodes[moved_side].unit} moved to {', '.join(model.nodes[moved_side].targets)}; "
                      f"{model.nodes[other].unit or model.nodes[other].label} still on its current addresses")
        rec = required[key] = {"src_name": _side_name(model, f.src, ss), "dst_name": _side_name(model, f.dst, ds),
                               "connections": 0.0, "applications": set(), "reason": reason}
    rec["connections"] += f.connections
    rec["applications"].add(f"{model.nodes[f.src].unit or model.nodes[f.src].label}->"
                            f"{model.nodes[f.dst].unit or model.nodes[f.dst].label}")


# --------------------------------------------------------------------------- validation


def validate_plan(plan: dict[str, Any], model: Model) -> dict[str, Any]:
    """Re-derive every state from the plan and check each observed flow against the active rules.

    State k = after wave k (temporary rules added in wave k installed, the ones removed in wave k
    removed). old<->old and old<->external flows are permitted by the legacy-rule assumption;
    anything else needs a target rule activated in wave <= k, a temporary/supplementary rule
    active in state k, or (new<->new) both ends in the same new subnet. Flows matching a deny_flow
    policy are expected to be blocked once a side moved and are reported, not counted as errors;
    a temporary rule created for one of them is an error.
    """
    unit_wave: dict[str, int] = {}
    for w in plan["waves"]:
        for uid in w.get("units") or []:
            unit_wave[uid] = w["index"]
    states: list[dict] = []
    errors: list[dict] = []
    blocked: list[dict] = []
    checked = 0
    for w in plan["waves"]:
        k = w["index"]
        moved = {u for u, kk in unit_wave.items() if kk <= k}
        trules = [r for r in plan["target_rules"] if r.get("activated_in_wave", 0) <= k]
        temps = [r for r in plan["temp_rules"]
                 if r["added_in_wave"] <= k and (r["removed_in_wave"] is None or r["removed_in_wave"] > k)]
        if w.get("kind") == "cleanup":
            removed = set(w.get("temp_rules_removed") or [])
            temps = [r for r in temps if r["id"] not in removed]
        rules = trules + temps
        bad = 0
        for f in model.flows:
            ss, sa = node_addresses(model, f.src, moved)
            ds, da = node_addresses(model, f.dst, moved)
            if "new" not in (ss, ds):
                continue
            checked += 1
            if f.denied:
                hit = [r["id"] for r in temps if any(
                    _permitted(a, b, f.protocol, f.port, [r]) for a in sa for b in da)
                    and f"{model.nodes[f.src].unit or model.nodes[f.src].label}->"
                        f"{model.nodes[f.dst].unit or model.nodes[f.dst].label}" in r.get("applications", [])]
                if hit:
                    bad += 1
                    errors.append({"wave": k, "flow": flow_label(model, f),
                                   "reason": f"temporary rule(s) {', '.join(hit)} permit a flow denied by policy {f.denied!r}"})
                elif not any(b["flow"] == flow_label(model, f) for b in blocked):
                    blocked.append({"wave": k, "flow": flow_label(model, f), "policy": f.denied})
                continue
            for a in sa:
                for b in da:
                    if ss == "new" and ds == "new" and a == b:
                        continue
                    if not _permitted(a, b, f.protocol, f.port, rules):
                        bad += 1
                        errors.append({"wave": k, "flow": flow_label(model, f),
                                       "reason": f"not permitted: {a} ({ss}) -> {b} ({ds})"})
        states.append({"wave": k, "ok": bad == 0, "flows_checked": sum(1 for _ in model.flows),
                       "violations": bad, "active_temp_rules": sum(1 for r in temps if r["kind"] != "supplementary")})
    return {
        "ok": not errors,
        "states_checked": len(states),
        "flow_checks": checked,
        "errors": errors[:200],
        "error_count": len(errors),
        "blocked_by_design": blocked,
        "states": states,
    }


# --------------------------------------------------------------------------- AI review

AI_SYSTEM_PROMPT = """You are a senior network migration engineer. You review a phased re-addressing plan \
that moves applications from their current subnets to a new subnet design in waves.

The plan was produced deterministically: lowest-risk applications first, tightly coupled applications \
(heavy mutual traffic, same target subnet) in the same wave, shared infrastructure last. While some \
applications are on new and some on old addresses, every flow between a moved and an unmoved \
application needs a temporary firewall rule, so moving coupled applications together reduces work.

You may re-order and re-group the units across waves. Rules:
1. Every unit id must appear exactly once; do not invent ids.
2. Respect max_apps_per_wave and max_endpoints_per_wave (a single unit larger than a limit may be alone \
in a wave).
3. When infrastructure_last is true, infrastructure units must come after all other units.
4. Prefer fewer temporary rules and low-risk units first. Keeping the plan unchanged is a fine answer.
Give a short reason per wave and an overall summary."""

AI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "waves": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "units": {"type": "array", "items": {"type": "string"}},
                    "reason": {"type": "string"},
                },
                "required": ["units", "reason"],
                "additionalProperties": False,
            },
        },
        "summary": {"type": "string"},
    },
    "required": ["waves", "summary"],
    "additionalProperties": False,
}


class AIWave(BaseModel):
    units: list[str]
    reason: str = ""


class AIReview(BaseModel):
    waves: list[AIWave] = []
    summary: str = ""


def ai_summary(model: Model, plan: dict[str, Any]) -> dict[str, Any]:
    o = plan["options"]
    U = model.units
    moving = [uid for w in plan["waves"] for uid in w.get("units") or []]
    couplings = []
    seen = set()
    for a in sorted(model.pair_traffic):
        for b, c in model.pair_traffic[a].items():
            if a < b and a in moving and b in moving and (a, b) not in seen:
                seen.add((a, b))
                couplings.append({"a": a, "b": b, "connections": int(round(c))})
    couplings.sort(key=lambda x: (-x["connections"], x["a"], x["b"]))
    return {
        "limits": {"max_apps_per_wave": o["max_apps_per_wave"], "max_endpoints_per_wave": o["max_endpoints_per_wave"],
                   "infrastructure_last": o["infrastructure_last"]},
        "units": [{"unit": uid, "applications": U[uid].app_count, "endpoints": U[uid].endpoints, "zone": U[uid].zone,
                   "criticality": U[uid].criticality or "unknown", "risk": U[uid].risk,
                   "infrastructure": U[uid].infrastructure, "target_subnets": U[uid].target_subnets} for uid in moving],
        "waves": [w["units"] for w in plan["waves"] if w["kind"] == "move"],
        "couplings": couplings[:150],
        "totals": {"temp_rules": plan["totals"]["temp_rules"], "temp_rules_peak": plan["totals"]["temp_rules_peak"]},
    }


def _ai_block(used: bool, accepted: bool = False, provider=None, model=None, summary="", reasons=None,
              changes=None, error=None) -> dict[str, Any]:
    return {"used": used, "accepted": accepted, "provider": provider, "model": model, "summary": summary,
            "reasons": list(reasons or []), "changes": list(changes or []), "error": error}


def _ask_json(client: Any, provider: str, model_name: str, system: str, prompt: str, json_mode: str,
              notes: list[str]) -> dict[str, Any]:
    from . import ai

    if provider == "openai":
        mode = json_mode
        while True:
            sys_prompt = system if mode == "schema" else (
                system + "\n\nRespond with a single JSON object only (no prose, no code fences) matching this JSON "
                "schema:\n" + json.dumps(AI_RESPONSE_SCHEMA, separators=(",", ":")))
            kwargs: dict[str, Any] = {"model": model_name, "messages": [
                {"role": "system", "content": sys_prompt}, {"role": "user", "content": prompt}]}
            if mode == "schema":
                kwargs["response_format"] = {"type": "json_schema", "json_schema": {
                    "name": "migration_review", "schema": AI_RESPONSE_SCHEMA, "strict": True}}
            elif mode == "json_object":
                kwargs["response_format"] = {"type": "json_object"}
            try:
                completion = client.chat.completions.create(**kwargs)
                break
            except Exception as exc:  # noqa: BLE001
                nxt = ai._NEXT_MODE.get(mode)
                if nxt is None or not ai._format_unsupported(exc):
                    raise
                notes.append(f"endpoint does not support response_format {mode!r}; fell back to {nxt!r}")
                mode = nxt
        choices = getattr(completion, "choices", None) or []
        if not choices:
            raise ai.AIUnavailable("AI endpoint returned no choices")
        msg = getattr(choices[0], "message", None)
        if getattr(msg, "refusal", None):
            raise ai.AIUnavailable(f"the model declined the request: {msg.refusal}")
        if getattr(choices[0], "finish_reason", None) == "length":
            raise ai.AIUnavailable("AI response was truncated (finish_reason=length)")
        text = getattr(msg, "content", None)
        if isinstance(text, list):
            text = "".join(p.get("text", "") if isinstance(p, dict) else getattr(p, "text", "") for p in text)
        if not text:
            raise ai.AIUnavailable("AI endpoint returned no text content")
        return ai.extract_json(text)
    with client.messages.stream(
        model=model_name, max_tokens=ai.MAX_TOKENS, system=system,
        messages=[{"role": "user", "content": prompt}],
        output_config={"format": {"type": "json_schema", "schema": AI_RESPONSE_SCHEMA}},
    ) as stream:
        message = stream.get_final_message()
    if message.stop_reason == "refusal":
        raise ai.AIUnavailable("Claude declined the request")
    if message.stop_reason == "max_tokens":
        raise ai.AIUnavailable("Claude response was truncated (max_tokens)")
    text = next((b.text for b in message.content if getattr(b, "type", None) == "text"), None)
    if not text:
        raise ai.AIUnavailable("Claude returned no text content")
    return json.loads(text)


def check_waves(model: Model, opts: dict[str, Any], waves: list[list[str]]) -> str | None:
    """None if ``waves`` is an admissible assignment of the movable units, else the reason."""
    U = model.units
    expected = set(movable_units(model, opts))
    seen: list[str] = [u for w in waves for u in w]
    unknown = sorted(set(seen) - expected)
    if unknown:
        return f"unknown or non-movable unit(s): {', '.join(unknown[:5])}"
    dup = sorted(u for u, c in Counter(seen).items() if c > 1)
    if dup:
        return f"unit(s) listed more than once: {', '.join(dup[:5])}"
    missing = sorted(expected - set(seen))
    if missing:
        return f"unit(s) missing: {', '.join(missing[:5])}"
    for i, w in enumerate(waves, start=1):
        if len(w) > 1 and (sum(U[u].app_count for u in w) > opts["max_apps_per_wave"]
                           or sum(U[u].endpoints for u in w) > opts["max_endpoints_per_wave"]):
            return f"wave {i} exceeds the per-wave limits"
    if opts["infrastructure_last"]:
        last_normal = max((i for i, w in enumerate(waves) for u in w if not U[u].infrastructure), default=-1)
        first_infra = min((i for i, w in enumerate(waves) for u in w if U[u].infrastructure), default=10**6)
        if first_infra <= last_normal:
            return "infrastructure units must come after all other units (infrastructure_last)"
    return None


def ai_review(
    model: Model,
    plan: dict[str, Any],
    client: Any = None,
    provider: str | None = None,
    model_name: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Ask the AI backend to re-order/re-group waves. Returns (plan, ai block). Never raises."""
    from ..config import AI_PROVIDERS, get_settings
    from . import ai

    settings = get_settings()
    provider = (provider or settings.ai_provider or "anthropic").lower()
    opts = plan["options"]
    model_name = model_name or opts.get("ai_model") or settings.ai_model

    if not opts.get("use_ai"):
        return plan, _ai_block(False, error="AI review not requested (use_ai=false)")
    if client is None and not settings.ai_enabled:
        return plan, _ai_block(False, error="AI disabled (LOHKAUS_AI_ENABLED=0)")
    if provider not in AI_PROVIDERS:
        return plan, _ai_block(False, provider=provider, error=f"unknown AI provider {provider!r}")
    if not model_name:
        return plan, _ai_block(False, provider=provider, error="AI not used: no model configured (LOHKAUS_AI_MODEL)")
    if plan["totals"]["waves"] < 1:
        return plan, _ai_block(False, provider=provider, model=model_name, error="nothing to review (no moving waves)")
    notes: list[str] = []
    try:
        if client is None:
            client = ai._make_client(settings, provider)
        prompt = ("Here is the migration plan summary as JSON. Return the reviewed wave assignment as JSON.\n\n"
                  + json.dumps(ai_summary(model, plan), separators=(",", ":"), sort_keys=True))
        data = _ask_json(client, provider, model_name, AI_SYSTEM_PROMPT, prompt, settings.ai_json_mode, notes)
        review = AIReview.model_validate(data)
    except (ai.AIUnavailable, ValidationError, ValueError) as exc:
        return plan, _ai_block(False, provider=provider, model=model_name, changes=notes,
                               error=f"AI review not used: {exc}")
    except Exception as exc:  # noqa: BLE001 - AI must never fail the plan
        msg = ai._api_error_message(exc, settings)
        if msg is None:
            log.exception("AI migration review failed")
            msg = f"AI review failed: {type(exc).__name__}: {exc}"
        return plan, _ai_block(False, provider=provider, model=model_name, changes=notes, error=msg)

    waves = [list(w.units) for w in review.waves if w.units]
    reasons = [{"wave": i, "reason": w.reason} for i, w in enumerate((w for w in review.waves if w.units), start=1)]
    current = [w["units"] for w in plan["waves"] if w["kind"] == "move"]

    def keep(why: str) -> tuple[dict, dict]:
        return plan, _ai_block(True, False, provider, model_name, review.summary, reasons, notes + [why])

    if waves == current:
        return keep("AI kept the deterministic wave order")
    reason = check_waves(model, opts, waves)
    if reason:
        return keep(f"AI ordering rejected: {reason}; kept the deterministic plan")
    candidate = build_plan(model, opts, waves=waves)
    if not candidate["validation"]["ok"]:
        return keep("AI ordering rejected: the validator found unpermitted flows; kept the deterministic plan")
    before, after = plan["totals"]["temp_rules"], candidate["totals"]["temp_rules"]
    tol = float(opts.get("ai_tolerance", 0.10))
    if after > before * (1 + tol) + 1e-9:
        return keep(f"AI ordering rejected: temporary rules would rise from {before} to {after} "
                    f"(tolerance {tol:.0%}); kept the deterministic plan")
    changes = notes + [f"accepted AI wave order: {len(current)} -> {len(waves)} waves, temporary rules {before} -> {after}"]
    return candidate, _ai_block(True, True, provider, model_name, review.summary, reasons, changes)


def generate(
    result: dict[str, Any],
    graph: dict[str, Any],
    policies: Iterable[Any] | None = None,
    options: dict[str, Any] | None = None,
    app_meta: dict[str, dict] | None = None,
    endpoint_info: dict[str, dict] | None = None,
    ai_client: Any = None,
) -> dict[str, Any]:
    """Model -> deterministic plan -> optional AI review. The plan always carries an ``ai`` block."""
    model = build_model(result, graph, policies, app_meta, endpoint_info)
    plan = build_plan(model, options)
    plan, block = ai_review(model, plan, client=ai_client)
    plan["ai"] = block
    return plan


# --------------------------------------------------------------------------- exports


def _svc(r: dict) -> str:
    if r.get("port") is None:
        return str(r.get("protocol") or "any")
    port = f"{r['port']}-{r['port_end']}" if r.get("port_end") not in (None, r["port"]) else str(r["port"])
    return f"{r.get('protocol') or 'any'}/{port}"


def _addrs(a: list[str], limit: int = 4) -> str:
    return ", ".join(a[:limit]) + (f" (+{len(a) - limit})" if len(a) > limit else "")


def _md(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(plan: dict[str, Any], title: str = "Migration plan") -> str:
    t = plan["totals"]
    rules = {r["id"]: r for r in plan["temp_rules"]}
    v = plan.get("validation") or {}
    out = [f"# {_md(title)}", ""]
    out.append(f"- Moving waves: **{t['waves']}** ({t['units']} units, {t['endpoints']} endpoints)")
    out.append(f"- Temporary rules: **{t['temp_rules']}** (peak {t['temp_rules_peak']} active at once)")
    out.append(f"- Target rules installed in wave 0: {t['target_rules']}")
    out.append(f"- Validation: {'all observed flows permitted in every state' if v.get('ok') else 'FAILED'}"
               f" ({v.get('states_checked', 0)} states)")
    if t.get("blocked_flows"):
        out.append(f"- Flows blocked by policy (as in the target design): {t['blocked_flows']}")
    ai = plan.get("ai") or {}
    if ai.get("used"):
        out.append(f"- AI review ({_md(ai.get('model'))}): {'applied' if ai.get('accepted') else 'not applied'}"
                   f" - {_md(ai.get('summary'))}")
    out += ["", "## Assumptions", ""] + [f"- {_md(a)}" for a in plan["assumptions"]]
    if plan.get("warnings"):
        out += ["", "## Warnings", ""] + [f"- {_md(w)}" for w in plan["warnings"]]
    out += ["", "## Waves", "", "| Wave | Kind | Applications | Endpoints | Temp rules +/- | Peers | Connections |",
            "|---|---|---|---|---|---|---|"]
    for w in plan["waves"]:
        out.append(f"| {w['index']} | {w['kind']} | {_md(', '.join(w['applications']) or '-')} | {w['endpoint_count']} | "
                   f"+{len(w['temp_rules_added'])} / -{len(w['temp_rules_removed'])} | {w['blast_radius']['peers']} | "
                   f"{w['blast_radius']['connections']} |")
    for w in plan["waves"]:
        out += ["", f"## Wave {w['index']} - {_md(w['title'])}", ""]
        if w["kind"] == "prepare":
            out += ["### Subnets to create", "", "| Subnet | CIDR | Zone | Environment | Endpoints |", "|---|---|---|---|---|"]
            out += [f"| {_md(s['name'])} | {_md(s['cidr'])} | {_md(s.get('zone'))} | {_md(s.get('environment'))} | "
                    f"{_md(s.get('endpoint_count'))} |" for s in w["subnets_created"]]
            out += ["", f"Target rules to install: {len(w['target_rules_activated'])} (see the recommendation's firewall rules)."]
        if w["moves"]:
            out += ["### Moves", "", "| Application | IP | Old subnet | New subnet | Suggested IP |", "|---|---|---|---|---|"]
            out += [f"| {_md(m['application'])} | {_md(m['ip'])} | {_md(m['old_subnet'])} | {_md(m['new_subnet'])} "
                    f"({_md(m['new_cidr'])}) | {_md(m['suggested_ip'])} |" for m in w["moves"]]
        for label, ids in (("Temporary rules to add", w["temp_rules_added"]), ("Temporary rules to remove", w["temp_rules_removed"])):
            if ids:
                out += ["", f"### {label}", "", "| ID | Source | Destination | Service | Connections |", "|---|---|---|---|---|"]
                for rid in ids:
                    r = rules[rid]
                    out.append(f"| {rid} | {_md(r['src_name'])} {_md(_addrs(r['src']))} | {_md(r['dst_name'])} "
                               f"{_md(_addrs(r['dst']))} | {_md(_svc(r))} | {r['connections']} |")
        if w["kind"] == "cleanup":
            out += ["", f"- {_md(w['legacy_rules'])}"]
            if w.get("decommission"):
                out.append(f"- Decommission old subnets: {_md(', '.join(w['decommission']))}")
        out += ["", "### Pre-checks", ""] + [f"- [ ] {_md(c)}" for c in w["pre_checks"]]
        out += ["", "### Rollback", ""] + [f"- {_md(c)}" for c in w["rollback"]]
    return "\n".join(out) + "\n"


CSV_COLUMNS = ["wave", "wave_kind", "action", "object", "details"]


def render_csv(plan: dict[str, Any]) -> str:
    rules = {r["id"]: r for r in plan["temp_rules"]}
    target = {r["id"]: r for r in plan["target_rules"]}
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)

    def rule_details(r: dict) -> str:
        return f"{r['src_name']} [{' '.join(r['src'])}] -> {r['dst_name']} [{' '.join(r['dst'])}] {_svc(r)}"

    for wave in plan["waves"]:
        k, kind = wave["index"], wave["kind"]
        for s in wave.get("subnets_created") or []:
            w.writerow([k, kind, "create-subnet", s["name"], f"{s['cidr']} zone={s.get('zone') or ''}"])
        for rid in wave["target_rules_activated"]:
            r = target.get(rid) or {}
            w.writerow([k, kind, "activate-target-rule", rid,
                        f"{r.get('src_subnet')} [{r.get('src_cidr')}] -> {r.get('dst_subnet')} [{r.get('dst_cidr')}] {_svc(r)}"])
        for rid in wave["temp_rules_added"]:
            w.writerow([k, kind, "add-temp-rule" if rules[rid]["kind"] != "supplementary" else "add-supplementary-rule",
                        rid, rule_details(rules[rid])])
        for m in wave["moves"]:
            w.writerow([k, kind, "move", m["ip"] or m["application"],
                        f"{m['application']}: {m['old_subnet'] or '?'} -> {m['new_subnet']} ({m['new_cidr']})"
                        + (f" suggested {m['suggested_ip']}" if m.get("suggested_ip") else "")])
        for rid in wave["temp_rules_removed"]:
            w.writerow([k, kind, "remove-temp-rule", rid, rule_details(rules[rid])])
        if kind == "cleanup":
            w.writerow([k, kind, "cleanup", "legacy-rules", wave["legacy_rules"]])
            for s in wave.get("decommission") or []:
                w.writerow([k, kind, "cleanup", s, "decommission old subnet"])
    return buf.getvalue()
