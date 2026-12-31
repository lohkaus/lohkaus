"""User-driven re-subnetting: evaluate subnet layouts and compare them (pure core, no DB access).

A *subnet plan* is a layout the user designs by hand::

    {"name": "...", "base_cidr": "10.0.0.0/16",
     "subnets": [{"name": "web", "cidr": "10.20.0.0/24" | None, "zone": "dmz" | None, "description": ...}],
     "assignments": {"app:<application>": "web", "ip:<address>": "web"}}

Assignments are keyed like graph node ids. An ``ip:`` key wins over the ``app:`` key of the
endpoint's application, so single servers can be moved while the rest of their application
follows the ``app:`` assignment (or stays where it is). A plan subnet whose CIDR equals a current
subnet is that subnet under a new name: endpoints that stay put are counted in it. Endpoints without an assignment keep their current subnet (so a plan
can be a handful of moves on top of today's addressing, or a complete new design). Plan subnets
without a CIDR get one from ``base_cidr`` that overlaps neither another plan subnet nor any
current subnet.

Every layout (current, a recommendation, a plan) is evaluated the same way on the
*endpoint-level* flow graph, so the numbers are directly comparable: flows inside vs
across subnets, the allow rules the layout needs (``firewall.build_rules``), subnet-to-subnet
links for drawing, and the segmentation requirements the layout breaks.
"""

from __future__ import annotations

import heapq
import ipaddress
import math
from collections import Counter, defaultdict
from typing import Any, Iterable, Iterator

from . import boundaries as bnd_model
from . import core_services, firewall
from .ad_domains import AdDomains
from .optimizer import (
    DEFAULT_ZONE,
    EXTERNAL_ZONE,
    RESERVED_ADDRESSES,
    Problem,
    _port,
    _proto,
    dedicated_zone_violations,
)

LAYOUTS = ("current", "recommendation", "plan")
UNLIMITED = 10**9
MAX_PAIRS = 500
MAX_DENIES = 1000
MAX_LINK_SERVICES = 10
MAX_ENDPOINT_ROWS = 500


class PlanError(ValueError):
    """Invalid plan input."""


# --------------------------------------------------------------------------- endpoint index


def endpoint_index(graph: dict) -> dict[str, dict[str, Any]]:
    """Internal (non-external) endpoints of an endpoint-level graph, keyed by IP."""
    out: dict[str, dict[str, Any]] = {}
    for n in graph.get("nodes", []):
        if n.get("type") in ("external", "group"):
            continue
        ip = n.get("ip") or (n.get("ips") or [None])[0]
        if not ip:
            continue
        app = n.get("application")
        out[str(ip)] = {
            "ip": str(ip),
            "node": str(n["id"]),
            "key": f"app:{app}" if app else f"ip:{ip}",
            "application": app,
            "label": str(n.get("label") or ip),
            "zone": n.get("zone"),
            "environment": n.get("environment"),
            "subnet": n.get("subnet"),
            "server_type": n.get("server_type"),
            "labels": n.get("labels") or {},
        }
    return out


def _host_name(ip: str) -> str:
    return f"host-{ip}"


def _host_cidr(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    return f"{addr}/{addr.max_prefixlen}"


def _net(cidr: str | None) -> ipaddress._BaseNetwork | None:
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return None


# --------------------------------------------------------------------------- layouts


class Layout:
    """ip -> subnet name, subnet name -> CIDR, and how each subnet came about."""

    def __init__(self, label: str):
        self.label = label
        self.subnet_of: dict[str, str] = {}
        self.cidrs: dict[str, str | None] = {}
        self.kind: dict[str, str] = {}  # current | proposed | planned | host
        self.meta: dict[str, dict[str, Any]] = {}
        self.warnings: list[str] = []

    def put(self, ip: str, name: str, cidr: str | None, kind: str) -> None:
        self.subnet_of[ip] = name
        self.cidrs.setdefault(name, cidr)
        self.kind.setdefault(name, kind)

    def keep_current(self, ep: dict[str, Any]) -> None:
        sn = ep.get("subnet")
        if sn:
            self.put(ep["ip"], str(sn), str(sn), "current")
        else:
            self.put(ep["ip"], _host_name(ep["ip"]), _host_cidr(ep["ip"]), "host")


def current_layout(index: dict[str, dict[str, Any]]) -> Layout:
    lay = Layout("current")
    for ip in sorted(index):
        lay.keep_current(index[ip])
    missing = sum(1 for ep in index.values() if not ep.get("subnet"))
    if missing:
        lay.warnings.append(f"{missing} endpoint(s) have no current subnet; each counts as its own /32 host subnet")
    return lay


def recommendation_layout(index: dict[str, dict[str, Any]], result: dict[str, Any]) -> Layout:
    """Layout of a recommendation ``result``: subnet endpoints first, then app/ip assignments."""
    lay = Layout("recommendation")
    by_ip: dict[str, str] = {}
    cidr_of: dict[str, str | None] = {}
    for s in result.get("subnets") or []:
        cidr_of[s["name"]] = s.get("cidr")
        lay.meta[s["name"]] = {"zone": s.get("zone"), "environment": s.get("environment")}
        for ip in s.get("endpoints") or []:
            by_ip.setdefault(str(ip), s["name"])
    assignments = result.get("assignments") or {}
    unplaced = 0
    for ip in sorted(index):
        ep = index[ip]
        name = by_ip.get(ip) or assignments.get(ip) or (assignments.get(ep["application"]) if ep["application"] else None)
        if name and name in cidr_of:
            lay.put(ip, name, cidr_of[name], "proposed")
        else:
            unplaced += 1
            lay.keep_current(ep)
    if unplaced:
        lay.warnings.append(
            f"{unplaced} endpoint(s) are not in the recommendation (seen after it ran); they keep their current subnet"
        )
    return lay


def _required_prefix(count: int, base: ipaddress._BaseNetwork, headroom: float, min_prefix: int) -> int:
    maxlen = base.max_prefixlen
    if base.version == 6:
        return min(64, maxlen) if base.prefixlen <= 64 else maxlen
    need = math.ceil(max(count, 1) * (1 + max(headroom, 0.0))) + RESERVED_ADDRESSES
    bits = max(0, math.ceil(math.log2(need)))
    return max(base.prefixlen, min(maxlen - bits, min(int(min_prefix), maxlen)))


def _allocate(base: ipaddress._BaseNetwork, prefix: int, taken: list[ipaddress._BaseNetwork]):
    """First aligned /prefix block in ``base`` that overlaps nothing in ``taken`` (or None)."""
    size = 1 << (base.max_prefixlen - prefix)
    start, end = int(base.network_address), int(base.broadcast_address)
    same = [t for t in taken if t.version == base.version]
    addr = start
    while addr + size - 1 <= end:
        cand = ipaddress.ip_network((addr, prefix))
        hit = next((t for t in same if cand.overlaps(t)), None)
        if hit is None:
            return cand
        # jump past the blocking network, re-aligned to the block size
        nxt = int(hit.broadcast_address) + 1
        addr = max(addr + size, (nxt + size - 1) // size * size)
    return None


def plan_layout(
    index: dict[str, dict[str, Any]],
    plan: dict[str, Any],
    *,
    headroom: float = 0.5,
    min_prefix: int = 28,
) -> Layout:
    """Layout of a user plan (unassigned endpoints keep their current subnet)."""
    lay = Layout("plan")
    subnets = plan.get("subnets") or []
    defined: dict[str, dict[str, Any]] = {}
    for s in subnets:
        name = str(s.get("name") or "").strip()
        if not name:
            raise PlanError("every plan subnet needs a name")
        if name in defined:
            raise PlanError(f"duplicate subnet name {name!r}")
        if s.get("cidr") and _net(s["cidr"]) is None:
            raise PlanError(f"subnet {name!r}: invalid CIDR {s['cidr']!r}")
        defined[name] = s
    assignments = {str(k): str(v) for k, v in (plan.get("assignments") or {}).items() if v}
    unknown = sorted({v for v in assignments.values() if v not in defined})
    if unknown:
        raise PlanError(f"assignments reference undefined subnet(s): {', '.join(unknown[:5])}")

    # a plan subnet with the same CIDR as a current subnet *is* that subnet (renamed): endpoints
    # that stay put land in it, so moving a server next to its peers counts as moving into their subnet
    same_as: dict[ipaddress._BaseNetwork, str] = {}
    for name, s in defined.items():
        n = _net(s.get("cidr"))
        if n is not None:
            same_as.setdefault(n, name)
    members: dict[str, list[str]] = defaultdict(list)
    for ip in sorted(index):
        ep = index[ip]
        target = assignments.get(f"ip:{ip}") or assignments.get(ep["key"])
        if not target:
            cur = _net(ep.get("subnet"))
            target = same_as.get(cur) if cur is not None else None
        if target:
            members[target].append(ip)
        else:
            lay.keep_current(ep)

    # CIDRs: user-given first, then allocate the rest from base_cidr around everything in use
    base = _net(plan.get("base_cidr") or "10.0.0.0/16")
    if base is None:
        raise PlanError(f"invalid base_cidr {plan.get('base_cidr')!r}")
    taken: list[ipaddress._BaseNetwork] = []
    for ep in index.values():
        n = _net(ep.get("subnet"))
        if n is not None and n not in taken:
            taken.append(n)
    cidrs: dict[str, str | None] = {}
    for name, s in defined.items():
        n = _net(s.get("cidr"))
        if n is not None:
            cidrs[name] = str(n)
            taken.append(n)
    todo = sorted(
        (name for name in defined if name not in cidrs and members.get(name)),
        key=lambda nm: (str(defined[nm].get("zone") or ""), -len(members[nm]), nm),
    )
    for name in todo:
        prefix = _required_prefix(len(members[name]), base, headroom, min_prefix)
        n = _allocate(base, prefix, taken)
        if n is None:
            cidrs[name] = None
            lay.warnings.append(f"no free /{prefix} left in {base} for subnet {name!r}; set its CIDR by hand")
        else:
            cidrs[name] = str(n)
            taken.append(n)

    for name, s in defined.items():
        lay.meta[name] = {"zone": s.get("zone"), "environment": s.get("environment"),
                          "description": s.get("description"), "auto_cidr": not s.get("cidr")}
        for ip in members.get(name, []):
            lay.put(ip, name, cidrs.get(name), "planned")
        if name not in lay.cidrs:  # defined but empty: still listed so the editor can show it
            lay.cidrs[name] = cidrs.get(name)
            lay.kind[name] = "planned"
    return lay


# --------------------------------------------------------------------------- evaluation


def _policy_problem(policies: Iterable[Any]) -> Problem:
    """Parsed policies only (the optimizer's parser), with no capacity limit unless a policy sets one."""
    return Problem({"nodes": [], "edges": []}, list(policies or []), {"max_hosts_per_subnet": UNLIMITED})


def _zone(ep: dict[str, Any] | None) -> str:
    if ep is None:
        return EXTERNAL_ZONE
    return str(ep.get("zone") or DEFAULT_ZONE)


def _violations(lay: Layout, index: dict[str, dict[str, Any]], prob: Problem,
                ad: AdDomains | None = None) -> list[dict[str, Any]]:
    members: dict[str, list[str]] = defaultdict(list)
    for ip, sn in lay.subnet_of.items():
        if lay.kind.get(sn) != "host":
            members[sn].append(ip)
    out: list[dict[str, Any]] = []
    for sn in sorted(members):
        ips = members[sn]
        parts: dict[str, set[str]] = defaultdict(set)
        apps: set[str] = set()
        for ip in ips:
            ep = index[ip]
            env = str(ep["environment"]) if ep.get("environment") else None
            parts[prob.partition_of(_zone(ep), env)].add(ep["application"] or ep["label"])
            if ep["application"]:
                apps.add(str(ep["application"]))
        if len(parts) > 1:
            desc = "; ".join(
                f"{k.replace('*other*', 'other env').replace('*shared*', 'non-isolated zones').replace('|', ' / ')}: "
                f"{', '.join(sorted(v)[:4])}"
                for k, v in sorted(parts.items())
            )
            out.append({"policy": "segmentation", "kind": "mixed_partition", "subnet": sn,
                        "detail": f"{sn} mixes segments that must be isolated ({desc})"})
        for idx, group in prob.separate:
            shared = sorted(apps & set(group))
            if len(shared) >= 2:
                out.append({"policy": prob.policy_names[idx], "kind": "separate", "subnet": sn,
                            "detail": f"{', '.join(shared)} share {sn}"})
        for app, pname in sorted(prob.isolate.items()):
            if app in apps and len(apps) > 1:
                out.append({"policy": pname, "kind": "isolate_application", "subnet": sn,
                            "detail": f"{app} shares {sn} with {', '.join(sorted(apps - {app})[:4])}"})
        for b in prob.boundaries:
            sides: dict[tuple, str] = {}
            for ip in ips:
                sig = b.signature(index[ip].get("labels") or {})
                if sig is not None:
                    sides.setdefault(sig, index[ip]["application"] or index[ip]["label"])
            pair = next(((x, y) for x in sides for y in sides if bnd_model.conflicts(x, y)), None)
            if pair:
                out.append({"policy": b.name, "kind": "boundary", "subnet": sn,
                            "detail": f"{sn} holds both sides of the boundary ({sides[pair[0]]} and {sides[pair[1]]})"})
        mixed = ad.mixed_subnet(sn, [index[ip]["node"] for ip in ips]) if ad else None
        if mixed:
            out.append(mixed)
        if prob.capacity < UNLIMITED and len(ips) > prob.capacity:
            out.append({"policy": "max_hosts", "kind": "max_hosts", "subnet": sn,
                        "detail": f"{sn} has {len(ips)} endpoints, more than the limit of {prob.capacity}"})
    app_subnets: dict[str, set[str]] = defaultdict(set)
    for ip, sn in lay.subnet_of.items():
        if index[ip]["application"]:
            app_subnets[str(index[ip]["application"])].add(sn)
    out.extend(dedicated_zone_violations(prob.dedicated, (
        (ep["application"], ep["label"], lay.subnet_of[ip] if lay.kind.get(lay.subnet_of[ip]) != "host" else None,
         str((lay.meta.get(lay.subnet_of[ip]) or {}).get("zone") or _zone(ep)))
        for ip, ep in index.items() if ip in lay.subnet_of)))
    for idx, group in prob.together:
        used = set().union(*(app_subnets.get(a, set()) for a in group))
        if len(used) > 1:
            out.append({"policy": prob.policy_names[idx], "kind": "together", "subnet": None,
                        "detail": f"{', '.join(group)} must share one subnet but use {len(used)}: "
                                  f"{', '.join(sorted(used)[:4])}{' ...' if len(used) > 4 else ''}"})
    return out


def _boundary_denies(lay: Layout, index: dict[str, dict[str, Any]], prob: Problem) -> list[dict[str, Any]]:
    """Explicit deny rules between subnets on the two sides of each boundary."""
    if not prob.boundaries:
        return []
    out: list[dict[str, Any]] = []
    for b in prob.boundaries:
        sets: dict[str, set[tuple]] = defaultdict(set)
        for ip, sn in lay.subnet_of.items():
            sets[sn].add(b.side(index[ip].get("labels") or {}))
        names = sorted(sets)
        kinds = {sn: frozenset(sides) for sn, sides in sets.items()}  # few, while there can be 10,000s of subnets
        blocked = {x: {y for y in set(kinds.values()) if any(b.blocks_sides(p, q) for p in x for q in y)} for x in set(kinds.values())}
        for sa in names:
            others = blocked[kinds[sa]]
            for sb in names if others else ():
                if sa == sb or kinds[sb] not in others:
                    continue
                for proto, lo, hi in b.services or [("any", None, None)]:
                    out.append({"src_subnet": sa, "dst_subnet": sb, "protocol": proto, "port": lo,
                                "port_end": hi if hi != lo else None, "callbacks": b.callbacks, "comment": f"boundary {b.name}: {b.describe()}"})
            if len(out) >= MAX_DENIES:
                return out[:MAX_DENIES]
    return out


def _cidr_warnings(lay: Layout, counts: Counter) -> list[str]:
    out: list[str] = []
    nets = [(name, _net(c)) for name, c in sorted(lay.cidrs.items()) if c and lay.kind.get(name) != "host"]
    nets = [(n, x) for n, x in nets if x is not None]
    for i, (a, na) in enumerate(nets):
        for b, nb in nets[i + 1:]:
            if "planned" not in (lay.kind.get(a), lay.kind.get(b)):
                continue  # overlaps between today's subnets are a fact of the data, not of the plan
            if na.version == nb.version and na.overlaps(nb) and na != nb:
                out.append(f"{a} ({na}) overlaps {b} ({nb})")
        if lay.kind.get(a) == "planned" and counts.get(a):
            usable = na.num_addresses - (RESERVED_ADDRESSES if na.version == 4 and na.prefixlen < 31 else 0)
            if counts[a] > usable:
                out.append(f"{a} ({na}) has {usable} usable addresses for {counts[a]} endpoints")
    return out


class Facts:
    """What :func:`evaluate` finds out from the graph alone, the same for every layout."""

    def __init__(self, graph: dict) -> None:
        self.nodes = {str(n["id"]): n for n in graph.get("nodes", [])}
        self.roles = core_services.applied_roles(core_services.detect(graph))
        self.msdtc = core_services.Msdtc(graph)


def evaluate(
    graph: dict,
    index: dict[str, dict[str, Any]],
    lay: Layout,
    prob: Problem,
    *,
    light: bool = False,
    max_links: int = 0,
    facts: Facts | None = None,
) -> dict[str, Any]:
    """Metrics, subnets, links, firewall rules and violations of one layout.

    ``light`` is for the summary: no links and violations, and the firewall rules don't name applications and external
    addresses. On a large network those are most of the time and gigabytes of memory. ``max_links`` is for the Re-subnet
    page: rules as with ``light``, and only the biggest links (``link_count`` = all). ``facts``: :class:`Facts` of the
    graph, when several layouts are evaluated.
    """
    facts = facts or Facts(graph)
    nodes, msdtc = facts.nodes, facts.msdtc
    ad = AdDomains(nodes, facts.roles)
    named = not light and not max_links
    link_flows: dict[tuple[str, str], float] = defaultdict(float)
    msdtc_flows: list[dict[str, Any]] = []
    ip_of = {ep["node"]: ip for ip, ep in index.items()}
    intra = inter = external = 0.0
    sub_intra: dict[str, float] = defaultdict(float)
    sub_boundary: dict[str, float] = defaultdict(float)
    links: dict[tuple[str, str], dict[str, Any]] = {}
    fw: dict[tuple[str, str], dict[str, Any]] = {}
    for e in graph.get("edges", []):
        s, t = str(e["source"]), str(e["target"])
        si, ti = ip_of.get(s), ip_of.get(t)
        if si is None and ti is None:
            continue
        c = float(e.get("flows") or 0)
        actions = e.get("actions")
        allowed = (not actions) or ("allow" in actions)
        sep, tep = index.get(si) if si else None, index.get(ti) if ti else None
        sa = lay.subnet_of[si] if si else firewall.EXTERNAL
        sb = lay.subnet_of[ti] if ti else firewall.EXTERNAL
        if si is None or ti is None:
            external += c
        elif sa == sb:
            intra += c
            sub_intra[sa] += c
        else:
            inter += c
        if sa != sb:
            for x in (sa, sb):
                if x != firewall.EXTERNAL:
                    sub_boundary[x] += c
            la, lb = _app_label(sep, nodes.get(s), s), _app_label(tep, nodes.get(t), t)
            link = None
            link_flows[(sa, sb)] += c
            if named:
                link = links.setdefault((sa, sb), {"flows": 0.0, "services": Counter(), "pairs": Counter()})
                link["flows"] += c
                link["pairs"][f"{la}->{lb}"] += c
            denied = any(a == _zone(sep) and b == _zone(tep) for _n, a, b in prob.deny)
            blocked: set = set()
            ports, other, exempt = Counter(), [], False  # MSDTC ports get rules of their own
            if sep is not None and tep is not None:
                if allowed and not denied:
                    ports, other = msdtc.split(s, t, e.get("services") or [])
                exempt = bool(ports) and (s, t) in msdtc.callbacks and bnd_model.allows_callback(
                    prob.boundaries, sep.get("labels") or {}, tep.get("labels") or {})
                for bd in prob.boundaries:
                    if bd.blocks_pair(sep.get("labels") or {}, tep.get("labels") or {}):
                        if not bd.services or not e.get("services"):
                            denied = True
                        blocked.update((_proto(sv.get("protocol")), _port(sv.get("port")))
                                       for sv in e.get("services") or []
                                       if bd.blocks_service(sv.get("protocol"), sv.get("port")))
            if allowed:
                hits = ad.blocked(s, t, e.get("services") or [], c)
                if hits and not e.get("services"):
                    denied = True
                blocked.update((_proto(sv.get("protocol")), _port(sv.get("port"))) for sv in hits)
            if ports and (exempt or not (denied or core_services.MSDTC in blocked)):
                msdtc_flows.append({"src_subnet": sa, "dst_subnet": sb, "callback": exempt, "msdtc": True, "applications": [f"{la}->{lb}"],
                                    "services": core_services.msdtc_services(ports)})
                blocked.update((_proto(sv.get("protocol")), _port(sv.get("port"))) for sv in e["services"] if sv not in other)
            if allowed and not denied:
                rec = fw.setdefault((sa, sb), {"services": Counter(), "pairs": set(), "ext": set()})
                if named:
                    rec["pairs"].add(f"{la}->{lb}")
                for x, ep, nid in () if not named else ((si, sep, s), (ti, tep, t)):
                    if x is None:
                        n = nodes.get(nid, {})
                        rec["ext"].add(str(n.get("ip") or n.get("label") or nid))
            for sv in e.get("services") or []:
                key = (_proto(sv.get("protocol")), _port(sv.get("port")))
                if link is not None:
                    link["services"][key] += float(sv.get("flows") or 0)
                if allowed and not denied and key not in blocked:
                    fw[(sa, sb)]["services"][key] += float(sv.get("flows") or 0)
            if not e.get("services") and allowed and not denied:
                fw[(sa, sb)]["services"][("any", None)] += c
    if max_links:
        links = {pair: {"flows": c, "services": Counter(), "pairs": Counter()} for pair, c in
                 heapq.nlargest(max_links, link_flows.items(), key=lambda kv: kv[1])}
        for e in graph.get("edges", []):
            s, t = str(e["source"]), str(e["target"])
            si, ti = ip_of.get(s), ip_of.get(t)
            link = links.get((lay.subnet_of[si] if si else firewall.EXTERNAL, lay.subnet_of[ti] if ti else firewall.EXTERNAL))
            if link is None or (si is None and ti is None):
                continue
            la, lb = _app_label(index[si] if si else None, nodes.get(s), s), _app_label(index[ti] if ti else None, nodes.get(t), t)
            link["pairs"][f"{la}->{lb}"] += float(e.get("flows") or 0)
            for sv in e.get("services") or []:
                link["services"][(_proto(sv.get("protocol")), _port(sv.get("port")))] += float(sv.get("flows") or 0)

    flows = [
        {
            "src_subnet": sa, "dst_subnet": sb,
            "services": [{"protocol": p, "port": port, "flows": cc} for (p, port), cc in sorted(
                rec["services"].items(), key=lambda kv: (kv[0][0], -1 if kv[0][1] is None else kv[0][1]))],
            "applications": sorted(rec["pairs"]),
            "external_addresses": sorted(rec["ext"]),
        }
        for (sa, sb), rec in sorted(fw.items())
    ]
    cidrs = {k: v for k, v in lay.cidrs.items() if v}
    flows = [f for f in flows if f["services"]]
    subnet_pairs = sum(1 for (a, b) in fw if a != firewall.EXTERNAL and b != firewall.EXTERNAL)
    fw.clear()  # hundreds of MB on a large network
    rules = firewall.build_rules(flows + msdtc_flows, cidrs, deny=_boundary_denies(lay, index, prob))

    counts: Counter = Counter(lay.subnet_of.values())
    ips_of: dict[str, list[str]] = defaultdict(list)
    for ip, sn in lay.subnet_of.items():
        ips_of[sn].append(ip)
    subnets = []
    for name in sorted(lay.cidrs, key=lambda n: ({"planned": 0, "proposed": 0, "current": 1, "host": 2}[lay.kind[n]], n)):
        ips = ips_of.get(name, [])
        meta = lay.meta.get(name, {})
        zones = Counter(_zone(index[ip]) for ip in ips)
        envs = Counter(str(index[ip]["environment"]) for ip in ips if index[ip].get("environment"))
        apps = sorted({index[ip]["application"] or index[ip]["label"] for ip in ips})
        subnets.append({
            "name": name,
            "cidr": lay.cidrs.get(name),
            "kind": lay.kind[name],
            "zone": meta.get("zone") or (zones.most_common(1)[0][0] if zones else None),
            "zones": sorted(zones),
            "environment": meta.get("environment") or (envs.most_common(1)[0][0] if envs else None),
            "environments": sorted(envs),
            "applications": apps,
            "endpoint_count": len(ips),
            "intra_flows": int(round(sub_intra.get(name, 0.0))),
            "boundary_flows": int(round(sub_boundary.get(name, 0.0))),
            **({"auto_cidr": True} if meta.get("auto_cidr") else {}),
        })

    out_links = []
    for (sa, sb), link in sorted(links.items(), key=lambda kv: -kv[1]["flows"]):
        out_links.append({
            "source": sa, "target": sb,
            "flows": int(round(link["flows"])),
            "services": [{"protocol": p, "port": port, "flows": int(round(cc))}
                         for (p, port), cc in link["services"].most_common(MAX_LINK_SERVICES)],
            "applications": [k for k, _ in link["pairs"].most_common(10)],
        })

    violations = [] if light else _violations(lay, index, prob, ad) + ad.violations()
    total = intra + inter
    used = [s for s in subnets if s["endpoint_count"]]
    return {
        "label": lay.label,
        "metrics": {
            "total_flows": int(round(total)),
            "intra_subnet_flows": int(round(intra)),
            "inter_subnet_flows": int(round(inter)),
            "crossing_ratio": round(inter / total, 4) if total else 0.0,
            "external_flows": int(round(external)),
            "subnet_count": sum(1 for s in used if s["kind"] != "host"),
            "host_subnets": sum(1 for s in used if s["kind"] == "host"),
            "firewall_rule_count": sum(1 for r in rules if r["action"] == "allow"),
            "subnet_pairs": subnet_pairs,
            "violation_count": len(violations),
            "endpoints_moved": None,
        },
        "subnets": subnets,
        "links": out_links,
        "link_count": len(link_flows),
        "firewall_rules": rules,
        "violations": violations,
        "warnings": lay.warnings + _cidr_warnings(lay, counts),
    }


def _app_label(ep: dict[str, Any] | None, node: dict[str, Any] | None, nid: str) -> str:
    if ep is not None:
        return str(ep["application"] or ep["label"])
    return str((node or {}).get("label") or nid)


# --------------------------------------------------------------------------- compare / seed


def compare(
    graph: dict,
    policies: Iterable[Any],
    plan: dict[str, Any] | None,
    recommendation: dict[str, Any] | None = None,
    *,
    headroom: float = 0.5,
    min_prefix: int = 28,
    max_links: int = 0,
) -> dict[str, Any]:
    """Evaluate current / recommendation / plan on one endpoint-level graph.

    Returns ``{"layouts": {label: evaluation | None}, "nodes": [...], "pairs": [...]}``.
    ``nodes`` lists the movable items (applications, unmapped endpoints) with their subnets in
    every layout; ``pairs`` lists application pairs whose traffic crosses a subnet boundary in at
    least one layout. ``max_links``: only the biggest links of each layout, and no firewall rules.
    """
    index = endpoint_index(graph)
    prob = _policy_problem(policies)
    layouts: dict[str, Layout] = {"current": current_layout(index)}
    rec_result = (recommendation or {}).get("result") if recommendation and "result" in recommendation else recommendation
    if rec_result:
        layouts["recommendation"] = recommendation_layout(index, rec_result)
    if plan is not None:
        layouts["plan"] = plan_layout(index, plan, headroom=headroom, min_prefix=min_prefix)

    evals: dict[str, dict[str, Any] | None] = {k: None for k in LAYOUTS}
    facts = Facts(graph)
    for label, lay in layouts.items():
        evals[label] = evaluate(graph, index, lay, prob, max_links=max_links, facts=facts)
        if max_links:
            del evals[label]["firewall_rules"]
    cur = layouts["current"]

    def _moved(lay: Layout, ip: str) -> bool:  # re-addressed = different network, not just a new name
        a, b = _net(lay.cidrs.get(lay.subnet_of[ip])), _net(cur.cidrs.get(cur.subnet_of[ip]))
        return lay.subnet_of[ip] != cur.subnet_of[ip] if a is None or b is None else a != b

    for label, lay in layouts.items():
        evals[label]["metrics"]["endpoints_moved"] = sum(1 for ip in lay.subnet_of if _moved(lay, ip))

    # movable items
    pair_flows, crossing = _pair_flows(graph, index, layouts)
    traffic: Counter = Counter()
    for (ka, kb), c in pair_flows.items():
        traffic[ka] += c
        if kb != ka:
            traffic[kb] += c
    items: dict[str, dict[str, Any]] = {}
    assignments = (plan or {}).get("assignments") or {}
    for ip in sorted(index):
        ep = index[ip]
        it = items.setdefault(ep["key"], {
            "key": ep["key"], "label": ep["application"] or ep["label"], "application": ep["application"],
            "zones": Counter(), "environments": Counter(), "endpoint_count": 0, "ips": [],
            "flows": int(round(traffic.get(ep["key"], 0.0))),
            "assigned": assignments.get(ep["key"]), "overrides": {}, "endpoints": [],
            **{label: Counter() for label in layouts},
        })
        it["endpoint_count"] += 1
        it["ips"].append(ip)
        it["zones"][_zone(ep)] += 1
        if ep.get("environment"):
            it["environments"][str(ep["environment"])] += 1
        for label, lay in layouts.items():
            it[label][lay.subnet_of[ip]] += 1
        if assignments.get(f"ip:{ip}"):
            it["overrides"][ip] = assignments[f"ip:{ip}"]
        if ep["application"] and len(it["endpoints"]) < MAX_ENDPOINT_ROWS:
            # per-server rows so single servers can be moved (an ip: assignment overrides the app's)
            it["endpoints"].append({
                "ip": ip, "key": f"ip:{ip}", "label": ep["label"], "server_type": ep.get("server_type"),
                "zone": ep.get("zone"), "environment": ep.get("environment"),
                "assigned": assignments.get(f"ip:{ip}"),
                **{label: lay.subnet_of[ip] for label, lay in layouts.items()},
            })
    nodes = []
    for it in sorted(items.values(), key=lambda x: (-x["flows"], x["label"])):
        row = {k: v for k, v in it.items() if k not in ("zones", "environments", *layouts)}
        row["zone"] = it["zones"].most_common(1)[0][0] if it["zones"] else None
        row["environment"] = it["environments"].most_common(1)[0][0] if it["environments"] else None
        row["ips"] = it["ips"][:50]
        for label in LAYOUTS:
            row[label] = [{"subnet": s, "endpoints": n} for s, n in it[label].most_common()] if label in layouts else None
        nodes.append(row)

    labels = {k: v["label"] for k, v in items.items()}
    crossing_pairs = [k for k, by_layout in crossing.items() if any(int(round(c)) for c in by_layout)]
    top = heapq.nsmallest(MAX_PAIRS, crossing_pairs, key=lambda k: (-int(round(pair_flows[k])), labels.get(k[0], k[0]), labels.get(k[1], k[1])))
    details = _pair_details(graph, index, layouts, top)
    pairs = []
    for ka, kb in top:
        services, subnets = details[(ka, kb)]
        by_layout = dict(zip(layouts, crossing[(ka, kb)]))
        pairs.append({
            "source": labels.get(ka, ka), "target": labels.get(kb, kb), "source_key": ka, "target_key": kb,
            "flows": int(round(pair_flows[(ka, kb)])),
            "services": [firewall_service_label(pr, port) for (pr, port), _ in services.most_common(3)],
            **{label: {"crossing": int(round(by_layout[label])), "subnets": [k for k, _ in subnets[label].most_common(3)]}
               if label in layouts else None for label in LAYOUTS},
        })
    return {"layouts": evals, "nodes": nodes, "pairs": pairs, "pair_count": len(crossing_pairs),
            "endpoint_count": len(index), "notes": list(prob.notes)}


def _internal_edges(graph: dict, index: dict[str, dict[str, Any]]) -> Iterator[tuple[dict, str, str]]:
    """(edge, source address, destination address) of the edges between endpoints."""
    ip_of = {ep["node"]: ip for ip, ep in index.items()}
    for e in graph.get("edges", []):
        si, ti = ip_of.get(str(e["source"])), ip_of.get(str(e["target"]))
        if si and ti:
            yield e, si, ti


def _pair_flows(graph: dict, index: dict[str, dict[str, Any]], layouts: dict[str, Layout]
                ) -> tuple[dict[tuple[str, str], float], dict[tuple[str, str], list[float]]]:
    """Flows per pair of movable items, and for the pairs that cross a subnet anywhere the crossing flows per layout."""
    flows: dict[tuple[str, str], float] = defaultdict(float)
    crossing: dict[tuple[str, str], list[float]] = {}
    places = [lay.subnet_of for lay in layouts.values()]
    for e, si, ti in _internal_edges(graph, index):
        pair, c = (index[si]["key"], index[ti]["key"]), float(e.get("flows") or 0)
        flows[pair] += c
        for i, subnet_of in enumerate(places):
            if subnet_of[si] != subnet_of[ti]:
                if pair not in crossing:
                    crossing[pair] = [0.0] * len(places)
                crossing[pair][i] += c
    return flows, crossing


def _pair_details(graph: dict, index: dict[str, dict[str, Any]], layouts: dict[str, Layout], pairs: list[tuple[str, str]]
                  ) -> dict[tuple[str, str], tuple[Counter, dict[str, Counter]]]:
    """Services, and per layout the subnets crossed, of a few pairs (there can be hundreds of thousands)."""
    out = {pair: (Counter(), {label: Counter() for label in layouts}) for pair in pairs}
    for e, si, ti in _internal_edges(graph, index):
        found = out.get((index[si]["key"], index[ti]["key"]))
        if found is None:
            continue
        for sv in e.get("services") or []:
            found[0][(_proto(sv.get("protocol")), _port(sv.get("port")))] += float(sv.get("flows") or 0)
        for label, lay in layouts.items():
            sa, sb = lay.subnet_of[si], lay.subnet_of[ti]
            if sa != sb:
                found[1][label][f"{sa} → {sb}"] += float(e.get("flows") or 0)
    return out


def firewall_service_label(proto: str, port: int | None) -> str:
    return proto if port is None else f"{proto}/{port}"


def seed_plan(graph: dict, source: str = "current", recommendation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Starting ``subnets`` + ``assignments`` for a new plan.

    * ``current``: today's subnets are listed (named by CIDR), nothing assigned (= no change).
    * ``recommendation``: the recommendation's subnets and CIDRs; each application is assigned to its
      proposed subnet (applications the optimizer split are assigned per endpoint).
    * ``empty``: no subnets, no assignments.
    """
    index = endpoint_index(graph)
    if source == "empty":
        return {"subnets": [], "assignments": {}}
    if source == "current":
        cur: Counter = Counter()
        zones: dict[str, Counter] = defaultdict(Counter)
        for ep in index.values():
            if ep.get("subnet"):
                cur[str(ep["subnet"])] += 1
                zones[str(ep["subnet"])][_zone(ep)] += 1
        subnets = [{"name": sn, "cidr": sn, "zone": zones[sn].most_common(1)[0][0]} for sn in sorted(cur)]
        return {"subnets": subnets, "assignments": {}}
    if source == "recommendation":
        result = (recommendation or {}).get("result") if recommendation and "result" in recommendation else recommendation
        if not result:
            raise PlanError("seed 'recommendation' needs a completed recommendation")
        lay = recommendation_layout(index, result)
        subnets = [{"name": s["name"], "cidr": s.get("cidr"), "zone": s.get("zone"), "environment": s.get("environment")}
                   for s in result.get("subnets") or []]
        by_key: dict[str, set[str]] = defaultdict(set)
        for ip, ep in index.items():
            if lay.kind.get(lay.subnet_of[ip]) == "proposed":
                by_key[ep["key"]].add(lay.subnet_of[ip])
        assignments: dict[str, str] = {}
        for ip, ep in sorted(index.items()):
            sns = by_key.get(ep["key"])
            if not sns or lay.kind.get(lay.subnet_of[ip]) != "proposed":
                continue
            if len(sns) == 1:
                assignments[ep["key"]] = next(iter(sns))
            else:
                assignments[f"ip:{ip}"] = lay.subnet_of[ip]
        return {"subnets": subnets, "assignments": assignments}
    raise PlanError(f"unknown seed {source!r} (current, recommendation, empty)")


__all__ = [
    "LAYOUTS",
    "PlanError",
    "compare",
    "current_layout",
    "endpoint_index",
    "evaluate",
    "plan_layout",
    "recommendation_layout",
    "seed_plan",
]
