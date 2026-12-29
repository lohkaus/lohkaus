"""Regions: admin-defined address ranges mapped to data centres and private / public cloud regions,
the traffic between them, and region migrations that re-subnet what moves (pure core, no DB access).

A *region* is a place workloads run::

    {"name": "azure-swedencentral", "kind": "public-cloud", "provider": "azure",
     "location": "swedencentral", "ranges": [{"cidr": "10.100.0.0/16", "description": "hub + spokes"}]}

``kind`` is ``on-prem`` (own data centre), ``private-cloud`` (VMware, OpenStack, Nutanix...) or
``public-cloud`` (Azure, AWS, GCP...). Ranges can be private (RFC 1918...) or public addresses. An
address belongs to the region of the most specific range that contains it; addresses outside every
range have no region.

Migration
---------
:func:`migrate` moves a selection of endpoints (a source region, applications, single servers) into a
target region and *refactors their subnets* on the way: the moved endpoints get new subnets carved
from the target region's ranges (around everything already in use there), so the old addressing is
not simply copied. Strategies:

* ``keep`` - one new subnet per current subnet (same grouping, new addresses, right-sized), named
  ``from-<old CIDR>``;
* ``zone`` - one subnet per environment + zone (consolidates a sprawl of legacy VLANs);
* ``recommendation`` - the subnets of a subnet recommendation (the optimizer's traffic-based design).

The result lists the new subnets, a per-server address plan (old IP -> new subnet and a proposed new
IP), how cross-region traffic changes (dependencies left behind in the old region become cross-region
traffic) and which applications that stay behind talk most to what moves. ``plan`` is a ready
re-subnet plan (see ``analysis/plans.py``) of the target layout, so it can be refined in the plan
editor and turned into firewall rules.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from collections import Counter, defaultdict
from typing import Any, Iterable

from .plans import _allocate, _required_prefix, endpoint_index, recommendation_layout

KINDS = ("on-prem", "private-cloud", "public-cloud")
STRATEGIES = ("keep", "zone", "recommendation")
UNMAPPED = "(no region)"
# Addresses skipped at the start of a new subnet before the first proposed host address:
# Azure and AWS reserve .0-.3 (network, gateway, DNS); elsewhere .0 network and .1 gateway.
FIRST_HOST_OFFSET = {"public-cloud": 4}
DEFAULT_FIRST_HOST_OFFSET = 2
MAX_ROWS = 500
MAX_SERVICES = 5
MAX_SERVERS = 10000
MOVE_FIELDS = ("ip", "label", "application", "zone", "environment", "current_region", "current_subnet",
               "target_region", "target_subnet", "target_cidr", "new_ip")


class RegionError(ValueError):
    """Invalid region / migration input."""


def _net(cidr: Any) -> ipaddress._BaseNetwork | None:
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        return None


def _ip(value: Any) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def _neighbourhood(addr: ipaddress._BaseAddress) -> str:
    """The /24 (IPv6: /64) around an address: what to look at when no region range covers it."""
    return str(ipaddress.ip_network((addr, 24 if addr.version == 4 else 64), strict=False))


# --------------------------------------------------------------------------- matching


class RegionMatcher:
    """Address -> region name, most specific range first (one lookup per prefix length in use)."""

    def __init__(self, regions: Iterable[dict[str, Any]]):
        # version -> prefix length -> network address -> (network, region name)
        tables: dict[int, dict[int, dict[int, tuple[ipaddress._BaseNetwork, str]]]] = {4: {}, 6: {}}
        for r in sorted(regions, key=lambda x: str(x["name"])):
            for rg in r.get("ranges") or []:
                n = _net(rg.get("cidr") if isinstance(rg, dict) else rg)
                if n is not None:
                    tables[n.version].setdefault(n.prefixlen, {}).setdefault(int(n.network_address), (n, str(r["name"])))
        self._tables = {v: sorted(t.items(), reverse=True) for v, t in tables.items()}
        self._cache: dict[str, tuple[ipaddress._BaseNetwork, str] | None] = {}

    def _find(self, addr: ipaddress._BaseAddress, max_prefix: int) -> tuple[ipaddress._BaseNetwork, str] | None:
        value, bits = int(addr), addr.max_prefixlen
        for prefix, table in self._tables[addr.version]:
            if prefix <= max_prefix:
                hit = table.get(value >> (bits - prefix) << (bits - prefix))
                if hit is not None:
                    return hit
        return None

    def _lookup(self, ip: Any) -> tuple[ipaddress._BaseNetwork, str] | None:
        key = str(ip)
        if key not in self._cache:
            addr = _ip(key)
            self._cache[key] = self._find(addr, addr.max_prefixlen) if addr is not None else None
        return self._cache[key]

    def region_of(self, ip: Any) -> str | None:
        hit = self._lookup(ip)
        return hit[1] if hit else None

    def range_of(self, ip: Any) -> str | None:
        hit = self._lookup(ip)
        return str(hit[0]) if hit else None

    def region_of_subnet(self, cidr: Any) -> str | None:
        """The region of the most specific range that contains the whole subnet."""
        n = _net(cidr)
        hit = self._find(n.network_address, n.prefixlen) if n is not None else None
        return hit[1] if hit else None


def _net_order(cidr: str) -> tuple:
    n = _net(cidr)
    return (n.version, int(n.network_address), n.prefixlen, "") if n is not None else (9, 0, 0, cidr)


def _node_ip(n: dict[str, Any]) -> str | None:
    return n.get("ip") or (n.get("ips") or [None])[0]


def _services(counter: Counter) -> list[dict[str, Any]]:
    return [{"protocol": p, "port": port, "connections": c}
            for (p, port), c in sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0][0]), kv[0][1] if kv[0][1] is not None else -1))[:MAX_SERVICES]]


def _add_services(counter: Counter, edge: dict[str, Any]) -> None:
    for s in edge.get("services") or []:
        counter[(s.get("protocol"), s.get("port"))] += s.get("connections") or 0


def _region_meta(r: dict[str, Any]) -> dict[str, Any]:
    return {"name": r["name"], "kind": r.get("kind"), "provider": r.get("provider"), "location": r.get("location")}


# --------------------------------------------------------------------------- overview


def overview(regions: list[dict[str, Any]], graph: dict[str, Any],
             subnets: Iterable[dict[str, Any]] = ()) -> dict[str, Any]:
    """Endpoints, applications and subnets per region, and the traffic between regions.

    ``graph`` is an endpoint-level flow graph (``GET /api/v1/graph?level=endpoint``) that also holds the
    inventory's servers without flows as nodes without edges. ``subnets`` are the known subnets
    (``{"cidr", "environment", "description"}``, imported or mapped by hand): they are listed next to the
    subnets the servers are in, also when they hold no servers.
    """
    matcher = RegionMatcher(regions)
    nodes = {str(n["id"]): n for n in graph.get("nodes", []) if n.get("type") != "group"}
    region_of_node: dict[str, str] = {}
    stats: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "endpoints": 0, "external_endpoints": 0, "applications": set(), "subnets": set(),
        "connections_within": 0, "bytes_within": 0, "connections_out": 0, "connections_in": 0, "bytes_out": 0, "bytes_in": 0})
    range_counts: Counter = Counter()
    subnet_regions: dict[str, Counter] = defaultdict(Counter)
    app_regions: dict[str, Counter] = defaultdict(Counter)
    subnet_envs: dict[tuple[str, str], Counter] = defaultdict(Counter)
    unmapped_subnets: Counter = Counter()
    unmapped_servers: list[tuple[ipaddress._BaseAddress, dict[str, Any]]] = []
    for nid, n in nodes.items():
        ip = _node_ip(n)
        reg = matcher.region_of(ip) if ip else None
        name = reg or UNMAPPED
        region_of_node[nid] = name
        s = stats[name]
        if n.get("type") == "external":
            s["external_endpoints"] += 1
        else:
            s["endpoints"] += 1
            addr = _ip(ip) if reg is None else None
            if addr is not None:
                unmapped_servers.append((addr, n))
            if n.get("application"):
                s["applications"].add(n["application"])
                app_regions[n["application"]][name] += 1
            if n.get("subnet"):
                s["subnets"].add(n["subnet"])
                subnet_regions[n["subnet"]][name] += 1
                if n.get("environment"):
                    subnet_envs[(name, n["subnet"])][n["environment"]] += 1
                if reg is None:
                    unmapped_subnets[n["subnet"]] += 1
        if reg is not None:
            rng = matcher.range_of(ip)
            if rng:
                range_counts[(reg, rng)] += 1

    known: dict[str, dict[str, Any]] = {}
    for sn in subnets:
        cur = known.setdefault(str(sn["cidr"]), {})
        cur.update({k: sn[k] for k in ("environment", "description") if sn.get(k) and not cur.get(k)})
    for cidr in known:
        stats[matcher.region_of_subnet(cidr) or UNMAPPED]["subnets"].add(cidr)
    subnet_rows = []
    for name, s in stats.items():
        for cidr in s["subnets"]:
            envs = subnet_envs.get((name, cidr)) or Counter()
            own = known.get(cidr) or {}
            subnet_rows.append({
                "cidr": cidr, "region": None if name == UNMAPPED else name, "mapped": cidr in known,
                "environment": own.get("environment"), "description": own.get("description"),
                "server_environments": [{"environment": k, "endpoints": v} for k, v in envs.most_common()],
                "endpoints": subnet_regions[cidr][name] if cidr in subnet_regions else 0})
    subnet_rows.sort(key=lambda x: _net_order(x["cidr"]))

    pairs: dict[tuple[str, str], dict[str, Any]] = {}
    total = cross = cross_bytes = 0
    for e in graph.get("edges", []):
        a, b = region_of_node.get(str(e["source"])), region_of_node.get(str(e["target"]))
        if a is None or b is None:
            continue
        c, by = e.get("connections") or 0, e.get("bytes") or 0
        total += c
        if a == b:
            stats[a]["connections_within"] += c
            stats[a]["bytes_within"] += by
            continue
        cross += c
        cross_bytes += by
        stats[a]["connections_out"] += c
        stats[a]["bytes_out"] += by
        stats[b]["connections_in"] += c
        stats[b]["bytes_in"] += by
        p = pairs.setdefault((a, b), {"source": a, "target": b, "connections": 0, "bytes": 0, "edges": 0,
                                      "services": Counter()})
        p["connections"] += c
        p["bytes"] += by
        p["edges"] += 1
        _add_services(p["services"], e)

    def region_row(r: dict[str, Any] | None, name: str) -> dict[str, Any]:
        s = stats.get(name) or stats[name]
        row = _region_meta(r) if r else {"name": name, "kind": None, "provider": None, "location": None}
        row.update({k: (len(v) if isinstance(v, set) else v) for k, v in s.items()})
        if r:
            row["ranges"] = [{"cidr": rg.get("cidr"), "description": rg.get("description"),
                              "endpoints": range_counts.get((name, str(_net(rg.get("cidr")))), 0)}
                             for rg in r.get("ranges") or []]
        return row

    rows = [region_row(r, r["name"]) for r in regions]
    unmapped = region_row(None, UNMAPPED) if UNMAPPED in stats else None
    if unmapped is not None:
        unmapped["top_subnets"] = [{"subnet": sn, "endpoints": c} for sn, c in unmapped_subnets.most_common(20)]
        unmapped_servers.sort(key=lambda x: (x[0].version, int(x[0])))
        networks = Counter(_neighbourhood(a) for a, _ in unmapped_servers)
        unmapped["networks"] = [{"cidr": net, "endpoints": c} for net, c in networks.most_common(MAX_ROWS)]
        unmapped["servers"] = [{"ip": str(a), "label": n.get("label"), "application": n.get("application"),
                                "environment": n.get("environment"), "subnet": n.get("subnet"),
                                "network": _neighbourhood(a)} for a, n in unmapped_servers[:MAX_SERVERS]]
    matrix = sorted(({**{k: v for k, v in p.items() if k != "services"}, "services": _services(p["services"])}
                     for p in pairs.values()), key=lambda p: (-p["connections"], p["source"], p["target"]))
    spanning_subnets = sorted(({"subnet": sn, "regions": [{"region": k, "endpoints": v} for k, v in c.most_common()]}
                               for sn, c in subnet_regions.items() if len(c) > 1), key=lambda x: x["subnet"])
    spanning_apps = sorted(({"application": a, "regions": [{"region": k, "endpoints": v} for k, v in c.most_common()]}
                            for a, c in app_regions.items() if len(c) > 1), key=lambda x: x["application"])
    warnings = []
    if spanning_subnets:
        warnings.append(f"{len(spanning_subnets)} current subnet(s) span more than one region: check the region ranges")
    return {
        "regions": rows,
        "unmapped": unmapped,
        "subnets": subnet_rows,
        "matrix": matrix[:MAX_ROWS],
        "spanning_subnets": spanning_subnets[:MAX_ROWS],
        "spanning_applications": spanning_apps[:MAX_ROWS],
        "summary": {
            "regions": len(regions),
            "endpoints": sum(s["endpoints"] for s in stats.values()),
            "unmapped_endpoints": stats[UNMAPPED]["endpoints"] if UNMAPPED in stats else 0,
            "connections": total, "cross_region_connections": cross, "cross_region_bytes": cross_bytes,
        },
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- migration


def normalize_options(options: dict[str, Any] | None) -> dict[str, Any]:
    o = dict(options or {})
    strategy = o.get("strategy") or "keep"
    if strategy not in STRATEGIES:
        raise RegionError(f"strategy must be one of {', '.join(STRATEGIES)}")
    try:
        headroom = float(o.get("headroom", 0.5) if o.get("headroom") is not None else 0.5)
        min_prefix = int(o.get("min_prefix", 28) if o.get("min_prefix") is not None else 28)
    except (TypeError, ValueError) as exc:
        raise RegionError("headroom must be a number and min_prefix an integer") from exc
    if not 0 <= headroom <= 10:
        raise RegionError("headroom must be between 0 and 10")
    if not 8 <= min_prefix <= 30:
        raise RegionError("min_prefix must be between 8 and 30")
    return {
        "target_region": str(o.get("target_region") or "").strip(),
        "source_region": str(o.get("source_region") or "").strip() or None,
        "applications": [str(a) for a in o.get("applications") or [] if str(a).strip()],
        "ips": [str(i).strip() for i in o.get("ips") or [] if str(i).strip()],
        "strategy": strategy,
        "headroom": headroom,
        "min_prefix": min_prefix,
        "target_ranges": [str(c).strip() for c in o.get("target_ranges") or [] if str(c).strip()],
        "name": str(o.get("name") or "").strip() or None,
    }


def _most_common(values: Iterable[Any]) -> Any:
    c = Counter(v for v in values if v)
    return c.most_common(1)[0][0] if c else None


def _label(ep: dict[str, Any] | None, nid: str) -> str:
    if not ep:
        return nid.split(":", 1)[-1]
    return ep.get("application") or ep.get("label") or ep["ip"]


def migrate(
    regions: list[dict[str, Any]],
    graph: dict[str, Any],
    options: dict[str, Any] | None,
    recommendation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Plan moving endpoints into ``options['target_region']`` with refactored subnets (see module doc)."""
    opts = normalize_options(options)
    by_name = {r["name"]: r for r in regions}
    target = by_name.get(opts["target_region"])
    if target is None:
        raise RegionError(f"target region {opts['target_region']!r} not found" if opts["target_region"]
                          else "pick a target region")
    if opts["source_region"] and opts["source_region"] not in by_name and opts["source_region"] != UNMAPPED:
        raise RegionError(f"source region {opts['source_region']!r} not found")
    if opts["source_region"] == target["name"]:
        raise RegionError("source and target region are the same")
    if not (opts["source_region"] or opts["applications"] or opts["ips"]):
        raise RegionError("pick a source region, applications or servers to migrate")
    if opts["strategy"] == "recommendation" and not recommendation:
        raise RegionError("strategy 'recommendation' needs a completed recommendation")

    ranges = [n for n in (_net(rg.get("cidr")) for rg in target.get("ranges") or []) if n is not None]
    if opts["target_ranges"]:
        wanted = {_net(c) for c in opts["target_ranges"]}
        if None in wanted:
            raise RegionError("invalid CIDR in target_ranges")
        picked = [n for n in ranges if n in wanted]
        extra = [n for n in wanted if n not in ranges and not any(n.subnet_of(r) for r in ranges if r.version == n.version)]
        if extra:
            raise RegionError(f"{extra[0]} is not inside the ranges of region {target['name']!r}")
        ranges = picked + sorted((n for n in wanted if n not in ranges), key=str)
    if not ranges:
        raise RegionError(f"region {target['name']!r} has no address ranges to allocate subnets from")

    matcher = RegionMatcher(regions)
    index = endpoint_index(graph)
    region_of = {ip: (matcher.region_of(ip) or UNMAPPED) for ip in index}
    apps = set(opts["applications"])
    ips = set(opts["ips"])
    unknown_ips = sorted(ips - set(index))
    warnings: list[str] = []
    if unknown_ips:
        warnings.append(f"{len(unknown_ips)} server(s) not in the inventory: {', '.join(unknown_ips[:5])}")
    known_apps = {ep["application"] for ep in index.values() if ep.get("application")}
    if apps - known_apps:
        warnings.append(f"application(s) without known servers: {', '.join(sorted(apps - known_apps)[:5])}")

    selected: list[str] = []
    already = 0
    for ip in sorted(index, key=lambda x: (_ip(x).version, int(_ip(x))) if _ip(x) else (9, 0)):
        ep = index[ip]
        if opts["source_region"] and region_of[ip] != opts["source_region"]:
            continue
        if (apps or ips) and not (ip in ips or (ep.get("application") in apps)):
            continue
        if region_of[ip] == target["name"]:
            already += 1
            continue
        selected.append(ip)
    if already:
        warnings.append(f"{already} selected endpoint(s) are already in {target['name']} and stay where they are")
    if not selected:
        raise RegionError("nothing to migrate: the selection has no endpoints outside the target region")
    moved = set(selected)
    with_traffic = {str(e[k]) for e in graph.get("edges", []) for k in ("source", "target")}
    idle = sum(1 for ip in selected if index[ip]["node"] not in with_traffic)
    if idle:
        warnings.append(f"{idle} moving server(s) have no allowed traffic in the flow data; their dependencies are unknown")

    # ---- group the moved endpoints into target subnets
    rec_lay = recommendation_layout(index, recommendation) if opts["strategy"] == "recommendation" else None
    group_of: dict[str, str] = {}
    groups: dict[str, dict[str, Any]] = {}

    def put(ip: str, name: str, zone: Any = None, env: Any = None) -> None:
        g = groups.setdefault(name, {"members": [], "zone": zone, "environment": env, "from": Counter()})
        g["members"].append(ip)
        g["from"][index[ip].get("subnet") or "(none)"] += 1
        group_of[ip] = name

    for ip in selected:
        ep = index[ip]
        if rec_lay is not None:
            sn = rec_lay.subnet_of.get(ip)
            if sn and rec_lay.kind.get(sn) == "proposed":
                meta = rec_lay.meta.get(sn) or {}
                put(ip, sn, meta.get("zone"), meta.get("environment"))
                continue
        if opts["strategy"] == "zone":
            zone = ep.get("zone") or "default"
            env = ep.get("environment")
            put(ip, f"{env}-{zone}" if env else zone, zone, env)
        else:
            put(ip, f"from-{ep['subnet']}" if ep.get("subnet") else f"no-subnet-{ep.get('zone') or 'default'}")
    for name, g in groups.items():
        g["zone"] = g["zone"] or _most_common(index[ip].get("zone") for ip in g["members"])
        g["environment"] = g["environment"] or _most_common(index[ip].get("environment") for ip in g["members"])
    if rec_lay is not None:
        missing = sum(1 for ip in selected if rec_lay.kind.get(rec_lay.subnet_of.get(ip, "")) != "proposed")
        if missing:
            warnings.append(f"{missing} endpoint(s) are not in the recommendation; they keep their current grouping")

    # ---- allocate CIDRs from the target ranges, around everything already there
    taken: list[ipaddress._BaseNetwork] = []
    for ep in index.values():
        n = _net(ep.get("subnet"))
        if n is not None and n not in taken and any(n.version == r.version and n.overlaps(r) for r in ranges):
            taken.append(n)
    for n in graph.get("nodes", []):
        a = _ip(_node_ip(n)) if n.get("type") != "group" else None
        if a is not None and str(a) not in moved and any(a.version == r.version and a in r for r in ranges):
            taken.append(ipaddress.ip_network(a))
    taken = [n for v in (4, 6) for n in ipaddress.collapse_addresses(t for t in taken if t.version == v)]
    order = sorted(groups, key=lambda nm: (-len(groups[nm]["members"]), nm))
    cidrs: dict[str, ipaddress._BaseNetwork | None] = {}
    for name in order:
        members = groups[name]["members"]
        version = _ip(members[0]).version
        hit = None
        for base in (r for r in ranges if r.version == version):
            pfx = _required_prefix(len(members), base, opts["headroom"], opts["min_prefix"])
            hit = _allocate(base, pfx, taken)
            if hit is not None:
                break
        cidrs[name] = hit
        if hit is None:
            warnings.append(f"no free block left in {target['name']} for {name} ({len(members)} endpoints); "
                            "add a range to the region or lower the headroom")
        else:
            taken.append(hit)

    offset = FIRST_HOST_OFFSET.get(target.get("kind") or "", DEFAULT_FIRST_HOST_OFFSET)
    new_ip: dict[str, str | None] = {}
    for name, g in groups.items():
        net = cidrs.get(name)
        for i, ip in enumerate(g["members"]):
            if net is None:
                new_ip[ip] = None
                continue
            cand = net.network_address + offset + i
            last = net.broadcast_address - (1 if net.version == 4 else 0)
            new_ip[ip] = str(cand) if cand < last else None

    subnets = []
    def net_key(nm: str) -> tuple:
        n = cidrs[nm]
        return (0, n.version, int(n.network_address), nm) if n is not None else (1, 0, 0, nm)

    for name in sorted(groups, key=net_key):
        g, net = groups[name], cidrs[name]
        subnets.append({
            "name": name, "cidr": str(net) if net else None, "zone": g["zone"], "environment": g["environment"],
            "endpoints": len(g["members"]),
            "capacity": (net.num_addresses - offset - (1 if net.version == 4 else 0)) if net else 0,
            "range": next((str(r) for r in ranges if net is not None and r.version == net.version and net.subnet_of(r)), None),
            "from_subnets": [{"subnet": k, "endpoints": v} for k, v in g["from"].most_common()],
            "applications": sorted({index[ip]["application"] for ip in g["members"] if index[ip].get("application")}),
        })

    moves = []
    for ip in selected:
        ep = index[ip]
        name = group_of[ip]
        moves.append({"ip": ip, "label": ep.get("label"), "application": ep.get("application"), "zone": ep.get("zone"),
                      "environment": ep.get("environment"), "current_region": region_of[ip],
                      "current_subnet": ep.get("subnet"), "target_region": target["name"], "target_subnet": name,
                      "target_cidr": str(cidrs[name]) if cidrs.get(name) else None, "new_ip": new_ip.get(ip)})

    # ---- traffic before / after
    node_ip: dict[str, str | None] = {}
    for n in graph.get("nodes", []):
        if n.get("type") != "group":
            node_ip[str(n["id"])] = _node_ip(n)
    ep_by_node = {ep["node"]: ep for ep in index.values()}

    def region_before(nid: str) -> str:
        ip = node_ip.get(nid)
        if not ip:
            return UNMAPPED
        return region_of.get(ip) or matcher.region_of(ip) or UNMAPPED

    def region_after(nid: str) -> str:
        return target["name"] if node_ip.get(nid) in moved else region_before(nid)

    before = {"cross_region_connections": 0, "cross_region_bytes": 0}
    after = {"cross_region_connections": 0, "cross_region_bytes": 0}
    matrix_after: dict[tuple[str, str], dict[str, Any]] = {}
    left_behind: dict[tuple[str, str, str], dict[str, Any]] = {}
    now_local = {"connections": 0, "bytes": 0, "edges": 0}
    peers: dict[str, dict[str, Any]] = {}
    moved_conns = 0
    for e in graph.get("edges", []):
        s, t = str(e["source"]), str(e["target"])
        if s not in node_ip or t not in node_ip:
            continue
        c, by = e.get("connections") or 0, e.get("bytes") or 0
        rb_s, rb_t, ra_s, ra_t = region_before(s), region_before(t), region_after(s), region_after(t)
        if rb_s != rb_t:
            before["cross_region_connections"] += c
            before["cross_region_bytes"] += by
        if ra_s != ra_t:
            after["cross_region_connections"] += c
            after["cross_region_bytes"] += by
            p = matrix_after.setdefault((ra_s, ra_t), {"source": ra_s, "target": ra_t, "connections": 0, "bytes": 0, "edges": 0})
            p["connections"] += c
            p["bytes"] += by
            p["edges"] += 1
        sm, tm = node_ip[s] in moved, node_ip[t] in moved
        if not (sm or tm):
            continue
        moved_conns += c
        if rb_s != rb_t and ra_s == ra_t:
            now_local["connections"] += c
            now_local["bytes"] += by
            now_local["edges"] += 1
        if sm != tm and ra_s != ra_t and rb_s == rb_t:
            mv, peer = (s, t) if sm else (t, s)
            mv_ep, peer_ep = ep_by_node.get(mv), ep_by_node.get(peer)
            key = (_label(mv_ep, mv), _label(peer_ep, peer), region_after(peer))
            row = left_behind.setdefault(key, {"moved": key[0], "peer": key[1], "peer_region": key[2],
                                               "peer_external": peer_ep is None, "direction": set(),
                                               "connections": 0, "bytes": 0, "services": Counter()})
            row["connections"] += c
            row["bytes"] += by
            row["direction"].add("out" if sm else "in")
            _add_services(row["services"], e)
        if sm != tm:
            peer = t if sm else s
            peer_ep = ep_by_node.get(peer)
            if peer_ep is not None:  # internal endpoint that stays: a candidate to move along
                k = peer_ep.get("application") and f"app:{peer_ep['application']}" or f"ip:{peer_ep['ip']}"
                row = peers.setdefault(k, {"key": k, "label": _label(peer_ep, peer), "application": peer_ep.get("application"),
                                           "region": region_before(peer), "connections": 0, "bytes": 0, "endpoints": set()})
                row["connections"] += c
                row["bytes"] += by
                row["endpoints"].add(peer_ep["ip"])

    left = sorted(({**{k: v for k, v in r.items() if k not in ("services", "direction")},
                    "direction": "both" if len(r["direction"]) > 1 else next(iter(r["direction"])),
                    "services": _services(r["services"])} for r in left_behind.values()),
                  key=lambda r: (-r["connections"], r["moved"], r["peer"]))
    suggestions = sorted(({**{k: v for k, v in r.items() if k != "endpoints"}, "endpoints": len(r["endpoints"])}
                          for r in peers.values()), key=lambda r: (-r["connections"], r["label"]))

    # ---- the target layout as a re-subnet plan
    app_targets: dict[str, set[str]] = defaultdict(set)
    app_total: Counter = Counter()
    for ip, ep in index.items():
        if ep.get("application"):
            app_total[ep["application"]] += 1
            if ip in moved:
                app_targets[ep["application"]].add(group_of[ip])
    assignments: dict[str, str] = {}
    for ip in selected:
        ep = index[ip]
        a = ep.get("application")
        if a and len(app_targets[a]) == 1 and sum(1 for x in selected if index[x].get("application") == a) == app_total[a]:
            assignments[f"app:{a}"] = group_of[ip]
        else:
            assignments[f"ip:{ip}"] = group_of[ip]
    plan_name = opts["name"] or f"Migrate to {target['name']}"
    plan = {
        "name": plan_name,
        "description": (f"Region migration to {target['name']} ({opts['strategy']} strategy): "
                        f"{len(selected)} endpoint(s) in {len(groups)} new subnet(s)."),
        "base_cidr": str(ranges[0]),
        "subnets": [{"name": s["name"], "cidr": s["cidr"], "zone": s["zone"], "environment": s["environment"],
                     "description": f"{target['name']}: {s['endpoints']} endpoint(s) from "
                                    + ", ".join(f["subnet"] for f in s["from_subnets"][:4])
                                    + (" ..." if len(s["from_subnets"]) > 4 else "")} for s in subnets],
        "assignments": assignments,
    }

    old_subnets = {index[ip].get("subnet") for ip in selected if index[ip].get("subnet")}
    return {
        "target": {**_region_meta(target), "ranges": [str(r) for r in ranges]},
        "source_region": opts["source_region"],
        "options": opts,
        "summary": {
            "endpoints": len(selected),
            "applications": len({index[ip]["application"] for ip in selected if index[ip].get("application")}),
            "old_subnets": len(old_subnets),
            "new_subnets": len(groups),
            "unallocated_subnets": sum(1 for n in cidrs.values() if n is None),
            "addresses_allocated": sum(cidrs[n].num_addresses for n in cidrs if cidrs[n] is not None),
            "connections_touching_moved": moved_conns,
            "cross_region_before": before["cross_region_connections"],
            "cross_region_after": after["cross_region_connections"],
            "cross_region_bytes_before": before["cross_region_bytes"],
            "cross_region_bytes_after": after["cross_region_bytes"],
            "now_local_connections": now_local["connections"],
            "left_behind_connections": sum(r["connections"] for r in left),
            "first_host_offset": offset,
        },
        "subnets": subnets,
        "moves": moves,
        "left_behind": left[:MAX_ROWS],
        "now_local": now_local,
        "matrix_after": sorted(matrix_after.values(), key=lambda p: (-p["connections"], p["source"], p["target"]))[:MAX_ROWS],
        "suggestions": suggestions[:50],
        "plan": plan,
        "warnings": warnings,
    }


def moves_csv(result: dict[str, Any]) -> str:
    """The per-server address plan of a :func:`migrate` result as CSV."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(MOVE_FIELDS), extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for m in result.get("moves") or []:
        w.writerow({k: ("" if m.get(k) is None else m.get(k)) for k in MOVE_FIELDS})
    return buf.getvalue()


__all__ = ["KINDS", "STRATEGIES", "UNMAPPED", "RegionError", "RegionMatcher", "migrate", "moves_csv", "overview"]
