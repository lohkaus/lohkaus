"""Risk scoring (pure, no DB access).

* **Risky crossings**: observed allowed traffic on ports ransomware and attackers use to move laterally
  (SMB, RDP, WinRM, SSH, Telnet, RPC, NetBIOS, VNC, FTP) that crosses an environment, zone or subnet
  border, or comes from outside. Each gets a score from the port's weight, the border it crosses and the
  destination's known vulnerabilities. MSDTC (tcp/135 from a SQL server to an application server,
  ``core_services.msdtc_callbacks``) is how distributed transactions work and is left out.
* **Host scores** (0-100): vulnerabilities (highest CVSS, critical / high count, from an imported Tenable /
  Qualys scan), lateral exposure (distinct hosts reaching it on risky ports across a border) and internet
  exposure (risky ports reached from outside).
* **Blast radius**: what a compromised host could reach, today vs. under a recommendation's target rules,
  directly and by hopping on risky ports (lateral movement). Today's reach is estimated from the current
  subnets (traffic inside a subnet is not filtered) plus every destination observed from any host of the
  same subnet (firewall rules are mostly subnet-based); the target reach follows the target subnets and
  the recommendation's allow rules (deny rules first).

Inputs are an endpoint-level flow graph (``GET /api/v1/graph?level=endpoint``) and normalised vulnerability
findings ``[{ip, cve, cvss, severity, port, protocol, title}]`` (see ``analysis/vuln_import.py``).
"""

from __future__ import annotations

import ipaddress
from bisect import bisect_left
from collections import Counter, defaultdict
from typing import Any, Iterable

from . import core_services

# (protocol, port) -> (name, weight 1-10)
RISKY_PORTS: dict[tuple[str, int], tuple[str, int]] = {
    ("tcp", 445): ("SMB", 10),
    ("tcp", 3389): ("RDP", 10),
    ("udp", 3389): ("RDP", 8),
    ("tcp", 5985): ("WinRM", 9),
    ("tcp", 5986): ("WinRM (TLS)", 8),
    ("tcp", 23): ("Telnet", 9),
    ("tcp", 135): ("MS RPC", 8),
    ("tcp", 139): ("NetBIOS session", 8),
    ("udp", 137): ("NetBIOS name", 6),
    ("udp", 138): ("NetBIOS datagram", 6),
    ("tcp", 5900): ("VNC", 8),
    ("tcp", 22): ("SSH", 6),
    ("tcp", 21): ("FTP", 5),
}
CROSSING_FACTOR = {"external": 2.0, "environment": 1.6, "zone": 1.3, "subnet": 1.0}
# What the crossings can be filtered on. Nearly every crossing also changes subnet, so the subnet types hold
# only those that cross nothing else: within one zone, or where a zone is not set and could hide a zone border.
CROSSING_TYPES = ("external", "environment", "zone", "subnet_unzoned", "subnet")
SEVERITY_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
MAX_ROWS = 1000


def risky(proto: Any, port: Any) -> tuple[str, int] | None:
    try:
        p = int(port)
    except (TypeError, ValueError):
        return None
    return RISKY_PORTS.get((str(proto or "").lower(), p))


def vuln_summary(findings: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """ip -> {max_cvss, critical, high, medium, low, cves (top 10), count}."""
    out: dict[str, dict[str, Any]] = {}
    for f in findings:
        ip = f.get("ip")
        if not ip:
            continue
        s = out.setdefault(ip, {"max_cvss": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0, "count": 0,
                                "cves": []})
        cvss = float(f.get("cvss") or SEVERITY_CVSS.get(str(f.get("severity") or ""), 0.0))
        s["max_cvss"] = max(s["max_cvss"], cvss)
        sev = str(f.get("severity") or "")
        if sev in ("critical", "high", "medium", "low"):
            s[sev] += 1
        s["count"] += 1
        if f.get("cve") and f["cve"] not in s["cves"] and len(s["cves"]) < 10:
            s["cves"].append(f["cve"])
    return out


def _node_ip(n: dict) -> str | None:
    """The node's address when it is one host (endpoint level), else None."""
    if n.get("ip"):
        return str(n["ip"])
    ips = n.get("ips") or []
    return str(ips[0]) if len(ips) == 1 else None


def _node_ips(n: dict) -> list[str]:
    return [str(x) for x in (n.get("ips") or ([n["ip"]] if n.get("ip") else []))]


def risky_crossings(graph: dict[str, Any], vulns: dict[str, dict[str, Any]] | None = None,
                    msdtc: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Observed allowed traffic on risky ports that crosses a border, highest score first. MSDTC connections are left
    out and go to the list ``msdtc``."""
    expected = core_services.msdtc_callbacks(graph)
    vulns = vulns or {}
    nodes = {str(n["id"]): n for n in graph.get("nodes", [])}
    rows = []
    for e in graph.get("edges", []):
        s, t = nodes.get(str(e["source"])), nodes.get(str(e["target"]))
        if s is None or t is None or e["source"] == e["target"] or t.get("type") == "external":
            continue
        actions = e.get("actions")
        if actions and "allow" not in actions:
            continue
        external = s.get("type") == "external"
        crossings = []
        if external:
            crossings.append("external")
        else:
            if s.get("environment") and t.get("environment") and s["environment"] != t["environment"]:
                crossings.append("environment")
            if s.get("zone") and t.get("zone") and s["zone"] != t["zone"]:
                crossings.append("zone")
            if s.get("subnet") != t.get("subnet") or not s.get("subnet"):
                crossings.append("subnet")
        if not crossings:
            continue
        for sv in e.get("services") or []:
            r = risky(sv.get("protocol"), sv.get("port"))
            if r is None:
                continue
            left_out = core_services.is_msdtc(sv) and (str(e["source"]), str(e["target"])) in expected
            if left_out and msdtc is None:
                continue
            name, weight = r
            dst_ip = _node_ip(t)
            v = vulns.get(dst_ip or "", {})
            factor = max(CROSSING_FACTOR[c] for c in crossings)
            score = weight * factor * (1 + float(v.get("max_cvss") or 0) / 10)
            (msdtc if left_out else rows).append({
                "src": _node_ip(s) or s.get("label"), "src_label": s.get("label"), "src_application": s.get("application"),
                "src_zone": s.get("zone"), "src_environment": s.get("environment"),
                "dst": dst_ip or t.get("label"), "dst_label": t.get("label"), "dst_application": t.get("application"),
                "dst_zone": t.get("zone"), "dst_environment": t.get("environment"),
                "protocol": str(sv.get("protocol")).lower(), "port": int(sv.get("port")), "service": name,
                "crossings": crossings,
                "dst_max_cvss": v.get("max_cvss") or None,
                "score": round(score, 1),
            })
    rows.sort(key=lambda r: (-r["score"], str(r["src"]), str(r["dst"]), r["port"]))
    return rows


def services(sql_ports: Iterable[int] = ()) -> set[tuple[str, int]]:
    """The services that ``risky_crossings`` and ``host_scores`` look at: the risky ones, and those that tell which
    servers are SQL servers and domain controllers (for MSDTC)."""
    return {*RISKY_PORTS, *core_services.KERBEROS, *core_services.sql_services({"sql_ports": list(sql_ports)})}


def crossing_types(row: dict[str, Any]) -> list[str]:
    """The ``CROSSING_TYPES`` one risky crossing belongs to (an environment crossing can be a zone crossing too)."""
    borders = [c for c in row["crossings"] if c != "subnet"]
    if borders:
        return borders
    return ["subnet" if row.get("src_zone") and row.get("dst_zone") else "subnet_unzoned"]


def filter_crossings(rows: list[dict[str, Any]], types: Iterable[str]) -> list[dict[str, Any]]:
    """Crossings of at least one of ``types``; all of them when it is empty."""
    wanted = set(types)
    return [r for r in rows if wanted.intersection(crossing_types(r))] if wanted else rows


def host_scores(graph: dict[str, Any], vulns: dict[str, dict[str, Any]] | None = None,
                crossings: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Risk score per internal host (0-100) with the parts it is made of, highest first."""
    vulns = vulns or {}
    crossings = risky_crossings(graph, vulns) if crossings is None else crossings
    lateral: dict[str, set] = defaultdict(set)
    internet: dict[str, set] = defaultdict(set)
    services: dict[str, set] = defaultdict(set)
    for c in crossings:
        (internet if "external" in c["crossings"] else lateral)[c["dst"]].add(c["src"])
        services[c["dst"]].add(c["service"])
    out = []
    for n in graph.get("nodes", []):
        if n.get("type") in ("external", "group"):
            continue
        ip = _node_ip(n)
        if not ip:
            continue
        v = vulns.get(ip, {})
        cvss = float(v.get("max_cvss") or 0)
        n_lat, n_int = len(lateral.get(ip, ())), len(internet.get(ip, ()))
        parts = {
            "vulnerabilities": round(40 * cvss / 10 + (5 if v.get("critical") else 0), 1),
            "lateral_exposure": round(30 * min(1.0, n_lat / 10), 1),
            "internet_exposure": 20.0 if n_int else 0.0,
        }
        score = min(100.0, sum(parts.values()) + (5 if n_lat and cvss >= 7 else 0))
        if score <= 0:
            continue
        out.append({
            "ip": ip, "label": n.get("label"), "application": n.get("application"), "zone": n.get("zone"),
            "environment": n.get("environment"), "score": round(score, 1), "parts": parts,
            "max_cvss": cvss or None, "critical": v.get("critical", 0), "high": v.get("high", 0),
            "cves": v.get("cves", []), "risky_sources": n_lat, "internet_sources": n_int,
            "risky_services": sorted(services.get(ip, ())),
        })
    out.sort(key=lambda h: (-h["score"], h["ip"]))
    return out


# --------------------------------------------------------------------------- blast radius
def _risky_or_any(proto: Any, port: Any) -> bool:
    return port is None or str(proto or "any").lower() == "any" or risky(proto, port) is not None


class Reach:
    """Subnet-level reachability: members per subnet, and which subnets each subnet reaches (all / risky)."""

    def __init__(self) -> None:
        self.members: dict[str, set[str]] = defaultdict(set)
        self.subnet_of: dict[str, str] = {}
        self.edges: dict[str, set[str]] = defaultdict(set)
        self.risky_edges: dict[str, set[str]] = defaultdict(set)

    def add_host(self, ip: str, subnet: str) -> None:
        if ip in self.subnet_of:  # a host is in one subnet, so sizes can be added up
            self.members[self.subnet_of[ip]].discard(ip)
        self.subnet_of[ip] = subnet
        self.members[subnet].add(ip)

    def add_edge(self, a: str, b: str, risky_: bool) -> None:
        if a == b:
            return
        self.edges[a].add(b)
        if risky_:
            self.risky_edges[a].add(b)

    def describe(self, ip: str) -> dict[str, Any]:
        sn = self.subnet_of.get(ip)
        if sn is None:
            return {"subnet": None, "direct_hosts": 0, "direct_subnets": 0, "risky_hosts": 0, "lateral_hosts": 0,
                    "lateral_subnets": 0}
        hosts = lambda subnets: sum(len(self.members[s]) for s in subnets) - 1  # noqa: E731 - without ip itself
        direct = {sn} | self.edges[sn]
        risky_direct = {sn} | self.risky_edges[sn]
        seen, queue = {sn}, [sn]
        while queue:
            cur = queue.pop()
            for nxt in self.risky_edges[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return {"subnet": sn, "direct_hosts": hosts(direct), "direct_subnets": len(direct) - 1,
                "risky_hosts": hosts(risky_direct), "lateral_hosts": hosts(seen), "lateral_subnets": len(seen) - 1}


    def lateral_hosts(self) -> dict[str, int]:
        """Subnet -> ``lateral_hosts`` of its hosts, for all subnets at once: a walk stops at subnets whose reach is
        already known. Reachable subnets are bit sets, there can be thousands of subnets that all reach each other."""
        names = [n for n, ips in self.members.items() if ips]
        bit = {n: 1 << i for i, n in enumerate(names)}
        done: dict[str, int] = {}
        size: dict[int, int] = {}  # many subnets reach the same set
        by_count: dict[int, int] = defaultdict(int)  # number of hosts -> the subnets that have as many
        for n in names:
            by_count[len(self.members[n])] |= bit[n]
        out = {}
        for name in names:
            seen, queue = bit[name], [name]
            while queue:
                for nxt in self.risky_edges.get(queue.pop(), ()):
                    b = bit.get(nxt, 0)
                    if not b or seen & b:
                        continue
                    if nxt in done:
                        seen |= done[nxt]
                    else:
                        seen |= b
                        queue.append(nxt)
            done[name] = seen
            if seen not in size:
                size[seen] = sum(k * (seen & subnets).bit_count() for k, subnets in by_count.items())
            out[name] = size[seen] - 1
        return out


def current_reach(graph: dict[str, Any]) -> Reach:
    """Today: current subnets; a subnet reaches every destination observed from any of its hosts."""
    nodes = {str(n["id"]): n for n in graph.get("nodes", []) if n.get("type") not in ("external", "group")}
    r = Reach()
    first: dict[str, str] = {}
    for nid, n in nodes.items():
        for ip in _node_ips(n):
            r.add_host(ip, n.get("subnet") or f"node:{nid}")
            first.setdefault(nid, ip)
    for e in graph.get("edges", []):
        s, t = nodes.get(str(e["source"])), nodes.get(str(e["target"]))
        if s is None or t is None:
            continue
        actions = e.get("actions")
        if actions and "allow" not in actions:
            continue
        a, b = r.subnet_of.get(first.get(str(e["source"]), "")), r.subnet_of.get(first.get(str(e["target"]), ""))
        if a and b:
            svcs = e.get("services") or [{"protocol": "any", "port": None}]
            r.add_edge(a, b, any(_risky_or_any(sv.get("protocol"), sv.get("port")) for sv in svcs))
    return r


class _Nets:
    """Subnets by address, to find those inside a CIDR without looking at every subnet."""

    def __init__(self, nets: dict[str, ipaddress._BaseNetwork]) -> None:
        self.rows = sorted((n.version, int(n.network_address), int(n.broadcast_address), name) for name, n in nets.items())
        self.all = [r[3] for r in self.rows]
        self._found: dict[str | None, list[str]] = {None: [], "": [], "any": self.all}

    def inside(self, cidr: str | None) -> list[str]:
        if cidr not in self._found:
            try:
                o = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                self._found[cidr] = []
            else:
                first, last = int(o.network_address), int(o.broadcast_address)
                lo, hi = bisect_left(self.rows, (o.version, first)), bisect_left(self.rows, (o.version, last + 1))
                self._found[cidr] = [r[3] for r in self.rows[lo:hi] if r[2] <= last]
        return self._found[cidr]


def _rule_risky(proto: str, port: Any, end: Any) -> bool:
    return _risky_or_any(proto, port) or (end is not None and any(
        pp == proto and int(port) <= p <= int(end) for pp, p in RISKY_PORTS))


def target_reach(result: dict[str, Any]) -> Reach:
    """Under a recommendation: target subnets and their allow rules (deny rules first, first match wins)."""
    r = Reach()
    subnets = result.get("subnets") or []
    found = {}
    for s in subnets:
        for ip in s.get("endpoints") or []:
            r.add_host(str(ip), s["name"])
        try:
            found[s["name"]] = ipaddress.ip_network(s["cidr"], strict=False)
        except (KeyError, TypeError, ValueError):
            continue
    nets = _Nets(found)
    # the rules of each source subnet, in their order: there can be thousands of subnets and 100,000s of rules
    rules_from: dict[str, list[tuple]] = defaultdict(list)
    for rule in result.get("firewall_rules") or []:
        if "external" in (rule.get("src_subnet"), rule.get("dst_subnet")):
            continue  # internet traffic, not lateral movement
        to = nets.inside(rule.get("dst_cidr"))
        svc = (str(rule.get("protocol") or "any"), rule.get("port"), rule.get("port_end"))
        deny = rule.get("action") == "deny"
        # after a deny of everything no rule counts; an allow rule before it (MSDTC callback) still does
        stop = deny and (rule.get("name") == "default-deny" or svc[1] is None)
        row = (to, svc, deny, stop, not deny and _rule_risky(*svc))
        for a in nets.inside(rule.get("src_cidr")) if to else ():
            rules_from[a].append(row)
    for a, rows in rules_from.items():
        stopped: set[str] = set()
        denied: dict[str, set[tuple]] = defaultdict(set)
        for to, svc, deny, stop, is_risky in rows:
            if stop:
                if to is nets.all:
                    break
                stopped.update(to)
                continue
            for b in to:
                if b in stopped:
                    continue
                if deny:
                    denied[b].add(svc)
                elif not (denied and svc in denied.get(b, ())):
                    r.add_edge(a, b, is_risky)
    return r


def blast_radius(ip: str, graph: dict[str, Any] | Reach, result: dict[str, Any] | None = None) -> dict[str, Any]:
    cur = (graph if isinstance(graph, Reach) else current_reach(graph)).describe(ip)
    out: dict[str, Any] = {"ip": ip, "current": cur, "target": None}
    if result:
        tgt = target_reach(result).describe(ip)
        out["target"] = tgt
        if cur["lateral_hosts"]:
            out["lateral_reduction"] = round(1 - tgt["lateral_hosts"] / cur["lateral_hosts"], 4)
    return out


def mean_reach(reach: Reach, hosts: Iterable[str] | None = None) -> dict[str, float]:
    """Average direct and lateral (risky multi-hop) reach over all hosts, or over ``hosts``."""
    chosen = Counter(reach.subnet_of.values() if hosts is None else (reach.subnet_of[ip] for ip in hosts if ip in reach.subnet_of))
    if not chosen:
        return {"direct_hosts": 0.0, "lateral_hosts": 0.0}
    size = {sn: len(ips) for sn, ips in reach.members.items() if ips}
    lateral = reach.lateral_hosts()
    tot_d = sum(n * (sum(size.get(s, 0) for s in {sn} | reach.edges.get(sn, set())) - 1) for sn, n in chosen.items())
    tot_l = sum(n * lateral[sn] for sn, n in chosen.items())
    n = sum(chosen.values())
    return {"direct_hosts": round(tot_d / n, 1), "lateral_hosts": round(tot_l / n, 1)}


def risky_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Allow rules on a risky port, without the MSDTC rules (see ``risky_crossings``)."""
    return [r for r in rules if r.get("action") == "allow" and not str(r.get("comment")).startswith("MSDTC")
            and r.get("port") is not None and risky(r.get("protocol"), r.get("port"))]


def recommendation_risk(graph: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Risk metrics of a recommendation vs today: risky crossings left open and mean blast radius."""
    crossings = risky_crossings(graph)
    tgt = target_reach(result)
    rules = [r for r in result.get("firewall_rules") or [] if r.get("action") == "allow"]
    open_risky = risky_rules(rules)
    return {
        "current_risky_crossings": len(crossings),
        "target_risky_rules": len(open_risky),
        "current_mean_reach": mean_reach(current_reach(graph)),
        "target_mean_reach": mean_reach(tgt),
    }
