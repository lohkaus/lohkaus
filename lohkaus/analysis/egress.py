"""Internet egress view: outgoing connections by destination FQDN, checked against an allowlist.

Which traffic counts as egress
    A destination is classified with the admin-defined ``NetworkRange`` rows:

    1. inside a ``managed`` range -> scope = that range's name (the most specific range wins);
    2. a non-global address (RFC 1918, CGNAT, link-local, ULA, multicast...) or inside an
       ``internal`` range -> not egress, ignored;
    3. anything else -> scope ``internet``.

    FQDN-only records (a proxy or application-rule log that names no IP) count as ``internet``.

How destinations get names
    ``fqdn_flows`` holds traffic whose name was in the log (TLS SNI, HTTP Host, proxy CONNECT,
    URL logs): ``resolved_by = "observed"``. Flows that only have an IP are named from
    ``dns_records`` (DNS logs, plus every observed name/IP pair): ``"dns"`` when the IP maps to
    exactly one name. An IP behind many names (CDN) stays an IP destination and lists the
    candidates in ``dns_names``; it is never guessed.

Allowlist (``EgressRule``)
    A rule matches when its application is empty or the source application, its scope is empty or
    the destination's scope, its ports are empty or contain the port, and its pattern matches the
    name (``host``, ``*.domain``, ``*``) or the IP (IP / CIDR patterns). Rules for the source
    application beat rules for all applications; among equally specific rules a deny beats an
    allow. Status: ``allowed`` | ``denied`` | ``unapproved``.

Flags
    ``category``: from admin-defined categories, else the built-in catalogue
    (``analysis/egress_categories.py``), else ``uncategorized``. Allowlist patterns
    ``category:<name>`` match every destination of that category.

Flags
    ``new`` (first seen within ``days_new`` days of the newest egress traffic, when the data goes
    back further than that), ``ip_only`` (no
    name), ``nonstandard_port`` (not 80/443), ``blocked`` (the firewall denied some of it).
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..dbcompat import chunks
from ..models import Application, CidrMapping, DnsRecord, EgressCategory, EgressRule, Endpoint, FqdnFlow, Flow, NetworkRange, Source
from ..services.formats import iso
from ..services.fqdn import CATEGORY_PREFIX, base_domain, parse_ports, pattern_kind, pattern_matches
from .egress_categories import Categorizer, expand

INTERNET = "internet"
WEB_PORTS = {80, 443}
MAX_LISTED = 20
STATUSES = ("allowed", "denied", "unapproved")


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


# --------------------------------------------------------------------------- classification
class RangeMatcher:
    def __init__(self, ranges: Iterable[NetworkRange | dict]):
        self.internal: list[ipaddress._BaseNetwork] = []
        managed: list[tuple[ipaddress._BaseNetwork, str]] = []
        for r in ranges:
            kind = r["kind"] if isinstance(r, dict) else r.kind
            cidr = r["cidr"] if isinstance(r, dict) else r.cidr
            name = r["name"] if isinstance(r, dict) else r.name
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if kind == "managed":
                managed.append((net, name))
            else:
                self.internal.append(net)
        self.managed = sorted(managed, key=lambda x: -x[0].prefixlen)
        self.scopes = sorted({name for _, name in managed})
        self._cache: dict[str, str | None] = {}

    def scope(self, ip: str | None) -> str | None:
        """Scope name for an egress destination, None when the address is internal."""
        if not ip:
            return INTERNET
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            self._cache[ip] = None
            return None
        result: str | None = INTERNET
        for net, name in self.managed:
            if addr.version == net.version and addr in net:
                result = name
                break
        else:
            if not addr.is_global or addr.is_multicast or any(
                    addr.version == n.version and addr in n for n in self.internal):
                result = None
        self._cache[ip] = result
        return result


def load_matcher(db: Session) -> RangeMatcher:
    return RangeMatcher(db.scalars(select(NetworkRange)))


# --------------------------------------------------------------------------- allowlist
def rule_dict(r: EgressRule) -> dict[str, Any]:
    return {"id": r.id, "application": r.application or None, "pattern": r.pattern, "ports": r.ports or "",
            "action": r.action, "scope": r.scope or "", "description": r.description,
            "created_by": r.created_by, "created_at": iso(r.created_at)}


class Allowlist:
    def __init__(self, rules: Iterable[EgressRule | dict]):
        self.rules = []
        for r in rules:
            d = r if isinstance(r, dict) else rule_dict(r)
            try:
                ports = set(parse_ports(d.get("ports")))
            except ValueError:
                continue
            self.rules.append({**d, "_ports": ports})

    def evaluate(self, application: str | None, scope: str, fqdn: str | None, ip: str | None,
                 port: int | None, category: str | None = None) -> tuple[str, int | None]:
        best: tuple[int, int, dict] | None = None
        for r in self.rules:
            if r.get("application") and r["application"] != application:
                continue
            if r.get("scope") and r["scope"] != scope:
                continue
            if r["_ports"] and port not in r["_ports"]:
                continue
            if not pattern_matches(r["pattern"], fqdn, ip, category):
                continue
            rank = (1 if r.get("application") else 0, 1 if r["action"] == "deny" else 0)
            if best is None or rank > best[:2]:
                best = (*rank, r)
        if best is None:
            return "unapproved", None
        r = best[2]
        return ("denied" if r["action"] == "deny" else "allowed"), r["id"]


# --------------------------------------------------------------------------- analysis
def custom_categories(db: Session) -> list[dict]:
    return [{"id": c.id, "name": c.name, "pattern": c.pattern, "description": c.description,
             "created_by": c.created_by, "created_at": iso(c.created_at)}
            for c in db.scalars(select(EgressCategory).order_by(EgressCategory.name, EgressCategory.pattern))]


def _app_by_ip(db: Session) -> dict[str, str]:
    rows = db.execute(select(Endpoint.ip, Application.name).join(Application, Endpoint.application_id == Application.id))
    return {ip: name for ip, name in rows}


def _source_id(db: Session, source: str | None) -> int | None | bool:
    if not source:
        return None
    sid = db.scalar(select(Source.id).where(Source.name == source))
    return sid if sid is not None else False


def collect(db: Session, source: str | None = None, matcher: RangeMatcher | None = None) -> list[dict]:
    """Egress observations: one dict per (src_ip, dst_ip, fqdn, protocol, port, action) piece of traffic."""
    matcher = matcher or load_matcher(db)
    sid = _source_id(db, source)
    if sid is False:
        return []
    out: list[dict] = []

    # 1) traffic with an observed name
    covered: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    q = select(FqdnFlow, Source.name).outerjoin(Source, FqdnFlow.source_id == Source.id)
    if sid is not None:
        q = q.where(FqdnFlow.source_id == sid)
    for f, src_name in db.execute(q):
        scope = matcher.scope(f.dst_ip or None)
        if f.dst_ip and f.flow_connections:
            c = covered[(f.source_id, f.src_ip, f.dst_ip, f.protocol, f.dst_port, f.action)]
            c[0] += f.flow_connections or 0
            c[1] += f.flow_bytes or 0
        if scope is None:
            continue
        out.append({"src_ip": f.src_ip, "dst_ip": f.dst_ip or None, "fqdn": f.fqdn, "protocol": f.protocol,
                    "port": f.dst_port, "action": f.action, "connections": f.connections or 0,
                    "bytes": f.bytes or 0, "first_seen": _utc(f.first_seen), "last_seen": _utc(f.last_seen),
                    "scope": scope, "resolved_by": "observed", "source": src_name})

    # 2) flows with only an IP (minus the part already counted above)
    dq = select(Flow.dst_ip).distinct()
    if sid is not None:
        dq = dq.where(Flow.source_id == sid)
    egress_ips = [ip for ip in db.scalars(dq) if matcher.scope(ip) is not None]
    names: dict[str, set[str]] = defaultdict(set)
    for part in chunks(egress_ips):
        for fqdn, ip in db.execute(select(DnsRecord.fqdn, DnsRecord.ip).where(DnsRecord.ip.in_(list(part)))):
            names[ip].add(fqdn)
        fq = select(Flow, Source.name).outerjoin(Source, Flow.source_id == Source.id).where(Flow.dst_ip.in_(list(part)))
        if sid is not None:
            fq = fq.where(Flow.source_id == sid)
        for f, src_name in db.execute(fq):
            c = covered.get((f.source_id, f.src_ip, f.dst_ip, f.protocol, f.dst_port, f.action), (0, 0))
            conns = max(0, (f.connections or 0) - c[0])
            nbytes = max(0, (f.bytes or 0) - c[1])
            if conns == 0 and nbytes == 0 and c[0]:
                continue
            cands = sorted(names.get(f.dst_ip, ()))
            out.append({"src_ip": f.src_ip, "dst_ip": f.dst_ip, "fqdn": cands[0] if len(cands) == 1 else None,
                        "dns_names": cands if len(cands) > 1 else [], "protocol": f.protocol, "port": f.dst_port,
                        "action": f.action, "connections": conns, "bytes": nbytes,
                        "first_seen": _utc(f.first_seen), "last_seen": _utc(f.last_seen),
                        "scope": matcher.scope(f.dst_ip), "resolved_by": "dns" if len(cands) == 1 else None,
                        "source": src_name})
    return out


def analyze(db: Session, *, source: str | None = None, application: str | None = None, scope: str | None = None,
            status: str | None = None, flag: str | None = None, q: str | None = None, days_new: int = 1,
            category: str | None = None, limit: int = 2000) -> dict[str, Any]:
    matcher = load_matcher(db)
    categorizer = Categorizer(custom_categories(db))
    allow = Allowlist(db.scalars(select(EgressRule)))
    apps = _app_by_ip(db)
    obs = collect(db, source=source, matcher=matcher)

    groups: dict[tuple, dict] = {}
    for o in obs:
        app = apps.get(o["src_ip"])
        dest = o["fqdn"] or o["dst_ip"]
        key = (app, o["scope"], dest, o["protocol"], o["port"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "application": app, "scope": o["scope"], "destination": dest, "fqdn": o["fqdn"],
                "protocol": o["protocol"], "port": None if o["port"] is None or o["port"] < 0 else o["port"],
                "connections": 0, "bytes": 0, "allowed_connections": 0, "denied_connections": 0,
                "first_seen": None, "last_seen": None, "_src": set(), "_dst": set(), "_dns": set(),
                "_resolved": set(), "_sources": set(),
            }
        g["connections"] += o["connections"]
        g["bytes"] += o["bytes"]
        if o["action"] == "deny":
            g["denied_connections"] += o["connections"]
        elif o["action"] == "allow":
            g["allowed_connections"] += o["connections"]
        for k, fn in (("first_seen", min), ("last_seen", max)):
            v = o[k]
            if v is not None:
                g[k] = v if g[k] is None else fn(g[k], v)
        g["_src"].add(o["src_ip"])
        if o["dst_ip"]:
            g["_dst"].add(o["dst_ip"])
        g["_dns"].update(o.get("dns_names") or ())
        if o["resolved_by"]:
            g["_resolved"].add(o["resolved_by"])
        if o.get("source"):
            g["_sources"].add(o["source"])

    lasts = [g["last_seen"] for g in groups.values() if g["last_seen"] is not None]
    firsts = [g["first_seen"] for g in groups.values() if g["first_seen"] is not None]
    reference = max(lasts) if lasts else None
    new_since = reference - timedelta(days=max(0, days_new)) if reference else None
    if new_since is not None and (not firsts or min(firsts) >= new_since):
        new_since = None  # all data is inside the window: nothing can be told apart as new

    rows: list[dict] = []
    for g in groups.values():
        first_ip = next(iter(sorted(g["_dst"])), None) if not g["fqdn"] else None
        cat, cat_origin = categorizer.categorize(g["fqdn"], first_ip)
        st, rule_id = allow.evaluate(g["application"], g["scope"], g["fqdn"], first_ip, g["port"], cat)
        flags = []
        if new_since is not None and g["first_seen"] is not None and g["first_seen"] >= new_since:
            flags.append("new")
        if not g["fqdn"]:
            flags.append("ip_only")
        if g["protocol"] in ("tcp", "udp") and g["port"] not in WEB_PORTS:
            flags.append("nonstandard_port")
        if g["denied_connections"]:
            flags.append("blocked")
        resolved = "observed" if "observed" in g["_resolved"] else ("dns" if "dns" in g["_resolved"] else None)
        src, dst = sorted(g["_src"]), sorted(g["_dst"])
        rows.append({
            "application": g["application"], "scope": g["scope"], "destination": g["destination"],
            "fqdn": g["fqdn"], "domain": base_domain(g["fqdn"]) if g["fqdn"] else None,
            "category": cat, "category_source": cat_origin,
            "protocol": g["protocol"], "port": g["port"], "connections": g["connections"], "bytes": g["bytes"],
            "allowed_connections": g["allowed_connections"], "denied_connections": g["denied_connections"],
            "first_seen": iso(g["first_seen"]), "last_seen": iso(g["last_seen"]),
            "source_ips": src[:MAX_LISTED], "source_ip_count": len(src),
            "dst_ips": dst[:MAX_LISTED], "dst_ip_count": len(dst), "dns_names": sorted(g["_dns"])[:MAX_LISTED],
            "resolved_by": resolved, "sources": sorted(g["_sources"]),
            "status": st, "rule_id": rule_id, "flags": flags,
            "suggested_pattern": g["fqdn"] or (dst[0] if len(dst) == 1 else None),
        })

    summary = _summary(rows, matcher, reference, days_new)
    summary["categories"] = categorizer.all_names()
    needle = (q or "").strip().lower()
    filtered = [
        r for r in rows
        if (not application or (r["application"] or "") == (application if application != "-" else ""))
        and (not scope or r["scope"] == scope)
        and (not status or r["status"] == status)
        and (not flag or flag in r["flags"])
        and (not category or r["category"] == category)
        and (not needle or needle in (r["destination"] or "").lower() or needle in (r["application"] or "").lower()
             or needle in r["category"]
             or any(needle in n for n in r["dns_names"]))
    ]
    order = {"denied": 1, "unapproved": 0, "allowed": 2}
    filtered.sort(key=lambda r: (order[r["status"]], "new" not in r["flags"], -r["connections"], r["destination"]))
    return {"summary": summary, "total": len(filtered), "items": filtered[:limit]}


def _summary(rows: list[dict], matcher: RangeMatcher, reference: datetime | None, days_new: int) -> dict[str, Any]:
    by_status = {s: 0 for s in STATUSES}
    by_scope: dict[str, int] = defaultdict(int)
    by_category: dict[str, dict] = {}
    domains: dict[str, dict] = {}
    apps: dict[str, dict] = {}
    for r in rows:
        by_status[r["status"]] += 1
        by_scope[r["scope"]] += r["connections"]
        c = by_category.setdefault(r["category"], {"category": r["category"], "destinations": 0, "connections": 0,
                                                   "unapproved": 0})
        c["destinations"] += 1
        c["connections"] += r["connections"]
        c["unapproved"] += r["status"] == "unapproved"
        if r["domain"]:
            d = domains.setdefault(r["domain"], {"domain": r["domain"], "connections": 0, "names": set(),
                                                 "applications": set(), "unapproved": 0})
            d["connections"] += r["connections"]
            d["names"].add(r["fqdn"])
            d["applications"].add(r["application"] or "-")
            d["unapproved"] += r["status"] == "unapproved"
        a = apps.setdefault(r["application"] or "-", {"application": r["application"], "destinations": 0,
                                                       "unapproved": 0, "connections": 0})
        a["destinations"] += 1
        a["unapproved"] += r["status"] == "unapproved"
        a["connections"] += r["connections"]
    top_domains = sorted(domains.values(), key=lambda d: -d["connections"])[:50]
    return {
        "destinations": len(rows),
        "connections": sum(r["connections"] for r in rows),
        "bytes": sum(r["bytes"] for r in rows),
        "by_status": by_status,
        "by_scope": dict(sorted(by_scope.items(), key=lambda x: -x[1])),
        "by_category": sorted(by_category.values(), key=lambda c: (-c["connections"], c["category"])),
        "new": sum("new" in r["flags"] for r in rows),
        "ip_only": sum("ip_only" in r["flags"] for r in rows),
        "named": sum(1 for r in rows if r["fqdn"]),
        "applications": sorted(apps.values(), key=lambda a: (-a["unapproved"], -a["connections"])),
        "domains": [{**d, "names": sorted(d["names"])[:MAX_LISTED], "name_count": len(d["names"]),
                     "applications": sorted(d["applications"])} for d in top_domains],
        "scopes": [INTERNET, *matcher.scopes],
        "reference_time": iso(reference),
        "days_new": days_new,
    }


# --------------------------------------------------------------------------- rule export
def app_sources(db: Session) -> dict[str, list[str]]:
    """Application -> source CIDRs: its CIDR mapping ranges plus endpoint IPs outside them, collapsed."""
    nets: dict[str, list] = defaultdict(list)
    for cidr, name in db.execute(select(CidrMapping.cidr, Application.name)
                                 .join(Application, CidrMapping.application_id == Application.id)
                                 .where(CidrMapping.external == False)):  # noqa: E712 (T-SQL has no IS 0)
        try:
            nets[name].append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    for ip, name in _app_by_ip(db).items():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not any(addr.version == n.version and addr in n for n in nets[name]):
            nets[name].append(ipaddress.ip_network(addr))
    out = {}
    for name, items in nets.items():
        out[name] = [str(n) for version in (4, 6)
                     for n in ipaddress.collapse_addresses([x for x in items if x.version == version])]
    return out


def export_rules(db: Session, include_deny: bool = True) -> list[dict]:
    """Allowlist rules ready for rendering: grouped per (action, application, scope, ports, kind).

    ``category:<name>`` patterns are expanded to the category's custom and built-in patterns.
    """
    sources = app_sources(db)
    custom = custom_categories(db)
    grouped: dict[tuple, dict] = {}
    for r in db.scalars(select(EgressRule).order_by(EgressRule.id)):
        if r.action == "deny" and not include_deny:
            continue
        try:
            ports = parse_ports(r.ports)
        except ValueError:
            continue
        patterns = expand(r.pattern[len(CATEGORY_PREFIX):], custom) if pattern_kind(r.pattern) == "category" \
            else [r.pattern]
        for pattern in patterns:
            kind = "ip" if pattern_kind(pattern) == "ip" else "name"
            key = (r.action, r.application or "", r.scope or "", tuple(ports), kind)
            g = grouped.setdefault(key, {
                "action": r.action, "application": r.application or None, "scope": r.scope or None,
                "ports": ports, "kind": kind, "destinations": [], "rule_ids": [],
                "sources": sources.get(r.application, []) if r.application else [],
            })
            if pattern not in g["destinations"]:
                g["destinations"].append(pattern)
            if r.id not in g["rule_ids"]:
                g["rule_ids"].append(r.id)
    # deny first (a deny for an app must precede broader allows), then app-specific, then global
    return sorted(grouped.values(), key=lambda g: (g["action"] != "deny", g["application"] is None,
                                                   g["application"] or "", g["scope"] or "", g["ports"]))
