"""Analyse an existing (imported) firewall ruleset against observed flows.

``analyze(rules, flows, ...)`` evaluates every aggregated flow against the ordered rules
(first match, per rule group in group order) and reports:

* per-rule hits (connections, flows, unique sources / destinations / services, last seen).
  A flow that carries the vendor rule name (``flow.rule``, e.g. from firewall logs) is
  attributed to that rule directly; disagreements with first-match evaluation are reported
  as ``mismatches``;
* ``unused`` rules (no hits in the window; ``last_seen`` from older traffic when available);
* ``broad`` allow rules (any source / destination / service, port ranges above a threshold,
  destination CIDRs /16 or larger) with the traffic that actually uses them and a suggested
  tightened rule;
* ``shadowed`` rules fully covered by an earlier rule of the same group (``redundant`` = same
  action, ``conflicting`` = different action) and partial ``overlaps`` with a different action;
* ``deny_flows``: observed deny traffic grouped by source/destination application or zone and
  service, classified as hitting an explicit deny rule, no rule (implicit deny) or a rule that
  would permit it; and ``allowed_not_permitted``: allowed traffic the ruleset would not allow;
* a summary incl. coverage = share of allowed connections permitted by an explicit allow rule.

Zones are only compared when both the flow and the rule carry zone information *and* at least
one of the rule's zones/interfaces occurs in the observed flows (interface names that never
appear in flow data, e.g. ``eth1``, are ignored and listed in ``zones_ignored``). PAN-OS
applications are compared with ``flow.application_hint`` under the same rule.

Flows are plain dicts (see :func:`load_flows` for the DB loader), so the engine is usable
without a database.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from .rulesets.model import ANY, AddrSet, Rule, service_covers, service_matches, service_overlaps

DEFAULT_BROAD_PORT_THRESHOLD = 100
MAX_LIST = 25  # observed peers/services listed per broad rule
MAX_SUGGEST_NETS = 64
MAX_PUBLIC_PEERS = 8  # more public peers than this: keep "any" (internet clients / destinations)
MAX_HOSTS_LISTED = 16  # more destination hosts than this: aggregate to /aggregate_prefix
MAX_GROUPS = 500
MAX_OVERLAPS = 200
EVALUATED_ACTIONS = ("allow", "deny")


def _dt(v: Any) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def _ip(v: Any):
    try:
        return ipaddress.ip_address(str(v))
    except ValueError:
        return None


def _low(xs: Iterable[str]) -> frozenset[str]:
    return frozenset(x.lower() for x in xs if x)


@dataclass
class _Compiled:
    idx: int
    rule: Rule
    src: AddrSet
    dst: AddrSet
    src_zones: frozenset[str]
    dst_zones: frozenset[str]
    apps: frozenset[str]

    def matches(self, src_ip, dst_ip, proto: str, port: int | None, szone: str | None, dzone: str | None,
                app: str | None) -> bool:
        r = self.rule
        if self.src_zones and szone and szone not in self.src_zones:
            return False
        if self.dst_zones and dzone and dzone not in self.dst_zones:
            return False
        if self.src.contains_ip(src_ip) == r.src_negate:
            return False
        if self.dst.contains_ip(dst_ip) == r.dst_negate:
            return False
        if not service_matches(r.services, proto, port):
            return False
        if self.apps and app and app not in self.apps:
            return False
        return True


def _service_label(proto: str, port: int | None) -> str:
    return proto if port is None or port < 0 else f"{proto}/{port}"


def broad_reasons(rule: Rule, port_threshold: int = DEFAULT_BROAD_PORT_THRESHOLD) -> list[str]:
    """Why an allow rule is overly broad (empty list = not broad)."""
    if rule.action != "allow":
        return []
    reasons: list[str] = []
    if rule.src_any and not rule.src_unresolved:
        reasons.append("any source")
    if rule.dst_any and not rule.dst_unresolved:
        reasons.append("any destination")
    if rule.service_any and not (rule.application_default and rule.applications):
        reasons.append("any service")
    else:
        big = [s for s in rule.services if s.port_from is not None and s.span > port_threshold]
        anyport = [s for s in rule.services if s.port_from is None and s.protocol in ("tcp", "udp", "sctp")]
        if big:
            reasons.append("large port range " + ", ".join(s.label() for s in big))
        if anyport:
            reasons.append("all ports " + ", ".join(s.protocol for s in anyport))
    if not rule.dst_any:
        wide = []
        for c in rule.dst:
            try:
                n = ipaddress.ip_network(c, strict=False)
            except ValueError:
                continue
            if (n.version == 4 and n.prefixlen <= 16) or (n.version == 6 and n.prefixlen <= 48):
                wide.append(str(n))
        if wide:
            reasons.append("wide destination " + ", ".join(wide))
    return reasons


def broad_severity(rule: Rule, reasons: list[str]) -> str:
    """high: any service / large port range / any-to-any; medium: zone-unrestricted any or wide
    destination; low: any source or destination inside a zone pair."""
    svc = any(r.startswith(("any service", "large port range", "all ports")) for r in reasons)
    src_any = "any source" in reasons
    dst_any = "any destination" in reasons
    if svc or (src_any and dst_any):
        return "high"
    zoned = (not src_any or rule.src_zones) and (not dst_any or rule.dst_zones)
    if not zoned or any(r.startswith("wide destination") for r in reasons):
        return "medium"
    return "low"


def _is_cleanup(rule: Rule) -> bool:
    return rule.action == "deny" and rule.src_any and rule.dst_any and rule.service_any


def _covers(a: Rule, b: Rule) -> bool:
    """True when rule ``a`` matches every packet rule ``b`` matches (static config comparison)."""
    if a.src_negate or a.dst_negate or b.src_negate or b.dst_negate:
        return False
    if a.unresolved or b.unresolved:
        return False
    if not AddrSet(a.src).covers(AddrSet(b.src)) or not AddrSet(a.dst).covers(AddrSet(b.dst)):
        return False
    if not service_covers(a.services, b.services):
        return False
    for za, zb in ((a.src_zones, b.src_zones), (a.dst_zones, b.dst_zones), (a.applications, b.applications)):
        if za and (not zb or not _low(zb) <= _low(za)):
            return False
    return True


def _overlaps(a: Rule, b: Rule) -> bool:
    if a.src_negate or a.dst_negate or b.src_negate or b.dst_negate:
        return False
    if not AddrSet(a.src, bool(a.src_unresolved)).overlaps(AddrSet(b.src, bool(b.src_unresolved))):
        return False
    if not AddrSet(a.dst, bool(a.dst_unresolved)).overlaps(AddrSet(b.dst, bool(b.dst_unresolved))):
        return False
    if not service_overlaps(a.services, b.services):
        return False
    for za, zb in ((a.src_zones, b.src_zones), (a.dst_zones, b.dst_zones), (a.applications, b.applications)):
        if za and zb and not (_low(za) & _low(zb)):
            return False
    return True


def find_shadowed(rules: list[Rule]) -> tuple[list[dict], list[dict]]:
    """-> (shadowed, partial overlaps with a different action). Compares rules within one group."""
    by_group: dict[str, list[Rule]] = defaultdict(list)
    for r in rules:
        if r.enabled and r.action in EVALUATED_ACTIONS:
            by_group[r.group].append(r)
    shadowed: list[dict] = []
    overlaps: list[dict] = []
    for group_rules in by_group.values():
        group_rules.sort(key=lambda r: r.position)
        for j, b in enumerate(group_rules):
            hit = None
            for a in group_rules[:j]:
                if _covers(a, b):
                    hit = a
                    break
            if hit is not None:
                shadowed.append({
                    "position": b.position, "name": b.name, "group": b.group, "action": b.action,
                    "kind": "redundant" if hit.action == b.action else "conflicting",
                    "shadowed_by": {"position": hit.position, "name": hit.name, "action": hit.action},
                    "detail": (f"never matches: '{hit.name}' (#{hit.position}) already {hit.action}s all its traffic"
                               + ("" if hit.action == b.action else f" - this {b.action} rule has no effect")),
                })
                continue
            if len(overlaps) >= MAX_OVERLAPS:
                continue
            for a in group_rules[:j]:
                if a.action != b.action and _overlaps(a, b):
                    overlaps.append({
                        "position": b.position, "name": b.name, "group": b.group, "action": b.action,
                        "overlaps": {"position": a.position, "name": a.name, "action": a.action},
                        "detail": f"part of its traffic is already {a.action}ed by '{a.name}' (#{a.position})",
                    })
                    break
    return shadowed, overlaps


def _aggregate(ips: Iterable[str], prefix: int | None) -> list[str]:
    nets = []
    for s in ips:
        ip = _ip(s)
        if ip is None:
            continue
        if prefix and ip.version == 4 and prefix < 32:
            nets.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        else:
            nets.append(ipaddress.ip_network(ip))
    v4 = ipaddress.collapse_addresses([n for n in nets if n.version == 4])
    v6 = ipaddress.collapse_addresses([n for n in nets if n.version == 6])
    return [str(n) for n in list(v4) + list(v6)]


def _merge_services(counter: Counter) -> list[str]:
    by_proto: dict[str, list[int]] = defaultdict(list)
    out: list[str] = []
    for (proto, port) in counter:
        if port is None or port < 0:
            out.append(proto)
        else:
            by_proto[proto].append(port)
    for proto in sorted(by_proto):
        ports = sorted(set(by_proto[proto]))
        out.extend(f"{proto}/{p}" for p in ports)
    return sorted(set(out), key=lambda s: (s.split("/")[0], int(s.split("/")[1]) if "/" in s else -1))


def suggest_rule(rule: Rule, src_ips: Counter, dst_ips: Counter, services: Counter, reasons: list[str],
                 aggregate_prefix: int | None = 24) -> dict[str, Any]:
    """Minimal rule covering the observed traffic (only the broad dimensions are tightened)."""
    notes: list[str] = []
    if not src_ips:
        return {"src": [], "dst": [], "services": [], "text": None,
                "note": "no traffic observed in the window - consider removing the rule"}
    public_src = sum(1 for ip in src_ips if _is_public(ip))
    public_dst = sum(1 for ip in dst_ips if _is_public(ip))
    if rule.src_any or any(r.startswith("any source") for r in reasons):
        src = _aggregate(src_ips, aggregate_prefix)
        if len(src) > MAX_SUGGEST_NETS or public_src > MAX_PUBLIC_PEERS:
            src = [ANY]
            notes.append(f"{len(src_ips)} distinct sources ({public_src} public) - source kept as any")
    else:
        src = list(rule.src_names) or list(rule.src)
    wide_dst = rule.dst_any or any(r.startswith("wide destination") for r in reasons)
    if wide_dst:
        dst = _aggregate(dst_ips, None)
        if public_dst > MAX_PUBLIC_PEERS:
            dst = [ANY]
            notes.append(f"{len(dst_ips)} distinct destinations ({public_dst} public) - destination kept as any")
        elif len(dst) > MAX_HOSTS_LISTED:
            dst = _aggregate(dst_ips, aggregate_prefix)
    else:
        dst = list(rule.dst_names) or list(rule.dst)
    if rule.service_any or any(r.startswith(("large port range", "all ports")) for r in reasons):
        svcs = _merge_services(services)
    else:
        svcs = [s.label() for s in rule.services]
    zones = ""
    if rule.src_zones or rule.dst_zones:
        zones = f" from {','.join(rule.src_zones) or 'any'} to {','.join(rule.dst_zones) or 'any'}"
    text = f"allow{zones} src {' '.join(src)} dst {' '.join(dst)} service {' '.join(svcs)}"
    return {"src": src, "dst": dst, "services": svcs, "text": text, "note": "; ".join(notes) or None}


class _Usage:
    __slots__ = ("connections", "flows", "bytes", "allowed", "denied", "srcs", "dsts", "services",
                 "by_name", "by_match", "eval_conns", "eval_flows", "first_seen", "last_seen", "src_c", "dst_c", "svc_c")

    def __init__(self, detailed: bool):
        self.connections = self.flows = self.bytes = self.allowed = self.denied = 0
        self.by_name = self.by_match = 0
        self.eval_conns = self.eval_flows = 0  # first-match hits, whatever the logs attribute
        self.srcs: set[str] = set()
        self.dsts: set[str] = set()
        self.services: set[tuple] = set()
        self.first_seen: datetime | None = None
        self.last_seen: datetime | None = None
        self.src_c: Counter | None = Counter() if detailed else None
        self.dst_c: Counter | None = Counter() if detailed else None
        self.svc_c: Counter | None = Counter() if detailed else None


def _label(app: str | None, zone: str | None, external: bool, ip: str) -> str:
    if app:
        return app
    if external:
        return f"external ({zone})" if zone else "external"
    return f"zone {zone}" if zone else f"unmapped {ip}"


def analyze(
    rules: list[Rule],
    flows: Iterable[dict[str, Any]],
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    broad_port_threshold: int = DEFAULT_BROAD_PORT_THRESHOLD,
    aggregate_prefix: int | None = 24,
    group_policies: dict[str, str] | None = None,
) -> dict[str, Any]:
    rules = sorted(rules, key=lambda r: r.position)
    flows = list(flows)
    since, until = _dt(since), _dt(until)

    observed_zones: set[str] = set()
    for f in flows:
        for k in ("src_zone", "dst_zone"):
            if f.get(k):
                observed_zones.add(str(f[k]).lower())

    zones_ignored: list[str] = []
    compiled: list[_Compiled] = []
    group_order: list[str] = []
    for i, r in enumerate(rules):
        if r.group not in group_order:
            group_order.append(r.group)
        if not r.enabled or r.action not in EVALUATED_ACTIONS:
            continue
        sz, dz = _low(r.src_zones), _low(r.dst_zones)
        if (sz and not sz & observed_zones) or (dz and not dz & observed_zones):
            zones_ignored.append(r.name)
            sz = sz if sz & observed_zones else frozenset()
            dz = dz if dz & observed_zones else frozenset()
        compiled.append(_Compiled(i, r, AddrSet(r.src, bool(r.src_unresolved)), AddrSet(r.dst, bool(r.dst_unresolved)),
                                  sz, dz, _low(r.applications)))
    by_group: dict[str, list[_Compiled]] = defaultdict(list)
    for c in compiled:
        by_group[c.rule.group].append(c)

    alias_map: dict[str, int | None] = {}
    for i, r in enumerate(rules):
        for a in r.aliases():
            alias_map[a] = None if a in alias_map and alias_map[a] != i else i
    broad = {i: broad_reasons(r, broad_port_threshold) for i, r in enumerate(rules) if r.enabled}
    broad = {i: v for i, v in broad.items() if v}
    usage = [_Usage(i in broad) for i in range(len(rules))]
    hist_last: dict[int, datetime] = {}

    ip_app: dict[str, str] = {}
    mismatches: dict[tuple[int, int | None], dict] = {}
    unknown_names: Counter = Counter()
    deny_groups: dict[tuple, dict] = {}
    anp_groups: dict[tuple, dict] = {}
    total_conns = allowed_conns = covered_conns = denied_conns = 0
    flows_in_window = 0
    first_obs: datetime | None = None
    last_obs: datetime | None = None

    def evaluate(src_ip, dst_ip, proto, port, sz, dz, app) -> int | None:
        for g in group_order:
            for c in by_group.get(g, ()):
                if c.matches(src_ip, dst_ip, proto, port, sz, dz, app):
                    return c.idx
        return None

    for f in flows:
        fs, ls = _dt(f.get("first_seen")), _dt(f.get("last_seen"))
        in_window = (since is None or (ls or fs) is None or (ls or fs) >= since) and \
                    (until is None or (fs or ls) is None or (fs or ls) <= until)
        src_s, dst_s = str(f.get("src_ip")), str(f.get("dst_ip"))
        if f.get("src_app"):
            ip_app[src_s] = f["src_app"]
        if f.get("dst_app"):
            ip_app[dst_s] = f["dst_app"]
        proto = str(f.get("protocol") or "tcp").lower()
        port = f.get("dst_port")
        port = None if port is None or int(port) < 0 else int(port)
        sz = str(f["src_zone"]).lower() if f.get("src_zone") else None
        dz = str(f["dst_zone"]).lower() if f.get("dst_zone") else None
        app = str(f["application_hint"]).lower() if f.get("application_hint") else None
        evaluated = evaluate(_ip(src_s), _ip(dst_s), proto, port, sz, dz, app)
        logged_name = (f.get("rule") or "").strip()
        logged = alias_map.get(logged_name.lower()) if logged_name else None
        if logged_name and logged_name.lower() not in alias_map:
            if in_window:
                unknown_names[logged_name] += int(f.get("connections") or 0)
        attributed = logged if logged is not None else evaluated
        if attributed is not None and ls and (attributed not in hist_last or ls > hist_last[attributed]):
            hist_last[attributed] = ls
        if not in_window:
            continue
        flows_in_window += 1
        conns = int(f.get("connections") or 0)
        action = (f.get("action") or "unknown").lower()
        total_conns += conns
        if fs and (first_obs is None or fs < first_obs):
            first_obs = fs
        if ls and (last_obs is None or ls > last_obs):
            last_obs = ls
        svc = (proto, port)
        if evaluated is not None:
            usage[evaluated].eval_conns += conns
            usage[evaluated].eval_flows += 1
        if attributed is not None:
            u = usage[attributed]
            u.connections += conns
            u.flows += 1
            u.bytes += int(f.get("bytes") or 0)
            if action == "allow":
                u.allowed += conns
            elif action == "deny":
                u.denied += conns
            if logged is not None:
                u.by_name += conns
            else:
                u.by_match += conns
            u.srcs.add(src_s)
            u.dsts.add(dst_s)
            u.services.add(svc)
            if fs and (u.first_seen is None or fs < u.first_seen):
                u.first_seen = fs
            if ls and (u.last_seen is None or ls > u.last_seen):
                u.last_seen = ls
            if u.src_c is not None:
                u.src_c[src_s] += conns
                u.dst_c[dst_s] += conns
                u.svc_c[svc] += conns
        if logged is not None and evaluated != logged:
            key = (logged, evaluated)
            m = mismatches.setdefault(key, {"connections": 0, "flows": 0, "examples": []})
            m["connections"] += conns
            m["flows"] += 1
            if len(m["examples"]) < 5:
                m["examples"].append({"src_ip": src_s, "dst_ip": dst_s, "service": _service_label(proto, port),
                                      "action": action, "connections": conns})
        decision = rules[evaluated].action if evaluated is not None else None
        ext_s, ext_d = bool(f.get("src_external")), bool(f.get("dst_external"))
        if action == "allow":
            allowed_conns += conns
            if decision == "allow":
                covered_conns += conns
        if action == "deny":
            denied_conns += conns
            category = {"deny": "explicit_deny", "allow": "permitted_by_rule"}.get(decision or "", "implicit_deny")
            _group(deny_groups, f, src_s, dst_s, proto, port, conns, ext_s, ext_d, category, evaluated, rules, logged_name)
        elif action == "allow" and decision != "allow":
            category = "denied_by_rule" if decision == "deny" else "no_matching_rule"
            _group(anp_groups, f, src_s, dst_s, proto, port, conns, ext_s, ext_d, category, evaluated, rules, logged_name)

    # ---------------------------------------------------------------- results
    shadowed, overlaps = find_shadowed(rules)
    shadow_by_pos = {s["position"]: s for s in shadowed}
    rule_rows: list[dict[str, Any]] = []
    unused: list[dict[str, Any]] = []
    broad_rows: list[dict[str, Any]] = []
    for i, r in enumerate(rules):
        u = usage[i]
        flags: list[str] = []
        evaluable = r.action in EVALUATED_ACTIONS
        if not r.enabled:
            flags.append("disabled")
        if r.enabled and evaluable and u.flows == 0 and u.eval_flows == 0:
            flags.append("unused")
            unused.append({"position": r.position, "name": r.name, "group": r.group, "action": r.action,
                           "line": r.line, "last_seen": _iso(hist_last.get(i)),
                           "shadowed": r.position in shadow_by_pos, "comment": r.comment,
                           "src": r.src_names, "dst": r.dst_names, "services": [s.label() for s in r.services]})
        if i in broad:
            flags.append("broad")
        if r.position in shadow_by_pos:
            flags.append("shadowed" if shadow_by_pos[r.position]["kind"] == "redundant" else "conflicting")
        if r.unresolved:
            flags.append("unresolved")
        if r.name in zones_ignored:
            flags.append("zones-ignored")
        hits = {"connections": u.connections, "flows": u.flows, "bytes": u.bytes,
                "allowed_connections": u.allowed, "denied_connections": u.denied,
                "unique_sources": len(u.srcs), "unique_destinations": len(u.dsts), "unique_services": len(u.services),
                "by_logged_name": u.by_name, "by_first_match": u.by_match,
                "evaluated_connections": u.eval_conns, "evaluated_flows": u.eval_flows,
                "first_seen": _iso(u.first_seen), "last_seen": _iso(u.last_seen or None),
                "last_seen_any": _iso(hist_last.get(i))}
        rule_rows.append({
            "position": r.position, "name": r.name, "group": r.group, "action": r.action, "enabled": r.enabled,
            "src": r.src_names or r.src, "dst": r.dst_names or r.dst, "services": [s.label() for s in r.services],
            "service_names": r.service_names, "src_zones": r.src_zones, "dst_zones": r.dst_zones,
            "applications": r.applications, "line": r.line, "comment": r.comment, "hits": hits, "flags": flags,
        })
        if i in broad:
            def top(c: Counter, with_app: bool = True) -> list[dict]:
                return [{"value": k, "app": ip_app.get(k) if with_app else None, "connections": v}
                        for k, v in c.most_common(MAX_LIST)]
            svc_rows = [{"value": _service_label(p, pt), "protocol": p, "port": pt, "connections": v}
                        for (p, pt), v in (u.svc_c or Counter()).most_common(MAX_LIST)]
            broad_rows.append({
                "position": r.position, "name": r.name, "group": r.group, "reasons": broad[i],
                "severity": broad_severity(r, broad[i]),
                "src": r.src_names or r.src, "dst": r.dst_names or r.dst, "services": [s.label() for s in r.services],
                "src_zones": r.src_zones, "dst_zones": r.dst_zones, "hits": hits,
                "observed": {"services": svc_rows, "sources": top(u.src_c or Counter()),
                             "destinations": top(u.dst_c or Counter()),
                             "unique_sources": len(u.srcs), "unique_destinations": len(u.dsts),
                             "unique_services": len(u.services)},
                "suggestion": suggest_rule(r, u.src_c or Counter(), u.dst_c or Counter(), u.svc_c or Counter(),
                                           broad[i], aggregate_prefix),
            })

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    broad_rows.sort(key=lambda b: (sev_rank[b["severity"]], -b["hits"]["connections"], b["position"]))

    def finish(groups: dict) -> list[dict]:
        rows = sorted(groups.values(), key=lambda g: -g["connections"])[:MAX_GROUPS]
        for g in rows:
            g["sources"] = sorted(g["sources"])[:5]
            g["destinations"] = sorted(g["destinations"])[:5]
            g["logged_rules"] = sorted(g["logged_rules"])[:5]
        return rows

    deny_rows = finish(deny_groups)
    anp_rows = finish(anp_groups)
    mismatch_rows = sorted(({
        "logged_rule": rules[lg].name, "logged_position": rules[lg].position,
        "evaluated_rule": rules[ev].name if ev is not None else None,
        "evaluated_position": rules[ev].position if ev is not None else None,
        "evaluated_action": rules[ev].action if ev is not None else "implicit deny",
        **v} for (lg, ev), v in mismatches.items()), key=lambda m: -m["connections"])[:MAX_GROUPS]

    evaluable = [r for r in rules if r.enabled and r.action in EVALUATED_ACTIONS]
    used = sum(1 for i, r in enumerate(rules) if r.enabled and r.action in EVALUATED_ACTIONS
               and (usage[i].flows or usage[i].eval_flows))
    summary = {
        "rules": len(rules), "enabled": sum(1 for r in rules if r.enabled),
        "disabled": sum(1 for r in rules if not r.enabled),
        "not_evaluated": sum(1 for r in rules if r.action not in EVALUATED_ACTIONS),
        "evaluated": len(evaluable), "used": used, "unused": len(unused), "broad": len(broad_rows),
        "broad_high": sum(1 for b in broad_rows if b["severity"] == "high"),
        "shadowed": len(shadowed), "redundant": sum(1 for s in shadowed if s["kind"] == "redundant"),
        "conflicting": sum(1 for s in shadowed if s["kind"] == "conflicting"), "overlaps": len(overlaps),
        "deny_groups": len(deny_rows), "possible_breakage": sum(1 for d in deny_rows if d["likelihood"] == "high"),
        "allowed_not_permitted": len(anp_rows), "mismatches": len(mismatch_rows),
        "flows": flows_in_window, "connections": total_conns, "allowed_connections": allowed_conns,
        "denied_connections": denied_conns, "covered_connections": covered_conns,
        "coverage": round(covered_conns / allowed_conns, 4) if allowed_conns else None,
        "first_seen": _iso(first_obs), "last_seen": _iso(last_obs),
    }
    return {
        "summary": summary,
        "window": {"since": _iso(since), "until": _iso(until)},
        "params": {"broad_port_threshold": broad_port_threshold, "aggregate_prefix": aggregate_prefix},
        "rules": rule_rows,
        "unused": unused,
        "broad": broad_rows,
        "shadowed": shadowed,
        "overlaps": overlaps,
        "deny_flows": deny_rows,
        "allowed_not_permitted": anp_rows,
        "mismatches": mismatch_rows,
        "unknown_logged_rules": [{"name": n, "connections": c} for n, c in unknown_names.most_common(50)],
        "zones_ignored": zones_ignored,
        "group_policies": group_policies or {},
    }


def _group(groups: dict, f: dict, src_s: str, dst_s: str, proto: str, port: int | None, conns: int,
           ext_s: bool, ext_d: bool, category: str, evaluated: int | None, rules: list[Rule], logged: str) -> None:
    sa, da = f.get("src_app"), f.get("dst_app")
    sz, dz = f.get("src_zone"), f.get("dst_zone")
    src_label = _label(sa, sz, ext_s, src_s)
    dst_label = _label(da, dz, ext_d, dst_s)
    key = (src_label, dst_label, proto, port, category)
    g = groups.get(key)
    if g is None:
        if ext_s:
            likelihood = "low"  # inbound from outside: scans / blocked by design
        elif sa and da:
            likelihood = "high"
        else:
            likelihood = "medium"
        r = rules[evaluated] if evaluated is not None else None
        if category == "permitted_by_rule" or (category == "explicit_deny" and likelihood == "high"
                                               and r is not None and not _is_cleanup(r)):
            likelihood = "medium"  # a specific deny rule: most likely intentional
        g = groups[key] = {
            "src": src_label, "dst": dst_label, "src_app": sa, "dst_app": da, "src_zone": sz, "dst_zone": dz,
            "protocol": proto, "port": port, "service": _service_label(proto, port), "category": category,
            "rule": r.name if r else None, "rule_position": r.position if r else None,
            "rule_action": r.action if r else None, "likelihood": likelihood,
            "connections": 0, "flows": 0, "sources": set(), "destinations": set(), "logged_rules": set(),
            "src_external": ext_s, "dst_external": ext_d,
        }
    g["connections"] += conns
    g["flows"] += 1
    if len(g["sources"]) < 50:
        g["sources"].add(src_s)
    if len(g["destinations"]) < 50:
        g["destinations"].add(dst_s)
    if logged:
        g["logged_rules"].add(logged)


# --------------------------------------------------------------------------- DB access
def load_flows(db, source: str | None = None, device: str | None = None) -> list[dict[str, Any]]:
    """Observed flows from the database as dicts (with src/dst application names and external flags)."""
    from sqlalchemy import select
    from sqlalchemy.orm import aliased

    from ..models import Application, Endpoint, Flow, Source

    se, de = aliased(Endpoint), aliased(Endpoint)
    sa, da = aliased(Application), aliased(Application)
    q = (select(Flow, Source.name, sa.name, da.name, se.external, de.external)
         .outerjoin(Source, Source.id == Flow.source_id)
         .outerjoin(se, se.ip == Flow.src_ip).outerjoin(sa, sa.id == se.application_id)
         .outerjoin(de, de.ip == Flow.dst_ip).outerjoin(da, da.id == de.application_id))
    if source:
        q = q.where(Source.name == source)
    if device:
        q = q.where(Flow.device == device)
    out = []
    for f, src_name, s_app, d_app, s_ext, d_ext in db.execute(q):
        out.append({
            "src_ip": f.src_ip, "dst_ip": f.dst_ip, "protocol": f.protocol, "dst_port": f.dst_port,
            "action": f.action, "connections": f.connections or 0, "bytes": f.bytes or 0,
            "first_seen": f.first_seen, "last_seen": f.last_seen, "device": f.device, "rule": f.rule,
            "src_zone": f.src_zone, "dst_zone": f.dst_zone, "application_hint": f.application_hint,
            "source": src_name, "src_app": s_app, "dst_app": d_app,
            "src_external": bool(s_ext) or _is_public(f.src_ip), "dst_external": bool(d_ext) or _is_public(f.dst_ip),
        })
    return out


def _is_public(ip: str) -> bool:
    a = _ip(ip)
    return bool(a and a.is_global)


# --------------------------------------------------------------------------- CSV export
FINDING_FIELDS = ["type", "severity", "rule_position", "rule", "detail", "connections", "suggestion"]


def findings_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for u in result.get("unused", []):
        rows.append({"type": "unused", "severity": "medium", "rule_position": u["position"], "rule": u["name"],
                     "detail": f"no hits in window; last seen {u['last_seen'] or 'never'}", "connections": 0,
                     "suggestion": "remove or disable after owner review"})
    for b in result.get("broad", []):
        rows.append({"type": "broad", "severity": b.get("severity", "high"), "rule_position": b["position"], "rule": b["name"],
                     "detail": "; ".join(b["reasons"]), "connections": b["hits"]["connections"],
                     "suggestion": (b["suggestion"] or {}).get("text") or (b["suggestion"] or {}).get("note") or ""})
    for s in result.get("shadowed", []):
        rows.append({"type": f"shadowed-{s['kind']}", "severity": "high" if s["kind"] == "conflicting" else "low",
                     "rule_position": s["position"], "rule": s["name"], "detail": s["detail"], "connections": "",
                     "suggestion": "remove" if s["kind"] == "redundant" else "move above the shadowing rule or remove"})
    for o in result.get("overlaps", []):
        rows.append({"type": "overlap", "severity": "info", "rule_position": o["position"], "rule": o["name"],
                     "detail": o["detail"], "connections": "", "suggestion": ""})
    for d in result.get("deny_flows", []):
        rows.append({"type": f"deny-{d['category']}", "severity": d["likelihood"],
                     "rule_position": d["rule_position"] or "", "rule": d["rule"] or "(implicit deny)",
                     "detail": f"{d['src']} -> {d['dst']} {d['service']}", "connections": d["connections"],
                     "suggestion": "verify with application owner" if d["likelihood"] == "high" else ""})
    for a in result.get("allowed_not_permitted", []):
        rows.append({"type": f"allowed-{a['category']}", "severity": "medium",
                     "rule_position": a["rule_position"] or "", "rule": a["rule"] or "(no rule)",
                     "detail": f"{a['src']} -> {a['dst']} {a['service']} allowed in logs",
                     "connections": a["connections"], "suggestion": "ruleset differs from device policy"})
    for m in result.get("mismatches", []):
        rows.append({"type": "logged-rule-mismatch", "severity": "info", "rule_position": m["logged_position"],
                     "rule": m["logged_rule"],
                     "detail": f"logs name '{m['logged_rule']}', first match is '{m['evaluated_rule'] or 'implicit deny'}'",
                     "connections": m["connections"], "suggestion": ""})
    return rows
