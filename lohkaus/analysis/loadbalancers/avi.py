"""VMware NSX Advanced Load Balancer (Avi Networks) JSON.

Accepted input: a configuration export (``GET /api/configuration/export``, top-level
``VirtualService`` / ``Pool`` / ``PoolGroup`` / ``VsVip`` / ``HTTPPolicySet`` lists), or API list
responses (``{"count": .., "results": [..]}`` from ``/api/virtualservice``, ``/api/pool``,
``/api/poolgroup``, ``/api/vsvip``, ``/api/httppolicyset``; ``?include_name`` refs or
``?join_subresources`` welcome), one document each, an array or concatenated.

References (``pool_ref`` etc.) are resolved by uuid or name: ``/api/pool/?tenant=admin&name=web``,
``https://ctrl/api/pool/pool-1234#web`` and ``/api/pool/pool-1234`` all work. Virtual services:
``vsvip_ref`` (``vip[].ip_address`` / ``ip6_address``, ``dns_info[].fqdn``) or legacy ``vip``,
``services[].port`` (``port_range_end``), ``pool_ref`` / ``pool_group_ref``, ``http_policies``
(``host_hdr`` / ``path`` matches with a ``switching_action``), SNI parent / child
(``vh_parent_vs_ref`` + ``vh_domain_name``) and ``snat_ip``. Without ``snat_ip`` the Service
Engines' interface addresses are used towards the pool, which the controller config does not
list.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

from .common import _pattern
from .model import DnsName, Member, ParsedLb, Pool, Route, VirtualServer, clean_ip, is_addressable, to_port, uniq

TYPES = {"virtualservice": "vs", "pool": "pool", "poolgroup": "pg", "vsvip": "vsvip", "httppolicyset": "hps"}
EXPORT_KEYS = {"VirtualService": "vs", "Pool": "pool", "PoolGroup": "pg", "VsVip": "vsvip", "HTTPPolicySet": "hps"}
HDR_OPS = {"HDR_EQUALS": "EQ", "HDR_BEGINS_WITH": "STARTSWITH", "HDR_ENDS_WITH": "ENDSWITH", "HDR_CONTAINS": "CONTAINS",
           "EQUALS": "EQ", "BEGINS_WITH": "STARTSWITH", "ENDS_WITH": "ENDSWITH", "CONTAINS": "CONTAINS",
           "REGEX_MATCH": "EQ"}


def is_avi(docs) -> bool:
    for d in docs if isinstance(docs, list) else [docs]:
        if isinstance(d, dict):
            if any(k in d for k in ("VirtualService", "VsVip")) and isinstance(d.get("VirtualService", d.get("VsVip")),
                                                                              list):
                return True
            for o in (d.get("results") or [])[:5] if isinstance(d.get("results"), list) else [d]:
                if isinstance(o, dict) and re.search(r"/api/(virtualservice|pool|vsvip|poolgroup|httppolicyset)\b",
                                                     str(o.get("url", ""))):
                    return True
                if isinstance(o, dict) and ("vsvip_ref" in o or ("services" in o and "pool_ref" in o)):
                    return True
        elif isinstance(d, list) and is_avi(d):
            return True
    return False


def _ref(ref) -> tuple[str | None, str | None]:
    """-> (uuid, name)."""
    if not ref:
        return None, None
    s = str(ref)
    name = s.split("#", 1)[1] if "#" in s else None
    parts = urlsplit(s.split("#", 1)[0])
    q = parse_qs(parts.query)
    if "name" in q:
        name = name or q["name"][0]
    path = parts.path.rstrip("/").rsplit("/", 1)[-1]
    uuid = path if path and "-" in path and path not in TYPES else None
    return uuid, name


def _addr(d) -> str | None:
    return clean_ip((d or {}).get("addr")) if isinstance(d, dict) else None


def parse(text: str, device: str | None = None, docs=None) -> ParsedLb:
    out = ParsedLb(vendor="avi", device=device)
    objs: dict[str, list[dict]] = {k: [] for k in TYPES.values()}

    def classify(o: dict) -> str | None:
        m = re.search(r"/api/([a-z]+)/", str(o.get("url", "")))
        if m and m.group(1) in TYPES:
            return TYPES[m.group(1)]
        if "services" in o and ("vsvip_ref" in o or "vip" in o or "vh_parent_vs_ref" in o):
            return "vs"
        if "servers" in o or "default_server_port" in o:
            return "pool"
        if "http_request_policy" in o:
            return "hps"
        if isinstance(o.get("members"), list) and any(isinstance(m, dict) and "pool_ref" in m for m in o["members"]):
            return "pg"
        if isinstance(o.get("vip"), list) and "services" not in o:
            return "vsvip"
        return None

    def walk(o, depth=0):
        if depth > 6:
            return
        if isinstance(o, list):
            for v in o:
                walk(v, depth + 1)
            return
        if not isinstance(o, dict):
            return
        hit = False
        for k, t in EXPORT_KEYS.items():
            if isinstance(o.get(k), list):
                objs[t].extend(x for x in o[k] if isinstance(x, dict))
                hit = True
        if hit:
            return
        if isinstance(o.get("results"), list):
            walk(o["results"], depth + 1)
            return
        t = classify(o)
        if t:
            objs[t].append(o)

    walk(docs if docs is not None else [])

    def index(kind: str) -> tuple[dict[str, dict], dict[str, dict]]:
        by_uuid, by_name = {}, {}
        for o in objs[kind]:
            if o.get("uuid"):
                by_uuid[o["uuid"]] = o
            if o.get("name"):
                by_name[o["name"]] = o
        return by_uuid, by_name

    idx = {k: index(k) for k in objs}

    def lookup(kind: str, ref) -> dict | None:
        uuid, name = _ref(ref)
        by_uuid, by_name = idx[kind]
        o = by_uuid.get(uuid or "") or by_name.get(name or "")
        if o is None and ref:
            out.warnings.append(f"{kind} reference {ref!r} is not in the input")
        return o

    for p in objs["pool"]:
        dport = to_port(p.get("default_server_port"))
        members = []
        for s in p.get("servers") or []:
            ip = _addr(s.get("ip"))
            members.append(Member(ip=ip, port=to_port(s.get("port")) or dport, name=s.get("hostname") or ip or "",
                                  fqdn=(s.get("hostname") if not ip or s.get("resolve_server_by_dns") else None),
                                  enabled=s.get("enabled", True)))
        hm = p.get("health_monitor_refs") or []
        out.pools[p["name"]] = Pool(name=p["name"], members=members, monitor=_ref(hm[0])[1] if hm else None)

    def pool_name(pool_ref=None, pg_ref=None) -> str | None:
        if pool_ref:
            p = lookup("pool", pool_ref)
            return p["name"] if p else None
        if pg_ref:
            pg = lookup("pg", pg_ref)
            if not pg:
                return None
            key = f"poolgroup:{pg['name']}"
            if key not in out.pools:
                members: list[Member] = []
                for m in pg.get("members") or []:
                    p = lookup("pool", m.get("pool_ref"))
                    if p:
                        members.extend(out.pools[p["name"]].members)
                out.pools[key] = Pool(name=key, members=members)
            return key
        return None

    children: dict[str, list[tuple[str, list[str]]]] = {}
    for v in objs["vs"]:
        if v.get("vh_parent_vs_ref"):
            parent = lookup("vs", v["vh_parent_vs_ref"])
            if parent:
                children.setdefault(parent["name"], []).append(
                    (v["name"], [str(h).lower() for h in v.get("vh_domain_name") or []]))

    for v in objs["vs"]:
        vips: list[str] = []
        names: list[str] = []
        vsvip = lookup("vsvip", v["vsvip_ref"]) if v.get("vsvip_ref") else None
        for vip in (vsvip or {}).get("vip") or v.get("vip") or []:
            vips.extend(x for x in (_addr(vip.get("ip_address")), _addr(vip.get("ip6_address"))) if x)
        for d in (vsvip or {}).get("dns_info") or []:
            if d.get("fqdn"):
                names.append(str(d["fqdn"]).lower().rstrip("."))
        ports: list[int] = []
        for s in v.get("services") or []:
            lo = to_port(s.get("port"))
            hi = to_port(s.get("port_range_end")) or lo
            if lo:
                ports.extend(range(lo, min(hi or lo, lo + 15) + 1))
        prof = " ".join(str(_ref(v.get(k))[1] or "") for k in ("network_profile_ref", "application_profile_ref"))
        proto = "udp" if "udp" in prof.lower() else "tcp"
        snat = uniq(_addr(x) for x in v.get("snat_ip") or [])
        routes: list[Route] = []
        for hp in sorted(v.get("http_policies") or [], key=lambda x: x.get("index", 0)):
            hps = lookup("hps", hp.get("http_policy_set_ref"))
            for r in ((hps or {}).get("http_request_policy") or {}).get("rules") or []:
                if r.get("enable") is False:
                    continue
                match = r.get("match") or {}
                hosts, paths = [], []
                hh = match.get("host_hdr") or {}
                for val in hh.get("value") or []:
                    hosts.append(_pattern(HDR_OPS.get(hh.get("match_criteria", ""), "EQ"), str(val), "host"))
                pm = match.get("path") or {}
                for val in pm.get("match_str") or []:
                    paths.append(_pattern(HDR_OPS.get(pm.get("match_criteria", ""), "EQ"), str(val), "path"))
                sw = r.get("switching_action") or {}
                target = pool_name(sw.get("pool_ref"), sw.get("pool_group_ref"))
                if target:
                    routes.append(Route(name=r.get("name", ""), hosts=hosts, paths=paths, pool=target,
                                        priority=r.get("index"), expression="http_request_policy"))
        for child, domains in children.get(v["name"], []):
            routes.append(Route(name=f"sni:{child}", hosts=domains, vserver=child, expression="SNI child"))
        base = dict(ports=ports, protocol=proto, service_type=_ref(v.get("application_profile_ref"))[1] or "",
                    kind="cs" if routes else "lb", hostnames=uniq(names), routes=routes,
                    default_pool=pool_name(v.get("pool_ref"), v.get("pool_group_ref")),
                    snat=snat, snat_mode="pool" if snat else "unknown", enabled=v.get("enabled", True))
        if v.get("vh_parent_vs_ref"):
            out.virtual_servers.append(VirtualServer(name=v["name"], vip=None, **base))
            continue
        for k, ip in enumerate(vips or [None]):
            out.virtual_servers.append(VirtualServer(name=v["name"] if len(vips) <= 1 else f"{v['name']}#{k + 1}",
                                                     vip=ip if is_addressable(ip) else None, **base))
            for n in names:
                if ip:
                    out.dns.append(DnsName(fqdn=n, ip=ip, origin="vsvip"))
    out.meta.update({k: len(v) for k, v in objs.items()})
    return out
