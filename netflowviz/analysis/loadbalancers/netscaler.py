"""Citrix NetScaler (ADC) ``ns.conf`` / ``show running-config`` output.

Understood commands: ``add server``, ``add service``, ``add serviceGroup`` / ``bind serviceGroup``,
``add lb vserver`` / ``bind lb vserver``, ``add cs vserver`` / ``bind cs vserver`` (``-policyName``
with ``-targetLBVserver`` or a ``cs action``, ``-lbvserver`` default), ``add cs action``,
``add cs policy`` (default-syntax ``-rule`` such as ``HTTP.REQ.HOSTNAME.EQ("shop.example.com")``,
``HTTP.REQ.URL.PATH.STARTSWITH("/api")``, ``CLIENT.SSL.CLIENT_HELLO.SNI.EQ(..)``, pattern sets via
``CONTAINS_ANY`` / ``EQUALS_ANY``; classic ``-domain`` / ``-url``), ``add policy patset`` /
``bind policy patset``, ``add ns ip`` / ``add ns ip6`` (SNIPs = SNAT addresses), ``add netProfile
-srcIP``, ``add dns addRec`` / ``aaaaRec`` and GSLB (``add gslb service``, ``bind gslb vserver
-serviceName`` / ``-domainName``) for DNS name -> address mapping. ``-usip YES`` keeps the client IP.
"""

from __future__ import annotations

import re
import shlex

from .common import ns_conditions
from .model import DnsName, Member, ParsedLb, Pool, Route, VirtualServer, clean_ip, clean_net, is_addressable, \
    to_port, uniq

UDP_TYPES = {"UDP", "DNS", "RADIUS", "SYSLOGUDP", "DNS_TCP_UDP", "RTSP_UDP", "SIP_UDP", "TFTP"}


def is_netscaler(head: str) -> bool:
    return bool(re.search(r"^\s*add\s+(lb|cs|gslb)\s+vserver\s", head, re.M | re.I)
                or re.search(r"^\s*(add|bind)\s+serviceGroup\s", head, re.M | re.I)
                or re.search(r"^\s*set\s+ns\s+(config|hostName)\s", head, re.M | re.I))


def _opts(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    """Positional args and ``-flag value`` options (flag names lowercased)."""
    pos: list[str] = []
    opts: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("-") and len(t) > 1 and not t[1:].isdigit():
            val = tokens[i + 1] if i + 1 < len(tokens) and not (tokens[i + 1].startswith("-")
                                                              and len(tokens[i + 1]) > 1) else ""
            opts[t[1:].lower()] = val
            i += 2 if val else 1
            continue
        pos.append(t)
        i += 1
    return pos, opts


def _proto(svc_type: str) -> str:
    return "udp" if svc_type.upper() in UDP_TYPES else "tcp"


def parse(text: str, device: str | None = None) -> ParsedLb:
    out = ParsedLb(vendor="netscaler", device=device)
    servers: dict[str, tuple[str | None, str | None, bool]] = {}  # name -> (ip, fqdn, enabled)
    services: dict[str, dict] = {}  # service / serviceGroup name -> {members, usip, type}
    lbvs: dict[str, VirtualServer] = {}
    lb_bound: dict[str, list[str]] = {}
    csvs: dict[str, VirtualServer] = {}
    cs_actions: dict[str, str] = {}
    cs_policies: dict[str, dict] = {}
    cs_binds: list[tuple[str, str | None, str | None, int | None]] = []  # (cs, policy, target lb, priority)
    patsets: dict[str, list[str]] = {}
    netprofiles: dict[str, str] = {}
    gslb_services: dict[str, str | None] = {}
    gslb_vs: dict[str, dict] = {}
    snips: list[str] = []

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if not low.startswith(("add ", "bind ", "set ")):
            continue
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError as exc:
            out.warnings.append(f"line {lineno}: cannot tokenize ({exc})")
            continue
        words = [t.lower() for t in tokens[:3]]
        try:
            if words[:2] == ["set", "ns"] and len(tokens) > 3 and words[2] == "hostname":
                out.device = out.device or tokens[3]
            elif words[:3] == ["set", "ns", "config"]:
                _, o = _opts(tokens[3:])
                if o.get("ipaddress"):
                    out.meta["nsip"] = o["ipaddress"]
            elif words[:2] == ["add", "ns"] and len(tokens) > 3 and words[2] in ("ip", "ip6"):
                pos, o = _opts(tokens[3:])
                ip = clean_ip(pos[0].split("/")[0]) if pos else None
                if ip and o.get("type", "SNIP").upper() in ("SNIP", "MIP"):
                    snips.append(ip)
            elif words[:2] == ["add", "server"] and len(tokens) >= 4:
                pos, o = _opts(tokens[2:])
                name, addr = pos[0], pos[1] if len(pos) > 1 else ""
                ip = clean_ip(addr)
                servers[name] = (ip, None if ip else (addr.lower() or None), o.get("state", "").upper() != "DISABLED")
            elif words[:2] == ["add", "service"] and len(tokens) >= 6:
                pos, o = _opts(tokens[2:])
                name, server, typ, port = pos[0], pos[1], pos[2], pos[3] if len(pos) > 3 else "*"
                services[name] = {"type": typ, "usip": o.get("usip", "").upper() == "YES",
                                  "members": [(server, to_port(port), o.get("state", "").upper() != "DISABLED")]}
            elif words[:2] == ["add", "servicegroup"] and len(tokens) >= 4:
                pos, o = _opts(tokens[2:])
                services.setdefault(pos[0], {"members": []}).update(
                    {"type": pos[1] if len(pos) > 1 else "", "usip": o.get("usip", "").upper() == "YES"})
            elif words[:2] == ["bind", "servicegroup"] and len(tokens) >= 4:
                pos, o = _opts(tokens[2:])
                if len(pos) >= 3:
                    services.setdefault(pos[0], {"members": [], "type": "", "usip": False})["members"].append(
                        (pos[1], to_port(pos[2]), o.get("state", "").upper() != "DISABLED"))
            elif words[:3] == ["add", "lb", "vserver"] and len(tokens) >= 5:
                pos, o = _opts(tokens[3:])
                name, typ = pos[0], pos[1]
                ip = clean_ip(pos[2]) if len(pos) > 2 else None
                port = to_port(pos[3]) if len(pos) > 3 else None
                vs = VirtualServer(name=name, vip=ip if is_addressable(ip) else None, ports=[port] if port else [],
                                   protocol=_proto(typ), service_type=typ.upper(), kind="lb", default_pool=name,
                                   enabled=o.get("state", "").upper() != "DISABLED")
                if o.get("netprofile"):
                    vs.snat = [o["netprofile"]]  # resolved below
                    vs.snat_mode = "pool"
                lbvs[name] = vs
            elif words[:3] == ["bind", "lb", "vserver"] and len(tokens) >= 5:
                pos, o = _opts(tokens[3:])
                if len(pos) >= 2:
                    lb_bound.setdefault(pos[0], []).append(pos[1])
                elif o.get("servicename") or o.get("servicegroupname"):
                    lb_bound.setdefault(pos[0], []).append(o.get("servicename") or o.get("servicegroupname"))
            elif words[:3] == ["add", "cs", "vserver"] and len(tokens) >= 5:
                pos, o = _opts(tokens[3:])
                name, typ = pos[0], pos[1]
                ip = clean_ip(pos[2]) if len(pos) > 2 else None
                port = to_port(pos[3]) if len(pos) > 3 else None
                csvs[name] = VirtualServer(name=name, vip=ip if is_addressable(ip) else None,
                                           ports=[port] if port else [], protocol=_proto(typ),
                                           service_type=typ.upper(), kind="cs",
                                           enabled=o.get("state", "").upper() != "DISABLED")
            elif words[:3] == ["add", "cs", "action"] and len(tokens) >= 4:
                pos, o = _opts(tokens[3:])
                if o.get("targetlbvserver"):
                    cs_actions[pos[0]] = o["targetlbvserver"]
            elif words[:3] == ["add", "cs", "policy"] and len(tokens) >= 4:
                pos, o = _opts(tokens[3:])
                cs_policies[pos[0]] = {"rule": o.get("rule", ""), "action": o.get("action"),
                                       "domain": o.get("domain"), "url": o.get("url")}
            elif words[:3] == ["bind", "cs", "vserver"] and len(tokens) >= 5:
                pos, o = _opts(tokens[3:])
                cs = pos[0]
                target = o.get("targetlbvserver") or o.get("lbvserver") or (pos[1] if len(pos) > 1 else None)
                prio = int(o["priority"]) if o.get("priority", "").isdigit() else None
                cs_binds.append((cs, o.get("policyname"), target, prio))
            elif words[:3] == ["add", "policy", "patset"] and len(tokens) >= 4:
                patsets.setdefault(tokens[3], [])
            elif words[:3] == ["bind", "policy", "patset"] and len(tokens) >= 5:
                patsets.setdefault(tokens[3], []).append(tokens[4])
            elif words[:2] == ["add", "netprofile"] and len(tokens) >= 3:
                pos, o = _opts(tokens[2:])
                if o.get("srcip"):
                    netprofiles[pos[0]] = o["srcip"]
            elif words[:3] in (["add", "dns", "addrec"], ["add", "dns", "aaaarec"]) and len(tokens) >= 5:
                for addr in tokens[4:]:
                    if addr.startswith("-"):
                        break
                    ip = clean_ip(addr)
                    if ip:
                        out.dns.append(DnsName(fqdn=tokens[3].lower().rstrip("."), ip=ip, origin="dns-record"))
            elif words[:3] == ["add", "gslb", "service"] and len(tokens) >= 5:
                pos, _o = _opts(tokens[3:])
                gslb_services[pos[0]] = pos[1] if len(pos) > 1 else None
            elif words[:3] == ["add", "gslb", "vserver"] and len(tokens) >= 4:
                gslb_vs.setdefault(tokens[3], {"services": [], "domains": []})
            elif words[:3] == ["bind", "gslb", "vserver"] and len(tokens) >= 5:
                pos, o = _opts(tokens[3:])
                g = gslb_vs.setdefault(pos[0], {"services": [], "domains": []})
                if o.get("servicename"):
                    g["services"].append(o["servicename"])
                if o.get("domainname"):
                    g["domains"].append(o["domainname"].lower().rstrip("."))
        except (IndexError, ValueError) as exc:
            out.warnings.append(f"line {lineno}: {exc}: {line[:120]}")

    def member_of(server: str, port: int | None, enabled: bool) -> Member:
        ip, fqdn, srv_enabled = servers.get(server, (clean_ip(server), None, True))
        if ip is None and fqdn is None and server not in servers:
            out.warnings.append(f"server {server!r} is not defined")
        return Member(ip=ip, port=port, name=server, fqdn=fqdn, enabled=enabled and srv_enabled)

    for name, vs in lbvs.items():
        pool = Pool(name=name)
        usip = False
        for svc in lb_bound.get(name, []):
            s = services.get(svc)
            if s is None:
                out.warnings.append(f"lb vserver {name}: service {svc!r} is not defined")
                continue
            usip = usip or s.get("usip", False)
            pool.members.extend(member_of(srv, port, en) for srv, port, en in s["members"])
        out.pools[name] = pool
        if vs.snat_mode == "pool":
            vs.snat = uniq(clean_net(netprofiles.get(p)) for p in vs.snat)
            if not vs.snat:
                vs.snat_mode = "auto"
        if usip:
            vs.snat, vs.snat_mode = [], "none"

    for cs, policy, target, prio in cs_binds:
        vs = csvs.get(cs)
        if vs is None:
            out.warnings.append(f"bind cs vserver: {cs!r} is not defined")
            continue
        if not policy:
            vs.default_vserver = target
            continue
        pol = cs_policies.get(policy)
        if pol is None:
            out.warnings.append(f"cs vserver {cs}: policy {policy!r} is not defined")
            continue
        target = target or cs_actions.get(pol.get("action") or "")
        hosts, paths = ns_conditions(pol["rule"], patsets)
        if pol.get("domain"):
            hosts.append(pol["domain"].lower())
        if pol.get("url"):
            paths.append(pol["url"])
        if pol["rule"] and not hosts and not paths:
            out.warnings.append(f"cs policy {policy}: no host / path condition recognised in {pol['rule'][:120]!r}")
        if target and target not in lbvs:
            out.warnings.append(f"cs vserver {cs}: target lb vserver {target!r} is not defined")
        vs.routes.append(Route(name=policy, hosts=hosts, paths=paths, vserver=target, priority=prio,
                               expression=pol["rule"] or pol.get("domain") or pol.get("url")))
    for vs in csvs.values():
        vs.routes.sort(key=lambda r: (r.priority is None, r.priority or 0))

    for g in gslb_vs.values():
        for svc in g["services"]:
            target = gslb_services.get(svc)
            ip = clean_ip(target) if target else None
            if ip is None and target in servers:
                ip = servers[target][0]
            for d in g["domains"]:
                if ip:
                    out.dns.append(DnsName(fqdn=d, ip=ip, origin="gslb"))

    out.virtual_servers = list(csvs.values()) + list(lbvs.values())
    out.snat = uniq(snips)
    out.meta.update({"servers": len(servers), "services": len(services), "lb_vservers": len(lbvs),
                     "cs_vservers": len(csvs), "cs_policies": len(cs_policies), "gslb_vservers": len(gslb_vs)})
    return out
