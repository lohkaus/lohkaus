"""Azure Load Balancer, Application Gateway and Front Door (Standard / Premium and classic), JSON.

Accepted input: an ARM template export of the resource group(s) or ``az`` CLI / REST output
(``az network lb show``, ``az network application-gateway show``, ``az afd ... list``,
``az network front-door show``), one document, an array, or several concatenated. Network
interfaces, public IP addresses and virtual networks in the same input are used to resolve
NIC-based backend pool members, public frontend addresses (and their ``dnsSettings.fqdn``) and
the Application Gateway subnet.

* **Load Balancer** (``Microsoft.Network/loadBalancers``): one virtual server per
  ``loadBalancingRules`` entry (frontend IP:port -> backend pool:backendPort; port 0 = HA ports)
  and per ``inboundNatRules`` entry. The client address is kept (no SNAT).
* **Application Gateway** (``Microsoft.Network/applicationGateways``): one virtual server per
  ``httpListeners`` entry (frontend IP, port, ``hostName`` / ``hostNames``); ``requestRoutingRules``
  Basic or PathBasedRouting (``urlPathMaps`` ``pathRules``) -> backend pools (``ipAddress`` /
  ``fqdn`` / NICs) on the backend HTTP settings port. Backends see the gateway subnet as source.
* **Front Door Standard / Premium** (``Microsoft.Cdn/profiles`` with ``afdEndpoints``,
  ``customDomains``, ``originGroups/origins`` and ``afdEndpoints/routes``) and **classic Front
  Door** (``Microsoft.Network/frontDoors``): anycast, so no VIP; host names are the endpoint
  and custom domains, backends see the ``AzureFrontDoor.Backend`` service tag as source.
"""

from __future__ import annotations

import re

from .model import DnsName, Member, ParsedLb, Pool, Route, VirtualServer, clean_ip, clean_net, to_port, uniq

_ARG = re.compile(r"parameters\('([^']+)'\)|variables\('([^']+)'\)|'([^']*)'")


def is_azure_lb(head: str) -> bool:
    return any(k in head for k in ("Microsoft.Network/loadBalancers", "Microsoft.Network/applicationGateways",
                                   "Microsoft.Cdn/profiles", "Microsoft.Network/frontDoors",
                                   "Microsoft.Network/frontdoors", '"loadBalancingRules"', '"httpListeners"',
                                   '"requestRoutingRules"', '"routingRules"'))


def _props(d: dict) -> dict:
    p = d.get("properties")
    if isinstance(p, dict):
        merged = dict(d)
        merged.update(p)
        return merged
    return d


def _last(s: str) -> str:
    return str(s).rstrip("/").rsplit("/", 1)[-1]


class _Ctx:
    def __init__(self):
        self.params: dict = {}
        self.vars: dict = {}

    def _args(self, s: str) -> list[str]:
        out = []
        for m in _ARG.finditer(s):
            if m.group(1):
                d = (self.params.get(m.group(1)) or {}).get("defaultValue")
                out.append(d if isinstance(d, str) else m.group(1))
            elif m.group(2):
                v = self.vars.get(m.group(2))
                out.append(v if isinstance(v, str) else m.group(2))
            else:
                out.append(m.group(3))
        return out

    def text(self, value) -> str:
        """ARM name expression -> plain text (``[concat(parameters('p'), '/x')]`` -> ``<default of p>/x``)."""
        s = str(value or "").strip()
        if s.startswith("[") and s.endswith("]"):
            args = self._args(s)
            if s[1:].lstrip().startswith("resourceId("):
                return "/".join(a for a in args[1:])
            return "".join(args)
        return s

    def ref(self, value) -> str:
        """Resource id / ARM expression -> the referenced (child) resource's name."""
        if isinstance(value, dict):
            value = value.get("id")
        s = str(value or "").strip()
        if s.startswith("[") and s.endswith("]"):
            args = [a for a in self._args(s) if a]
            return _last(args[-1]) if args else ""
        return _last(s)

    def ref_parent(self, value, segment: str) -> str | None:
        """Name after ``/<segment>/`` in a resource id (e.g. the load balancer of a backend pool id)."""
        if isinstance(value, dict):
            value = value.get("id")
        s = str(value or "")
        m = re.search(r"/" + segment + r"/([^/']+)", s, re.I)
        if m and not s.startswith("["):
            return m.group(1)
        if s.startswith("["):
            args = self._args(s)
            for i, a in enumerate(args):
                if a.lower().rstrip("/").endswith(segment.lower()) and i + 1 < len(args):
                    return _last(args[i + 1])
        return None

    def names(self, o: dict) -> list[str]:
        """Name chain of a (child) resource: ``profile/endpoint/route`` -> [profile, endpoint, route]."""
        rid = str(o.get("id") or "")
        if rid.startswith("/subscriptions/"):
            parts = rid.strip("/").split("/")
            if "providers" in parts:
                rest = parts[parts.index("providers") + 2:]
                return rest[1::2]
        return [x for x in self.text(o.get("name")).split("/") if x]


def parse(text: str, device: str | None = None, docs=None) -> ParsedLb:
    out = ParsedLb(vendor="azure", device=device)
    ctx = _Ctx()
    res: dict[str, list[dict]] = {}

    def visit(o, depth=0):
        if depth > 12:
            return
        if isinstance(o, list):
            for v in o:
                visit(v, depth + 1)
            return
        if not isinstance(o, dict):
            return
        if isinstance(o.get("parameters"), dict) and "resources" in o:
            ctx.params.update(o["parameters"])
            if isinstance(o.get("variables"), dict):
                ctx.vars.update(o["variables"])
        typ = str(o.get("type") or "").lower()
        if typ.startswith(("microsoft.network/", "microsoft.cdn/")):
            res.setdefault(typ, []).append(o)
        for k, v in o.items():
            if isinstance(v, (dict, list)) and k != "parameters":
                visit(v, depth + 1)

    visit(docs if docs is not None else [])

    # --- supporting resources -------------------------------------------------------------
    pips: dict[str, tuple[str | None, str | None]] = {}
    for o in res.get("microsoft.network/publicipaddresses", []):
        p = _props(o)
        dns = p.get("dnsSettings") or {}
        pips[ctx.names(o)[-1] if ctx.names(o) else ""] = (clean_ip(p.get("ipAddress")),
                                                         str(dns.get("fqdn") or "").lower() or None)
    subnets: dict[str, str] = {}
    for o in res.get("microsoft.network/virtualnetworks", []):
        for s in _props(o).get("subnets") or []:
            sp = _props(s)
            if sp.get("addressPrefix"):
                subnets[ctx.text(s.get("name"))] = sp["addressPrefix"]
    for o in res.get("microsoft.network/virtualnetworks/subnets", []):
        sp = _props(o)
        if sp.get("addressPrefix"):
            subnets[ctx.names(o)[-1]] = sp["addressPrefix"]
    nic_ips: dict[tuple[str, str], str] = {}
    pool_refs: dict[tuple[str | None, str], list[str]] = {}  # (lb/agw name, pool name) -> NIC IPs
    for o in res.get("microsoft.network/networkinterfaces", []):
        nic = ctx.names(o)[-1] if ctx.names(o) else ""
        for ipc in _props(o).get("ipConfigurations") or []:
            ip = clean_ip(_props(ipc).get("privateIPAddress"))
            if not ip:
                continue
            nic_ips[(nic, ctx.text(ipc.get("name")))] = ip
            for key, seg in (("loadBalancerBackendAddressPools", "loadBalancers"),
                             ("applicationGatewayBackendAddressPools", "applicationGateways")):
                for ref in _props(ipc).get(key) or []:
                    pool_refs.setdefault((ctx.ref_parent(ref, seg), ctx.ref(ref)), []).append(ip)

    def nic_ip(ref) -> str | None:
        rid = ref.get("id") if isinstance(ref, dict) else ref
        nic = ctx.ref_parent(rid, "networkInterfaces")
        ipc = ctx.ref(rid)
        if nic and (nic, ipc) in nic_ips:
            return nic_ips[(nic, ipc)]
        cands = [ip for (n, c), ip in nic_ips.items() if c == ipc and (nic is None or n == nic)]
        return cands[0] if len(cands) == 1 else None

    def pool_nics(owner: str, pool: str) -> list[str]:
        return pool_refs.get((owner, pool), []) + pool_refs.get((None, pool), [])

    def frontend(owner: str, fe: dict) -> tuple[str | None, list[str]]:
        p = _props(fe)
        ip = clean_ip(p.get("privateIPAddress"))
        names: list[str] = []
        if p.get("publicIPAddress"):
            pip_ip, fq = pips.get(ctx.ref(p["publicIPAddress"]), (None, None))
            ip = ip or pip_ip
            if fq:
                names.append(fq)
                if pip_ip:
                    out.dns.append(DnsName(fqdn=fq, ip=pip_ip, origin="public-ip"))
            if not pip_ip and not p.get("privateIPAddress"):
                out.warnings.append(f"{owner}: public IP {ctx.ref(p['publicIPAddress'])!r} has no address in the "
                                    "input (add the public IP resource or az network public-ip show output)")
        return ip, names

    # --- Load Balancer --------------------------------------------------------------------
    for o in res.get("microsoft.network/loadbalancers", []):
        lb = ctx.names(o)[-1]
        p = _props(o)
        fes = {ctx.text(f.get("name")): frontend(lb, f) for f in p.get("frontendIPConfigurations") or []}
        pools: dict[str, list[Member]] = {}
        for bp in p.get("backendAddressPools") or []:
            name = ctx.text(bp.get("name"))
            bpp = _props(bp)
            members = [Member(ip=clean_ip(_props(a).get("ipAddress")), name=ctx.text(a.get("name")))
                       for a in bpp.get("loadBalancerBackendAddresses") or [] if clean_ip(_props(a).get("ipAddress"))]
            members += [Member(ip=ip, name=ip) for ip in (nic_ip(r) for r in bpp.get("backendIPConfigurations") or [])
                        if ip]
            members += [Member(ip=ip, name=ip) for ip in pool_nics(lb, name)]
            pools[name] = list({m.ip: m for m in members}.values())
        for r in p.get("loadBalancingRules") or []:
            rp = _props(r)
            name = ctx.text(r.get("name"))
            vip, names = fes.get(ctx.ref(rp.get("frontendIPConfiguration")), (None, []))
            pool = ctx.ref(rp.get("backendAddressPool")) or ctx.ref((rp.get("backendAddressPools") or [None])[0])
            bport = to_port(rp.get("backendPort"))
            key = f"{lb}/{pool}:{bport or 'any'}"
            out.pools[key] = Pool(name=key, members=[Member(ip=m.ip, port=bport, name=m.name)
                                                     for m in pools.get(pool, [])])
            proto = str(rp.get("protocol") or "Tcp").lower()
            fport = to_port(rp.get("frontendPort"))
            out.virtual_servers.append(VirtualServer(
                name=f"{lb}/{name}", vip=vip, ports=[fport] if fport else [],
                protocol=proto if proto in ("tcp", "udp") else "tcp", service_type=str(rp.get("protocol") or "Tcp"),
                kind="lb", hostnames=names, default_pool=key, snat_mode="none", group=lb))
        for r in p.get("inboundNatRules") or []:
            rp = _props(r)
            name = ctx.text(r.get("name"))
            vip, names = fes.get(ctx.ref(rp.get("frontendIPConfiguration")), (None, []))
            ip = nic_ip(rp["backendIPConfiguration"]) if rp.get("backendIPConfiguration") else None
            key = f"{lb}/nat/{name}"
            out.pools[key] = Pool(name=key, members=[Member(ip=ip, port=to_port(rp.get("backendPort")), name=ip or "")]
                                  if ip else [])
            fport = to_port(rp.get("frontendPort"))
            out.virtual_servers.append(VirtualServer(
                name=f"{lb}/nat/{name}", vip=vip, ports=[fport] if fport else [],
                protocol=str(rp.get("protocol") or "Tcp").lower(), service_type="NAT", kind="lb", hostnames=names,
                default_pool=key, snat_mode="none", group=lb))

    # --- Application Gateway --------------------------------------------------------------
    for o in res.get("microsoft.network/applicationgateways", []):
        agw = ctx.names(o)[-1]
        p = _props(o)
        fes = {ctx.text(f.get("name")): frontend(agw, f) for f in p.get("frontendIPConfigurations") or []}
        ports = {ctx.text(f.get("name")): to_port(_props(f).get("port")) for f in p.get("frontendPorts") or []}
        snat: list[str] = []
        for g in p.get("gatewayIPConfigurations") or []:
            sub = _props(g).get("subnet")
            prefix = subnets.get(ctx.ref(sub)) if sub else None
            if prefix and clean_net(prefix):
                snat.append(clean_net(prefix))
            elif sub:
                out.warnings.append(f"{agw}: subnet {ctx.ref(sub)!r} not in the input; the gateway's source "
                                    "addresses towards the backends are unknown")
        bpools: dict[str, list[Member]] = {}
        for bp in p.get("backendAddressPools") or []:
            name = ctx.text(bp.get("name"))
            bpp = _props(bp)
            members = []
            for a in bpp.get("backendAddresses") or []:
                ip = clean_ip(a.get("ipAddress"))
                fq = str(a.get("fqdn") or "").lower() or None
                if ip or fq:
                    members.append(Member(ip=ip, fqdn=fq, name=ip or fq or ""))
            members += [Member(ip=ip, name=ip) for ip in (nic_ip(r) for r in bpp.get("backendIPConfigurations") or [])
                        if ip]
            members += [Member(ip=ip, name=ip) for ip in pool_nics(agw, name)]
            bpools[name] = members
        settings = {ctx.text(s.get("name")): to_port(_props(s).get("port"))
                    for s in p.get("backendHttpSettingsCollection") or []}
        pathmaps = {ctx.text(m.get("name")): _props(m) for m in p.get("urlPathMaps") or []}

        def pool_key(pool_ref, settings_ref) -> str | None:
            if not pool_ref:
                return None
            pool, port = ctx.ref(pool_ref), settings.get(ctx.ref(settings_ref)) if settings_ref else None
            key = f"{agw}/{pool}:{port or 'any'}"
            if key not in out.pools:
                if pool not in bpools:
                    out.warnings.append(f"{agw}: backend pool {pool!r} is not defined")
                out.pools[key] = Pool(name=key, members=[Member(ip=m.ip, fqdn=m.fqdn, name=m.name, port=port)
                                                         for m in bpools.get(pool, [])])
            return key

        by_listener: dict[str, dict] = {}
        for r in p.get("requestRoutingRules") or []:
            rp = _props(r)
            if rp.get("httpListener"):
                by_listener[ctx.ref(rp["httpListener"])] = rp | {"_name": ctx.text(r.get("name"))}
        for lst in p.get("httpListeners") or []:
            lp = _props(lst)
            lname = ctx.text(lst.get("name"))
            vip, names = fes.get(ctx.ref(lp.get("frontendIPConfiguration")), (None, []))
            port = ports.get(ctx.ref(lp.get("frontendPort")))
            hosts = [str(h).lower() for h in ([lp["hostName"]] if lp.get("hostName") else []) + (lp.get("hostNames") or [])]
            vs = VirtualServer(name=f"{agw}/{lname}", vip=vip, ports=[port] if port else [], protocol="tcp",
                               service_type=str(lp.get("protocol") or "Http").upper(), kind="gateway",
                               hostnames=uniq(hosts or names), snat=snat, snat_mode="pool" if snat else "unknown",
                               group=agw)
            rule = by_listener.get(lname)
            if rule is None:
                out.warnings.append(f"{agw}: listener {lname!r} has no routing rule")
            elif rule.get("urlPathMap"):
                pm = pathmaps.get(ctx.ref(rule["urlPathMap"]), {})
                vs.default_pool = pool_key(pm.get("defaultBackendAddressPool"), pm.get("defaultBackendHttpSettings"))
                for pr in pm.get("pathRules") or []:
                    prp = _props(pr)
                    key = pool_key(prp.get("backendAddressPool"), prp.get("backendHttpSettings"))
                    if key:
                        vs.routes.append(Route(name=f"{rule['_name']}/{ctx.text(pr.get('name'))}",
                                               paths=[str(x) for x in prp.get("paths") or []], pool=key,
                                               priority=rule.get("priority"), expression="urlPathMap"))
            else:
                vs.default_pool = pool_key(rule.get("backendAddressPool"), rule.get("backendHttpSettings"))
                if not vs.default_pool and rule.get("redirectConfiguration"):
                    vs.service_type += " (redirect)"
            out.virtual_servers.append(vs)

    # --- Front Door Standard / Premium ----------------------------------------------------
    afd_eps: dict[tuple[str, str], str | None] = {}
    for o in res.get("microsoft.cdn/profiles/afdendpoints", []):
        n = ctx.names(o)
        if len(n) >= 2:
            afd_eps[(n[0], n[1])] = str(_props(o).get("hostName") or "").lower() or None
    domains: dict[str, str] = {}
    for o in res.get("microsoft.cdn/profiles/customdomains", []):
        n = ctx.names(o)
        if _props(o).get("hostName"):
            domains[n[-1]] = str(_props(o)["hostName"]).lower()
    origins: dict[tuple[str, str], list[dict]] = {}
    for o in res.get("microsoft.cdn/profiles/origingroups/origins", []):
        n = ctx.names(o)
        if len(n) >= 3:
            origins.setdefault((n[0], n[1]), []).append(_props(o))
    for o in res.get("microsoft.cdn/profiles/afdendpoints/routes", []):
        n = ctx.names(o)
        if len(n) < 3:
            continue
        prof, ep, rname = n[0], n[1], n[2]
        rp = _props(o)
        og = ctx.ref(rp.get("originGroup"))
        fwd = str(rp.get("forwardingProtocol") or "MatchRequest").lower()
        key = f"{prof}/{og}:{fwd}"
        if key not in out.pools:
            members = []
            for org in origins.get((prof, og), []):
                host = str(org.get("hostName") or "")
                port = to_port(org.get("httpsPort", 443)) if fwd == "httpsonly" else \
                    to_port(org.get("httpPort", 80)) if fwd == "httponly" else None
                ip = clean_ip(host)
                members.append(Member(ip=ip, fqdn=None if ip else host.lower() or None, port=port, name=host,
                                      enabled=str(org.get("enabledState", "Enabled")).lower() != "disabled"))
            out.pools[key] = Pool(name=key, members=members)
        hosts = uniq([afd_eps.get((prof, ep))] + [domains.get(ctx.ref(d)) for d in rp.get("customDomains") or []])
        protos = [str(x).lower() for x in rp.get("supportedProtocols") or ["Http", "Https"]]
        fports = [p for p, name in ((80, "http"), (443, "https")) if name in protos]
        patterns = [str(x) for x in rp.get("patternsToMatch") or ["/*"]]
        vs = VirtualServer(name=f"{prof}/{ep}/{rname}", vip=None, ports=fports, kind="frontdoor",
                           service_type="Front Door", hostnames=hosts, snat=["AzureFrontDoor.Backend"],
                           snat_mode="pool", group=prof, enabled=str(rp.get("enabledState", "Enabled")).lower()
                           != "disabled")
        if patterns == ["/*"]:
            vs.default_pool = key
        else:
            vs.routes.append(Route(name=rname, paths=patterns, pool=key, expression="patternsToMatch"))
        out.virtual_servers.append(vs)

    # --- classic Front Door -------------------------------------------------------------------
    for o in res.get("microsoft.network/frontdoors", []):
        fd = ctx.names(o)[-1]
        p = _props(o)
        fe_hosts = {ctx.text(f.get("name")): str(_props(f).get("hostName") or "").lower()
                    for f in p.get("frontendEndpoints") or []}
        bpools = {}
        for bp in p.get("backendPools") or []:
            bpools[ctx.text(bp.get("name"))] = _props(bp).get("backends") or []
        for r in p.get("routingRules") or []:
            rp = _props(r)
            rc = rp.get("routeConfiguration") or {}
            if not rc.get("backendPool"):
                continue
            pool = ctx.ref(rc["backendPool"])
            fwd = str(rc.get("forwardingProtocol") or "MatchRequest").lower()
            key = f"{fd}/{pool}:{fwd}"
            if key not in out.pools:
                members = []
                for b in bpools.get(pool, []):
                    host = str(b.get("address") or "")
                    port = to_port(b.get("httpsPort", 443)) if fwd == "httpsonly" else \
                        to_port(b.get("httpPort", 80)) if fwd == "httponly" else None
                    ip = clean_ip(host)
                    members.append(Member(ip=ip, fqdn=None if ip else host.lower() or None, port=port, name=host,
                                          enabled=str(b.get("enabledState", "Enabled")).lower() != "disabled"))
                out.pools[key] = Pool(name=key, members=members)
            protos = [str(x).lower() for x in rp.get("acceptedProtocols") or ["Http", "Https"]]
            patterns = [str(x) for x in rp.get("patternsToMatch") or ["/*"]]
            vs = VirtualServer(name=f"{fd}/{ctx.text(r.get('name'))}", vip=None,
                               ports=[pt for pt, nm in ((80, "http"), (443, "https")) if nm in protos],
                               kind="frontdoor", service_type="Front Door (classic)",
                               hostnames=uniq(fe_hosts.get(ctx.ref(f)) for f in rp.get("frontendEndpoints") or []),
                               snat=["AzureFrontDoor.Backend"], snat_mode="pool", group=fd)
            if patterns == ["/*"]:
                vs.default_pool = key
            else:
                vs.routes.append(Route(name=ctx.text(r.get("name")), paths=patterns, pool=key,
                                       expression="patternsToMatch"))
            out.virtual_servers.append(vs)

    out.meta.update({"load_balancers": len(res.get("microsoft.network/loadbalancers", [])),
                     "application_gateways": len(res.get("microsoft.network/applicationgateways", [])),
                     "front_door_routes": len(res.get("microsoft.cdn/profiles/afdendpoints/routes", [])),
                     "front_doors_classic": len(res.get("microsoft.network/frontdoors", []))})
    return out
