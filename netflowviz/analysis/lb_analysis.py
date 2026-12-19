"""Load balancer analysis: resolve frontends to backends, join both legs of the traffic, map names.

A load balancer splits every connection in two:

* the **front leg** - client -> VIP:port (what firewalls in front of the load balancer see);
* the **back leg** - SNAT address (or the client, when the client IP is kept) -> pool member:port.

``resolve`` flattens an imported config (:class:`~netflowviz.analysis.loadbalancers.ParsedLb`) into
*frontends* (addressable virtual servers / listeners / Front Door routes) with their *entries*:
host / path conditions -> the chain of virtual servers -> pool -> members, including the SNAT
addresses used towards that pool. ``dns_map`` turns that into the DNS name -> address table
(name -> VIP the clients resolve it to -> backend members). ``analyze`` matches the observed flows
against both legs and returns per-frontend traffic, end-to-end client -> VIP -> backend rows,
firewall rules for both legs, traffic to VIPs on ports no virtual server listens on and
suggestions for mapping VIPs to the application behind them.

All functions are pure (no database access): the API passes endpoints and flows in.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from collections import Counter, defaultdict
from typing import Any, Iterable

from .loadbalancers.model import ParsedLb, VirtualServer, uniq

MAX_DEPTH = 8
MAX_SOURCES = 64  # collapse firewall rule sources beyond this many networks into /24s


# --------------------------------------------------------------------------- resolve
def host_match(pattern: str, name: str) -> bool:
    return fnmatch.fnmatchcase(name.lower(), pattern.lower())


def _snat(vs: VirtualServer, device_snat: list[str]) -> tuple[str, list[str]]:
    if vs.snat_mode == "none":
        return "none", []
    if vs.snat_mode == "pool" and vs.snat:
        return "pool", list(vs.snat)
    if vs.snat_mode == "auto" and device_snat:
        return "auto", list(device_snat)
    return "unknown", list(vs.snat)


def resolve(parsed: ParsedLb) -> list[dict[str, Any]]:
    """Frontends with resolved entries (see module docstring)."""
    by_name = {vs.name: vs for vs in parsed.virtual_servers}
    targets = {r.vserver for vs in parsed.virtual_servers for r in vs.routes if r.vserver}
    targets |= {vs.default_vserver for vs in parsed.virtual_servers if vs.default_vserver}
    dns_by_ip: dict[str, list[str]] = defaultdict(list)
    for d in parsed.dns:
        if d.fqdn not in dns_by_ip[d.ip]:
            dns_by_ip[d.ip].append(d.fqdn)

    def pool_entry(pool_name: str | None, owner: VirtualServer) -> dict[str, Any]:
        pool = parsed.pools.get(pool_name or "")
        mode, snat = _snat(owner, parsed.snat)
        return {"pool": pool_name, "members": [m.__dict__.copy() for m in pool.members] if pool else [],
                "snat_mode": mode, "snat": snat, "owner": owner.name, "owner_enabled": owner.enabled}

    def walk(vs: VirtualServer, hosts: list[str], paths: list[str], chain: list[str], depth: int) -> list[dict]:
        if depth > MAX_DEPTH or vs.name in chain[:-1]:
            return []
        out: list[dict] = []
        for r in vs.routes:
            h = r.hosts or hosts
            p = r.paths or paths
            if r.vserver:
                t = by_name.get(r.vserver)
                if t is None:
                    out.append({"hosts": h, "paths": p, "chain": chain + [r.vserver], "route": r.name,
                                "pool": None, "members": [], "snat_mode": "unknown", "snat": [], "missing": True})
                    continue
                for e in walk(t, h, p, chain + [t.name], depth + 1):
                    if e.get("route") in (None, "(default)"):
                        e["route"] = r.name
                    out.append(e)
            elif r.pool:
                out.append({"hosts": h, "paths": p, "chain": chain, "route": r.name, **pool_entry(r.pool, vs)})
        if vs.default_vserver:
            t = by_name.get(vs.default_vserver)
            if t is not None:
                out.extend(dict(e, route=e.get("route") or "(default)")
                           for e in walk(t, hosts, paths, chain + [t.name], depth + 1))
        elif vs.default_pool:
            out.append({"hosts": hosts, "paths": paths, "chain": chain, "route": "(default)",
                        **pool_entry(vs.default_pool, vs)})
        return out

    frontends: list[dict[str, Any]] = []
    for vs in parsed.virtual_servers:
        entry_point = vs.vip is not None or (vs.kind == "frontdoor") or (vs.name not in targets and vs.hostnames)
        if not entry_point:
            continue
        entries = walk(vs, [], [], [vs.name], 0)
        names = uniq(list(vs.hostnames) + (dns_by_ip.get(vs.vip, []) if vs.vip else []))
        frontends.append({"name": vs.name, "vip": vs.vip, "ports": list(vs.ports), "protocol": vs.protocol,
                          "service_type": vs.service_type, "kind": vs.kind, "enabled": vs.enabled,
                          "group": vs.group, "hostnames": list(vs.hostnames),
                          "dns_names": [n for n in dns_by_ip.get(vs.vip or "", []) if n not in vs.hostnames],
                          "names": names, "entries": entries})
    return frontends


# --------------------------------------------------------------------------- DNS name -> address map
def _member_text(m: dict[str, Any], ports: list[int]) -> str:
    addr = m.get("ip") or m.get("fqdn") or m.get("name") or "?"
    port = m.get("port") or (ports[0] if len(ports) == 1 else None)
    if port and ":" in addr:
        return f"[{addr}]:{port}"
    return f"{addr}:{port}" if port else addr


def dns_map(parsed: ParsedLb, frontends: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Rows ``fqdn -> vip:ports -> path -> chain -> pool -> members`` (one per name and entry).

    Names come from content switching / routing conditions (``route``), listener / SNI / Front Door
    host names (``listener``) and DNS records in the config pointing at the VIP (``dns``). A name
    without a matching host condition goes to the frontend's default entry. Explicit DNS records for
    addresses that are no VIP in this config are listed with ``frontend`` empty.
    """
    frontends = frontends if frontends is not None else resolve(parsed)
    rows: list[dict[str, Any]] = []
    vips = set()
    for fe in frontends:
        if fe["vip"]:
            vips.add(fe["vip"])
        listener_names = fe["hostnames"]
        dns_names = fe["dns_names"]
        for e in fe["entries"]:
            if e["hosts"]:
                names = [(h, "route") for h in e["hosts"]]
            else:
                # Names that no host-specific entry of this frontend claims reach the default entry.
                claimed = [h for x in fe["entries"] for h in x["hosts"]]
                pool_names = [(n, "listener") for n in listener_names] + [(n, "dns") for n in dns_names]
                names = [(n, o) for n, o in pool_names if not any(host_match(c, n) for c in claimed)] or [("*", "any")]
            for name, origin in names:
                if origin == "dns" and not fe["enabled"]:
                    continue
                resolved = [n for n in dns_names if "*" in name and host_match(name, n)] if origin == "route" else []
                rows.append({
                    "fqdn": name, "origin": origin, "resolves": resolved, "frontend": fe["name"], "kind": fe["kind"],
                    "vip": fe["vip"], "ports": fe["ports"], "protocol": fe["protocol"], "paths": e["paths"],
                    "chain": e["chain"], "route": e.get("route"), "pool": e["pool"],
                    "members": [_member_text(m, fe["ports"]) for m in e["members"]],
                    "member_ips": uniq(m.get("ip") for m in e["members"]),
                    "member_fqdns": uniq(m.get("fqdn") for m in e["members"]),
                    "snat_mode": e["snat_mode"], "snat": e["snat"],
                    "enabled": fe["enabled"] and e.get("owner_enabled", True),
                    "listed_in_dns": name in dns_names or bool(resolved),
                })
    for d in parsed.dns:
        if d.ip not in vips:
            rows.append({"fqdn": d.fqdn, "origin": d.origin or "dns", "resolves": [], "frontend": None, "kind": None,
                         "vip": d.ip, "ports": [], "protocol": None, "paths": [], "chain": [], "route": None,
                         "pool": None, "members": [], "member_ips": [], "member_fqdns": [], "snat_mode": None,
                         "snat": [], "enabled": True, "listed_in_dns": True})
    return rows


# --------------------------------------------------------------------------- traffic
def _nets(values: Iterable[str]):
    out = []
    for v in values:
        try:
            out.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            continue
    return out


def _in(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def _collapse(ips: Iterable[str]) -> list[str]:
    nets = _nets(ips)
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    if len(v4) > MAX_SOURCES:
        v4 = list(ipaddress.collapse_addresses(n.supernet(new_prefix=24) if n.prefixlen > 24 else n for n in v4))
    return [str(n.network_address) if n.num_addresses == 1 else str(n) for n in v4 + v6]


def _proto_ok(flow_proto: str, proto: str) -> bool:
    return proto in ("any", "", None) or flow_proto == proto or (proto == "tcp" and flow_proto in ("tcp", "6"))


def analyze(parsed: ParsedLb, endpoints: dict[str, dict[str, Any]], flows: list[dict[str, Any]],
            action: str = "allow") -> dict[str, Any]:
    """Match observed flows to both legs of every frontend. ``endpoints``: ip -> {"app", "external", ...}."""
    frontends = resolve(parsed)
    rows = dns_map(parsed, frontends)

    def app_of(ip: str) -> str | None:
        return (endpoints.get(ip) or {}).get("app")

    def label(ip: str) -> str:
        ep = endpoints.get(ip) or {}
        if ep.get("app"):
            return ep["app"]
        if ep.get("external") or _public(ip):
            return "external"
        return ip

    flows = [f for f in flows if action == "all" or f.get("action") == action]
    by_dst: dict[str, list[dict]] = defaultdict(list)
    for f in flows:
        by_dst[f["dst_ip"]].append(f)

    vip_ports: dict[str, set] = defaultdict(set)
    for fe in frontends:
        if fe["vip"]:
            vip_ports[fe["vip"]].update(fe["ports"] or ["*"])

    pool_cache: dict[tuple, dict] = {}

    def back_leg(entry: dict, fe_ports: list[int], client_ips: set[str]) -> dict:
        key = (entry["pool"], entry.get("owner"), tuple(fe_ports), entry["snat_mode"])
        if key in pool_cache and entry["snat_mode"] != "none":
            return pool_cache[key]
        snat_nets = _nets(entry["snat"]) if entry["snat_mode"] in ("pool", "auto") else []
        conns = nbytes = nflows = 0
        sources: set[str] = set()
        seen_members: set[str] = set()
        for m in entry["members"]:
            ip = m.get("ip")
            if not ip:
                continue
            ports = [m["port"]] if m.get("port") else fe_ports
            for f in by_dst.get(ip, []):
                if ports and f["dst_port"] not in ports:
                    continue
                src = f["src_ip"]
                if snat_nets and not _in(src, snat_nets):
                    continue
                if entry["snat_mode"] == "none" and client_ips and src not in client_ips:
                    continue
                conns += f.get("connections") or 0
                nbytes += f.get("bytes") or 0
                nflows += 1
                sources.add(src)
                seen_members.add(ip)
        res = {"connections": conns, "bytes": nbytes, "flows": nflows, "sources": sorted(sources),
               "members_seen": sorted(seen_members),
               "exact": entry["snat_mode"] == "none" or bool(snat_nets)}
        pool_cache[key] = res
        return res

    out_frontends: list[dict] = []
    e2e: list[dict] = []
    rules: list[dict] = []
    suggestions: list[dict] = []
    totals = Counter()
    for fe in frontends:
        front = {"connections": 0, "bytes": 0, "flows": 0}
        clients: dict[str, dict] = {}
        client_ips: set[str] = set()
        if fe["vip"]:
            for f in by_dst.get(fe["vip"], []):
                if fe["ports"] and f["dst_port"] not in fe["ports"]:
                    continue
                if not _proto_ok(f.get("protocol") or "tcp", fe["protocol"]):
                    continue
                c = f.get("connections") or 0
                front["connections"] += c
                front["bytes"] += f.get("bytes") or 0
                front["flows"] += 1
                client_ips.add(f["src_ip"])
                lab = label(f["src_ip"])
                g = clients.setdefault(lab, {"client": lab, "app": app_of(f["src_ip"]), "ips": set(), "connections": 0,
                                             "bytes": 0})
                g["ips"].add(f["src_ip"])
                g["connections"] += c
                g["bytes"] += f.get("bytes") or 0
        entries_out = []
        backend_apps: Counter = Counter()
        back_total = {"connections": 0, "bytes": 0, "flows": 0}
        pools_seen = set()
        for e in fe["entries"]:
            bl = back_leg(e, fe["ports"], client_ips)
            apps = Counter(app_of(m["ip"]) or "(unmapped)" for m in e["members"] if m.get("ip"))
            backend_apps.update({a: 1 for a in apps if a != "(unmapped)"})
            members_idle = [m["ip"] for m in e["members"] if m.get("ip") and m["ip"] not in bl["members_seen"]
                            and m.get("enabled", True)]
            entries_out.append({**{k: v for k, v in e.items() if k != "members"},
                                "members": [dict(m, app=app_of(m["ip"]) if m.get("ip") else None)
                                            for m in e["members"]],
                                "backend_apps": sorted(a for a in apps if a != "(unmapped)"),
                                "back": bl, "members_idle": members_idle})
            pkey = (e["pool"], e.get("owner"))
            if pkey not in pools_seen:
                pools_seen.add(pkey)
                for k in back_total:
                    back_total[k] += bl[k]
        vip_app = app_of(fe["vip"]) if fe["vip"] else None
        status = "ok"
        if not fe["enabled"]:
            status = "disabled"
        elif not fe["entries"] or not any(e["members"] for e in fe["entries"]):
            status = "no-backend"
        elif fe["vip"] and not front["flows"]:
            status = "unused"
        elif not back_total["flows"]:
            status = "no-backend-traffic"
        clients_out = sorted(({**g, "ips": sorted(g["ips"]), "ip_count": len(g["ips"])} for g in clients.values()),
                             key=lambda g: -g["connections"])
        out_frontends.append({**{k: v for k, v in fe.items() if k != "entries"}, "entries": entries_out,
                              "front": front, "back": back_total, "clients": clients_out[:50],
                              "client_count": len(clients_out), "backend_apps": sorted(backend_apps),
                              "vip_app": vip_app, "status": status})
        totals["front_connections"] += front["connections"]
        totals["back_connections"] += back_total["connections"]
        # end-to-end rows: client group -> frontend -> backend applications
        b_apps = sorted(backend_apps) or ["(unmapped)"]
        for g in clients_out:
            e2e.append({"client": g["client"], "client_app": g["app"], "client_ips": g["ip_count"],
                        "frontend": fe["name"], "vip": fe["vip"], "ports": fe["ports"], "protocol": fe["protocol"],
                        "names": fe["names"], "backend_apps": b_apps,
                        "pools": uniq(e["pool"] for e in fe["entries"]),
                        "connections": g["connections"], "bytes": g["bytes"],
                        "back_connections": back_total["connections"]})
        # firewall rules for both legs
        if fe["enabled"] and fe["vip"]:
            external_clients = any(label(ip) == "external" for ip in client_ips)
            rules.append({"leg": "front", "frontend": fe["name"],
                          "sources": _collapse(client_ips) if client_ips and not external_clients else ["any"],
                          "source_apps": [g["client"] for g in clients_out[:10]],
                          "destinations": [fe["vip"]], "destination_apps": [vip_app] if vip_app else [],
                          "protocol": fe["protocol"], "ports": fe["ports"], "connections": front["connections"],
                          "observed": bool(front["flows"])})
        if fe["enabled"]:
            for e in entries_out:
                if not e.get("owner_enabled", True):
                    continue
                ips = [m["ip"] for m in e["members"] if m.get("ip") and m.get("enabled", True)]
                fqdns = [m["fqdn"] for m in e["members"] if not m.get("ip") and m.get("fqdn") and m.get("enabled", True)]
                if not ips and not fqdns:
                    continue
                ports = sorted({m["port"] for m in e["members"] if m.get("port")}) or fe["ports"]
                if e["snat_mode"] == "none":
                    src = _collapse(client_ips) if client_ips else ["any"]
                elif e["snat"]:
                    src = list(e["snat"])
                else:
                    src = ["any"]
                rules.append({"leg": "back", "frontend": fe["name"], "pool": e["pool"], "sources": src,
                              "source_apps": [], "destinations": _collapse(ips) + fqdns,
                              "destination_apps": e["backend_apps"], "protocol": fe["protocol"], "ports": ports,
                              "connections": e["back"]["connections"], "observed": bool(e["back"]["flows"]),
                              "snat_mode": e["snat_mode"]})
        # mapping suggestion: a VIP that serves exactly one application belongs to it
        if fe["vip"] and len(backend_apps) == 1:
            target = next(iter(backend_apps))
            if vip_app != target:
                suggestions.append({"ip": fe["vip"], "role": "vip", "frontend": fe["name"], "current_app": vip_app,
                                    "suggested_app": target, "names": fe["names"],
                                    "reason": f"all pool members of {fe['name']} belong to {target}"})
    rules = sorted(_dedupe_rules(rules), key=lambda r: r["leg"] != "front")
    # VIPs that serve several applications cannot be assigned to one; note them
    shared: dict[str, set] = defaultdict(set)
    for fe in out_frontends:
        if fe["vip"]:
            shared[fe["vip"]].update(fe["backend_apps"])
    multi = {ip for ip, apps in shared.items() if len(apps) > 1}
    suggestions = [s for s in suggestions if s["ip"] not in multi]
    seen_sugg = set()
    suggestions = [s for s in suggestions if not (s["ip"] in seen_sugg or seen_sugg.add(s["ip"]))]
    for ip in sorted(multi):
        suggestions.append({"ip": ip, "role": "vip", "frontend": None, "current_app": app_of(ip), "suggested_app": None,
                            "names": [], "reason": "shared VIP: serves " + ", ".join(sorted(shared[ip]))})
    snat_all = uniq(s for fe in out_frontends for e in fe["entries"] for s in e["snat"] if e["snat_mode"] != "none")
    for s in snat_all:
        if "/" not in s and s in endpoints:
            suggestions.append({"ip": s, "role": "snat", "frontend": None, "current_app": app_of(s),
                                "suggested_app": None, "names": [],
                                "reason": "SNAT address: connections from it to pool members are the back leg of "
                                          "load-balanced traffic, not traffic of " + (app_of(s) or "this endpoint")})
    # traffic to VIPs on ports no virtual server listens on
    stray: dict[tuple, dict] = {}
    for vip, ports in vip_ports.items():
        if "*" in ports:
            continue
        for f in by_dst.get(vip, []) if action != "all" else by_dst.get(vip, []):
            if f["dst_port"] in ports:
                continue
            k = (vip, f.get("protocol"), f["dst_port"], f.get("action"))
            s = stray.setdefault(k, {"vip": vip, "protocol": f.get("protocol"), "port": f["dst_port"],
                                     "action": f.get("action"), "connections": 0, "sources": set()})
            s["connections"] += f.get("connections") or 0
            s["sources"].add(f["src_ip"])
    unmatched = sorted(({**s, "sources": len(s["sources"])} for s in stray.values()), key=lambda s: -s["connections"])
    members = {m.ip or m.fqdn for p in parsed.pools.values() for m in p.members}
    summary = {
        "frontends": len(out_frontends), "virtual_servers": len(parsed.virtual_servers), "pools": len(parsed.pools),
        "members": len(members - {None}), "vips": len({fe["vip"] for fe in out_frontends if fe["vip"]}),
        "names": len({r["fqdn"] for r in rows if r["fqdn"] != "*"}), "snat": len(snat_all),
        "unused": sum(fe["status"] == "unused" for fe in out_frontends),
        "no_backend_traffic": sum(fe["status"] == "no-backend-traffic" for fe in out_frontends),
        "disabled": sum(fe["status"] == "disabled" for fe in out_frontends),
        "front_connections": totals["front_connections"], "back_connections": totals["back_connections"],
        "unmatched_ports": len(unmatched), "suggestions": sum(1 for s in suggestions if s["suggested_app"]),
    }
    return {"summary": summary, "frontends": out_frontends, "dns": rows, "e2e": sorted(e2e, key=lambda r: -r["connections"]),
            "rules": rules, "suggestions": suggestions, "unmatched": unmatched[:500]}


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def _dedupe_rules(rules: list[dict]) -> list[dict]:
    out: dict[tuple, dict] = {}
    for r in rules:
        k = (r["leg"], tuple(r["sources"]), tuple(r["destinations"]), r["protocol"], tuple(r["ports"]))
        if k in out:
            o = out[k]
            o["frontends"] = uniq(o["frontends"] + [r["frontend"]])
            o["connections"] = max(o["connections"], r["connections"])
            o["observed"] = o["observed"] or r["observed"]
            o["destination_apps"] = uniq(o["destination_apps"] + r["destination_apps"])
        else:
            out[k] = dict(r, frontends=[r["frontend"]])
    return list(out.values())


DNS_FIELDS = ["fqdn", "origin", "vip", "ports", "protocol", "paths", "frontend", "chain", "pool", "members",
              "snat", "enabled"]
RULE_FIELDS = ["leg", "frontends", "pool", "sources", "source_apps", "destinations", "destination_apps", "protocol",
               "ports", "connections", "observed"]


def csv_rows(rows: list[dict], fields: list[str]) -> list[dict]:
    def text(v):
        if isinstance(v, list):
            return " ".join(str(x) for x in v)
        return "" if v is None else v
    return [{k: text(r.get(k)) for k in fields} for r in rows]
