"""Internet exposure: what the internet sees on our public addresses, and which load balancer rule serves it.

Inputs (see :mod:`.exposure_import` for the record formats):

* InternetDB records - open ports, host names, CPEs, tags and known CVEs per public IP;
* scan records - HTTP / HTTPS probes on ``ip:port`` without a host name (no ``Host`` header, or
  ``Host: <ip>``);
* public DNS names (DNSDumpster) - which names are publicly known and the addresses they resolve to;
* imported load balancer configurations (:class:`~.loadbalancers.ParsedLb`) and NAT entries
  (public ``ip[:port]`` -> private ``ip[:port]``).

Mapping a public ``ip:port`` to a load balancer frontend:

1. an explicit NAT entry (port specific first, then the whole address);
2. the address is a VIP of an imported configuration (Azure public IPs, internet-facing VIPs);
3. an *inferred* NAT: public names that resolve to the address (DNSDumpster, InternetDB host names,
   certificate names and redirects seen by the scan) are served by host rules / listeners of a VIP in a
   load balancer config, so the address is most likely translated to that VIP.

For every mapped service the frontend's *default* entries (no host condition) tell what answers a
request without a known host name: the scan result can then be compared with the config. Public names
are matched to host rules (or fall through to the default pool), and the names in load balancer rules
are marked publicly known or not.

Everything here is pure (no database access): the API passes the data in.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from typing import Any

from .lb_analysis import dns_map, host_match, resolve
from .loadbalancers.model import ParsedLb, uniq

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
# Ports that should not be open to the internet (management, file sharing, databases, remote desktop...).
RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 111: "RPC", 135: "MS RPC", 137: "NetBIOS",
               139: "NetBIOS", 161: "SNMP", 389: "LDAP", 445: "SMB", 636: "LDAPS", 1433: "SQL Server",
               1521: "Oracle", 2049: "NFS", 2375: "Docker API", 2379: "etcd", 3306: "MySQL", 3389: "RDP",
               5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 6443: "Kubernetes API",
               8291: "MikroTik", 9200: "Elasticsearch", 10250: "kubelet", 11211: "memcached", 27017: "MongoDB"}
WEB_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888, 9443, 4443}
BAD_TAGS = {"compromised", "malware", "c2", "honeypot", "eol-product", "eol-os", "self-signed", "doublepulsar",
            "scanner", "tor", "proxy"}
L4_TYPES = {"TCP", "UDP", "ANY", "SSL_TCP", "SSL_BRIDGE", "DNS", "DNS_TCP", "RDP", "SIP_UDP", "L4"}
VERDICT_RANK = {"serves": 0, "redirect": 1, "auth": 2, "forbidden": 3, "rejected": 4, "no-response": 5}


def is_public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def probe_verdict(r: dict[str, Any]) -> str:
    """What a request without a host name got: serves | redirect | auth | forbidden | rejected | no-response."""
    s = r.get("status")
    if r.get("error") or (s is None and not r.get("title")):
        return "no-response"
    if s is None or 200 <= s < 300:
        return "serves"
    if 300 <= s < 400:
        return "redirect"
    if s in (401, 407):
        return "auth"
    if s == 403:
        return "forbidden"
    return "rejected"


def _location_host(loc: str | None) -> str | None:
    from ..services.fqdn import clean_fqdn

    if not loc or "://" not in loc:
        return None
    return clean_fqdn(loc)


def merge_internetdb(records: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in records:
        o = out.setdefault(r["ip"], {"ip": r["ip"], "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []})
        for k in ("ports", "hostnames", "cpes", "tags", "vulns"):
            o[k] = uniq(o[k] + list(r.get(k) or []))
        o["ports"] = sorted(o["ports"])
    return out


def merge_names(records: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in records:
        o = out.setdefault(r["fqdn"], {"fqdn": r["fqdn"], "types": [], "ips": [], "ptr": None, "banners": {},
                                       "asn": None, "target": None})
        o["types"] = uniq(o["types"] + [r.get("type") or "a"])
        o["ips"] = uniq(o["ips"] + list(r.get("ips") or []))
        o["ptr"] = o["ptr"] or r.get("ptr")
        o["asn"] = o["asn"] or r.get("asn")
        o["target"] = o["target"] or r.get("target")
        for k, v in (r.get("banners") or {}).items():
            o["banners"].setdefault(k, v)
    return out


def analyze(internetdb: list[dict], scans: list[dict], names: list[dict], lbs: list[dict[str, Any]],
            nat: list[dict[str, Any]], endpoints: dict[str, dict[str, Any]], flows: list[dict[str, Any]],
            vuln_status: dict[tuple[str, str], dict[str, Any]] | None = None) -> dict:
    """``lbs``: ``[{"id", "name", "vendor", "parsed": ParsedLb}]``; ``nat``: ``[{"id", "public_ip", "public_port",
    "private_ip", "private_port", "description"}]``; ``endpoints``: ip -> {"app", ...}; ``vuln_status``:
    (ip, cve) -> {"status" (solved | risk_accepted), "note", "marked_by", "marked_at"}."""
    idb = merge_internetdb(internetdb)
    vuln_status = vuln_status or {}
    pub_names = merge_names(names)

    def app_of(ip: str | None) -> str | None:
        return (endpoints.get(ip or "") or {}).get("app")

    # ----------------------------------------------------------------- load balancer frontends
    frontends: list[dict] = []
    lb_rows: list[dict] = []
    for lb in lbs:
        parsed: ParsedLb = lb["parsed"]
        fes = resolve(parsed)
        for fe in fes:
            fe["config_id"], fe["config"], fe["vendor"] = lb["id"], lb["name"], lb["vendor"]
            frontends.append(fe)
        for r in dns_map(parsed, fes):
            if r["fqdn"] != "*" and r["frontend"]:
                lb_rows.append({**r, "config_id": lb["id"], "config": lb["name"]})
    by_vip: dict[str, list[dict]] = defaultdict(list)
    for fe in frontends:
        if fe["vip"]:
            by_vip[fe["vip"]].append(fe)

    def fe_for(ip: str | None, port: int | None) -> list[dict]:
        if not ip:
            return []
        return [fe for fe in by_vip.get(ip, []) if not fe["ports"] or port is None or port in fe["ports"]]

    def entry_out(e: dict) -> dict:
        ips = [m.get("ip") for m in e["members"] if m.get("ip")]
        return {"route": e.get("route") or "(default)", "hosts": e["hosts"], "paths": e["paths"], "pool": e["pool"],
                "chain": e["chain"], "members": len(e["members"]),
                "backend_apps": sorted({a for a in map(app_of, ips) if a}), "missing": bool(e.get("missing"))}

    def defaults(fe: dict) -> list[dict]:
        return [entry_out(e) for e in fe["entries"] if not e["hosts"] and (e["pool"] or e.get("missing"))]

    def routes_for(fe: dict, name: str) -> tuple[str, list[dict]]:
        hit = [entry_out(e) for e in fe["entries"] if e["hosts"] and any(host_match(h, name) for h in e["hosts"])]
        if hit:
            return "host-rule", hit
        if any(host_match(h, name) for h in fe["hostnames"]):
            return "listener", defaults(fe)
        d = defaults(fe)
        return ("default", d) if d else ("none", [])

    # ----------------------------------------------------------------- name evidence per public IP
    evidence: dict[str, dict[str, set]] = defaultdict(lambda: defaultdict(set))  # ip -> name -> sources
    for n in pub_names.values():
        for ip in n["ips"]:
            evidence[ip][n["fqdn"]].add("dns")
    for r in idb.values():
        for h in r["hostnames"]:
            if "*" not in h:
                evidence[r["ip"]][h].add("internetdb")
    leaked: dict[tuple, set] = defaultdict(set)
    for s in scans:
        for h in s.get("tls_names") or []:
            if "*" not in h:
                evidence[s["ip"]][h].add("certificate")
                leaked[(s["ip"], s["port"])].add(h)
        loc = _location_host(s.get("location"))
        if loc:
            evidence[s["ip"]][loc].add("redirect")
            leaked[(s["ip"], s["port"])].add(loc)

    # ----------------------------------------------------------------- NAT: explicit, direct, inferred
    explicit: dict[tuple, dict] = {}
    for n in nat:
        explicit[(n["public_ip"], n.get("public_port"))] = n
    inferred: dict[str, dict] = {}
    nat_suggestions: list[dict] = []
    for ip, ev in evidence.items():
        if ip in by_vip or any(k[0] == ip for k in explicit):
            continue
        votes: dict[str, set] = defaultdict(set)
        cfg: dict[str, str] = {}
        for name in ev:
            for row in lb_rows:
                if row["vip"] and row["enabled"] and host_match(row["fqdn"], name):
                    votes[row["vip"]].add(name)
                    cfg[row["vip"]] = row["config"]
        if not votes:
            continue
        ranked = sorted(votes.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        best, best_names = ranked[0]
        ambiguous = len(ranked) > 1 and len(ranked[1][1]) == len(best_names)
        sug = {"public_ip": ip, "private_ip": best, "config": cfg[best], "names": sorted(best_names),
               "sources": sorted({src for nm in best_names for src in ev[nm]}), "ambiguous": ambiguous,
               "candidates": [{"vip": v, "names": sorted(ns)} for v, ns in ranked]}
        nat_suggestions.append(sug)
        if not ambiguous:
            inferred[ip] = sug

    def target(ip: str, port: int | None) -> dict[str, Any]:
        n = explicit.get((ip, port)) or explicit.get((ip, None))
        if n:
            return {"ip": n["private_ip"], "port": n.get("private_port") or port, "via": "nat", "nat_id": n.get("id")}
        if ip in by_vip:
            return {"ip": ip, "port": port, "via": "direct"}
        if ip in inferred:
            return {"ip": inferred[ip]["private_ip"], "port": port, "via": "inferred"}
        if ip in endpoints and app_of(ip):
            return {"ip": ip, "port": port, "via": "inventory"}
        return {"ip": None, "port": port, "via": None}

    # ----------------------------------------------------------------- observed inbound traffic
    observed: dict[tuple, Counter] = defaultdict(Counter)
    for f in flows:
        if is_public(f.get("src_ip")):
            observed[(f["dst_ip"], f.get("dst_port"))][f.get("action") or "unknown"] += f.get("connections") or 0

    # ----------------------------------------------------------------- services (ip, port)
    scans_by: dict[tuple, list[dict]] = defaultdict(list)
    for s in scans:
        scans_by[(s["ip"], s["port"])].append(s)
    keys: set[tuple] = {(ip, p) for ip, r in idb.items() for p in r["ports"]} | set(scans_by)
    public_ips = sorted(set(idb) | {s["ip"] for s in scans} | {ip for n in pub_names.values() for ip in n["ips"]},
                        key=_ip_key)
    findings: list[dict] = []

    def finding(sev: str, kind: str, title: str, detail: str = "", ip: str | None = None, port: int | None = None,
                name: str | None = None, **extra) -> None:
        findings.append({"severity": sev, "kind": kind, "title": title, "detail": detail, "ip": ip, "port": port,
                         "name": name, **extra})

    services: list[dict] = []
    for ip, port in sorted(keys, key=lambda k: (_ip_key(k[0]), k[1])):
        t = target(ip, port)
        fes = fe_for(t["ip"], t["port"]) if t["ip"] else []
        probes = sorted(scans_by.get((ip, port), []), key=lambda s: (s["scheme"], s["probe"]))
        verdicts = [probe_verdict(p) for p in probes]
        verdict = min(verdicts, key=lambda v: VERDICT_RANK[v]) if verdicts else None
        fe_out = []
        for fe in fes:
            d = defaults(fe)
            has_pool = any(x["pool"] and x["members"] for x in d)
            if (fe["service_type"] or "").upper() in L4_TYPES:
                ip_only = "l4" if has_pool else "no-backend"
            else:
                ip_only = "default-pool" if has_pool else "rejected"
            fe_out.append({"config_id": fe["config_id"], "config": fe["config"], "name": fe["name"], "vip": fe["vip"],
                           "ports": fe["ports"], "kind": fe["kind"], "service_type": fe["service_type"],
                           "enabled": fe["enabled"], "names": fe["names"],
                           "host_rules": uniq(h for e in fe["entries"] for h in e["hosts"]),
                           "defaults": d, "ip_only": ip_only})
        lb_ip_only = None
        enabled = [f for f in fe_out if f["enabled"]]
        if enabled:
            kinds = {f["ip_only"] for f in enabled}
            lb_ip_only = next(k for k in ("default-pool", "l4", "rejected", "no-backend") if k in kinds)
        elif fe_out:
            lb_ip_only = "no-backend"
        names_here = sorted(evidence.get(ip, {}))
        obs = observed.get((ip, port), Counter()) + (observed.get((t["ip"], t["port"]), Counter())
                                                    if t["ip"] and t["ip"] != ip else Counter())
        svc = {"ip": ip, "port": port, "sources": (["internetdb"] if port in (idb.get(ip) or {}).get("ports", []) else [])
               + (["scan"] if probes else []),
               "target": t, "target_app": app_of(t["ip"]), "frontends": fe_out, "lb_ip_only": lb_ip_only,
               "probes": [{**p, "verdict": v} for p, v in zip(probes, verdicts)], "verdict": verdict,
               "names": names_here, "leaked_names": sorted(leaked.get((ip, port), set()) - set(pub_names)),
               "risky": RISKY_PORTS.get(port), "observed": dict(obs), "flags": []}
        services.append(svc)
        # ---- findings for the service
        apps = uniq(a for f in fe_out for x in f["defaults"] for a in x["backend_apps"])
        pools = uniq(x["pool"] for f in fe_out for x in f["defaults"] if x["pool"])
        where = f" (default pool {', '.join(pools)}" + (f" → {', '.join(apps)}" if apps else "") + ")" if pools else ""
        if verdict == "serves":
            svc["flags"].append("ip-only-content")
            p = next(p for p, v in zip(probes, verdicts) if v == "serves")
            finding("high", "ip-only-content", f"{ip}:{port} serves content without a host name",
                    f"{p['scheme'].upper()} {p['probe']} → {p.get('status') or 'response'}"
                    + (f" “{p['title']}”" if p.get("title") else "") + where, ip, port)
            if fe_out and lb_ip_only == "rejected":
                finding("low", "scan-mismatch", f"{ip}:{port} answers although the load balancer has no default",
                        f"The mapped frontend {fe_out[0]['name']} has only host rules; check the NAT mapping or "
                        "whether the config is current.", ip, port)
        elif verdict == "redirect":
            svc["flags"].append("ip-only-redirect")
            p = next(p for p, v in zip(probes, verdicts) if v == "redirect")
            finding("low", "ip-only-redirect", f"{ip}:{port} redirects requests without a host name",
                    f"→ {p.get('location') or '?'}" + where, ip, port)
        elif lb_ip_only == "default-pool" and port in WEB_PORTS | {p for f in fe_out for p in f["ports"]}:
            svc["flags"].append("lb-default-pool")
            finding("medium", "lb-default-pool", f"{ip}:{port} → {fe_out[0]['name']} has a default pool",
                    f"Requests without a matching host name (or with the bare IP) reach {', '.join(pools)}"
                    + (f" → {', '.join(apps)}" if apps else "") + ". Not confirmed by a scan.", ip, port)
        if svc["leaked_names"]:
            svc["flags"].append("names-leaked")
            finding("low", "names-leaked", f"{ip}:{port} reveals names that are not in public DNS",
                    ", ".join(svc["leaked_names"][:10]), ip, port)
        if fe_out and not any(f["enabled"] for f in fe_out):
            svc["flags"].append("disabled-vs")
            risky = RISKY_PORTS.get(port)
            finding("high" if risky else "medium", "disabled-vs",
                    f"{ip}:{port}{' ' + risky if risky else ''} is open although its virtual server is disabled",
                    f"{', '.join(f['name'] for f in fe_out)} on {t['ip']}:{t['port']} is disabled in the config, but the "
                    "port answers: something else listens on it, or the NAT points elsewhere.", ip, port)
        if not fe_out:
            mapped = t["ip"] is not None
            svc["flags"].append("not-behind-lb" if mapped else "unmapped")
            risky = RISKY_PORTS.get(port)
            if mapped:
                sev = "high" if risky else "medium"
                to = f"{t['ip']}:{t['port']}" + (f" ({svc['target_app']})" if svc["target_app"] else "")
                finding(sev, "not-behind-lb", f"{ip}:{port}{' ' + risky if risky else ''} is open but no load balancer "
                        "rule serves it", f"maps to {to} via {t['via']}", ip, port)
            else:
                finding("high" if risky else "low", "unmapped", f"{ip}:{port}{' ' + risky if risky else ''} is open on "
                        "an address no load balancer or NAT entry maps",
                        "Add a NAT entry or import the configuration that owns this address.", ip, port)

    vulns: list[dict] = []
    for ip, r in idb.items():
        for cve in r["vulns"]:
            m = vuln_status.get((ip, cve)) or {}
            vulns.append({"ip": ip, "cve": cve, "url": vuln_url(cve), "status": m.get("status") or "open",
                          "note": m.get("note"), "marked_by": m.get("marked_by"), "marked_at": m.get("marked_at"),
                          "hostnames": r["hostnames"], "cpes": r["cpes"]})
        open_ = [c for c in r["vulns"] if (ip, c) not in vuln_status]
        if open_:
            handled = len(r["vulns"]) - len(open_)
            finding("high", "vulns", f"{ip}: {len(open_)} known vulnerabilit{'y' if len(open_) == 1 else 'ies'}",
                    ", ".join(open_[:15]) + (f" +{len(open_) - 15}" if len(open_) > 15 else "")
                    + (f" ({handled} more marked solved or risk accepted)" if handled else ""), ip,
                    vulns=open_, links={c: vuln_url(c) for c in open_ if vuln_url(c)})
        bad = [t for t in r["tags"] if t in BAD_TAGS]
        if bad:
            finding("medium", "tags", f"{ip} tagged {', '.join(bad)} by Shodan", ", ".join(r["cpes"][:5]), ip)
    for s in nat_suggestions:
        if s["ambiguous"]:
            finding("low", "nat-ambiguous", f"{s['public_ip']} may translate to several VIPs",
                    "; ".join(f"{c['vip']} ({', '.join(c['names'][:3])})" for c in s["candidates"][:4])
                    + ". Add a NAT entry.", s["public_ip"])

    # ----------------------------------------------------------------- public names
    names_out: list[dict] = []
    for n in sorted(pub_names.values(), key=lambda x: x["fqdn"]):
        routes: list[dict] = []
        for ip in n["ips"]:
            for port in (443, 80):
                t = target(ip, port)
                for fe in fe_for(t["ip"], t["port"]):
                    how, entries = routes_for(fe, n["fqdn"])
                    routes.append({"ip": ip, "port": port, "via": t["via"], "vip": fe["vip"], "frontend": fe["name"],
                                   "config": fe["config"], "match": how, "entries": entries})
        lb_names_hit = [r for r in lb_rows if host_match(r["fqdn"], n["fqdn"])]
        status = "no-lb"
        if routes:
            matches = {r["match"] for r in routes}
            status = "host-rule" if matches & {"host-rule", "listener"} else ("default" if "default" in matches
                                                                              else "rejected")
        elif lb_names_hit:
            status = "lb-elsewhere"  # a load balancer answers for the name, but the public IP doesn't map to it
        names_out.append({**n, "sources": sorted({src for ip in n["ips"] for src in evidence[ip].get(n["fqdn"], set())}
                                                 | {"dns"}),
                          "public": any(is_public(ip) for ip in n["ips"]), "routes": routes, "status": status,
                          "lb_frontends": uniq(r["frontend"] for r in lb_names_hit)})
        if status == "default" and "a" in n["types"]:
            r = next(r for r in routes if r["match"] == "default")
            pools = uniq(e["pool"] for e in r["entries"] if e["pool"])
            listed = bool(lb_names_hit)
            finding("low" if listed else "medium", "name-default-route",
                    f"{n['fqdn']} is served by the default pool of {r['frontend']}",
                    "No host rule matches this public name" + (f"; it reaches {', '.join(pools)}" if pools else "")
                    + (" (the config lists the name for this VIP, so this is probably intended)" if listed else ""),
                    r["ip"], r["port"], n["fqdn"])
        elif status == "lb-elsewhere":
            finding("low", "name-unmapped", f"{n['fqdn']} has a load balancer rule, but its public address "
                    f"{', '.join(n['ips'][:3]) or '(none)'} doesn't map to that VIP",
                    "Add a NAT entry public IP → VIP.", n["ips"][0] if n["ips"] else None, None, n["fqdn"])

    # ----------------------------------------------------------------- names in load balancer rules
    exposed_vips: dict[str, set] = defaultdict(set)
    for s in services:
        if s["target"]["ip"] and s["frontends"]:
            exposed_vips[s["target"]["ip"]].add(s["ip"])
    lb_names: dict[tuple, dict] = {}
    for r in lb_rows:
        k = (r["config_id"], r["fqdn"], r["vip"])
        o = lb_names.get(k)
        if o is None:
            if "*" in r["fqdn"]:
                known = sorted(n for n in pub_names if host_match(r["fqdn"], n))
            else:
                known = [r["fqdn"]] if r["fqdn"] in pub_names else []
            o = lb_names[k] = {"fqdn": r["fqdn"], "config_id": r["config_id"], "config": r["config"],
                               "frontend": r["frontend"], "vip": r["vip"], "ports": r["ports"], "pools": [],
                               "origin": r["origin"], "enabled": r["enabled"], "public_names": known,
                               "publicly_known": bool(known),
                               "public_ips": uniq(ip for nm in known for ip in pub_names[nm]["ips"]),
                               "exposed_via": sorted(exposed_vips.get(r["vip"] or "", set()), key=_ip_key)}
        o["pools"] = uniq(o["pools"] + [r["pool"]])
    lb_names_out = sorted(lb_names.values(), key=lambda x: (not x["publicly_known"], x["fqdn"]))

    # ----------------------------------------------------------------- hosts
    hosts: list[dict] = []
    for ip in public_ips:
        svcs = [s for s in services if s["ip"] == ip]
        r = idb.get(ip) or {}
        t = target(ip, None)
        hosts.append({"ip": ip, "ports": sorted({s["port"] for s in svcs}), "hostnames": sorted(evidence.get(ip, {})),
                      "cpes": r.get("cpes", []), "tags": r.get("tags", []), "vulns": r.get("vulns", []),
                      "in_internetdb": ip in idb, "scanned": any(s["ip"] == ip for s in scans),
                      "target": t["ip"], "via": t["via"], "target_app": app_of(t["ip"]),
                      "frontends": uniq(f["name"] for s in svcs for f in s["frontends"]),
                      "flags": uniq(f for s in svcs for f in s["flags"])})
    nat_out = [{**n, "kind": "explicit"} for n in nat] + [
        {"id": None, "public_ip": s["public_ip"], "public_port": None, "private_ip": s["private_ip"], "private_port": None,
         "description": "inferred from " + ", ".join(s["names"][:5]), "kind": "inferred", "config": s["config"],
         "names": s["names"], "sources": s["sources"], "ambiguous": s["ambiguous"], "candidates": s["candidates"]}
        for s in nat_suggestions]

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], _ip_key(f["ip"] or ""), f["port"] or 0, f["title"]))
    sev = Counter(f["severity"] for f in findings)
    summary = {
        "public_ips": len(public_ips), "services": len(services),
        "ip_only": sum(1 for s in services if s["verdict"] == "serves"),
        "ip_only_lb_default": sum(1 for s in services if s["lb_ip_only"] == "default-pool"),
        "mapped_to_lb": sum(1 for s in services if s["frontends"]),
        "not_behind_lb": sum(1 for s in services if not s["frontends"]),
        "risky": sum(1 for s in services if s["risky"]),
        "public_names": len(pub_names), "lb_names": len(lb_names_out),
        "lb_names_public": sum(1 for x in lb_names_out if x["publicly_known"]),
        "vulns": sum(1 for v in vulns if v["status"] == "open"),
        "vulns_solved": sum(1 for v in vulns if v["status"] == "solved"),
        "vulns_risk_accepted": sum(1 for v in vulns if v["status"] == "risk_accepted"),
        "nat_inferred": sum(1 for s in nat_suggestions if not s["ambiguous"]),
        "findings": len(findings), "high": sev["high"], "medium": sev["medium"], "low": sev["low"],
        "load_balancers": len(lbs),
    }
    return {"summary": summary, "findings": findings, "services": services, "hosts": hosts, "names": names_out,
            "lb_names": lb_names_out, "nat": nat_out,
            "vulns": sorted(vulns, key=lambda v: (v["status"] != "open", _ip_key(v["ip"]), v["cve"]))}


VULN_STATUSES = ("solved", "risk_accepted")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def vuln_url(vuln_id: str) -> str | None:
    """Description page of a vulnerability id: NVD for CVE ids, None for anything else."""
    return f"https://nvd.nist.gov/vuln/detail/{vuln_id.upper()}" if _CVE.fullmatch(vuln_id or "") else None


def _ip_key(ip: str) -> tuple:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


FINDING_FIELDS = ["severity", "kind", "title", "detail", "ip", "port", "name"]
VULN_FIELDS = ["cve", "ip", "status", "note", "marked_by", "marked_at", "url", "hostnames"]
SERVICE_FIELDS = ["ip", "port", "risky", "sources", "verdict", "lb_ip_only", "target", "frontends", "names", "flags"]


def service_csv_rows(services: list[dict]) -> list[dict]:
    out = []
    for s in services:
        t = s["target"]
        out.append({"ip": s["ip"], "port": s["port"], "risky": s["risky"] or "", "sources": " ".join(s["sources"]),
                    "verdict": s["verdict"] or "", "lb_ip_only": s["lb_ip_only"] or "",
                    "target": f"{t['ip']}:{t['port']} ({t['via']})" if t["ip"] else "",
                    "frontends": " ".join(f"{f['config']}/{f['name']}" for f in s["frontends"]),
                    "names": " ".join(s["names"]), "flags": " ".join(s["flags"])})
    return out
