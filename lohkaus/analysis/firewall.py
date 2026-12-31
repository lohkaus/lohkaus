"""Firewall rule derivation and vendor renderers.

``build_rules`` turns inter-subnet flows (prepared by the optimizer from the final
assignment) into aggregated allow rules - one per (src subnet, dst subnet,
protocol, port) - optionally collapsing *contiguous* ports into ranges, sorted by
observed flows, followed by a final default-deny rule.

Rule dict (see docs/API.md)::

    {"id", "name", "src_subnet", "src_cidr", "dst_subnet", "dst_cidr", "protocol",
     "port", "port_end", "action", "flows", "applications", "comment",
     "external_addresses"}

``port`` is None for "any port" (ICMP, protocol any...), ``port_end`` is set
only for ranges. Traffic to/from external nodes uses the pseudo subnet
``external`` with CIDR ``any`` (observed external addresses are listed in
``external_addresses`` for review).

Renderers: json, csv, iptables, nftables, paloalto, fortigate, cisco-asa, labels.
Subnet names are used as object names. With ``selectors`` (subnet name -> ``{"apps": [...], "addresses":
[...]}``), rules also get ``src_selector`` / ``dst_selector`` and the ``labels`` format renders a label-based
policy that survives re-addressing (consumers / providers as ``app`` labels instead of CIDRs).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from collections import defaultdict
from typing import Callable

EXTERNAL = "external"
# Pseudo subnet for broad-but-explicit core service rules: every internal subnet (CIDR = the design's base_cidr).
INTERNAL = "internal"
ANY = "any"
MAX_LISTED_ADDRESSES = 50

FORMATS = ("json", "csv", "iptables", "nftables", "paloalto", "fortigate", "cisco-asa", "labels")
TEXT_FORMATS = {"iptables", "nftables", "paloalto", "fortigate", "cisco-asa"}
FORMAT_INFO: dict[str, tuple[str, str]] = {
    "json": ("application/json", "json"),
    "csv": ("text/csv", "csv"),
    "iptables": ("text/plain", "sh"),
    "nftables": ("text/plain", "nft"),
    "paloalto": ("text/plain", "txt"),
    "fortigate": ("text/plain", "conf"),
    "cisco-asa": ("text/plain", "txt"),
    "labels": ("application/json", "json"),
}

RULE_KEYS = [
    "id",
    "name",
    "src_subnet",
    "src_cidr",
    "dst_subnet",
    "dst_cidr",
    "protocol",
    "port",
    "port_end",
    "action",
    "flows",
    "applications",
    "comment",
    "external_addresses",
]

CSV_COLUMNS = [
    "id",
    "name",
    "action",
    "src_subnet",
    "src_cidr",
    "dst_subnet",
    "dst_cidr",
    "protocol",
    "port",
    "port_end",
    "flows",
    "applications",
    "comment",
]


def _port_str(rule: dict, sep: str = "-") -> str:
    if rule.get("port") is None:
        return ANY
    if rule.get("port_end") not in (None, rule["port"]):
        return f"{rule['port']}{sep}{rule['port_end']}"
    return str(rule["port"])


def build_rules(
    flows: list[dict],
    cidrs: dict[str, str],
    collapse_ports: bool = True,
    default_deny: bool = True,
    selectors: dict[str, dict] | None = None,
    deny: list[dict] | None = None,
) -> list[dict]:
    """Aggregate flows into allow rules (+ default deny).

    ``flows``: [{"src_subnet", "dst_subnet", "services": [{"protocol", "port", "flows", "port_end"?}],
    "applications": ["a->b"], "external_addresses": [...]}]; ``cidrs``: subnet name -> CIDR.
    Flows with ``callback`` (``msdtc`` traffic that a one-way boundary lets through) come before the ``deny`` entries
    with ``callbacks`` (one-way boundaries), and after every other deny.
    """
    agg: dict[tuple[str, str, str, int | None, int | None, bool], dict] = {}
    names: dict[frozenset[str], list[str]] = {}  # set of applications -> its sorted list, shared by many rules
    for f in flows:
        src, dst = f["src_subnet"], f["dst_subnet"]
        if src == dst:
            continue
        flow_apps, flow_ext = frozenset(f.get("applications") or ()), frozenset(f.get("external_addresses") or ())
        for sv in f.get("services") or []:
            proto = str(sv.get("protocol") or ANY).lower()
            port = sv.get("port")
            port = int(port) if port is not None and int(port) >= 0 else None
            key = (src, dst, proto, port, sv.get("port_end"), bool(f.get("callback")))
            rec = agg.get(key)
            if rec is None:  # sets are shared until a second flow adds to them
                rec = agg[key] = {"flows": 0.0, "applications": flow_apps, "external": flow_ext, "msdtc": True}
            else:
                rec["applications"] |= flow_apps
                rec["external"] |= flow_ext
            rec["msdtc"] = rec["msdtc"] and bool(f.get("msdtc"))  # only when all of its traffic is
            rec["flows"] += float(sv.get("flows") or 0)

    # (src, dst, proto) -> sorted ports; collapse contiguous runs
    grouped: dict[tuple[str, str, str, int | None, bool, bool], list[tuple[int | None, dict]]] = defaultdict(list)
    for (src, dst, proto, port, end, callback), rec in agg.items():
        grouped[(src, dst, proto, end, callback, rec["msdtc"])].append((port, rec))
    agg.clear()  # with ``grouped`` below hundreds of MB on a large network

    raw: list[dict] = []
    for (src, dst, proto, end, callback, msdtc), items in grouped.items():
        items.sort(key=lambda x: (-1 if x[0] is None else x[0]))
        runs: list[list[tuple[int | None, dict]]] = []
        for port, rec in items:
            if (
                collapse_ports
                and end is None
                and port is not None
                and runs
                and runs[-1][-1][0] is not None
                and runs[-1][-1][0] + 1 == port
            ):
                runs[-1].append((port, rec))
            else:
                runs.append([(port, rec)])
        for run in runs:
            apps: frozenset[str] = frozenset()
            ext: frozenset[str] = frozenset()
            count = 0.0
            for _, rec in run:
                apps |= rec["applications"]
                ext |= rec["external"]
                count += rec["flows"]
            first, last = run[0][0], end or run[-1][0]
            raw.append(
                {
                    "src_subnet": src,
                    "src_cidr": cidrs.get(src, ANY) if src != EXTERNAL else ANY,
                    "dst_subnet": dst,
                    "dst_cidr": cidrs.get(dst, ANY) if dst != EXTERNAL else ANY,
                    "protocol": proto,
                    "port": first,
                    "port_end": last if last != first else None,
                    "action": "allow",
                    "flows": max(1, round(count)) if count else 0,
                    "applications": names.get(apps) or names.setdefault(apps, sorted(apps)),
                    "external_addresses": sorted(ext)[:MAX_LISTED_ADDRESSES],
                    "callback": callback,
                    "msdtc": msdtc,
                }
            )
    grouped.clear()

    raw.sort(
        key=lambda r: (
            -r["flows"],
            r["src_subnet"],
            r["dst_subnet"],
            r["protocol"],
            -1 if r["port"] is None else r["port"],
        )
    )
    # explicit deny rules (deny-first boundaries) go before every allow rule
    denies = []
    seen: set = set()
    for d in deny or []:
        key = (d["src_subnet"], d["dst_subnet"], d["protocol"], d.get("port"), d.get("port_end"),
               bool(d.get("callbacks")))
        if key in seen:
            continue
        seen.add(key)
        denies.append({
            "src_subnet": d["src_subnet"], "src_cidr": cidrs.get(d["src_subnet"], ANY),
            "dst_subnet": d["dst_subnet"], "dst_cidr": cidrs.get(d["dst_subnet"], ANY),
            "protocol": str(d.get("protocol") or ANY).lower(), "port": d.get("port"), "port_end": d.get("port_end"),
            "action": "deny", "flows": 0, "applications": [], "external_addresses": [],
            "deny_comment": d.get("comment") or "deny", "callbacks": bool(d.get("callbacks")),
        })
    raw = ([d for d in denies if not d["callbacks"]] + [r for r in raw if r["callback"]]
           + [d for d in denies if d["callbacks"]] + [r for r in raw if not r["callback"]])
    rules = []
    for i, r in enumerate(raw, start=1):
        port = _port_str(r)
        r["id"] = i
        r["name"] = f"{r['src_subnet']}_to_{r['dst_subnet']}_{r['protocol']}_{port}"
        apps = r["applications"]
        r["comment"] = f"observed {r['flows']} flow(s)" + (
            f": {', '.join(apps[:5])}{' ...' if len(apps) > 5 else ''}" if apps else ""
        )
        if r["action"] == "deny":
            r["name"] = "deny_" + r["name"]
            r["comment"] = r.pop("deny_comment")
        if r.get("msdtc"):
            r["comment"] = "MSDTC, SQL server to application server; " + r["comment"]
        if INTERNAL in (r["src_subnet"], r["dst_subnet"]):
            r["comment"] = "core service, every internal subnet; " + r["comment"]
        out = {k: r[k] for k in RULE_KEYS}
        if selectors is not None:
            for side in ("src", "dst"):
                sel = selectors.get(r[f"{side}_subnet"])
                if sel is not None:
                    out[f"{side}_selector"] = sel
        rules.append(out)
    if default_deny:
        rules.append(
            {
                "id": len(rules) + 1,
                "name": "default-deny",
                "src_subnet": ANY,
                "src_cidr": ANY,
                "dst_subnet": ANY,
                "dst_cidr": ANY,
                "protocol": ANY,
                "port": None,
                "port_end": None,
                "action": "deny",
                "flows": 0,
                "applications": [],
                "external_addresses": [],
                "comment": "default deny: everything not explicitly allowed above",
            }
        )
    return rules


# --------------------------------------------------------------------------- helpers


def _objects(rules: list[dict]) -> dict[str, str]:
    """Subnet name -> CIDR for every concrete (non-any) endpoint used by the rules."""
    objs: dict[str, str] = {}
    for r in rules:
        for side in ("src", "dst"):
            name, cidr = r[f"{side}_subnet"], r[f"{side}_cidr"]
            if cidr and cidr != ANY and name not in (ANY, EXTERNAL):
                objs[name] = cidr
    return dict(sorted(objs.items()))


def _net(cidr: str) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(cidr, strict=False)


def _safe(name: str, maxlen: int = 63) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:maxlen]


def _service_name(r: dict) -> str:
    return f"{r['protocol']}-{_port_str(r)}"


def _is_portproto(proto: str) -> bool:
    return proto in ("tcp", "udp", "sctp")


def _icmp(proto: str) -> bool:
    return proto in ("icmp", "icmpv6", "ipv6-icmp")


# --------------------------------------------------------------------------- renderers


def render_json(rules: list[dict]) -> str:
    return json.dumps(rules, indent=2)


def render_csv(rules: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rules:
        row = dict(r)
        row["applications"] = ";".join(r.get("applications") or [])
        row["port"] = "" if r.get("port") is None else r["port"]
        row["port_end"] = "" if r.get("port_end") is None else r["port_end"]
        w.writerow(row)
    return buf.getvalue()


def render_iptables(rules: list[dict]) -> str:
    out = [
        "#!/bin/sh",
        "# Generated by lohkaus - review before applying.",
        "# Subnet objects:",
    ]
    for name, cidr in _objects(rules).items():
        out.append(f"#   {name} = {cidr}")
    out += [
        "iptables -N LOHKAUS 2>/dev/null || iptables -F LOHKAUS",
        "iptables -A LOHKAUS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    for r in rules:
        v6 = any(r[c] != ANY and _net(r[c]).version == 6 for c in ("src_cidr", "dst_cidr"))
        cmd = ["ip6tables" if v6 else "iptables", "-A", "LOHKAUS"]
        if r["src_cidr"] != ANY:
            cmd += ["-s", r["src_cidr"]]
        if r["dst_cidr"] != ANY:
            cmd += ["-d", r["dst_cidr"]]
        proto = r["protocol"]
        if proto != ANY:
            cmd += ["-p", "ipv6-icmp" if (v6 and proto == "icmp") else proto]
            if _is_portproto(proto) and r["port"] is not None:
                cmd += ["--dport", _port_str(r, ":")]
        cmd += ["-m", "comment", "--comment", f'"{r["name"][:250]}"']
        cmd += ["-j", "ACCEPT" if r["action"] == "allow" else "DROP"]
        out.append(" ".join(cmd))
    out.append("iptables -A FORWARD -j LOHKAUS")
    return "\n".join(out) + "\n"


def render_nftables(rules: list[dict]) -> str:
    out = [
        "# Generated by lohkaus - review before applying (nft -f <file>).",
        "table inet lohkaus {",
    ]
    for name, cidr in _objects(rules).items():
        fam = "ipv6_addr" if _net(cidr).version == 6 else "ipv4_addr"
        out += [
            f"  set {_safe(name).replace('-', '_').replace('.', '_')} {{",
            f"    type {fam}; flags interval;",
            f"    elements = {{ {cidr} }}",
            "  }",
        ]
    out += [
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "    ct state established,related accept",
    ]

    def addr(cidr: str, name: str, direction: str) -> str:
        if cidr == ANY:
            return ""
        fam = "ip6" if _net(cidr).version == 6 else "ip"
        return f"{fam} {direction} @{_safe(name).replace('-', '_').replace('.', '_')} "

    for r in rules:
        line = "    " + addr(r["src_cidr"], r["src_subnet"], "saddr") + addr(r["dst_cidr"], r["dst_subnet"], "daddr")
        proto = r["protocol"]
        if _is_portproto(proto):
            line += f"{proto} dport {_port_str(r)} " if r["port"] is not None else f"meta l4proto {proto} "
        elif proto == "icmp":
            line += "meta l4proto { icmp, ipv6-icmp } "
        elif proto != ANY:
            line += f"meta l4proto {proto} "
        line += (f'accept comment "{r["name"][:120]}"' if r["action"] == "allow"
                 else f'counter drop comment "{r["name"][:120]}"')
        out.append(line)
    out += ["  }", "}"]
    return "\n".join(out) + "\n"


def render_paloalto(rules: list[dict]) -> str:
    out = ["# Generated by lohkaus - PAN-OS set commands (configure mode). Review zones before commit."]
    for name, cidr in _objects(rules).items():
        out.append(f'set address {_safe(name)} ip-netmask {cidr}')
    services: dict[str, dict] = {}
    for r in rules:  # deny rules (boundaries) reference services too
        if _is_portproto(r["protocol"]) and r["port"] is not None:
            services[_service_name(r)] = r
    for sname, r in sorted(services.items()):
        out.append(f"set service {_safe(sname)} protocol {r['protocol']} port {_port_str(r)}")
    for r in rules:
        name = _safe(r["name"])
        src = ANY if r["src_cidr"] == ANY else _safe(r["src_subnet"])
        dst = ANY if r["dst_cidr"] == ANY else _safe(r["dst_subnet"])
        proto = r["protocol"]
        if _is_portproto(proto) and r["port"] is not None:
            app, svc = ANY, _safe(_service_name(r))
        elif _icmp(proto):
            app, svc = "icmp", "application-default"
        else:
            app, svc = ANY, ANY
        action = "allow" if r["action"] == "allow" else "deny"
        out.append(
            f"set rulebase security rules {name} from any to any source {src} destination {dst} "
            f"application {app} service {svc} action {action}"
        )
        out.append(f'set rulebase security rules {name} description "{r["comment"][:250]}"')
    return "\n".join(out) + "\n"


def render_fortigate(rules: list[dict]) -> str:
    out = ["# Generated by lohkaus - FortiOS CLI. Adjust srcintf/dstintf before applying."]
    objs = _objects(rules)
    v4 = {n: c for n, c in objs.items() if _net(c).version == 4}
    v6 = {n: c for n, c in objs.items() if _net(c).version == 6}
    if v4:
        out.append("config firewall address")
        for name, cidr in v4.items():
            n = _net(cidr)
            out += [
                f'    edit "{name[:79]}"',
                f"        set subnet {n.network_address} {n.netmask}",
                '        set comment "lohkaus subnet"',
                "    next",
            ]
        out.append("end")
    if v6:
        out.append("config firewall address6")
        for name, cidr in v6.items():
            out += [f'    edit "{name[:79]}"', f"        set ip6 {cidr}", "    next"]
        out.append("end")
    services: dict[str, dict] = {}
    for r in rules:  # deny rules (boundaries) reference services too
        if _is_portproto(r["protocol"]) and r["port"] is not None:
            services[_service_name(r)] = r
    if services:
        out.append("config firewall service custom")
        for sname, r in sorted(services.items()):
            out.append(f'    edit "{sname}"')
            out.append(f"        set {r['protocol']}-portrange {_port_str(r)}")
            out.append("    next")
        out.append("end")
    out.append("config firewall policy")
    for r in rules:
        proto = r["protocol"]
        if _is_portproto(proto) and r["port"] is not None:
            svc = _service_name(r)
        elif _icmp(proto):
            svc = "ALL_ICMP"
        else:
            svc = "ALL"
        src = "all" if r["src_cidr"] == ANY else r["src_subnet"][:79]
        dst = "all" if r["dst_cidr"] == ANY else r["dst_subnet"][:79]
        out += [
            "    edit 0",
            f'        set name "{r["name"][:35]}"',
            '        set srcintf "any"',
            '        set dstintf "any"',
            f'        set srcaddr "{src}"',
            f'        set dstaddr "{dst}"',
            f"        set action {'accept' if r['action'] == 'allow' else 'deny'}",
            f'        set service "{svc}"',
            '        set schedule "always"',
            "        set logtraffic all",
            f'        set comments "{r["comment"][:1023]}"',
            "    next",
        ]
    out.append("end")
    return "\n".join(out) + "\n"


def render_cisco_asa(rules: list[dict], acl: str = "LOHKAUS") -> str:
    out = ["! Generated by lohkaus - Cisco ASA. Review and bind with access-group."]
    for name, cidr in _objects(rules).items():
        n = _net(cidr)
        out.append(f"object-group network {_safe(name)}")
        if n.version == 6:
            out.append(f" network-object {n}")
        else:
            out.append(f" network-object {n.network_address} {n.netmask}")
    for r in rules:
        out.append(f"access-list {acl} remark {r['name'][:100]}")
        src = ANY if r["src_cidr"] == ANY else f"object-group {_safe(r['src_subnet'])}"
        dst = ANY if r["dst_cidr"] == ANY else f"object-group {_safe(r['dst_subnet'])}"
        proto = r["protocol"]
        asa_proto = "ip" if proto == ANY else proto
        port = ""
        if _is_portproto(proto) and r["port"] is not None:
            port = (
                f" range {r['port']} {r['port_end']}"
                if r.get("port_end") not in (None, r["port"])
                else f" eq {r['port']}"
            )
        action = "permit" if r["action"] == "allow" else "deny"
        out.append(f"access-list {acl} extended {action} {asa_proto} {src} {dst}{port}" + (" log" if action == "deny" else ""))
    return "\n".join(out) + "\n"


def _scope(r: dict, side: str) -> dict:
    name, cidr = r[f"{side}_subnet"], r[f"{side}_cidr"]
    if name in (ANY, EXTERNAL, INTERNAL):
        return {"scope": name, **({"cidr": cidr} if name == INTERNAL and cidr != ANY else {})}
    sel = r.get(f"{side}_selector")
    if sel is None:
        return {"subnet": name, "addresses": [cidr]}  # no selector (e.g. a re-subnet plan): by address
    out: dict = {"subnet": name}
    if sel.get("apps"):
        out["labels"] = [{"app": a} for a in sel["apps"]]
    if sel.get("addresses"):
        out["addresses"] = list(sel["addresses"])
    return out


def render_labels(rules: list[dict]) -> str:
    """Label-based policy: rules between label sets, services merged per (consumers, providers, action)."""
    merged: dict[str, dict] = {}
    for r in rules:
        cons, prov = _scope(r, "src"), _scope(r, "dst")
        key = json.dumps([cons, prov, r["action"]], sort_keys=True)
        m = merged.setdefault(key, {"action": r["action"], "consumers": cons, "providers": prov, "services": [],
                                    "flows": 0, "rules": []})
        svc = {"protocol": r["protocol"]}
        if r.get("port") is not None:
            svc["port"] = r["port"]
            if r.get("port_end") not in (None, r["port"]):
                svc["port_end"] = r["port_end"]
        if svc not in m["services"]:
            m["services"].append(svc)
        m["flows"] += int(r.get("flows") or 0)
        m["rules"].append(r["name"])
    out = []
    for i, m in enumerate(merged.values(), start=1):
        out.append({"id": i, **m})
    fallback = sum(1 for m in out for side in ("consumers", "providers") if m[side].get("addresses"))
    return json.dumps({
        "format": "lohkaus-label-policy/v1",
        "note": "consumers / providers: any endpoint matching one of the label sets ('labels') or listed in "
                "'addresses' (unmapped endpoints and applications split over several subnets); 'subnet' names "
                "the target subnet the rule was derived from",
        "address_fallbacks": fallback,
        "rules": out,
    }, indent=2)


RENDERERS: dict[str, Callable[[list[dict]], str]] = {
    "json": render_json,
    "csv": render_csv,
    "iptables": render_iptables,
    "nftables": render_nftables,
    "paloalto": render_paloalto,
    "fortigate": render_fortigate,
    "cisco-asa": render_cisco_asa,
    "labels": render_labels,
}


def render(rules: list[dict], fmt: str) -> str:
    fmt = (fmt or "json").lower()
    if fmt not in RENDERERS:
        raise ValueError(f"unknown format {fmt!r}; expected one of {', '.join(FORMATS)}")
    return RENDERERS[fmt](rules)


__all__ = ["EXTERNAL", "FORMATS", "FORMAT_INFO", "TEXT_FORMATS", "build_rules", "render"]
