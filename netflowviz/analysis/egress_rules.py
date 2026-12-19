"""Render the egress allowlist (``egress.export_rules``) as FQDN-based firewall / proxy config.

Formats:

* ``json`` / ``csv`` - the grouped rules as data.
* ``azure`` - an Azure Firewall Policy rule collection group (ARM ``properties`` JSON). Names on
  web ports (80/443, or no ports) become application rules (``targetFqdns``, wildcards allowed);
  names on other ports become network rules with ``destinationFqdns`` (needs the firewall's DNS
  proxy; wildcards are not allowed there and are skipped with a note); IP patterns become network
  rules with ``destinationAddresses``.
* ``paloalto`` - PAN-OS set commands: custom URL categories for names on web ports, FQDN address
  objects for other ports (no wildcards), source address groups per application.
* ``fortigate`` - FortiOS CLI: FQDN / wildcard FQDN addresses, groups and policies.
* ``squid`` - a Squid ``http_access`` allowlist (``dstdomain`` ACLs; ``*.x`` becomes ``.x``, which
  also matches the apex).

Every format keeps deny rules before allow rules and app-specific rules before global ones, in
the order ``export_rules`` returns them.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re

from ..services.fqdn import pattern_kind

FORMATS = ("json", "csv", "azure", "paloalto", "fortigate", "squid")
FORMAT_INFO: dict[str, tuple[str, str]] = {
    "json": ("application/json", "json"),
    "csv": ("text/csv", "csv"),
    "azure": ("application/json", "json"),
    "paloalto": ("text/plain", "txt"),
    "fortigate": ("text/plain", "conf"),
    "squid": ("text/plain", "conf"),
}
WEB = {80: "Http", 443: "Https"}


def _slug(text: str | None, limit: int = 40) -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", text or "all").strip("-") or "all"
    return s[:limit]


def _is_web(ports: list[int]) -> bool:
    return not ports or all(p in WEB for p in ports)


def _label(g: dict, i: int) -> str:
    return f"nfv-egress-{i:03d}-{g['action']}-{_slug(g['application'])}"


def render(groups: list[dict], fmt: str) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r} (one of {', '.join(FORMATS)})")
    return {"json": render_json, "csv": render_csv, "azure": render_azure, "paloalto": render_paloalto,
            "fortigate": render_fortigate, "squid": render_squid}[fmt](groups)


def render_json(groups: list[dict]) -> str:
    return json.dumps({"rules": groups}, indent=2)


def render_csv(groups: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["name", "action", "application", "scope", "ports", "destinations", "sources", "rule_ids"])
    for i, g in enumerate(groups, 1):
        w.writerow([_label(g, i), g["action"], g["application"] or "", g["scope"] or "",
                    " ".join(map(str, g["ports"])), " ".join(g["destinations"]), " ".join(g["sources"]),
                    " ".join(map(str, g["rule_ids"]))])
    return buf.getvalue()


# --------------------------------------------------------------------------- Azure Firewall
def render_azure(groups: list[dict]) -> str:
    collections = []
    notes = []
    for i, g in enumerate(groups, 1):
        name = _label(g, i)
        src = g["sources"] or ["*"]
        action = {"type": "Deny" if g["action"] == "deny" else "Allow"}
        prio = 100 + i * 10
        if g["kind"] == "ip":
            rule = {"ruleType": "NetworkRule", "name": name, "ipProtocols": ["TCP", "UDP"] if not g["ports"] else ["TCP"],
                    "sourceAddresses": src, "destinationAddresses": ["*" if d == "*" else d for d in g["destinations"]],
                    "destinationPorts": [str(p) for p in g["ports"]] or ["*"]}
            collections.append({"ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": name,
                                "priority": prio, "action": action, "rules": [rule]})
        elif _is_web(g["ports"]):
            protocols = [{"protocolType": WEB[p], "port": p} for p in (g["ports"] or [80, 443])]
            rule = {"ruleType": "ApplicationRule", "name": name, "sourceAddresses": src, "protocols": protocols,
                    "targetFqdns": g["destinations"], "terminateTLS": False}
            collections.append({"ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": name,
                                "priority": prio, "action": action, "rules": [rule]})
        else:
            exact = [d for d in g["destinations"] if pattern_kind(d) == "fqdn"]
            skipped = [d for d in g["destinations"] if d not in exact]
            if skipped:
                notes.append(f"{name}: network rules can't use wildcard FQDNs, skipped {', '.join(skipped)}")
            if exact:
                rule = {"ruleType": "NetworkRule", "name": name, "ipProtocols": ["TCP"], "sourceAddresses": src,
                        "destinationFqdns": exact, "destinationPorts": [str(p) for p in g["ports"]]}
                collections.append({"ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": name,
                                    "priority": prio, "action": action, "rules": [rule]})
    doc = {
        "name": "netflowviz-egress",
        "properties": {"priority": 500, "ruleCollections": collections},
        "_notes": ["Generated by netflowviz. FQDNs in network rules need DNS proxy enabled on the firewall policy.",
                   *notes],
    }
    return json.dumps(doc, indent=2)


# --------------------------------------------------------------------------- Palo Alto
def render_paloalto(groups: list[dict]) -> str:
    out = ["# Generated by netflowviz - PAN-OS set commands for the egress allowlist.",
           "# Adjust 'from'/'to' zones (e.g. trust -> untrust) before committing."]
    src_groups: dict[str, str] = {}
    services: set[int] = set()
    for i, g in enumerate(groups, 1):
        name = _label(g, i)[:63]
        if g["application"] and g["application"] not in src_groups and g["sources"]:
            grp = f"nfv-src-{_slug(g['application'], 50)}"
            members = []
            for n, cidr in enumerate(g["sources"], 1):
                obj = f"{grp}-{n}"[:63]
                out.append(f"set address {obj} ip-netmask {cidr}")
                members.append(obj)
            out.append(f"set address-group {grp} static [ {' '.join(members)} ]")
            src_groups[g["application"]] = grp
        source = src_groups.get(g["application"] or "", "any")
        action = "deny" if g["action"] == "deny" else "allow"
        svc = []
        for p in g["ports"]:
            if p == 80:
                svc.append("service-http")
            elif p == 443:
                svc.append("service-https")
            else:
                if p not in services:
                    out.append(f"set service nfv-tcp-{p} protocol tcp port {p}")
                    services.add(p)
                svc.append(f"nfv-tcp-{p}")
        if not svc:
            svc = ["service-http", "service-https"] if g["kind"] == "name" else ["any"]
        service = svc[0] if len(svc) == 1 else f"[ {' '.join(svc)} ]"
        base = f"set rulebase security rules {name}"
        if g["kind"] == "name" and _is_web(g["ports"]):
            if "*" in g["destinations"]:
                out.append(f"{base} from any to any source {source} destination any application any "
                           f"service {service} action {action}")
                continue
            cat = name[:31]
            entries = " ".join(f'"{d}"' for d in g["destinations"])
            out.append(f'set profiles custom-url-category {cat} type "URL List"')
            out.append(f"set profiles custom-url-category {cat} list [ {entries} ]")
            out.append(f"{base} from any to any source {source} destination any application any "
                       f"service {service} category {cat} action {action}")
            continue
        dests = []
        for d in g["destinations"]:
            kind = pattern_kind(d)
            if kind == "any":
                dests = ["any"]
                break
            if kind == "wildcard":
                out.append(f"# {name}: FQDN address objects can't be wildcards, skipped {d}")
                continue
            obj = f"nfv-dst-{_slug(d, 50)}"[:63]
            out.append(f"set address {obj} {'fqdn' if kind == 'fqdn' else 'ip-netmask'} {d}")
            dests.append(obj)
        if not dests:
            continue
        dest = dests[0] if len(dests) == 1 else f"[ {' '.join(dests)} ]"
        out.append(f"{base} from any to any source {source} destination {dest} application any "
                   f"service {service} action {action}")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- FortiGate
def render_fortigate(groups: list[dict]) -> str:
    out = ["# Generated by netflowviz - FortiOS CLI for the egress allowlist (FortiOS 6.4+ for wildcard FQDNs).",
           "# Adjust srcintf/dstintf before applying."]
    addresses: dict[str, list[str]] = {}
    groups_cfg: dict[str, list[str]] = {}
    services: set[int] = set()
    policies = []
    src_groups: dict[str, str] = {}
    for i, g in enumerate(groups, 1):
        name = _label(g, i)[:35]
        if g["application"] and g["application"] not in src_groups and g["sources"]:
            members = []
            for n, cidr in enumerate(g["sources"], 1):
                net = ipaddress.ip_network(cidr)
                if net.version != 4:
                    continue
                obj = f"nfv-src-{_slug(g['application'], 50)}-{n}"[:79]
                addresses[obj] = [f"set subnet {net.network_address} {net.netmask}"]
                members.append(obj)
            if members:
                grp = f"nfv-src-{_slug(g['application'], 60)}"[:79]
                groups_cfg[grp] = members
                src_groups[g["application"]] = grp
        dst = []
        for d in g["destinations"]:
            kind = pattern_kind(d)
            if kind == "any":
                dst = ["all"]
                break
            obj = f"nfv-dst-{_slug(d, 70)}"[:79]
            if kind == "ip":
                net = ipaddress.ip_network(d)
                if net.version != 4:
                    continue
                addresses[obj] = [f"set subnet {net.network_address} {net.netmask}"]
            else:
                addresses[obj] = ["set type fqdn", f'set fqdn "{d}"']
            dst.append(obj)
        if not dst:
            continue
        if len(dst) > 1:
            grp = f"{name}-dst"[:79]
            groups_cfg[grp] = dst
            dst = [grp]
        svc = []
        for p in g["ports"]:
            if p in (80, 443):
                svc.append("HTTP" if p == 80 else "HTTPS")
            else:
                services.add(p)
                svc.append(f"nfv-tcp-{p}")
        if not svc:
            svc = ["HTTP", "HTTPS"] if g["kind"] == "name" else ["ALL"]
        policies.append((name, src_groups.get(g["application"] or "", "all"), dst[0], svc,
                         "deny" if g["action"] == "deny" else "accept"))
    if addresses:
        out.append("config firewall address")
        for obj, lines in addresses.items():
            out.append(f'    edit "{obj}"')
            out += [f"        {line}" for line in lines]
            out.append("    next")
        out.append("end")
    if groups_cfg:
        out.append("config firewall addrgrp")
        for grp, members in groups_cfg.items():
            out.append(f'    edit "{grp}"')
            out.append("        set member " + " ".join(f'"{m}"' for m in members))
            out.append("    next")
        out.append("end")
    if services:
        out.append("config firewall service custom")
        for p in sorted(services):
            out += [f'    edit "nfv-tcp-{p}"', f"        set tcp-portrange {p}", "    next"]
        out.append("end")
    out.append("config firewall policy")
    for name, src, dst, svc, action in policies:
        out += [
            "    edit 0",
            f'        set name "{name}"',
            '        set srcintf "any"',
            '        set dstintf "any"',
            f'        set srcaddr "{src}"',
            f'        set dstaddr "{dst}"',
            f"        set action {action}",
            "        set service " + " ".join(f'"{s}"' for s in svc),
            '        set schedule "always"',
            "        set logtraffic all",
            "    next",
        ]
    out.append("end")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- Squid
def _squid_domains(dests: list[str]) -> list[str]:
    wild = {d[1:] for d in dests if d.startswith("*.")}  # ".example.com"
    out = []
    for d in dests:
        if d.startswith("*."):
            if not any(d[1:] != w and d[1:].endswith(w) for w in wild):
                out.append(d[1:])
        elif not any(d.endswith(w) or "." + d == w for w in wild):
            out.append(d)
    return sorted(set(out))


def render_squid(groups: list[dict]) -> str:
    out = ["# Generated by netflowviz - Squid allowlist. Include before your final 'http_access deny all'.",
           "# '*.example.com' is written as '.example.com', which also matches example.com itself."]
    srcs: dict[str, str] = {}
    access = []
    for i, g in enumerate(groups, 1):
        tag = f"nfv_{i:03d}"
        parts = []
        if g["application"]:
            if g["application"] not in srcs:
                acl = "nfv_src_" + re.sub(r"[^A-Za-z0-9_]", "_", g["application"])[:40]
                if g["sources"]:
                    out.append(f"acl {acl} src {' '.join(g['sources'])}")
                    srcs[g["application"]] = acl
                else:
                    out.append(f"# {g['application']}: no known source addresses, rule {tag} skipped")
                    srcs[g["application"]] = ""
            if not srcs[g["application"]]:
                continue
            parts.append(srcs[g["application"]])
        if g["ports"]:
            out.append(f"acl {tag}_port port {' '.join(map(str, g['ports']))}")
            parts.append(f"{tag}_port")
        if "*" not in g["destinations"]:
            if g["kind"] == "ip":
                out.append(f"acl {tag}_dst dst {' '.join(g['destinations'])}")
            else:
                out.append(f"acl {tag}_dst dstdomain {' '.join(_squid_domains(g['destinations']))}")
            parts.append(f"{tag}_dst")
        access.append(f"http_access {'deny' if g['action'] == 'deny' else 'allow'} {' '.join(parts) or 'all'}")
    return "\n".join(out + access + ["http_access deny all"]) + "\n"
