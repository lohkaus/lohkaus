"""Fortinet FortiGate (FortiOS) configuration: ``config ... edit ... set ... next ... end``.

Supported: ``firewall address`` / ``address6`` (subnet, ip6, iprange, fqdn/geography/wildcard =
unresolved), ``firewall addrgrp`` / ``addrgrp6``, ``firewall service custom`` (tcp/udp/sctp
port ranges, ICMP, IP protocol-number), ``firewall service group`` and ``firewall policy``
(srcintf/dstintf/srcaddr/dstaddr/service/action/status/name/policyid/comments/negate). Common
predefined services (HTTP, HTTPS, SSH, DNS, ALL...) are built in. VDOM wrappers are accepted.
"""

from __future__ import annotations

from .common import ObjectTable, tokenize
from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, to_cidrs

S = Service
PREDEFINED: dict[str, list[Service]] = {
    "ALL": [S()], "ALL_TCP": [S("tcp")], "ALL_UDP": [S("udp")], "ALL_ICMP": [S("icmp")], "ALL_ICMP6": [S("icmpv6")],
    "PING": [S("icmp")], "PING6": [S("icmpv6")], "GRE": [S("gre")], "ESP": [S("esp")], "AH": [S("ah")],
    "HTTP": [S("tcp", 80, 80)], "HTTPS": [S("tcp", 443, 443)], "SSH": [S("tcp", 22, 22)],
    "TELNET": [S("tcp", 23, 23)], "FTP": [S("tcp", 21, 21)], "SMTP": [S("tcp", 25, 25)],
    "SMTPS": [S("tcp", 465, 465)], "POP3": [S("tcp", 110, 110)], "POP3S": [S("tcp", 995, 995)],
    "IMAP": [S("tcp", 143, 143)], "IMAPS": [S("tcp", 993, 993)],
    "DNS": [S("tcp", 53, 53), S("udp", 53, 53)], "NTP": [S("tcp", 123, 123), S("udp", 123, 123)],
    "SNMP": [S("tcp", 161, 162), S("udp", 161, 162)], "SYSLOG": [S("udp", 514, 514)],
    "LDAP": [S("tcp", 389, 389)], "LDAP_UDP": [S("udp", 389, 389)], "LDAPS": [S("tcp", 636, 636)],
    "KERBEROS": [S("tcp", 88, 88), S("udp", 88, 88)], "SAMBA": [S("tcp", 139, 139)], "SMB": [S("tcp", 445, 445)],
    "MS-SQL": [S("tcp", 1433, 1434)], "MYSQL": [S("tcp", 3306, 3306)], "ORACLE": [S("tcp", 1521, 1521)],
    "RDP": [S("tcp", 3389, 3389)], "VNC": [S("tcp", 5900, 5900)], "BGP": [S("tcp", 179, 179)],
    "TFTP": [S("udp", 69, 69)], "DHCP": [S("udp", 67, 68)], "SIP": [S("tcp", 5060, 5060), S("udp", 5060, 5060)],
    "IKE": [S("udp", 500, 500), S("udp", 4500, 4500)], "RADIUS": [S("udp", 1812, 1813)],
    "NFS": [S("tcp", 111, 111), S("tcp", 2049, 2049), S("udp", 111, 111), S("udp", 2049, 2049)],
    "IRC": [S("tcp", 6660, 6669)], "SQUID": [S("tcp", 3128, 3128)], "WINS": [S("tcp", 1512, 1512)],
}
SECTIONS = {
    "firewall address": "address", "firewall address6": "address", "firewall addrgrp": "addrgrp",
    "firewall addrgrp6": "addrgrp", "firewall service custom": "service", "firewall service group": "svcgrp",
    "firewall policy": "policy", "firewall policy6": "policy",
}


def _port_ranges(proto: str, values: list[str]) -> list[Service]:
    out: list[Service] = []
    for v in values:
        dst = v.split(":", 1)[0]  # "dst[:src]"
        lo, _, hi = dst.partition("-")
        a, b = int(lo), int(hi or lo)
        if a <= 1 and b >= 65535 or (a == 0 and b == 0):
            out.append(Service(proto))
        else:
            out.append(Service(proto, min(a, b), max(a, b)))
    return out


def parse(text: str, device: str | None = None) -> ParsedRuleset:
    t = ObjectTable(predefined_services=dict(PREDEFINED), any_names=("all", ANY), case_insensitive_services=True)
    warnings: list[str] = []
    path: list[str] = []  # stack of "config" section names
    edit: str | None = None
    attrs: dict[str, list[str]] = {}
    edit_line = 0
    raw_lines: list[str] = []
    policies: list[tuple[str, dict[str, list[str]], int, str]] = []
    hostname = None
    saved: list[tuple] = []

    def section() -> str | None:
        return SECTIONS.get(path[-1]) if path else None

    def flush() -> None:
        sec = section()
        if edit is None or sec is None:
            return
        name = edit
        try:
            if sec == "address":
                typ = (attrs.get("type") or ["ipmask"])[0]
                if "subnet" in attrs or "ip6" in attrs:
                    v = attrs.get("subnet") or attrs.get("ip6")
                    t.addresses[name] = to_cidrs(" ".join(v[:2]) if len(v) >= 2 else v[0])
                elif typ == "iprange" or "start-ip" in attrs:
                    t.addresses[name] = to_cidrs(f"{attrs['start-ip'][0]}-{attrs['end-ip'][0]}")
                elif typ == "ipmask":  # no subnet set = FortiOS default 0.0.0.0/0 ("all")
                    t.addresses[name] = [ANY]
                else:
                    t.unresolvable[name] = typ
            elif sec == "addrgrp":
                t.addr_groups[name] = attrs.get("member", [])
            elif sec == "service":
                svcs: list[Service] = []
                proto = (attrs.get("protocol") or ["TCP/UDP/SCTP"])[0].upper()
                if proto in ("ICMP", "ICMP6"):
                    svcs.append(Service("icmp" if proto == "ICMP" else "icmpv6"))
                elif proto == "IP":
                    num = (attrs.get("protocol-number") or ["0"])[0]
                    svcs.append(Service(norm_proto(num)))
                else:
                    for key, p in (("tcp-portrange", "tcp"), ("udp-portrange", "udp"), ("sctp-portrange", "sctp")):
                        if key in attrs:
                            svcs.extend(_port_ranges(p, attrs[key]))
                if svcs:
                    t.services[name] = svcs
                else:
                    warnings.append(f"line {edit_line}: service {name!r} has no ports, ignored")
            elif sec == "svcgrp":
                t.svc_groups[name] = attrs.get("member", [])
            elif sec == "policy":
                policies.append((name, dict(attrs), edit_line, "\n".join(raw_lines)))
        except (KeyError, IndexError, ValueError) as exc:
            warnings.append(f"line {edit_line}: cannot parse {path[-1]} entry {name!r}: {exc}")

    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        tok = tokenize(s)
        if not tok:
            continue
        kw = tok[0]
        if kw == "config":
            saved.append((edit, attrs, edit_line, raw_lines))
            path.append(" ".join(tok[1:]))
            edit = None
        elif kw == "edit" and len(tok) >= 2:
            edit, attrs, edit_line, raw_lines = tok[1], {}, lineno, [s]
        elif kw == "set" and len(tok) >= 2:
            if edit is not None:
                attrs[tok[1]] = tok[2:]
                raw_lines.append(s)
            elif path and path[-1] == "system global" and tok[1] == "hostname" and len(tok) > 2:
                hostname = tok[2]
        elif kw == "unset":
            continue
        elif kw == "next":
            flush()
            edit = None
        elif kw == "end":
            if edit is not None:
                flush()
                edit = None
            if path:
                path.pop()
            if saved:
                edit, attrs, edit_line, raw_lines = saved.pop()
        else:
            warnings.append(f"line {lineno}: unrecognised statement ignored: {s[:120]}")

    rules: list[Rule] = []
    for pid, a, lineno, raw in policies:
        first = lambda k, d="": (a.get(k) or [d])[0]  # noqa: E731
        name = first("name") or f"policy-{pid}"
        r = Rule(name=name, position=len(rules) + 1, rule_id=pid, group="firewall policy", device=device or hostname,
                 line=lineno, raw=raw, comment=first("comments") or None)
        r.action = "allow" if first("action", "deny").lower() == "accept" else "deny"
        r.enabled = first("status", "enable").lower() != "disable"
        zones = lambda k: [z for z in a.get(k, []) if z.lower() != ANY]  # noqa: E731
        r.src_zones, r.dst_zones = zones("srcintf"), zones("dstintf")
        r.src_names, r.dst_names = a.get("srcaddr") or ["all"], a.get("dstaddr") or ["all"]
        r.src, r.src_unresolved = t.resolve_addresses(r.src_names)
        r.dst, r.dst_unresolved = t.resolve_addresses(r.dst_names)
        r.src_negate = first("srcaddr-negate").lower() == "enable"
        r.dst_negate = first("dstaddr-negate").lower() == "enable"
        r.service_names = a.get("service") or ["ALL"]
        r.services, r.service_unresolved = t.resolve_services(r.service_names)
        if not r.services:
            r.services = [Service()]
        if first("service-negate").lower() == "enable":
            warnings.append(f"policy {pid}: service-negate is not evaluated")
        for n in r.unresolved:
            warnings.append(f"policy {pid} ({name}): object {n!r} could not be resolved (treated as any)")
        rules.append(r)
    if not rules:
        warnings.append("no 'config firewall policy' entries found")
    return ParsedRuleset("fortigate", rules, warnings, device or hostname, {"objects": t.counts()})
