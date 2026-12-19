"""Cisco ASA (and FTD LINA) running-config: objects, object-groups, extended ACLs, access-group.

Supported: ``object network`` (host / subnet / range / fqdn = unresolved), ``object service``,
``object-group network`` (network-object host|net mask|object, group-object),
``object-group service`` with a protocol (``port-object eq|range``) or without
(``service-object proto [destination] eq|range|...``, ``service-object object``),
``object-group protocol``, ``access-list NAME [line N] extended permit|deny ...`` with
``inactive``, ``log`` and ``time-range`` options, ``remark`` (comment of the next entry) and
``access-group NAME in|out interface IF`` (interface name used as zone) / ``global``.
Rules are named ``ACL#n`` (n = entry number within the ACL).
"""

from __future__ import annotations

import ipaddress

from .common import ObjectTable, dedupe_services
from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, resolve_port, to_cidrs

ASA_PORTS = {"www": 80, "https": 443, "domain": 53, "ssh": 22, "telnet": 23, "ftp": 21, "ftp-data": 20,
             "smtp": 25, "pop3": 110, "imap4": 143, "ldap": 389, "ldaps": 636, "ntp": 123, "snmp": 161,
             "snmptrap": 162, "syslog": 514, "sqlnet": 1521, "netbios-ssn": 139, "netbios-ns": 137,
             "kerberos": 88, "tftp": 69, "bootps": 67, "bootpc": 68, "isakmp": 500, "h323": 1720,
             "rdp": 3389, "citrix-ica": 1494, "lpd": 515, "aol": 5190, "cifs": 445, "nfs": 2049,
             "rsh": 514, "sip": 5060, "radius": 1645, "radius-acct": 1646, "echo": 7}
PORT_OPS = ("eq", "neq", "lt", "gt", "range")


def _port(tok: str) -> int:
    t = tok.lower()
    if t in ASA_PORTS:
        return ASA_PORTS[t]
    return resolve_port(t)


def _port_op(tokens: list[str], i: int) -> tuple[tuple[int, int] | None, int]:
    """Parse ``eq X`` / ``range A B`` / ``lt X`` / ``gt X`` / ``neq X`` at tokens[i]."""
    op = tokens[i]
    if op == "range":
        return (_port(tokens[i + 1]), _port(tokens[i + 2])), i + 3
    p = _port(tokens[i + 1])
    if op == "eq":
        return (p, p), i + 2
    if op == "lt":
        return (1, max(1, p - 1)), i + 2
    if op == "gt":
        return (min(65535, p + 1), 65535), i + 2
    return (1, 65535), i + 2  # neq: approximated as any port


def _svc(proto: str, rng: tuple[int, int] | None) -> Service:
    if rng is None or (rng[0] <= 1 and rng[1] >= 65535):
        return Service(proto)
    return Service(proto, rng[0], rng[1])


def parse(text: str, device: str | None = None) -> ParsedRuleset:
    t = ObjectTable(any_names=("any", "any4", "any6"))
    warnings: list[str] = []
    port_groups: dict[str, tuple[str, list[tuple[int, int]]]] = {}  # object-group service X tcp -> ports
    proto_groups: dict[str, list[str]] = {}
    bindings: dict[str, tuple[str, str]] = {}  # acl -> (direction, interface)
    entries: list[tuple[str, int, list[str], str, str | None]] = []  # acl, line, tokens, raw, remark
    remarks: dict[str, str] = {}
    hostname = None
    ctx: tuple[str, str, str | None] | None = None  # (kind, name, protocol)

    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip() or line.strip().startswith(("!", ":")):
            if not line.startswith(" "):
                ctx = None
            continue
        indented = line[:1].isspace()
        tok = line.split()
        if not indented:
            ctx = None
        try:
            if indented and ctx:
                kind, name, gproto = ctx
                sub = tok[0]
                if kind == "object network":
                    if sub == "host":
                        t.addresses[name] = to_cidrs(tok[1])
                    elif sub == "subnet":
                        t.addresses[name] = to_cidrs(f"{tok[1]} {tok[2]}" if len(tok) > 2 else tok[1])
                    elif sub == "range":
                        t.addresses[name] = to_cidrs(f"{tok[1]}-{tok[2]}")
                    elif sub == "fqdn":
                        t.unresolvable[name] = "fqdn"
                    elif sub not in ("description", "nat"):
                        warnings.append(f"line {lineno}: unsupported object network statement {sub!r}")
                elif kind == "object service":
                    if sub == "service":
                        t.services[name] = [_service_object(tok[1:])]
                elif kind == "object-group network":
                    grp = t.addr_groups.setdefault(name, [])
                    if sub == "network-object":
                        if tok[1] == "host":
                            grp.append(tok[2])
                        elif tok[1] == "object":
                            grp.append(tok[2])
                        else:
                            grp.extend(to_cidrs(f"{tok[1]} {tok[2]}" if len(tok) > 2 else tok[1]))
                    elif sub == "group-object":
                        grp.append(tok[1])
                elif kind == "object-group service":
                    if gproto:  # port group
                        pg = port_groups.setdefault(name, (gproto, []))
                        if sub == "port-object":
                            rng, _ = _port_op(tok, 1)
                            if rng:
                                pg[1].append(rng)
                        elif sub == "group-object" and tok[1] in port_groups:
                            pg[1].extend(port_groups[tok[1]][1])
                    else:
                        grp_svcs = t.svc_groups.setdefault(name, [])
                        if sub == "service-object":
                            if tok[1] == "object":
                                grp_svcs.append(tok[2])
                            else:
                                anon = f"{name}#{len(grp_svcs) + 1}"
                                t.services[anon] = [_service_object(tok[1:])]
                                grp_svcs.append(anon)
                        elif sub == "group-object":
                            grp_svcs.append(tok[1])
                elif kind == "object-group protocol":
                    if sub == "protocol-object":
                        proto_groups.setdefault(name, []).append(norm_proto(tok[1]))
                continue
            kw = tok[0]
            if kw == "hostname" and len(tok) > 1:
                hostname = tok[1]
            elif kw == "object" and len(tok) >= 3 and tok[1] in ("network", "service"):
                ctx = (f"object {tok[1]}", tok[2], None)
            elif kw == "object-group" and len(tok) >= 3:
                gproto = tok[3] if tok[1] == "service" and len(tok) > 3 else None
                if gproto == "tcp-udp":
                    gproto = "tcp-udp"
                ctx = (f"object-group {tok[1]}", tok[2], gproto)
                if tok[1] == "service" and gproto:
                    port_groups.setdefault(tok[2], (gproto, []))
                elif tok[1] == "network":
                    t.addr_groups.setdefault(tok[2], [])
            elif kw == "access-list" and len(tok) >= 3:
                acl = tok[1]
                rest = tok[2:]
                if rest[0] == "line" and len(rest) > 2:
                    rest = rest[2:]
                if rest[0] == "remark":
                    remarks[acl] = (remarks.get(acl, "") + " " + " ".join(rest[1:])).strip()
                    continue
                if rest[0] == "extended":
                    rest = rest[1:]
                elif rest[0] in ("standard", "webtype", "ethertype"):
                    warnings.append(f"line {lineno}: {rest[0]} access-list ignored")
                    continue
                entries.append((acl, lineno, rest, line.strip(), remarks.pop(acl, None)))
            elif kw == "access-group" and len(tok) >= 3:
                acl = tok[1]
                if tok[2] == "global":
                    bindings[acl] = ("global", "")
                elif len(tok) >= 5 and tok[3] == "interface":
                    bindings[acl] = (tok[2], tok[4])
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: cannot parse ({exc}): {line.strip()[:120]}")

    # Port groups are services of their protocol(s).
    rules: list[Rule] = []
    counters: dict[str, int] = {}
    for acl, lineno, tok, raw, remark in entries:
        counters[acl] = counters.get(acl, 0) + 1
        name = f"{acl}#{counters[acl]}"
        try:
            r = _parse_ace(t, port_groups, proto_groups, tok, name, acl, lineno, raw, remark, device or hostname)
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: cannot parse access-list entry ({exc}): {raw[:120]}")
            continue
        direction, iface = bindings.get(acl, ("", ""))
        if iface and direction == "in":
            r.src_zones = [iface]
        elif iface and direction == "out":
            r.dst_zones = [iface]
        r.position = len(rules) + 1
        for n in r.unresolved:
            warnings.append(f"{name}: object {n!r} could not be resolved (treated as any)")
        rules.append(r)
    unbound = sorted({a for a, *_ in entries} - set(bindings))
    if unbound and bindings:
        warnings.append(f"access-lists without access-group binding: {', '.join(unbound)}")
    if not rules:
        warnings.append("no 'access-list ... extended' entries found")
    return ParsedRuleset("asa", rules, warnings, device or hostname,
                         {"objects": t.counts(), "bindings": {k: f"{v[0]} {v[1]}".strip() for k, v in bindings.items()}})


def _service_object(tok: list[str]) -> Service:
    """``tcp [source op p] [destination] eq 443`` / ``icmp`` / ``ip`` -> Service (destination ports)."""
    proto = norm_proto(tok[0])
    i = 1
    rng = None
    while i < len(tok):
        if tok[i] == "source" and i + 1 < len(tok) and tok[i + 1] in PORT_OPS:
            _, i = _port_op(tok, i + 1)
        elif tok[i] == "destination":
            i += 1
        elif tok[i] in PORT_OPS:
            rng, i = _port_op(tok, i)
        else:
            i += 1
    return _svc(proto, rng)


def _address(t: ObjectTable, tok: list[str], i: int) -> tuple[list[str], int]:
    """Address spec at tok[i] -> (names-or-literals, next index)."""
    a = tok[i]
    if a in ("any", "any4", "any6"):
        return [ANY], i + 1
    if a == "host":
        return [tok[i + 1]], i + 2
    if a in ("object", "object-group"):
        return [tok[i + 1]], i + 2
    if a == "interface":
        return [f"interface:{tok[i + 1]}"], i + 2
    if i + 1 < len(tok):
        try:
            ipaddress.ip_address(tok[i + 1])
            return [f"{a} {tok[i + 1]}"], i + 2
        except ValueError:
            pass
    return [a], i + 1  # IPv6 prefix "2001:db8::/32"


def _parse_ace(t: ObjectTable, port_groups, proto_groups, tok: list[str], name: str, acl: str, lineno: int,
               raw: str, remark: str | None, device: str | None) -> Rule:
    action = {"permit": "allow", "deny": "deny"}[tok[0]]
    i = 1
    protos: list[str] | None = None
    svc_names: list[str] = []
    if tok[i] in ("object-group", "object"):
        ref = tok[i + 1]
        i += 2
        if ref in proto_groups:
            protos = proto_groups[ref]
        else:
            svc_names = [ref]  # service object / object-group (ports included)
    else:
        protos = [norm_proto(tok[i])]
        i += 1
    src_names, i = _address(t, tok, i)
    if i < len(tok) and tok[i] in PORT_OPS:  # source port, not evaluated
        _, i = _port_op(tok, i)
    elif i < len(tok) and tok[i] == "object-group" and i + 1 < len(tok) and tok[i + 1] in port_groups \
            and i + 2 < len(tok) and tok[i + 2] in ("any", "any4", "any6", "host", "object", "object-group", "interface"):
        i += 2  # source port group
    dst_names, i = _address(t, tok, i)
    dst_ports: list[tuple[int, int]] | None = None
    if i < len(tok) and tok[i] in PORT_OPS:
        rng, i = _port_op(tok, i)
        dst_ports = [rng] if rng else None
    elif i < len(tok) and tok[i] == "object-group" and i + 1 < len(tok) and tok[i + 1] in port_groups:
        dst_ports = port_groups[tok[i + 1]][1]
        svc_names.append(tok[i + 1])
        i += 2
    enabled = True
    while i < len(tok):
        if tok[i] == "inactive":
            enabled = False
        i += 1

    def norm(names: list[str]) -> list[str]:
        out = []
        for n in names:
            if n.startswith("interface:"):
                out.append(n)
            elif " " in n:
                out.extend(to_cidrs(n))
            else:
                out.append(n)
        return out

    r = Rule(name=name, position=0, action=action, group=acl, device=device, line=lineno, raw=raw,
             comment=remark, enabled=enabled, src_names=src_names, dst_names=dst_names)
    r.src, r.src_unresolved = t.resolve_addresses(norm(src_names))
    r.dst, r.dst_unresolved = t.resolve_addresses(norm(dst_names))
    services: list[Service] = []
    if protos is not None:
        for p in protos:
            for proto in (["tcp", "udp"] if p == "tcp-udp" else [p]):
                if dst_ports:
                    services.extend(_svc(proto, rng) for rng in dst_ports)
                else:
                    services.append(Service(proto))
        r.service_names = svc_names or [("/".join(protos))]
    else:
        services, r.service_unresolved = t.resolve_services(svc_names)
        if not services and svc_names and svc_names[0] in port_groups:
            gproto, rngs = port_groups[svc_names[0]]
            services = [_svc(p, rg) for p in (["tcp", "udp"] if gproto == "tcp-udp" else [gproto]) for rg in rngs]
            r.service_unresolved = []
        r.service_names = svc_names
    r.services = dedupe_services(services) or [Service()]
    if any(s.any for s in r.services):
        r.services = [Service()]
    return r
