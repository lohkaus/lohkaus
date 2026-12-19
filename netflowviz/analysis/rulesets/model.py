"""Vendor-neutral firewall rule model plus address / service set helpers.

Every parser produces a :class:`ParsedRuleset` of ordered :class:`Rule` objects:

* addresses are lists of CIDR strings (object and group names resolved), or ``["any"]``;
  names that could not be resolved (FQDN objects, ipsets, unknown objects) are kept in
  ``*_unresolved`` and make the side match *any* address (flagged, never silently dropped);
* services are lists of :class:`Service` ``(protocol, port_from, port_to)``; protocol ``any``
  or ports ``None`` mean "any"; ``application-default`` (PAN-OS) is "any port" plus a flag;
* zones / interfaces are name lists, empty = any.

Rules are evaluated per ``group`` (rulebase, ACL, chain) in ``position`` order.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

ANY = "any"

# Well-known service names -> (protocol, port). Shared vendor knowledge (also used by the syslog
# exporters in exporters/syslog_exporter/common.py) extended with names used in firewall configs.
SERVICE_PORTS: dict[str, tuple[str, int]] = {
    "ftp-data": ("tcp", 20), "ftp": ("tcp", 21), "ssh": ("tcp", 22), "telnet": ("tcp", 23), "smtp": ("tcp", 25),
    "domain": ("udp", 53), "dns": ("udp", 53), "bootps": ("udp", 67), "bootpc": ("udp", 68), "tftp": ("udp", 69),
    "http": ("tcp", 80), "www": ("tcp", 80), "kerberos": ("tcp", 88), "pop3": ("tcp", 110), "sunrpc": ("tcp", 111),
    "ntp": ("udp", 123), "netbios-ns": ("udp", 137), "netbios-dgm": ("udp", 138), "netbios-ssn": ("tcp", 139),
    "imap": ("tcp", 143), "imap4": ("tcp", 143), "snmp": ("udp", 161), "snmptrap": ("udp", 162),
    "snmp-trap": ("udp", 162), "bgp": ("tcp", 179), "ldap": ("tcp", 389), "https": ("tcp", 443),
    "microsoft-ds": ("tcp", 445), "smb": ("tcp", 445), "isakmp": ("udp", 500), "syslog": ("udp", 514),
    "ldaps": ("tcp", 636), "imaps": ("tcp", 993), "pop3s": ("tcp", 995), "mssql": ("tcp", 1433),
    "ms-sql-s": ("tcp", 1433), "sqlnet": ("tcp", 1521), "oracle": ("tcp", 1521), "nfs": ("tcp", 2049),
    "mysql": ("tcp", 3306), "rdp": ("tcp", 3389), "postgres": ("tcp", 5432), "postgresql": ("tcp", 5432),
    "redis": ("tcp", 6379), "http-alt": ("tcp", 8080), "https-alt": ("tcp", 8443), "kafka": ("tcp", 9092),
    "citrix-ica": ("tcp", 1494), "h323": ("tcp", 1720), "sip": ("udp", 5060), "radius": ("udp", 1812),
    "lpd": ("tcp", 515), "whois": ("tcp", 43), "echo": ("tcp", 7), "discard": ("tcp", 9), "daytime": ("tcp", 13),
}

PROTO_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6",
                 "132": "sctp", "0": ANY}
PROTO_ALIASES = {"ip": ANY, "all": ANY, "any": ANY, "ipv6-icmp": "icmpv6", "icmp6": "icmpv6", "tcp-udp": "tcp-udp"}


def norm_proto(p: str | int | None) -> str:
    if p is None:
        return ANY
    s = str(p).strip().lower()
    return PROTO_ALIASES.get(s) or PROTO_NUMBERS.get(s) or s


@dataclass
class Service:
    protocol: str = ANY  # tcp, udp, icmp, ... or "any"
    port_from: int | None = None  # None = any port
    port_to: int | None = None

    @property
    def any(self) -> bool:
        return self.protocol == ANY and self.port_from is None

    @property
    def span(self) -> int:
        if self.port_from is None:
            return 65536
        return (self.port_to if self.port_to is not None else self.port_from) - self.port_from + 1

    def label(self) -> str:
        if self.protocol == ANY and self.port_from is None:
            return ANY
        if self.port_from is None:
            return self.protocol
        end = self.port_to if self.port_to is not None else self.port_from
        port = str(self.port_from) if end == self.port_from else f"{self.port_from}-{end}"
        return f"{self.protocol}/{port}"

    def to_dict(self) -> dict[str, Any]:
        return {"protocol": self.protocol, "port_from": self.port_from, "port_to": self.port_to}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Service:
        return cls(d.get("protocol") or ANY, d.get("port_from"), d.get("port_to"))


def services_for(protocol: str, ports: str | None) -> list[Service]:
    """``protocol`` + port spec ("443", "8000-8080", "80,443", "any", None) -> services.

    ``tcp-udp`` expands to tcp and udp.
    """
    protos = ["tcp", "udp"] if protocol == "tcp-udp" else [norm_proto(protocol)]
    out: list[Service] = []
    spec = (ports or "").strip()
    for proto in protos:
        if not spec or spec.lower() in (ANY, "0-65535", "1-65535", "*"):
            out.append(Service(proto, None, None))
            continue
        for part in spec.replace(" ", ",").split(","):
            if not part:
                continue
            lo, _, hi = part.partition("-") if "-" in part else part.partition(":")
            a, b = int(lo), int(hi or lo)
            if a > b:
                a, b = b, a
            if a <= 1 and b >= 65535:
                out.append(Service(proto, None, None))
            else:
                out.append(Service(proto, a, b))
    return out


def resolve_port(token: str) -> int:
    """Port number or well-known name -> int (ValueError if unknown)."""
    t = token.strip().lower()
    if t.isdigit():
        return int(t)
    if t in SERVICE_PORTS:
        return SERVICE_PORTS[t][1]
    raise ValueError(f"unknown port name {token!r}")


def to_cidrs(value: str) -> list[str]:
    """Host, CIDR, netmask or ``a-b`` range -> list of CIDRs (ValueError if invalid)."""
    v = value.strip()
    if v.lower() in (ANY, "0.0.0.0/0", "::/0", "all", "any4", "any6"):
        return [ANY]
    if "-" in v and "/" not in v:
        a, b = (x.strip() for x in v.split("-", 1))
        return [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b))]
    if " " in v:  # "10.0.0.0 255.255.255.0"
        addr, mask = v.split(None, 1)
        v = f"{addr}/{mask.strip()}"
    net = ipaddress.ip_network(v, strict=False)
    if net.prefixlen == 0:
        return [ANY]
    return [str(net)]


@dataclass
class Rule:
    name: str
    position: int
    action: str = "allow"  # allow | deny | other (jump, log...)
    src: list[str] = field(default_factory=lambda: [ANY])
    dst: list[str] = field(default_factory=lambda: [ANY])
    src_names: list[str] = field(default_factory=list)
    dst_names: list[str] = field(default_factory=list)
    src_unresolved: list[str] = field(default_factory=list)
    dst_unresolved: list[str] = field(default_factory=list)
    src_negate: bool = False
    dst_negate: bool = False
    src_zones: list[str] = field(default_factory=list)
    dst_zones: list[str] = field(default_factory=list)
    services: list[Service] = field(default_factory=lambda: [Service()])
    service_names: list[str] = field(default_factory=list)
    service_unresolved: list[str] = field(default_factory=list)
    applications: list[str] = field(default_factory=list)  # PAN-OS App-ID, [] = any
    application_default: bool = False
    enabled: bool = True
    group: str = ""  # rulebase / ACL / chain
    rule_id: str | None = None  # vendor id (FortiGate policyid, ...)
    device: str | None = None
    line: int | None = None
    raw: str = ""
    comment: str | None = None

    @property
    def src_any(self) -> bool:
        return ANY in self.src and not self.src_negate

    @property
    def dst_any(self) -> bool:
        return ANY in self.dst and not self.dst_negate

    @property
    def service_any(self) -> bool:
        return any(s.any for s in self.services)

    @property
    def unresolved(self) -> list[str]:
        return self.src_unresolved + self.dst_unresolved + self.service_unresolved

    def aliases(self) -> set[str]:
        out = {self.name.lower()}
        if self.rule_id:
            out.add(str(self.rule_id).lower())
        return out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["services"] = [s.to_dict() for s in self.services]
        d["service_labels"] = [s.label() for s in self.services]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Rule:
        kw = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        kw["services"] = [Service.from_dict(s) for s in d.get("services") or [{}]]
        return cls(**kw)


@dataclass
class ParsedRuleset:
    vendor: str
    rules: list[Rule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    device: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)  # objects/groups counts, chain policies...

    def to_dict(self) -> dict[str, Any]:
        return {"vendor": self.vendor, "device": self.device, "rules": [r.to_dict() for r in self.rules],
                "warnings": self.warnings, "meta": self.meta}


# --------------------------------------------------------------------------- address sets
class AddrSet:
    """Compiled address list for fast membership / containment tests."""

    __slots__ = ("any", "nets", "ranges")

    def __init__(self, cidrs: Iterable[str], unresolved: bool = False):
        cidrs = list(cidrs)
        self.any = unresolved or not cidrs or ANY in cidrs
        nets: list[ipaddress._BaseNetwork] = []
        if not self.any:
            for c in cidrs:
                try:
                    nets.append(ipaddress.ip_network(c, strict=False))
                except ValueError:
                    continue
        v4 = list(ipaddress.collapse_addresses([n for n in nets if n.version == 4]))
        v6 = list(ipaddress.collapse_addresses([n for n in nets if n.version == 6]))
        self.nets = v4 + v6
        self.ranges = [(n.version, int(n.network_address), int(n.broadcast_address)) for n in self.nets]

    def contains_ip(self, ip: ipaddress._BaseAddress | None) -> bool:
        if self.any:
            return True
        if ip is None:
            return False
        v, x = ip.version, int(ip)
        for ver, lo, hi in self.ranges:
            if ver == v and lo <= x <= hi:
                return True
        return False

    def covers(self, other: AddrSet) -> bool:
        if self.any:
            return True
        if other.any:
            return False
        return all(any(n.version == m.version and n.subnet_of(m) for m in self.nets) for n in other.nets)

    def overlaps(self, other: AddrSet) -> bool:
        if self.any or other.any:
            return True
        return any(n.version == m.version and n.overlaps(m) for n in self.nets for m in other.nets)


def _proto_covers(a: str, b: str) -> bool:
    return a == ANY or a == b


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def service_covers(outer: list[Service], inner: list[Service]) -> bool:
    """True when every service in ``inner`` is covered by the union of ``outer``."""
    for s in inner:
        if any(o.any for o in outer):
            continue
        cands = [o for o in outer if _proto_covers(o.protocol, s.protocol) or (o.protocol == s.protocol)]
        if s.protocol == ANY:
            return False
        if any(o.port_from is None for o in cands):
            continue
        if s.port_from is None:
            return False
        lo, hi = s.port_from, s.port_to if s.port_to is not None else s.port_from
        merged = merge_ranges([(o.port_from, o.port_to if o.port_to is not None else o.port_from)
                               for o in cands if o.port_from is not None])
        if not any(a <= lo and hi <= b for a, b in merged):
            return False
    return True


def service_overlaps(a: list[Service], b: list[Service]) -> bool:
    for x in a:
        for y in b:
            if not (x.protocol == ANY or y.protocol == ANY or x.protocol == y.protocol):
                continue
            if x.port_from is None or y.port_from is None:
                return True
            xe = x.port_to if x.port_to is not None else x.port_from
            ye = y.port_to if y.port_to is not None else y.port_from
            if x.port_from <= ye and y.port_from <= xe:
                return True
    return False


def service_matches(services: list[Service], protocol: str, port: int | None) -> bool:
    for s in services:
        if s.protocol != ANY and s.protocol != protocol:
            continue
        if s.port_from is None:
            return True
        if port is None or port < 0:
            continue
        end = s.port_to if s.port_to is not None else s.port_from
        if s.port_from <= port <= end:
            return True
    return False
