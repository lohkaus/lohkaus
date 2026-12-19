"""Vendor-neutral load balancer / reverse proxy model.

Every parser produces a :class:`ParsedLb`:

* :class:`VirtualServer` - what clients connect to: a VIP (``None`` for non-addressable
  NetScaler LB vservers that are only reached through content switching, and for anycast
  services such as Azure Front Door), ports (empty = any), the host names it answers for,
  content switching / routing rules (:class:`Route`) and a default pool or default target
  virtual server;
* :class:`Pool` - backend members (IP or FQDN, port; ``None`` = same as the frontend port);
* SNAT - the addresses the load balancer uses towards the backends: per virtual server
  (``snat``: IPs, CIDRs or labels such as ``AzureFrontDoor.Backend``) or device wide
  (``ParsedLb.snat``: NetScaler SNIPs, F5 self IPs for automap). ``snat_mode`` ``none``
  means the client address is kept (Azure Load Balancer, NetScaler ``-usip YES``);
* ``dns`` - explicit name -> address records found in the config (NetScaler ``add dns addRec``,
  GSLB domains, Avi VIP ``dns_info``, Azure public IP ``dnsSettings.fqdn``).
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Member:
    ip: str | None = None
    port: int | None = None  # None = same as the frontend port
    name: str = ""
    fqdn: str | None = None
    enabled: bool = True


@dataclass
class Pool:
    name: str
    members: list[Member] = field(default_factory=list)
    monitor: str | None = None


@dataclass
class Route:
    """One content switching / routing rule: requests matching hosts and paths go to a pool or vserver."""

    name: str = ""
    hosts: list[str] = field(default_factory=list)  # empty = any host; "*.example.com" wildcards allowed
    paths: list[str] = field(default_factory=list)  # empty = any path; "/api*" prefixes
    pool: str | None = None
    vserver: str | None = None
    priority: int | None = None
    expression: str | None = None  # raw rule text (NetScaler policy rule, iRule excerpt...)


@dataclass
class VirtualServer:
    name: str
    vip: str | None = None
    ports: list[int] = field(default_factory=list)  # empty = any port
    protocol: str = "tcp"
    service_type: str = ""  # HTTP, SSL, TCP, UDP, ... as the vendor names it
    kind: str = "lb"  # lb | cs (content switching) | gateway | frontdoor | gslb
    hostnames: list[str] = field(default_factory=list)  # names the frontend answers for (listener / SNI / DNS)
    routes: list[Route] = field(default_factory=list)
    default_pool: str | None = None
    default_vserver: str | None = None
    snat: list[str] = field(default_factory=list)
    snat_mode: str = "auto"  # auto (device SNAT addresses) | pool | none (client IP kept) | unknown
    enabled: bool = True
    group: str = ""  # device / load balancer resource the vserver belongs to


@dataclass
class DnsName:
    fqdn: str
    ip: str
    origin: str = ""  # addrec | gslb | vsvip | public-ip | ...


@dataclass
class ParsedLb:
    vendor: str
    device: str | None = None
    virtual_servers: list[VirtualServer] = field(default_factory=list)
    pools: dict[str, Pool] = field(default_factory=dict)
    snat: list[str] = field(default_factory=list)
    dns: list[DnsName] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"vendor": self.vendor, "device": self.device,
                "virtual_servers": [asdict(v) for v in self.virtual_servers],
                "pools": {k: asdict(p) for k, p in self.pools.items()},
                "snat": list(self.snat), "dns": [asdict(d) for d in self.dns]}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ParsedLb:
        vss = []
        for v in d.get("virtual_servers") or []:
            v = dict(v)
            v["routes"] = [Route(**r) for r in v.get("routes") or []]
            vss.append(VirtualServer(**v))
        pools = {k: Pool(name=p["name"], members=[Member(**m) for m in p.get("members") or []],
                         monitor=p.get("monitor")) for k, p in (d.get("pools") or {}).items()}
        return cls(vendor=d.get("vendor", ""), device=d.get("device"), virtual_servers=vss, pools=pools,
                   snat=list(d.get("snat") or []), dns=[DnsName(**x) for x in d.get("dns") or []])


# --------------------------------------------------------------------------- helpers
def clean_ip(value: Any) -> str | None:
    """Canonical IP text (route domain ``%2`` and IPv6 brackets stripped) or None."""
    if value is None:
        return None
    text = str(value).strip().strip("[]")
    if "%" in text:
        text = text.split("%", 1)[0]
    if "/" in text and text.endswith("/32"):
        text = text[:-3]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def clean_net(value: Any) -> str | None:
    """IP or CIDR text, canonical; None when it is neither."""
    ip = clean_ip(value)
    if ip:
        return ip
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def is_addressable(ip: str | None) -> bool:
    return bool(ip) and ip not in ("0.0.0.0", "::")


def to_port(value: Any) -> int | None:
    """``"443"`` -> 443; ``*`` / ``any`` / ``0`` / empty -> None."""
    if value is None:
        return None
    text = str(value).strip().lower()
    names = {"http": 80, "https": 443, "ftp": 21, "ssh": 22, "smtp": 25, "dns": 53, "domain": 53, "ldap": 389,
             "ldaps": 636, "rdp": 3389, "mysql": 3306, "mssql": 1433, "postgres": 5432}
    if text in names:
        return names[text]
    if not text.isdigit():
        return None
    port = int(text)
    return port if 0 < port <= 65535 else None


def uniq(values) -> list:
    return list(dict.fromkeys(v for v in values if v))
