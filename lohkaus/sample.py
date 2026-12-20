"""Deterministic synthetic environment for demos, tests and benchmarks.

The environment models a typical "grown" company network: ~24 applications in
the zones dmz, web, app, data, pci and mgmt, plus office clients, a few legacy
unmapped servers and internet hosts. Hosts sit in a handful of messy, flat
"current" subnets (PCI systems share a subnet with ordinary app servers, test
databases live next to production ones, ...), so a subnet optimizer has clear
room for improvement.

    from lohkaus.sample import generate_records, load_sample
    records = generate_records(count=5000, seed=42)          # canonical dicts
    servers = generate_server_list(seed=42)                 # CMDB-like server list (name, ip, type, env, zone...)
    load_sample(session, count=5000, seed=42)               # apps, mappings, policies, flows + server list
"""

from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

# name, zone, environment, criticality, host count, os, primary current subnet, cmdb-known (app name in logs)
APPS: list[tuple[str, str, str, str, int, str, str, bool]] = [
    ("edge-lb", "dmz", "prod", "high", 3, "linux", "dmz", True),
    ("web-portal", "web", "prod", "medium", 4, "linux", "dmz", True),
    ("web-shop", "web", "prod", "high", 6, "linux", "flat", True),
    ("api-gateway", "web", "prod", "high", 3, "linux", "flat", True),
    ("order-service", "app", "prod", "high", 5, "linux", "flat", True),
    ("customer-service", "app", "prod", "medium", 4, "linux", "flat", True),
    ("inventory-service", "app", "prod", "medium", 3, "linux", "app2", True),
    ("kafka", "app", "prod", "high", 3, "linux", "app2", True),
    ("redis-cache", "app", "prod", "medium", 3, "linux", "flat", True),
    ("reporting", "app", "prod", "low", 2, "windows", "app2", True),
    ("orders-db", "data", "prod", "critical", 2, "linux", "db", True),
    ("customer-db", "data", "prod", "critical", 2, "windows", "db", True),
    ("inventory-db", "data", "prod", "high", 2, "linux", "db", True),
    ("data-warehouse", "data", "prod", "medium", 3, "linux", "db", True),
    ("payment-service", "pci", "prod", "critical", 3, "linux", "flat", True),
    ("card-vault", "pci", "prod", "critical", 2, "linux", "flat", True),
    ("payment-db", "pci", "prod", "critical", 2, "linux", "db", True),
    ("ad-ldap", "mgmt", "prod", "critical", 2, "windows", "infra", True),
    ("infra-dns-ntp", "mgmt", "prod", "high", 2, "linux", "infra", False),
    ("monitoring", "mgmt", "prod", "medium", 2, "linux", "infra", False),
    ("syslog", "mgmt", "prod", "medium", 2, "linux", "infra", False),
    ("jumphost", "mgmt", "prod", "high", 2, "windows", "infra", True),
    ("web-shop-test", "web", "test", "low", 2, "linux", "app2", True),
    ("orders-db-test", "data", "test", "low", 1, "linux", "db", True),
]

# Current ("as-is") subnets. Deliberately mixed: zones share subnets.
SUBNETS: dict[str, str] = {
    "dmz": "172.16.10.0/24",
    "flat": "10.10.0.0/23",
    "db": "10.10.4.0/24",
    "app2": "10.20.0.0/24",
    "infra": "10.30.0.0/24",
}
# Apps not known to the CMDB get dedicated ranges and are assigned via CIDR mappings.
CIDR_APPS: dict[str, str] = {
    "infra-dns-ntp": "10.30.0.8/29",
    "monitoring": "10.30.0.16/29",
    "syslog": "10.30.0.24/29",
}
OFFICE_CIDR = "10.200.0.0/22"
PARTNER_CIDR = "145.40.12.0/24"  # partner SFTP / payment processor, explicitly external
FW_ZONES = {"dmz": "dmz", "web": "web", "app": "app", "data": "data", "pci": "pci", "mgmt": "mgmt",
            "internet": "untrust", "office": "users", "legacy": "app", "partner": "partner"}

APP_HINTS = {80: "web-browsing", 443: "ssl", 8080: "web-browsing", 5432: "postgres", 1433: "mssql-db",
             3306: "mysql", 6379: "redis", 9092: "kafka", 389: "ldap", 636: "ldap", 53: "dns", 123: "ntp",
             22: "ssh", 3389: "ms-rdp", 161: "snmp", 162: "snmp-trap", 514: "syslog", 23: "telnet", 445: "ms-ds-smb"}

POLICIES: list[dict[str, Any]] = [
    {"name": "PCI zone isolation", "kind": "zone_isolation", "params": {"zones": ["pci"]},
     "description": "Cardholder data environment must be in dedicated subnets (PCI DSS req. 1)."},
    {"name": "No DMZ to data", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "data"},
     "description": "Internet-facing systems must never reach databases directly."},
    {"name": "Max 250 hosts per subnet", "kind": "max_hosts", "params": {"max_hosts": 250},
     "description": "Keep broadcast domains small."},
    {"name": "Separate prod and test shop", "kind": "separate", "params": {"applications": ["web-shop", "web-shop-test"]},
     "description": "Production and test must not share a subnet."},
    {"name": "Prod / test environment isolation", "kind": "environment_isolation",
     "params": {"environments": ["prod", "test"]},
     "description": "Production and test systems never share a subnet."},
    {"name": "Separate prod and test orders DB", "kind": "separate",
     "params": {"applications": ["orders-db", "orders-db-test"]},
     "description": "Production and test must not share a subnet."},
]

# (src group, dst group, protocol, port, weight, action)
# Groups: an app name, "internet", "partner", "office", "legacy", "servers", "linux", "windows".
DEPENDENCIES: list[tuple[str, str, str, int, float, str]] = [
    ("internet", "edge-lb", "tcp", 443, 60, "allow"),
    ("internet", "edge-lb", "tcp", 80, 12, "allow"),
    ("internet", "edge-lb", "tcp", 22, 3, "deny"),
    ("internet", "edge-lb", "tcp", 3389, 2, "deny"),
    ("internet", "edge-lb", "tcp", 23, 1, "deny"),
    ("internet", "web-shop", "tcp", 443, 1, "deny"),
    ("edge-lb", "web-portal", "tcp", 8080, 20, "allow"),
    ("edge-lb", "web-shop", "tcp", 8080, 35, "allow"),
    ("office", "web-portal", "tcp", 443, 8, "allow"),
    ("office", "jumphost", "tcp", 3389, 2, "allow"),
    ("office", "ad-ldap", "tcp", 389, 4, "allow"),
    ("office", "infra-dns-ntp", "udp", 53, 6, "allow"),
    ("office", "customer-db", "tcp", 1433, 1, "deny"),
    ("web-shop", "api-gateway", "tcp", 443, 25, "allow"),
    ("web-portal", "api-gateway", "tcp", 443, 12, "allow"),
    ("web-shop", "redis-cache", "tcp", 6379, 15, "allow"),
    ("api-gateway", "order-service", "tcp", 8080, 15, "allow"),
    ("api-gateway", "customer-service", "tcp", 8080, 10, "allow"),
    ("api-gateway", "payment-service", "tcp", 443, 6, "allow"),
    ("api-gateway", "inventory-service", "tcp", 8080, 8, "allow"),
    ("order-service", "orders-db", "tcp", 5432, 18, "allow"),
    ("order-service", "kafka", "tcp", 9092, 10, "allow"),
    ("order-service", "inventory-service", "tcp", 8080, 5, "allow"),
    ("order-service", "redis-cache", "tcp", 6379, 6, "allow"),
    ("customer-service", "customer-db", "tcp", 1433, 10, "allow"),
    ("inventory-service", "inventory-db", "tcp", 3306, 8, "allow"),
    ("inventory-service", "kafka", "tcp", 9092, 4, "allow"),
    ("payment-service", "card-vault", "tcp", 443, 6, "allow"),
    ("payment-service", "payment-db", "tcp", 5432, 6, "allow"),
    ("payment-service", "partner", "tcp", 443, 3, "allow"),
    ("reporting", "data-warehouse", "tcp", 5432, 4, "allow"),
    ("reporting", "orders-db", "tcp", 5432, 2, "allow"),
    ("reporting", "customer-db", "tcp", 1433, 2, "allow"),
    ("data-warehouse", "kafka", "tcp", 9092, 4, "allow"),
    ("kafka", "kafka", "tcp", 9092, 3, "allow"),
    ("orders-db", "orders-db", "tcp", 5432, 1, "allow"),
    ("servers", "infra-dns-ntp", "udp", 53, 14, "allow"),
    ("servers", "infra-dns-ntp", "udp", 123, 4, "allow"),
    ("servers", "syslog", "udp", 514, 10, "allow"),
    ("monitoring", "servers", "udp", 161, 8, "allow"),
    ("monitoring", "servers", "icmp", -1, 3, "allow"),
    ("servers", "monitoring", "udp", 162, 1, "allow"),
    ("linux", "ad-ldap", "tcp", 636, 5, "allow"),
    ("windows", "ad-ldap", "tcp", 389, 4, "allow"),
    ("jumphost", "linux", "tcp", 22, 4, "allow"),
    ("jumphost", "windows", "tcp", 3389, 2, "allow"),
    ("legacy", "orders-db", "tcp", 5432, 3, "allow"),
    ("legacy", "ad-ldap", "tcp", 389, 1, "allow"),
    ("legacy", "infra-dns-ntp", "udp", 53, 1, "allow"),
    ("web-shop-test", "orders-db-test", "tcp", 5432, 3, "allow"),
    ("web-shop-test", "orders-db", "tcp", 5432, 1, "deny"),
    ("web-shop", "customer-db", "tcp", 1433, 1, "deny"),
    ("edge-lb", "orders-db", "tcp", 5432, 1, "deny"),
    ("infra-dns-ntp", "internet", "udp", 53, 3, "allow"),
    ("infra-dns-ntp", "internet", "udp", 123, 1, "allow"),
    ("order-service", "internet", "tcp", 443, 1, "allow"),
    ("web-shop", "internet", "tcp", 443, 1, "allow"),
]

# Server role per application (server list column ``server_type``).
SERVER_TYPES: dict[str, str] = {
    "edge-lb": "lb", "web-portal": "web", "web-shop": "web", "api-gateway": "app", "order-service": "k8s-node",
    "customer-service": "k8s-node", "inventory-service": "k8s-node", "kafka": "middleware", "redis-cache": "cache",
    "reporting": "app", "orders-db": "db", "customer-db": "db", "inventory-db": "db", "data-warehouse": "db",
    "payment-service": "app", "card-vault": "hsm", "payment-db": "db", "ad-ldap": "directory",
    "infra-dns-ntp": "infra", "monitoring": "monitoring", "syslog": "logging", "jumphost": "bastion",
    "web-shop-test": "web", "orders-db-test": "db",
}
# Endpoint-level overrides from the CMDB that differ from the application default:
# (application, host index) -> {"environment"/"zone": value}
SERVER_OVERRIDES: dict[tuple[str, int], dict[str, str]] = {
    ("reporting", 2): {"environment": "test"},  # a reporting node that is really a test box
    ("monitoring", 2): {"zone": "app"},  # monitoring collector placed in the app zone
}
SERVER_FIELDS = ["name", "ip", "server_type", "environment", "zone", "application", "owner", "description"]

AVG_BYTES = {443: 60_000, 80: 20_000, 8080: 40_000, 5432: 25_000, 1433: 30_000, 3306: 20_000, 6379: 2_000,
             9092: 80_000, 389: 3_000, 636: 4_000, 53: 200, 123: 90, 22: 50_000, 3389: 400_000, 161: 600,
             162: 300, 514: 1_500, -1: 128}


@dataclass
class Host:
    ip: str
    hostname: str | None
    app: str | None  # application name (None for unmapped / external)
    group: str  # zone or "internet" / "office" / "legacy" / "partner"
    os: str = "linux"
    log_app: bool = True  # whether the app name is present in flow records


@dataclass
class Environment:
    hosts: list[Host] = field(default_factory=list)
    by_group: dict[str, list[Host]] = field(default_factory=dict)

    def add(self, host: Host, *groups: str) -> None:
        self.hosts.append(host)
        for g in groups:
            self.by_group.setdefault(g, []).append(host)


def build_environment(seed: int = 42) -> Environment:
    rng = random.Random(seed)
    env = Environment()
    counters = {k: (64 if k == "infra" else 10) for k in SUBNETS}

    def next_ip(subnet_key: str) -> str:
        net = ipaddress.ip_network(SUBNETS[subnet_key])
        ip = net.network_address + counters[subnet_key]
        counters[subnet_key] += rng.choice((1, 1, 1, 2, 3))  # gaps, like real allocations
        return str(ip)

    other_keys = [k for k in SUBNETS if k != "infra"]
    for name, zone, _env, _crit, count, os_name, primary, known in APPS:
        for i in range(1, count + 1):
            if name in CIDR_APPS:
                ip = str(ipaddress.ip_network(CIDR_APPS[name]).network_address + i + 1)
            else:
                key = primary if rng.random() > 0.3 else rng.choice(other_keys)  # 30% scattered
                ip = next_ip(key)
            host = Host(ip=ip, hostname=f"{name}-{i:02d}", app=name, group=zone, os=os_name, log_app=known)
            env.add(host, name, "servers", os_name)

    # Legacy servers nobody documented (stay unmapped).
    for i in range(1, 5):
        key = rng.choice(["flat", "app2"])
        env.add(Host(ip=next_ip(key), hostname=f"legacy-srv{i:02d}", app=None, group="legacy"), "legacy")
    # Office clients (mapped to "office-clients" by a CIDR mapping).
    office = ipaddress.ip_network(OFFICE_CIDR)
    for i in sorted(rng.sample(range(10, 1000), 30)):
        env.add(Host(ip=str(office.network_address + i), hostname=None, app=None, group="office"), "office")
    # Internet hosts: random global addresses.
    seen: set[str] = set()
    while len(seen) < 25:
        ip = ipaddress.IPv4Address(rng.randint(0x0B000000, 0xDF000000))
        if ip.is_global and str(ip) not in seen and ip not in ipaddress.ip_network(PARTNER_CIDR):
            seen.add(str(ip))
            env.add(Host(ip=str(ip), hostname=None, app=None, group="internet"), "internet")
    partner = ipaddress.ip_network(PARTNER_CIDR)
    for i in (10, 11):
        env.add(Host(ip=str(partner.network_address + i), hostname=None, app=None, group="partner"), "partner")
    return env


def generate_server_list(seed: int = 42) -> list[dict[str, Any]]:
    """A CMDB-style server list for the sample environment (one row per server).

    Columns: ``SERVER_FIELDS``. Apps unknown to the CMDB (``CIDR_APPS``) are listed without an
    application name; undocumented legacy servers are listed with a type only (no environment /
    zone), office clients and internet hosts are not listed.
    """
    env = build_environment(seed)
    meta = {name: (zone, environment) for name, zone, environment, *_ in APPS}
    owners = {"dmz": "network-team", "web": "ecommerce", "app": "platform", "data": "dba-team",
              "pci": "payments", "mgmt": "infra-ops"}
    rows: list[dict[str, Any]] = []
    for h in env.hosts:
        if h.app:
            zone, environment = meta[h.app]
            idx = int(str(h.hostname).rsplit("-", 1)[1])
            row = {"name": h.hostname, "ip": h.ip, "server_type": SERVER_TYPES.get(h.app, "vm"),
                   "environment": environment, "zone": zone,
                   "application": h.app if h.app not in CIDR_APPS else "",
                   "owner": owners.get(zone, ""), "description": f"{h.app} node {idx} ({h.os})"}
            row.update(SERVER_OVERRIDES.get((h.app, idx), {}))
            rows.append(row)
        elif h.group == "legacy":
            rows.append({"name": h.hostname, "ip": h.ip, "server_type": "vm", "environment": "", "zone": "",
                         "application": "", "owner": "", "description": "undocumented legacy server"})
    return rows


def _rule_name(src: Host, dst: Host, action: str) -> str:
    if action == "deny":
        return "deny-all-cleanup"
    return f"allow-{FW_ZONES.get(src.group, src.group)}-to-{FW_ZONES.get(dst.group, dst.group)}"


def generate_records(
    count: int = 5000,
    seed: int = 42,
    days: int = 7,
    include_apps: bool = True,
    end: datetime | None = None,
) -> list[dict[str, Any]]:
    """Generate ``count`` canonical flow records (one session each), deterministic for a seed."""
    env = build_environment(seed)
    rng = random.Random(seed + 1)
    end = end or datetime(2026, 12, 1, tzinfo=timezone.utc)
    start = end - timedelta(days=days)
    span = int((end - start).total_seconds())
    weights = [d[4] for d in DEPENDENCIES]
    out: list[dict[str, Any]] = []
    for _ in range(count):
        src_g, dst_g, proto, port, _w, action = rng.choices(DEPENDENCIES, weights)[0]
        src = rng.choice(env.by_group[src_g])
        candidates = [h for h in env.by_group[dst_g] if h.ip != src.ip] or env.by_group[dst_g]
        dst = rng.choice(candidates)
        avg = AVG_BYTES.get(port, 10_000)
        nbytes = 0 if action == "deny" else int(rng.lognormvariate(0, 0.8) * avg)
        packets = max(1, nbytes // 900) if nbytes else rng.randint(1, 3)
        ts = start + timedelta(seconds=rng.randrange(span))
        edge = "internet" in (src.group, dst.group) or "partner" in (src.group, dst.group)
        rec: dict[str, Any] = {
            "src_ip": src.ip,
            "dst_ip": dst.ip,
            "src_port": rng.randint(1024, 65535),
            "dst_port": port if port >= 0 else None,
            "protocol": proto,
            "action": action,
            "connections": 1,
            "bytes": nbytes,
            "packets": packets,
            "timestamp": ts.isoformat(),
            "src_hostname": src.hostname,
            "dst_hostname": dst.hostname,
            "src_app": src.app if include_apps and src.log_app else None,
            "dst_app": dst.app if include_apps and dst.log_app else None,
            "src_zone": FW_ZONES.get(src.group, src.group),
            "dst_zone": FW_ZONES.get(dst.group, dst.group),
            "device": "fw-edge-01" if edge else "fw-core-01",
            "rule": _rule_name(src, dst, action),
            "application_hint": APP_HINTS.get(port, "icmp" if proto == "icmp" else None),
        }
        out.append(rec)
    return out


# Internet egress seen by the web proxy (FQDN evidence, see analysis/egress.py):
# source group, FQDN, port, weight, action, recent_only (first seen in the last day = "new").
EGRESS: list[tuple[str, str, int, float, str, bool]] = [
    ("office", "login.microsoftonline.com", 443, 30, "allow", False),
    ("office", "outlook.office365.com", 443, 40, "allow", False),
    ("office", "teams.microsoft.com", 443, 25, "allow", False),
    ("office", "www.google.com", 443, 15, "allow", False),
    ("office", "download.windowsupdate.com", 80, 8, "allow", False),
    ("office", "fileshare-free.example.net", 443, 2, "allow", True),
    ("office", "torrent-tracker.example.org", 6969, 1, "deny", True),
    ("payment-service", "api.payment-processor.example", 443, 10, "allow", False),
    ("payment-service", "ocsp.digicert.com", 80, 3, "allow", False),
    ("payment-service", "pastebin.com", 443, 1, "allow", True),
    ("order-service", "api.shipping-partner.example", 443, 8, "allow", False),
    ("order-service", "hooks.slack.com", 443, 2, "allow", False),
    ("web-shop", "api.stripe.com", 443, 6, "allow", False),
    ("web-shop", "www.google-analytics.com", 443, 3, "allow", False),
    ("web-shop", "cdn.jsdelivr.net", 443, 2, "allow", False),
    ("monitoring", "api.pagerduty.com", 443, 3, "allow", False),
    ("monitoring", "updates.grafana.com", 443, 1, "allow", True),
    ("infra-dns-ntp", "time.cloudflare.com", 123, 2, "allow", False),
    ("jumphost", "github.com", 443, 2, "allow", False),
    ("jumphost", "objects.githubusercontent.com", 443, 1, "allow", False),
    ("legacy", "update.oldvendor.example", 8443, 1, "allow", False),
    ("data-warehouse", "s3.eu-west-1.amazonaws.com", 443, 4, "allow", False),
    ("payment-service", "sftp.partner-pay.example", 22, 2, "allow", False),
]
SAMPLE_CATEGORIES = [
    {"name": "business-partners", "pattern": "payment-processor.example", "description": "contracted partners"},
    {"name": "business-partners", "pattern": "shipping-partner.example", "description": "contracted partners"},
    {"name": "business-partners", "pattern": "partner-pay.example", "description": "contracted partners"},
    {"name": "file-sharing", "pattern": "fileshare-free.example.net", "description": "free file hosting"},
    {"name": "p2p", "pattern": "torrent-tracker.example.org", "description": "BitTorrent trackers"},
    {"name": "vendor-updates", "pattern": "oldvendor.example", "description": "legacy vendor update server"},
]
SAMPLE_RANGES = [
    {"name": "payment-partner", "cidr": PARTNER_CIDR, "kind": "managed",
     "description": "payment processor network: FQDN allowlist applies"},
    {"name": "corporate", "cidr": "10.0.0.0/8", "kind": "internal", "description": "data centre and office"},
    {"name": "dmz", "cidr": "172.16.0.0/12", "kind": "internal", "description": "DMZ"},
]

# Data centres and cloud regions (Regions view): today everything runs in two data centres; the
# Azure and AWS landing zones are empty targets for a region migration.
SAMPLE_REGIONS = [
    {"name": "helsinki-dc", "kind": "on-prem", "provider": "own", "location": "Helsinki DC1",
     "description": "primary data centre", "ranges": [("10.10.0.0/16", "server VLANs"), ("10.30.0.0/16", "infrastructure"),
                                                      ("172.16.0.0/16", "DMZ")]},
    {"name": "espoo-vmware", "kind": "private-cloud", "provider": "vmware", "location": "Espoo",
     "description": "VMware private cloud", "ranges": [("10.20.0.0/16", "VCF workload domain")]},
    {"name": "office", "kind": "on-prem", "provider": "own", "location": "Helsinki HQ",
     "description": "office networks", "ranges": [("10.200.0.0/16", "client VLANs")]},
    {"name": "azure-swedencentral", "kind": "public-cloud", "provider": "azure", "location": "swedencentral",
     "description": "Azure landing zone (target)", "ranges": [("10.120.0.0/16", "spoke address space")]},
    {"name": "aws-eu-north-1", "kind": "public-cloud", "provider": "aws", "location": "eu-north-1",
     "description": "AWS landing zone", "ranges": [("10.130.0.0/16", "VPC CIDRs")]},
]


def generate_egress_records(count: int = 1500, seed: int = 42, days: int = 7,
                            end: datetime | None = None) -> list[dict[str, Any]]:
    """Proxy-style FQDN records (``fqdn_only``: the firewall flows already count the traffic).

    Each FQDN gets one or two addresses of its own (the partner SFTP host sits in the partner range).
    """
    env = build_environment(seed)
    rng = random.Random(seed + 7)
    end = end or datetime(2026, 12, 1, tzinfo=timezone.utc)
    start = end - timedelta(days=days)
    partner = env.by_group["partner"]
    taken = {h.ip for h in env.hosts}
    ips: dict[str, list[str]] = {}
    for _g, fqdn, *_rest in EGRESS:
        if fqdn in ips:
            continue
        if fqdn.startswith("sftp.partner"):
            ips[fqdn] = [partner[0].ip]
            continue
        ips[fqdn] = []
        while len(ips[fqdn]) < rng.choice((1, 2)):
            ip = str(ipaddress.IPv4Address(rng.randint(0x14000000, 0x68000000)))
            if ip not in taken and ipaddress.ip_address(ip).is_global:
                taken.add(ip)
                ips[fqdn].append(ip)
    weights = [e[3] for e in EGRESS]
    out = []
    for _ in range(count):
        group, fqdn, port, _w, action, recent = rng.choices(EGRESS, weights)[0]
        src = rng.choice(env.by_group[group])
        window = timedelta(days=1) if recent else end - start
        ts = end - timedelta(seconds=rng.randrange(int(window.total_seconds())))
        out.append({
            "src_ip": src.ip, "dst_ip": rng.choice(ips[fqdn]), "dst_fqdn": fqdn, "dst_port": port,
            "protocol": "udp" if port == 123 else "tcp", "action": action, "connections": 1,
            "bytes": 0 if action == "deny" else int(rng.lognormvariate(0, 0.8) * AVG_BYTES.get(port, 20_000)),
            "timestamp": ts.isoformat(), "device": "proxy-01", "fqdn_only": True,
        })
    return out


def load_sample(
    db: Session,
    count: int = 5000,
    seed: int = 42,
    source: str = "sample-fw",
    with_policies: bool = True,
    with_egress: bool = True,
) -> dict[str, Any]:
    """Create applications (with zones), CIDR mappings and policies, then import generated flows."""
    from .models import Application, CidrMapping, SegmentationPolicy
    from .services.ingest import ingest_records
    from .services.servers import import_servers

    apps: dict[str, Application] = {a.name: a for a in db.scalars(select(Application))}
    owners = {"dmz": "network-team", "web": "ecommerce", "app": "platform", "data": "dba-team",
              "pci": "payments", "mgmt": "infra-ops"}
    for name, zone, environment, crit, _n, _os, _p, _k in APPS:
        app = apps.get(name)
        if app is None:
            app = apps[name] = Application(name=name, tags={})
            db.add(app)
        app.zone, app.environment, app.criticality = zone, environment, crit
        app.owner = app.owner or owners.get(zone)
    if "office-clients" not in apps:
        apps["office-clients"] = Application(name="office-clients", zone="users", environment="prod",
                                             criticality="low", owner="workplace-it", tags={})
        db.add(apps["office-clients"])
    db.flush()

    existing = {(m.cidr, m.application_id, m.is_subnet, m.external) for m in db.scalars(select(CidrMapping))}
    wanted: list[CidrMapping] = []
    for key, cidr in SUBNETS.items():
        wanted.append(CidrMapping(cidr=cidr, is_subnet=True, description=f"current subnet '{key}'"))
    for name, cidr in CIDR_APPS.items():
        wanted.append(CidrMapping(cidr=cidr, application_id=apps[name].id, priority=10,
                                  description=f"{name} range (not in CMDB)"))
    wanted.append(CidrMapping(cidr=OFFICE_CIDR, application_id=apps["office-clients"].id, is_subnet=True,
                              description="office client VLANs"))
    wanted.append(CidrMapping(cidr=PARTNER_CIDR, external=True, description="payment processor / partner"))
    added_mappings = 0
    for m in wanted:
        if (m.cidr, m.application_id, bool(m.is_subnet), bool(m.external)) not in existing:
            db.add(m)
            added_mappings += 1

    added_policies = 0
    if with_policies:
        names = set(db.scalars(select(SegmentationPolicy.name)))
        for p in POLICIES:
            if p["name"] not in names:
                db.add(SegmentationPolicy(**p))
                added_policies += 1
    db.commit()

    result = ingest_records(db, generate_records(count=count, seed=seed), source=source,
                            source_kind="sample", fmt="sample")
    servers = import_servers(db, generate_server_list(seed=seed))
    from .models import Region, RegionRange

    known_regions = set(db.scalars(select(Region.name)))
    for r in SAMPLE_REGIONS:
        if r["name"] not in known_regions:
            db.add(Region(name=r["name"], kind=r["kind"], provider=r["provider"], location=r["location"],
                          description=r["description"], created_by="sample",
                          ranges=[RegionRange(cidr=c, description=d) for c, d in r["ranges"]]))
    db.commit()
    egress = None
    if with_egress:
        from .models import EgressCategory, NetworkRange

        known = {(r.cidr, r.kind) for r in db.scalars(select(NetworkRange))}
        for r in SAMPLE_RANGES:
            if (r["cidr"], r["kind"]) not in known:
                db.add(NetworkRange(**r, created_by="sample"))
        known_cats = {(c.name, c.pattern) for c in db.scalars(select(EgressCategory))}
        for c in SAMPLE_CATEGORIES:
            if (c["name"], c["pattern"]) not in known_cats:
                db.add(EgressCategory(**c, created_by="sample"))
        db.commit()
        egress = ingest_records(db, generate_egress_records(seed=seed), source="sample-proxy",
                                source_kind="sample", fmt="sample").model_dump()
    return {
        "applications": len(apps),
        "mappings_added": added_mappings,
        "policies_added": added_policies,
        "import": result.model_dump(),
        "servers": servers,
        "egress": egress,
    }
