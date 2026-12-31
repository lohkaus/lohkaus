"""Core services detection (pure, no DB access).

Shared infrastructure such as DNS, Active Directory / LDAP, NTP, logging, monitoring, backup, patching and
jump hosts talks to almost every other system. Left alone, that fan-in pulls everything into one big
group in the subnet optimizer. This module finds those nodes in a flow graph (the ``GET /api/v1/graph``
shape) so the optimizer can give them shared-services subnets and broad-but-explicit firewall rules.

Detection
---------
A node is a core service candidate for a role when enough distinct internal client *hosts* talk to it on
one of the role's well-known ports (``in`` ports, fan-in: DNS, LDAP, NTP, syslog ...) or when it talks to
enough distinct internal hosts on the role's ``out`` ports (fan-out: jump hosts on SSH / RDP / WinRM,
monitoring polling agents, backup servers pulling data). "Enough" is
``max(min_clients, ceil(min_share * internal hosts))``.

A role's ``shared`` ports are fan-in ports it has in common with other servers (DNS and SMB on domain
controllers). They belong to the role once a node has it (services, clients, broad firewall rule), but never
make a node a candidate. A node that qualifies for such a role is not a candidate for the role that owns the
shared port: a domain controller that serves DNS is ``directory``, not ``dns``.

SQL Server
----------
``mssql`` owns the default ports and the static ports an admin defined (``sql_ports`` of the graph, see
``POST /api/v1/settings/sql-ports``). Unlike the other detected roles it holds the data of single
applications, so it keeps per-subnet firewall rules (``broad``) and stays visible on the flow map and the Risk page
(``hide``). MSDTC, the distributed transaction coordinator, makes the SQL server connect to the application
server on the RPC endpoint mapper (tcp/135): see :func:`msdtc_callbacks`. The transaction itself then uses a port of the
destination's dynamic RPC range, which an admin can set per environment (``rpc_ranges`` of the graph): see :class:`Msdtc`.

Nodes with a high fan-in on some other single service are reported as ``generic`` suggestions (role
``shared``); they are never applied automatically.

Overrides
---------
A node's ``core_service`` attribute (from the endpoint label ``core_service``, see
``PUT /api/v1/core-services``) wins: a role name marks it as confirmed (applied even when not detected),
``none`` suppresses a detection.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

NONE = "none"
GENERIC = "shared"
SQL_ROLE = "mssql"
MSDTC = ("tcp", 135)
KERBEROS = {("tcp", 88), ("udp", 88)}
_SQL_TYPE = re.compile(r"(ms|microsoft)?[ _-]*sql([ _-]*(server|srv|db|database|node|cluster))?s?$", re.IGNORECASE)
RPC_RANGE = (49152, 65535)  # dynamic ports of Windows Server 2008 and later

# role -> label, fan-in ports (clients connect to the service), fan-out ports (the service connects out),
# shared / shared_out = more fan-in / fan-out ports of the role that do not identify it (see "Detection" above),
# broad = False: per-subnet firewall rules, hide = False: stays on the flow map
ROLES: dict[str, dict[str, Any]] = {
    "dns": {"label": "DNS", "in": [("udp", 53), ("tcp", 53)], "out": []},
    "directory": {
        "label": "Active Directory / LDAP / Kerberos",
        "in": [("tcp", 88), ("udp", 88), ("tcp", 389), ("udp", 389), ("tcp", 636), ("tcp", 3268), ("tcp", 3269),
               ("tcp", 464), ("udp", 464)],
        "out": [],
        "shared": [("udp", 53), ("tcp", 53), ("tcp", 445)],  # AD-integrated DNS, SYSVOL / NETLOGON
    },
    "ntp": {"label": "NTP", "in": [("udp", 123)], "out": []},
    "dhcp": {"label": "DHCP", "in": [("udp", 67)], "out": []},
    "logging": {
        "label": "Logging / SIEM",
        "in": [("udp", 514), ("tcp", 514), ("tcp", 6514), ("tcp", 5044), ("tcp", 9997), ("udp", 162)],
        "out": [],
    },
    "monitoring": {
        "label": "Monitoring",
        "in": [("tcp", 10051)],
        "out": [("tcp", 10050), ("tcp", 9100), ("tcp", 9182), ("udp", 161), ("tcp", 5666)],
    },
    "backup": {
        "label": "Backup",
        "in": [("tcp", 1556), ("tcp", 13724), ("tcp", 8400), ("tcp", 8401), ("tcp", 8403), ("tcp", 9392),
               ("tcp", 9401)],
        "out": [("tcp", 6160), ("tcp", 6162), ("tcp", 10000)],
    },
    "patching": {
        "label": "Patching / configuration management",
        "in": [("tcp", 8530), ("tcp", 8531), ("tcp", 10123), ("tcp", 4505), ("tcp", 4506), ("tcp", 8140)],
        "out": [],
    },
    "proxy": {"label": "Web proxy", "in": [("tcp", 3128)], "out": []},
    "mail": {"label": "Mail relay", "in": [("tcp", 25)], "out": []},
    "jump": {
        "label": "Jump host / bastion",
        "in": [],
        "out": [("tcp", 22), ("tcp", 3389), ("tcp", 5985), ("tcp", 5986)],
    },
    "mssql": {
        "label": "SQL Server",
        "in": [("tcp", 1433), ("udp", 1434)],  # default instance, SQL Server Browser
        "out": [],
        "shared_out": [("tcp", 135)],  # MSDTC: the SQL server calls the application server
        "broad": False,
        "hide": False,
    },
    # no well-known ports: never detected, only marked by hand. Their ports are either shared with other roles
    # (SMB on domain controllers, SSH from jump hosts) or too risky to open to every subnet without a decision.
    "file": {"label": "File server", "in": [], "out": []},
    "cicd": {"label": "CI/CD agent", "in": [], "out": []},
    "scanner": {"label": "Security scanner", "in": [], "out": []},
    "vpn": {"label": "VPN gateway", "in": [], "out": []},
    # everything else (antivirus, vCenter, PKI...)
    "infra": {"label": "Other infrastructure", "in": [], "out": []},
}
ROLE_NAMES = tuple(ROLES)
MODES = ("auto", "confirmed", "off")

_IN: dict[tuple[str, int], str] = {svc: role for role, d in ROLES.items() for svc in d["in"]}
SHARED: set[tuple[str, int]] = {svc for d in ROLES.values() for svc in d.get("shared", [])}
_OUT: dict[tuple[str, int], str] = {svc: role for role, d in ROLES.items() for svc in d["out"]}


def role_label(role: str | None) -> str:
    if not role:
        return ""
    return ROLES.get(role, {}).get("label") or role


def _svc(sv: dict) -> tuple[str, int] | None:
    try:
        port = int(sv.get("port"))
    except (TypeError, ValueError):
        return None
    return (str(sv.get("protocol") or "").lower(), port)


def role_ports(role: str, sql_ports: Iterable[int] = ()) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """(fan-in ports, fan-out ports) of ``role``, both including the shared ones."""
    d = ROLES.get(role, {})
    own = [*d.get("in", []), *(("tcp", p) for p in sql_ports if role == SQL_ROLE)]
    return [*own, *d.get("shared", [])], [*d.get("out", []), *d.get("shared_out", [])]


def sql_services(graph: dict[str, Any]) -> set[tuple[str, int]]:
    """Services that identify a SQL server: the default ports and the admin's static ports."""
    return {*ROLES[SQL_ROLE]["in"], *(("tcp", int(p)) for p in graph.get("sql_ports") or [])}


def sql_servers(graph: dict[str, Any]) -> set[str]:
    """Nodes that are SQL servers: marked as ``mssql``, of a server type such as "SQL", or used by anyone on a SQL
    port. The mark ``none`` or another role wins over the server type and the traffic."""
    sql = sql_services(graph)
    out = set()
    for n in graph.get("nodes", []):
        kind = n.get("server_type") or (n.get("labels") or {}).get("type") or ""
        if n.get("core_service") == SQL_ROLE or (not n.get("core_service") and _SQL_TYPE.match(str(kind).strip())):
            out.add(str(n["id"]))
    marked = {str(n["id"]) for n in graph.get("nodes", []) if n.get("core_service")}
    for e in graph.get("edges", []):
        actions = e.get("actions")
        t = str(e["target"])
        if t not in marked and str(e["source"]) != t and (not actions or "allow" in actions) \
                and any(_svc(sv) in sql for sv in e.get("services") or []):
            out.add(t)
    return out


def role_services(sql_ports: Iterable[int] = ()) -> tuple[dict[tuple[str, int], str], dict[tuple[str, int], str]]:
    """service -> role that it identifies, for fan-in and for fan-out."""
    return {**{("tcp", int(p)): SQL_ROLE for p in sql_ports}, **_IN}, dict(_OUT)


@dataclass(frozen=True)
class Thresholds:
    """How many internal client hosts make a core service (see "Detection" above)."""

    min_clients: int = 3
    min_share: float = 0.1
    generic_share: float = 0.25
    generic_min_clients: int = 5

    def need(self, hosts: int) -> int:
        return max(int(self.min_clients), math.ceil(float(self.min_share) * hosts))

    def need_generic(self, hosts: int) -> int:
        return max(int(self.generic_min_clients), math.ceil(float(self.generic_share) * hosts))


def msdtc_callbacks(graph: dict[str, Any]) -> set[tuple[str, str]]:
    """(SQL server, application server) node pairs with MSDTC traffic: the SQL server connects to the application
    server on tcp/135. The application server's own SQL connection need not be in the flows: it can use a port nobody
    defined, or not pass a firewall that logs. RPC to a domain controller is something else, and so is tcp/135 *to* a
    SQL server."""
    sql = sql_servers(graph)
    rpc: set[tuple[str, str]] = set()
    dcs = {str(n["id"]) for n in graph.get("nodes", []) if n.get("core_service") == "directory"}
    external = {str(n["id"]) for n in graph.get("nodes", []) if n.get("type") == "external"}
    for e in graph.get("edges", []):
        s, t = str(e["source"]), str(e["target"])
        actions = e.get("actions")
        if s == t or (actions and "allow" not in actions):
            continue
        keys = {_svc(sv) for sv in e.get("services") or []}
        if keys & KERBEROS:
            dcs.add(t)
        if MSDTC in keys and s in sql:
            rpc.add((s, t))
    return {(s, t) for s, t in rpc if t not in dcs and not external & {s, t}}


class Msdtc:
    """MSDTC traffic of a graph: tcp/135 and the dynamic RPC ports from SQL servers to application servers.

    Dynamic ports change, so firewall rules get the whole range of the destination's environment instead of the ports
    seen so far. ``rpc_ranges`` of the graph: ``[{environment (None = default), port_from, port_to}]``."""

    def __init__(self, graph: dict[str, Any]) -> None:
        self.callbacks = msdtc_callbacks(graph)
        self.nodes = {str(n["id"]): n for n in graph.get("nodes", [])}
        self.set = {str(r.get("environment") or "").casefold(): (int(r["port_from"]), int(r["port_to"]))
                    for r in graph.get("rpc_ranges") or []}

    def ranges(self, nid: str) -> list[tuple[int, int]]:
        """Dynamic RPC range of a node; several when it is an application in environments with different ranges."""
        n = self.nodes.get(nid) or {}
        default = self.set.get("", RPC_RANGE)
        return sorted({self.set.get(str(e or "").casefold(), default) for e in n.get("environments") or [n.get("environment")]})

    def split(self, src: str, dst: str, services: Iterable[dict]) -> tuple[Counter, list[dict]]:
        """(MSDTC ports to allow ``src`` -> ``dst`` as (from, to) -> number of flows, the other services)."""
        services = list(services)
        ports: Counter = Counter()
        if (src, dst) not in self.callbacks:
            return ports, services
        wanted = [(MSDTC[1], MSDTC[1]), *self.ranges(dst)]
        ports.update(dict.fromkeys(wanted, 0))
        rest = []
        for sv in services:
            key = _svc(sv)
            hit = next((r for r in wanted if key and key[0] == "tcp" and r[0] <= key[1] <= r[1]), None)
            if hit:
                ports[hit] += float(sv.get("flows") or 0)
            else:
                rest.append(sv)
        return ports, rest


def msdtc_services(ports: dict[tuple[int, int], float]) -> list[dict[str, Any]]:
    """``Msdtc.split`` ports as services of a firewall flow."""
    return [{"protocol": "tcp", "port": lo, "port_end": hi if hi != lo else None, "flows": c}
            for (lo, hi), c in sorted(ports.items())]


def is_msdtc(sv: dict) -> bool:
    return _svc(sv) == MSDTC


def in_services(role: str) -> set[tuple[str, int]]:
    """Every fan-in port of ``role``, also the shared ones (without the SQL ports an admin defined)."""
    return set(role_ports(role)[0])


def out_services(role: str) -> set[tuple[str, int]]:
    return set(ROLES.get(role, {}).get("out", []))


def detect(
    graph: dict[str, Any],
    limits: Thresholds = Thresholds(),
) -> list[dict[str, Any]]:
    """Core service candidates of ``graph``, best first.

    Each entry: ``node, label, application, ips, endpoint_count, role, role_label, direction (in | out),
    services, clients, share, source (detected | confirmed | generic), applied, override``.
    ``applied`` = the optimizer treats it as core in ``auto`` mode; in ``confirmed`` mode only entries
    with ``source == "confirmed"`` count.
    """
    nodes = {str(n["id"]): n for n in graph.get("nodes", [])}
    internal = {nid: n for nid, n in nodes.items() if n.get("type") not in ("external", "group")}
    size = {nid: max(int(n.get("endpoint_count") or len(n.get("ips") or []) or 1), 1) for nid, n in internal.items()}
    total = sum(size.values())
    need = limits.need(total)
    need_generic = limits.need_generic(total) if total else 0

    in_role = {**dict.fromkeys(sql_services(graph), SQL_ROLE), **_IN}
    # (node, role, direction) -> {"peers": set, "services": set}
    hits: dict[tuple[str, str, str], dict[str, set]] = defaultdict(lambda: {"peers": set(), "services": set()})
    generic: dict[tuple[str, tuple[str, int]], set] = defaultdict(set)
    shared: dict[tuple[str, tuple[str, int]], set] = defaultdict(set)  # clients on the shared ports of any role
    for e in graph.get("edges", []):
        s, t = str(e["source"]), str(e["target"])
        if s == t or s not in internal or t not in internal:
            continue
        actions = e.get("actions")
        if actions and "allow" not in actions:
            continue
        for sv in e.get("services") or []:
            key = _svc(sv)
            if key is None:
                continue
            if key in SHARED:
                shared[(t, key)].add(s)
            role = in_role.get(key)
            if role:
                h = hits[(t, role, "in")]
                h["peers"].add(s)
                h["services"].add(key)
            else:
                generic[(t, key)].add(s)
            role = _OUT.get(key)
            if role:
                h = hits[(s, role, "out")]
                h["peers"].add(t)
                h["services"].add(key)

    # a node that qualifies on its own ports also gets the role's shared ports, and is not a candidate for their owner
    for nid, role, direction in list(hits):
        ports = ROLES[role].get("shared")
        if not ports or direction != "in":
            continue
        h = hits[(nid, role, direction)]
        if sum(size[p] for p in h["peers"]) < need:
            continue
        for key in ports:
            if (nid, key) in shared:
                h["peers"] |= shared[(nid, key)]
                h["services"].add(key)
                hits.pop((nid, in_role.get(key, ""), "in"), None)

    best: dict[str, dict[str, Any]] = {}
    for (nid, role, direction), h in hits.items():
        clients = sum(size[p] for p in h["peers"])
        if clients < need:
            continue
        cand = {"role": role, "direction": direction, "services": h["services"], "clients": clients,
                "source": "detected"}
        cur = best.get(nid)
        if cur is None or (clients, role) > (cur["clients"], cur["role"]):
            best[nid] = cand
    for (nid, key), peers in generic.items():
        if nid in best or not need_generic:
            continue
        clients = sum(size[p] for p in peers)
        if clients < need_generic:
            continue
        cur = best.get(nid)
        if cur is None or clients > cur["clients"]:
            best[nid] = {"role": GENERIC, "direction": "in", "services": {key}, "clients": clients, "source": "generic"}

    for sql, _client in msdtc_callbacks(graph):
        if best.get(sql, {}).get("role") == SQL_ROLE:
            best[sql]["services"].add(MSDTC)

    # overrides from labels
    for nid, n in internal.items():
        ov = n.get("core_service")
        if not ov:
            continue
        ov = str(ov)
        if ov == NONE:
            if nid in best:
                best[nid]["override"] = NONE
            continue
        cur = best.get(nid)
        if cur is not None and cur["role"] == ov:
            cur["source"] = "confirmed"
            cur["override"] = ov
        else:
            ports_in, ports_out = role_ports(ov, graph.get("sql_ports") or [])
            best[nid] = {"role": ov, "direction": "out" if ports_out and not ports_in else "in",
                         "services": set(ports_in or ports_out),
                         "clients": (cur or {}).get("clients", 0), "source": "confirmed", "override": ov}

    out = []
    for nid, c in best.items():
        n = internal[nid]
        override = c.get("override")
        applied = override != NONE and c["source"] in ("detected", "confirmed")
        out.append({
            "node": nid,
            "label": str(n.get("label") or nid),
            "application": n.get("application"),
            "ips": list(n.get("ips") or ([n["ip"]] if n.get("ip") else []))[:50],
            "endpoint_count": size[nid],
            "zone": n.get("zone"),
            "environment": n.get("environment"),
            "role": c["role"],
            "role_label": role_label(c["role"]) if c["role"] != GENERIC else "Shared service (high fan-in)",
            "direction": c["direction"],
            "services": sorted(f"{p}/{port}" for p, port in c["services"]),
            "clients": int(c["clients"]),
            "share": round(c["clients"] / total, 4) if total else 0.0,
            "source": c["source"],
            "override": override,
            "applied": applied,
        })
    out.sort(key=lambda x: (not x["applied"], -x["clients"], x["label"]))
    return out


def infra_ips(endpoints: dict[str, dict[str, Any]], detected: list[dict[str, Any]]) -> dict[str, str]:
    """ip -> role of the infrastructure servers the flow map hides by default.

    ``endpoints``: ip -> ``{core_service, server_type, external}``; ``detected``: what :func:`detect` finds in the
    endpoint-level graph of the allowed internal traffic (as Inventory -> Core services). A server counts when it is a
    confirmed or detected core service (except roles with ``hide`` = False) or has the server type ``infra``; ``core_service=none`` always wins.
    """
    out: dict[str, str] = {}
    for c in detected:
        if c["applied"] and ROLES[c["role"]].get("hide", True):
            out.update(dict.fromkeys(c["ips"], c["role"]))
    for ip, ep in endpoints.items():
        if ep.get("external"):
            continue
        mark = ep.get("core_service")
        if mark == NONE:
            out.pop(ip, None)
        elif mark and ROLES.get(str(mark), {}).get("hide", True):
            out[ip] = str(mark)
        elif str(ep.get("server_type") or "").strip().lower() == "infra":
            out.setdefault(ip, "infra")
    return out


def applied_roles(candidates: Iterable[dict[str, Any]], mode: str = "auto") -> dict[str, str]:
    """node id -> role of the candidates the optimizer treats as core services in ``mode``."""
    if mode == "off":
        return {}
    out = {}
    for c in candidates:
        if not c["applied"]:
            continue
        if mode == "confirmed" and c["source"] != "confirmed":
            continue
        out[c["node"]] = c["role"]
    return out
