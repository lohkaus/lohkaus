"""Active Directory ports only to domain controllers of the client's own domain (pure, no DB access).

A domain controller is a node with the core service role ``directory``; its domain, like that of every other
endpoint, is the ``domain`` label (``analysis/labels.py``). The AD ports are the role's fan-in ports, DNS and SMB
included. Traffic on them from another domain, or from a node without a known domain, gets no allow rule and is
reported. A domain controller without a known domain can't be checked and is only noted.

Rules are per subnet, so a subnet that mixes domains would open the ports for all of them: the optimizer keeps
domains in separate subnets, and the domain controllers of a domain in subnets of their own (:meth:`segment`).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from . import core_services as core

ROLE = "directory"
POLICY = "Active Directory domains"
KIND = "ad_domain"
PORTS = core.in_services(ROLE)


def domain_of(node: dict[str, Any] | None) -> str | None:
    return ((node or {}).get("labels") or {}).get("domain")


class AdDomains:
    """``nodes``: id -> graph node (or anything with ``labels`` and ``label``); ``roles``: id -> core service role."""

    def __init__(self, nodes: dict[str, dict[str, Any]], roles: dict[str, str]) -> None:
        self.nodes = nodes
        dcs = {nid: domain_of(nodes.get(nid)) for nid, role in roles.items() if role == ROLE}
        self.dcs: dict[str, str] = {nid: d for nid, d in dcs.items() if d}
        self.unknown = sorted(self._label(nid) for nid, d in dcs.items() if not d)
        self._hits: dict[tuple[str, str], dict[str, Any]] = defaultdict(
            lambda: {"clients": set(), "services": set(), "connections": 0.0})

    @property
    def active(self) -> bool:
        return bool(self.dcs)

    def _label(self, nid: str) -> str:
        n = self.nodes.get(nid) or {}
        return str(n.get("label") or nid)

    def segment(self, nid: str) -> str:
        """Nodes with different segments never share a subnet; "" when no domain controller has a domain."""
        if not self.active:
            return ""
        if nid in self.dcs:
            return f"domain controllers of {self.dcs[nid]}"
        d = domain_of(self.nodes.get(nid))
        return f"domain {d}" if d else "no domain"

    def blocked(self, src: str, dst: str, services: Iterable[dict[str, Any]], connections: float = 0) -> list[dict]:
        """The ``services`` of allowed traffic ``src`` -> ``dst`` that must get no allow rule; remembers them for
        :meth:`violations`. Traffic without services counts as ``any``."""
        want = self.dcs.get(dst)
        if want is None or domain_of(self.nodes.get(src)) == want:
            return []
        out = [sv for sv in list(services) or [{"protocol": "any", "port": None, "connections": connections}]
               if _covers(sv)]
        if out:
            h = self._hits[(dst, domain_of(self.nodes.get(src)) or "")]
            h["clients"].add(self._label(src))
            for sv in out:
                h["services"].add(f"{sv.get('protocol')}/{sv['port']}" if sv.get("port") is not None else str(sv.get("protocol")))
                h["connections"] += float(sv.get("connections") or 0)
        return out

    def violations(self) -> list[dict[str, Any]]:
        out = []
        for (dc, dom), h in sorted(self._hits.items(), key=lambda kv: (kv[0][0], -kv[1]["connections"])):
            clients = sorted(h["clients"])
            shown = ", ".join(clients[:5]) + (f" and {len(clients) - 5} more" if len(clients) > 5 else "")
            what = f"of domain {dom}" if dom else "without a known (single) domain"
            out.append({"policy": POLICY, "kind": KIND,
                        "detail": f"{len(clients)} client(s) {what} use {self._label(dc)}, a domain controller of "
                                  f"{self.dcs[dc]}, on {', '.join(sorted(h['services']))} ({shown}): "
                                  f"{int(round(h['connections']))} connections; no allow rule generated"})
        return out

    def mixed_subnet(self, subnet: str, nids: Iterable[str]) -> dict[str, Any] | None:
        """Violation of a subnet whose members are in several domains: its AD rules can't tell them apart."""
        if not self.active:
            return None
        doms: dict[str, str] = {}
        for nid in nids:
            doms.setdefault(domain_of(self.nodes.get(nid)) or "no domain", self._label(nid))
        if len(doms) < 2:
            return None
        shown = "; ".join(f"{d}: {x}" for d, x in sorted(doms.items())[:5])
        return {"policy": POLICY, "kind": KIND, "subnet": subnet,
                "detail": f"{subnet} mixes domains ({shown}): Active Directory ports can't be limited to one of them"}

    def notes(self) -> list[str]:
        if not self.unknown:
            return []
        shown = ", ".join(self.unknown[:5]) + (f" and {len(self.unknown) - 5} more" if len(self.unknown) > 5 else "")
        return [f"domain controller(s) without a known (single) domain: {shown}. Their Active Directory ports are not "
                "limited to one domain; set the domain in Inventory -> Endpoints"]


def _covers(sv: dict[str, Any]) -> bool:
    proto = str(sv.get("protocol") or "any").lower()
    try:
        port = int(sv["port"]) if sv.get("port") is not None else -1
    except (TypeError, ValueError):
        port = -1
    if port < 0:  # every port of the protocol
        return proto in ("any", "tcp", "udp")
    return (proto, port) in PORTS or (proto == "any" and any(p == port for _, p in PORTS))
