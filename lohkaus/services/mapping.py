"""CIDR mapping logic: assign endpoints to applications / current subnets by address range.

Rules (see ``models.CidrMapping``):

* the most specific (longest prefix) match wins, ties broken by ``priority`` (higher wins);
* the application comes from the best match that has an ``application_id``;
* ``current_subnet`` comes from the best match with ``is_subnet=True``;
* ``environment`` and ``server_type`` each come from the best match that has one;
* an endpoint is ``external`` when a matching mapping says so, or when it has a
  global (public) address, no application and no mapping at all.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..dbcompat import dialect_name, row_chunks, row_in
from ..models import CidrMapping, Endpoint
from .names import Names

CHUNK = 500


@dataclass(frozen=True)
class _Rule:
    id: int
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    application_id: int | None
    is_subnet: bool
    external: bool
    priority: int
    environment: str | None = None
    server_type: str | None = None


@dataclass
class MatchResult:
    application_id: int | None = None
    subnet: str | None = None
    environment: str | None = None
    server_type: str | None = None
    external: bool = False
    matched: bool = False


def parse_cidr(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse a CIDR leniently (host bits allowed); raises ValueError."""
    return ipaddress.ip_network(str(value).strip(), strict=False)


@lru_cache(maxsize=200_000)
def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


class Matcher:
    """Fast longest-prefix matcher over a set of CIDR mappings."""

    def __init__(self, mappings: Iterable[CidrMapping]):
        # (version, prefixlen) -> {network_int: [rules sorted by priority desc]}
        self._tables: dict[tuple[int, int], dict[int, list[_Rule]]] = {}
        for m in mappings:
            try:
                net = parse_cidr(m.cidr)
            except ValueError:
                continue
            rule = _Rule(m.id, net, m.application_id, bool(m.is_subnet), bool(m.external), m.priority or 0,
                         m.environment or None, m.server_type or None)
            table = self._tables.setdefault((net.version, net.prefixlen), {})
            table.setdefault(int(net.network_address), []).append(rule)
        for table in self._tables.values():
            for rules in table.values():
                rules.sort(key=lambda r: -r.priority)
        self._order = {
            v: sorted((pl for (ver, pl) in self._tables if ver == v), reverse=True) for v in (4, 6)
        }

    def __bool__(self) -> bool:
        return bool(self._tables)

    def candidates(self, ip: str) -> list[_Rule]:
        """All matching rules, most specific first, then by priority."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        bits = 32 if addr.version == 4 else 128
        value = int(addr)
        out: list[_Rule] = []
        for pl in self._order[addr.version]:
            mask = ((1 << pl) - 1) << (bits - pl) if pl else 0
            rules = self._tables[(addr.version, pl)].get(value & mask)
            if rules:
                out.extend(rules)
        return out

    def match(self, ip: str) -> MatchResult:
        res = MatchResult()
        for rule in self.candidates(ip):
            res.matched = True
            if res.application_id is None and rule.application_id is not None:
                res.application_id = rule.application_id
            if res.subnet is None and rule.is_subnet:
                res.subnet = str(rule.network)
            if res.environment is None and rule.environment:
                res.environment = rule.environment
            if res.server_type is None and rule.server_type:
                res.server_type = rule.server_type
            if rule.external:
                res.external = True
        return res


def count_ips(db: Session, mappings: Iterable[CidrMapping]) -> dict[int, int]:
    """Mapping id -> number of known endpoints whose address is in its range (also those a narrower mapping covers)."""
    matcher = Matcher(mappings)
    counts: Counter[int] = Counter()
    for ip in db.scalars(select(Endpoint.ip)).all():
        counts.update(r.id for r in matcher.candidates(ip))
    return counts


def load_matcher(db: Session) -> Matcher:
    return Matcher(db.scalars(select(CidrMapping)).all())


def apply_mappings(
    db: Session,
    overwrite: bool = False,
    ips: Iterable[str] | None = None,
    matcher: Matcher | None = None,
    subnets_only: bool = False,
) -> int:
    """Apply CIDR mappings to endpoints; returns the number of endpoints changed.

    Without ``overwrite`` only endpoints with no application, ``current_subnet``,
    ``environment`` or ``server_type`` of their own get one. With ``overwrite`` every
    matching endpoint is re-evaluated. ``ips`` restricts the update to those
    addresses (used by the importer). ``subnets_only`` leaves the application and
    the external flag alone (used by the subnet import). Does not commit.
    """
    matcher = matcher if matcher is not None else load_matcher(db)
    cols = (Endpoint.id, Endpoint.ip, Endpoint.application_id, Endpoint.current_subnet, Endpoint.external,
            Endpoint.environment, Endpoint.server_type)

    def rows():
        if ips is None:
            yield from db.execute(select(*cols)).all()
        else:
            ip_list = list(dict.fromkeys(ips))
            dialect = dialect_name(db)
            for part in row_chunks([(ip,) for ip in ip_list], dialect, CHUNK):
                yield from db.execute(select(*cols).where(row_in((Endpoint.ip,), part, dialect))).all()

    names = Names(db)
    changes: list[dict] = []
    for ep_id, ip, app_id, subnet, external, env, stype in rows():
        m = matcher.match(ip) if matcher else MatchResult()
        new_app, new_subnet, new_ext, new_env, new_type = app_id, subnet, bool(external), env, stype
        if not subnets_only and m.application_id is not None and (overwrite or app_id is None):
            new_app = m.application_id
        if m.subnet is not None and (overwrite or not subnet):
            new_subnet = m.subnet
        if m.environment is not None and (overwrite or not env):
            new_env = m.environment
        if m.server_type is not None and (overwrite or not stype):
            new_type = m.server_type
        if subnets_only:
            pass
        elif m.external:
            new_ext = True
        elif not m.matched and new_app is None and is_public_ip(ip):
            new_ext = True
        elif overwrite and m.matched:
            new_ext = False
        if (new_app, new_subnet, new_ext, new_env, new_type) != (app_id, subnet, bool(external), env, stype):
            changes.append({"id": ep_id, "application_id": new_app, "external": new_ext,
                            "subnet_id": names.id("current_subnet", new_subnet),
                            "environment_id": names.id("environment", new_env),
                            "server_type_id": names.id("server_type", new_type)})
    if changes:
        db.execute(update(Endpoint), changes)
    return len(changes)
