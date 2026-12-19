"""Shared parser helpers: tokenizer and object / group resolution."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import ANY, Service, to_cidrs

MAX_DEPTH = 16


def tokenize(line: str) -> list[str]:
    """Split on whitespace, honouring "double" / 'single' quotes; ``[`` ``]`` ``{`` ``}`` ``,`` are own tokens."""
    out: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    has = False
    for ch in line:
        if quote:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in "\"'":
            quote = ch
            has = True
            continue
        if ch.isspace() or ch in "[]{},":
            if buf or has:
                out.append("".join(buf))
                buf, has = [], False
            if ch in "[]{},":
                out.append(ch)
            continue
        buf.append(ch)
    if buf or has:
        out.append("".join(buf))
    return out


def bracket_list(tokens: list[str], i: int, open_: str = "[", close: str = "]") -> tuple[list[str], int]:
    """Read a single value or a ``[ a b ]`` list starting at ``tokens[i]``; returns (values, next index)."""
    if i >= len(tokens):
        return [], i
    if tokens[i] != open_:
        return [tokens[i]], i + 1
    vals: list[str] = []
    i += 1
    while i < len(tokens) and tokens[i] != close:
        if tokens[i] != ",":
            vals.append(tokens[i])
        i += 1
    return vals, i + 1


@dataclass
class ObjectTable:
    """Named addresses / services and their groups, resolved recursively."""

    addresses: dict[str, list[str]] = field(default_factory=dict)  # name -> CIDRs (or [ANY])
    unresolvable: dict[str, str] = field(default_factory=dict)  # name -> reason (fqdn, wildcard...)
    addr_groups: dict[str, list[str]] = field(default_factory=dict)
    services: dict[str, list[Service]] = field(default_factory=dict)
    svc_groups: dict[str, list[str]] = field(default_factory=dict)
    predefined_services: dict[str, list[Service]] = field(default_factory=dict)
    any_names: tuple[str, ...] = (ANY,)
    case_insensitive_services: bool = False

    def counts(self) -> dict[str, int]:
        return {"addresses": len(self.addresses) + len(self.unresolvable), "address_groups": len(self.addr_groups),
                "services": len(self.services), "service_groups": len(self.svc_groups)}

    def resolve_addresses(self, names: list[str]) -> tuple[list[str], list[str]]:
        """-> (cidrs, unresolved names). ``[ANY]`` when any member is "any" / empty input."""
        cidrs: list[str] = []
        unresolved: list[str] = []

        def walk(name: str, depth: int) -> None:
            if depth > MAX_DEPTH:
                unresolved.append(name)
                return
            if name.lower() in self.any_names:
                cidrs.append(ANY)
                return
            if name in self.addr_groups:
                for m in self.addr_groups[name]:
                    walk(m, depth + 1)
                return
            if name in self.addresses:
                cidrs.extend(self.addresses[name])
                return
            if name in self.unresolvable:
                unresolved.append(name)
                return
            try:  # literal address
                cidrs.extend(to_cidrs(name))
            except ValueError:
                unresolved.append(name)

        for n in names or [ANY]:
            walk(n, 0)
        if ANY in cidrs:
            return [ANY], unresolved
        return sorted(set(cidrs), key=_cidr_key), sorted(set(unresolved))

    def resolve_services(self, names: list[str]) -> tuple[list[Service], list[str]]:
        out: list[Service] = []
        unresolved: list[str] = []

        def lookup(table: dict, name: str):
            if name in table:
                return table[name]
            if self.case_insensitive_services:
                low = name.lower()
                for k, v in table.items():
                    if k.lower() == low:
                        return v
            return None

        def walk(name: str, depth: int) -> None:
            if depth > MAX_DEPTH:
                unresolved.append(name)
                return
            if name.lower() in self.any_names:
                out.append(Service())
                return
            grp = lookup(self.svc_groups, name)
            if grp is not None:
                for m in grp:
                    walk(m, depth + 1)
                return
            svc = lookup(self.services, name)
            if svc is None:
                svc = lookup(self.predefined_services, name)
            if svc is not None:
                out.extend(svc)
                return
            unresolved.append(name)

        for n in names or [ANY]:
            walk(n, 0)
        if any(s.any for s in out):
            return [Service()], unresolved
        return dedupe_services(out), sorted(set(unresolved))


def dedupe_services(services: list[Service]) -> list[Service]:
    seen: set[tuple] = set()
    out: list[Service] = []
    for s in services:
        k = (s.protocol, s.port_from, s.port_to)
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def _cidr_key(c: str):
    import ipaddress

    try:
        n = ipaddress.ip_network(c, strict=False)
        return (n.version, int(n.network_address), n.prefixlen)
    except ValueError:
        return (9, 0, 0)
