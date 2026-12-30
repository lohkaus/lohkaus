"""Deny-first enforcement boundaries (pure, no DB access).

A boundary is a segmentation policy of kind ``boundary`` that says which traffic must never be allowed,
by label instead of by zone pair::

    {"src": {"env": "prod"}, "dst": {"env": "dev"}, "bidirectional": true}          # prod never talks to dev
    {"across": "env", "services": ["tcp/445", "tcp/3389", "tcp/5985-5986"]}         # no SMB / RDP / WinRM
                                                                                    # between environments

* ``src`` / ``dst``: label selectors (``analysis/labels.matches``: key -> value or list of values, ``*`` = any
  value, ``!x`` = not x). An empty side means "anything internal that does not match the other side".
* ``across``: a label key; the boundary applies only between endpoints whose values for it differ (both
  must have one). With ``across`` alone, the sides are everything.
* ``services``: ``proto/port``, ``proto/lo-hi`` or ``proto`` (every port); empty = all traffic.
* ``bidirectional`` (default true): also block ``dst -> src``.

The optimizer honours a boundary three ways: endpoints on its two sides never share a subnet (traffic
inside a subnet cannot be filtered), observed traffic it covers gets no allow rule and is reported as a
violation, and the exported rulebase starts with explicit deny rules between the affected subnets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import labels as label_model

ANY_PORT = None
SERVICE_RE = re.compile(r"^(?P<proto>[a-z0-9-]+)(?:/(?P<lo>\d{1,5})(?:-(?P<hi>\d{1,5}))?)?$")

# Ports commonly used for lateral movement / ransomware spread
LATERAL_SERVICES = ["tcp/445", "tcp/139", "tcp/135", "tcp/3389", "tcp/5985-5986", "tcp/22", "tcp/23"]

PRESETS: list[dict[str, Any]] = [
    {"name": "No RDP / SMB / WinRM / SSH between environments",
     "params": {"across": "env", "services": LATERAL_SERVICES, "bidirectional": True}},
    {"name": "Production never talks to development",
     "params": {"src": {"env": "prod"}, "dst": {"env": ["dev", "test"]}, "bidirectional": True}},
    {"name": "No RDP / SMB between zones",
     "params": {"across": "zone", "services": ["tcp/445", "tcp/139", "tcp/3389"], "bidirectional": True}},
]


class BoundaryError(ValueError):
    pass


def parse_service(text: Any) -> tuple[str, int | None, int | None]:
    s = str(text or "").strip().lower()
    m = SERVICE_RE.match(s)
    if not m:
        raise BoundaryError(f"invalid service {text!r}; use proto/port, proto/lo-hi or proto")
    proto = m.group("proto")
    if m.group("lo") is None:
        return (proto, None, None)
    lo = int(m.group("lo"))
    hi = int(m.group("hi") or lo)
    if not (0 <= lo <= hi <= 65535):
        raise BoundaryError(f"invalid port range in {text!r}")
    return (proto, lo, hi)


def service_text(svc: tuple[str, int | None, int | None]) -> str:
    p, lo, hi = svc
    if lo is None:
        return p
    return f"{p}/{lo}" if hi in (None, lo) else f"{p}/{lo}-{hi}"


def _selector(raw: Any, side: str) -> dict[str, list[str]]:
    if raw in (None, "", {}):
        return {}
    if not isinstance(raw, dict):
        raise BoundaryError(f"params.{side} must be an object of label key -> value(s)")
    out: dict[str, list[str]] = {}
    for k, v in raw.items():
        key = label_model.norm_key(k)
        if not label_model.valid_key(key):
            raise BoundaryError(f"params.{side}: invalid label key {k!r}")
        vals = v if isinstance(v, list) else [v]
        vals = [str(x).strip() for x in vals if str(x).strip()]
        if not vals:
            raise BoundaryError(f"params.{side}.{k} needs a value")
        out[key] = vals
    return out


@dataclass
class Boundary:
    name: str
    src: dict[str, list[str]] = field(default_factory=dict)
    dst: dict[str, list[str]] = field(default_factory=dict)
    across: str | None = None
    services: list[tuple[str, int | None, int | None]] = field(default_factory=list)
    bidirectional: bool = True
    callbacks: bool = False  # MSDTC callbacks (core_services.msdtc_callbacks) are part of the allowed direction

    # -- sides
    def in_src(self, labels: dict[str, str]) -> bool:
        if self.src:
            return label_model.matches(labels, self.src)
        return not self.dst or not label_model.matches(labels, self.dst)

    def in_dst(self, labels: dict[str, str]) -> bool:
        if self.dst:
            return label_model.matches(labels, self.dst)
        return not self.src or not label_model.matches(labels, self.src)

    def value(self, labels: dict[str, str]) -> str | None:
        return labels.get(self.across) if self.across else None

    def blocks_pair(self, a: dict[str, str], b: dict[str, str]) -> bool:
        """Does the boundary cover traffic from labels ``a`` to labels ``b`` (any service)?"""
        if self.across:
            va, vb = a.get(self.across), b.get(self.across)
            if not va or not vb or va == vb:
                return False
        forward = self.in_src(a) and self.in_dst(b)
        if forward:
            return True
        return self.bidirectional and self.in_src(b) and self.in_dst(a)

    def side(self, labels: dict[str, str]) -> tuple[bool, bool, str | None]:
        """(in src, in dst, across value): everything ``blocks_pair`` needs, for deduplication."""
        return (self.in_src(labels), self.in_dst(labels), self.value(labels))

    def blocks_sides(self, a: tuple[bool, bool, str | None], b: tuple[bool, bool, str | None]) -> bool:
        """``blocks_pair`` on precomputed ``side`` tuples."""
        if self.across and (not a[2] or not b[2] or a[2] == b[2]):
            return False
        return (a[0] and b[1]) or (self.bidirectional and b[0] and a[1])

    def blocks_service(self, proto: Any, port: Any) -> bool:
        if not self.services:
            return True
        p = str(proto or "").lower()
        try:
            pt = int(port) if port is not None else None
        except (TypeError, ValueError):
            pt = None
        if pt is not None and pt < 0:
            pt = None
        for sp, lo, hi in self.services:
            if sp not in (p, "any") and p != "any":
                continue
            if lo is None or (pt is not None and lo <= pt <= (hi or lo)):
                return True
        return False

    def signature(self, labels: dict[str, str]) -> tuple[bool, bool, str | None] | None:
        """(in src, in dst, across value) for placement; None when the boundary can never involve it."""
        val = self.value(labels)
        if self.across and not val:
            return None
        s = self.in_src(labels) if (self.src or self.dst) else True
        d = self.in_dst(labels) if (self.src or self.dst) else True
        if not s and not d:
            return None
        return (s, d, val)

    def describe(self) -> str:
        parts = []
        if self.src or self.dst:
            arrow = "<->" if self.bidirectional else "->"
            parts.append(f"{label_model.describe_selector(self.src) if self.src else 'anything else'} {arrow} "
                         f"{label_model.describe_selector(self.dst) if self.dst else 'anything else'}")
        if self.across:
            parts.append(f"across different {self.across}")
        parts.append(", ".join(service_text(s) for s in self.services) if self.services else "all traffic")
        return "; ".join(parts)


def allows_callback(boundaries: list[Boundary], a: dict[str, str], b: dict[str, str]) -> bool:
    """Is an MSDTC callback ``a`` -> ``b`` an exception to the boundary that covers the pair? Not when a boundary
    without that exception covers it too."""
    covering = [x for x in boundaries if x.blocks_pair(a, b)]
    return any(x.callbacks for x in covering) and not any(
        not x.callbacks and x.blocks_service("tcp", 135) for x in covering)


def conflicts(sig_a: tuple | None, sig_b: tuple | None) -> bool:
    """May two placement signatures of the same boundary share a subnet? False = they may."""
    if sig_a is None or sig_b is None:
        return False
    sa, da, va = sig_a
    sb, db, vb = sig_b
    if va is not None or vb is not None:
        if va is None or vb is None or va == vb:
            return False
    return (sa and db) or (da and sb)


def parse(params: dict[str, Any] | None, name: str = "boundary") -> Boundary:
    """Validate and parse boundary params (raises BoundaryError)."""
    p = dict(params or {})
    src = _selector(p.get("src"), "src")
    dst = _selector(p.get("dst"), "dst")
    across = p.get("across")
    if across in ("", None):
        across = None
    else:
        across = label_model.norm_key(across)
        if not label_model.valid_key(across):
            raise BoundaryError(f"params.across: invalid label key {p.get('across')!r}")
    if not src and not dst and not across:
        raise BoundaryError("a boundary needs src, dst or across")
    raw_services = p.get("services") or []
    if isinstance(raw_services, str):
        raw_services = [x for x in re.split(r"[,\s]+", raw_services) if x]
    if not isinstance(raw_services, list):
        raise BoundaryError("params.services must be a list like ['tcp/445', 'udp/137-139']")
    services = [parse_service(s) for s in raw_services]
    return Boundary(name=name, src=src, dst=dst, across=across, services=services,
                    bidirectional=bool(p.get("bidirectional", True)))


def server_type_access(params: dict[str, Any] | None) -> dict[str, list[str]]:
    """Validated params of a ``server_type_access`` policy: ``{"from": [types], "to": [types]}``."""
    out: dict[str, list[str]] = {}
    for side in ("from", "to"):
        val = (params or {}).get(side)
        if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() for x in val):
            raise BoundaryError(f"params.{side} must be a list with at least one server type")
        out[side] = list(dict.fromkeys(x.strip() for x in val))
    both = [t for t in out["from"] if t in out["to"]]
    if both:
        raise BoundaryError(f"server type {both[0]!r} can't be on both sides")
    return out


def from_server_types(params: dict[str, Any] | None, name: str) -> Boundary:
    """``from`` may open connections to ``to``, never the other way: a one-way boundary ``to`` -> ``from``. Only the
    MSDTC connections of a SQL server to an application server get through."""
    p = server_type_access(params)
    return Boundary(name=name, src={"type": p["to"]}, dst={"type": p["from"]}, bidirectional=False, callbacks=True)


def normalise(params: dict[str, Any] | None) -> dict[str, Any]:
    """Validated params in canonical form (for storage)."""
    b = parse(params)
    out: dict[str, Any] = {"src": b.src, "dst": b.dst, "across": b.across,
                           "services": [service_text(s) for s in b.services], "bidirectional": b.bidirectional}
    return out
