"""Parser base class, registry and the shared record builder."""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Dict, Iterable, List, Optional, Type

from ..common import clean_fqdn, clean_ip, empty_to_none, normalize_action, normalize_protocol, port_value, to_int, url_port
from ..envelope import Envelope

REGISTRY: "OrderedDict[str, Type[Parser]]" = OrderedDict()


def register(cls):
    """Class decorator: add a parser to the registry (auto-detection order = priority, then registration)."""
    REGISTRY[cls.name] = cls
    return cls


class Context:
    """Options shared by all parsers for one run (filled from the CLI)."""

    def __init__(self, count_session_start: bool = False, asa_count_acl_permit: bool = False,
                 iptables_actions: Optional[List[tuple]] = None, iptables_default_action: str = "unknown",
                 mapping: Optional[dict] = None):
        self.count_session_start = count_session_start
        self.asa_count_acl_permit = asa_count_acl_permit
        default_ipt = [
            (r"(?i)block|drop|deny|reject|refuse", "deny"),
            (r"(?i)accept|allow|pass|permit", "allow"),
        ]
        self.iptables_actions = [(re.compile(rx), act) for rx, act in (iptables_actions or []) + default_ipt]
        self.iptables_default_action = iptables_default_action
        self.mapping = mapping or {}
        self.cache: Dict[str, object] = {}  # per-parser scratch space (e.g. ASA connection directions)


class Parser:
    """Base class. Subclasses set ``name``/``description``/``priority`` and implement detect + parse.

    ``detect`` must be cheap (substring checks); ``parse`` returns a list of canonical
    record dicts (possibly empty = recognised but not a countable traffic event).
    """

    name = "base"
    description = ""
    priority = 100  # lower = tried earlier in auto-detection

    def __init__(self, ctx: Context):
        self.ctx = ctx

    def detect(self, env: Envelope) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def parse(self, env: Envelope) -> List[dict]:  # pragma: no cover - interface
        raise NotImplementedError


def make_record(env: Envelope, src_ip, dst_ip, src_port=None, dst_port=None, protocol=None, action=None,
                bytes_=None, packets=None, connections=1, timestamp=None, **extra) -> Optional[dict]:
    """Build a canonical record; returns None when src/dst are not valid IPs.

    ``dst_fqdn`` / ``url`` (extra) name the destination host (SNI, HTTP Host, proxy, URL logs). With
    a valid name the destination IP may be missing: the record is then FQDN-only (see the server's
    egress view). ``fqdn_only=True`` marks records that only add a name to traffic another log
    already counts (URL logs next to traffic logs).
    """
    s, d = clean_ip(src_ip), clean_ip(dst_ip)
    url = empty_to_none(extra.get("url"))
    fqdn = clean_fqdn(extra.get("dst_fqdn")) or clean_fqdn(url)
    if d is None and fqdn is None:
        fqdn = clean_fqdn(dst_ip)  # a host name where the IP should be (Azure application rules)
    if not s or (not d and not fqdn):
        return None
    if dst_port in (None, "") and url:
        dst_port = url_port(url)
    proto = normalize_protocol(protocol)
    rec = {
        "src_ip": s,
        "dst_ip": d,
        "src_port": port_value(src_port),
        "dst_port": port_value(dst_port),
        "protocol": proto or "tcp",
        "action": action if action in ("allow", "deny", "unknown") else normalize_action(action),
        "connections": max(0, to_int(connections) if to_int(connections) is not None else 1),
        "bytes": max(0, to_int(bytes_) or 0),
        "packets": max(0, to_int(packets) or 0),
        "timestamp": timestamp or env.timestamp,
    }
    if proto in ("icmp", "ipv6-icmp"):
        rec["src_port"] = None
        rec["dst_port"] = None
    for key in ("src_hostname", "dst_hostname", "src_app", "dst_app", "src_zone", "dst_zone", "device", "rule",
                "application_hint"):
        val = empty_to_none(extra.get(key))
        if val is not None:
            rec[key] = val[:255]
    if fqdn:
        rec["dst_fqdn"] = fqdn
    if extra.get("fqdn_only"):
        rec["fqdn_only"] = True
    if "device" not in rec and env.host:
        rec["device"] = env.host
    return rec


def sum_ints(*values) -> Optional[int]:
    nums = [to_int(v) for v in values]
    nums = [n for n in nums if n is not None]
    return sum(nums) if nums else None


def build_parsers(ctx: Context, names: Optional[Iterable[str]] = None) -> List[Parser]:
    from . import load_all  # noqa: F401 - make sure built-in parsers are registered

    load_all()
    if names:
        missing = [n for n in names if n not in REGISTRY]
        if missing:
            raise KeyError("unknown format(s): %s (known: %s)" % (", ".join(missing), ", ".join(REGISTRY)))
        classes = [REGISTRY[n] for n in names]
    else:
        classes = sorted(REGISTRY.values(), key=lambda c: c.priority)
    return [cls(ctx) for cls in classes]
