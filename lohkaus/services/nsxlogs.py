"""Raw VMware NSX firewall packet logs, exported from Aria Operations for Logs as JSON Lines.

One Aria event per line, the log line in ``text`` and epoch milliseconds in ``timestamp``. Log formats (NSX-V 6.x,
NSX-T 3.x and NSX 4.x, distributed and gateway firewall; a syslog header may come first)::

    2c8e1a4f INET match PASS 3001 IN 60 TCP 10.10.0.11/52000->10.20.0.5/8080 S
    b6507827 INET match PASS mainrs/1024 IN 52 TCP 192.168.4.3/49627->192.168.4.4/49153 SEW
    028cd586 INET match DROP mainrs/1027 IN 36 PROTO 2 0.0.0.0->224.0.0.1
    2c8e1a4f INET TERM 3001 IN TCP FIN 10.10.0.11/52000->10.20.0.5/8080 12/10 1500/9000
    <1 55f1af2f:b0e05913> INET reason-match PASS 1005 OUT 60 TCP 1.1.1.10/45120->91.189.92.38/443 S
    <1 55f1af2f:b0e05913> INET TERM PASS 1005 IN UDP 40.40.40.10/60613->1.1.1.10/42917

The same flow is logged over and over, so lines are merged here, before the much slower record validation.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

MAX_EXAMPLES = 3
MAX_FLOWS = 500_000  # flows held in memory before they are handed on

_HEAD_RE = re.compile(
    r"\bINET6?\s+(?:(?:reason-)?match\s+(?P<action>[A-Z_]+)|TERM(?:\s+(?P<term>PASS|DROP|REJECT))?)\s+"
    r"(?:\S+/)?(?P<rule>\d+)\s+(?:IN|OUT)\s+(?:\d+\s+)?"
    r"(?:PROTO\s+(?P<number>\d+)|(?P<proto>[A-Za-z][\w-]*))\s")
_TUPLE_RE = re.compile(
    r"\s([0-9a-fA-F:.]+)(?:/\d+)?->([0-9a-fA-F:.]+)(?:/(\d+))?(?=\s|$)")
_ACTIONS = {"PASS": "allow", "DROP": "deny", "REJECT": "deny", None: "allow"}  # None: TERM without an action
MAX_MS = 4_102_444_800_000  # year 2100
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def is_aria_event(line: bytes | str) -> bool:
    """True for a line of an Aria Operations for Logs export (and not a canonical flow record)."""
    try:
        event = json.loads(line)
    except ValueError:
        return False
    return isinstance(event, dict) and isinstance(event.get("text"), str) and "src_ip" not in event


def _device(event: dict) -> str | None:
    for field in event.get("fields") or ():
        if isinstance(field, dict) and field.get("name") == "hostname":
            return str(field.get("content") or "") or None
    return str(event.get("source") or "") or None


def _time(ms: int | None) -> datetime | None:
    return _EPOCH + timedelta(milliseconds=ms) if ms else None


class NsxLog:
    """Merges log lines into one canonical record per flow and counts what it read."""

    def __init__(self) -> None:
        self.lines = 0
        self.skipped = 0  # lines that are not NSX firewall packet logs
        self.examples: list[str] = []
        self._flows: dict[tuple, list] = {}  # flow -> [first ms, last ms, rule, device]

    def add(self, lines: Iterable[bytes]) -> Iterator[dict[str, Any]]:
        """Read lines; yields records only when too many flows are waiting (see :meth:`flush` for the rest)."""
        flows = self._flows
        for line in lines:
            if line.isspace():
                continue
            self.lines += 1
            try:
                event = json.loads(line)
                text = event["text"]
                head = _HEAD_RE.search(text)
                ms = int(event.get("timestamp") or 0)
                if not 0 < ms < MAX_MS:
                    ms = 0  # unknown: the import time is used
            except (ValueError, TypeError, KeyError, AttributeError):
                self._skip(line.decode("utf-8", "replace"))
                continue
            addresses = _TUPLE_RE.search(text, head.end() - 1) if head else None
            if addresses is None:
                self._skip(text)
                continue
            action = _ACTIONS.get(head["action"] or head["term"])
            if action is None:  # NAT, PUNT, ... are not traffic decisions
                continue
            key = (*addresses.groups(), head["number"] or head["proto"], action)
            flow = flows.get(key)
            if flow is None:
                if len(flows) >= MAX_FLOWS:
                    yield from self.flush()
                flows[key] = [ms, ms, head["rule"], _device(event)]
            elif ms > flow[1]:
                flow[1:] = ms, head["rule"], _device(event)
            elif 0 < ms < flow[0]:
                flow[0] = ms

    def flush(self) -> Iterator[dict[str, Any]]:
        for (src, dst, port, proto, action), (first, last, rule, device) in self._flows.items():
            yield {"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto, "action": action, "rule": rule,
                   "device": device, "first_seen": _time(first), "last_seen": _time(last)}
        self._flows.clear()

    def _skip(self, text: str) -> None:
        self.skipped += 1
        if len(self.examples) < MAX_EXAMPLES:
            self.examples.append(text.strip()[:300])
