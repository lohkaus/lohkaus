"""Line -> envelope -> parser -> filters -> aggregation."""

from __future__ import annotations

import ipaddress
import logging
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence

from . import CANONICAL_FIELDS
from .common import iso, to_utc
from .envelope import parse_envelope
from .parsers.base import Parser

log = logging.getLogger("syslog_exporter")


class ParserStats:
    __slots__ = ("matched", "skipped", "records", "errors")

    def __init__(self):
        self.matched = 0  # lines recognised by the parser
        self.skipped = 0  # recognised, but no countable traffic record (built, start, non-traffic...)
        self.records = 0  # records produced (before filters / aggregation)
        self.errors = 0  # parser raised an exception

    def as_dict(self):
        return {"matched": self.matched, "skipped": self.skipped, "records": self.records, "errors": self.errors}


class Filters:
    def __init__(self, include_cidrs: Sequence[str] = (), exclude_cidrs: Sequence[str] = (),
                 since: Optional[datetime] = None, until: Optional[datetime] = None):
        self.include = [ipaddress.ip_network(c, strict=False) for c in include_cidrs]
        self.exclude = [ipaddress.ip_network(c, strict=False) for c in exclude_cidrs]
        self.since = since
        self.until = until

    @staticmethod
    def _in(ip: Optional[str], nets) -> bool:
        if not ip:  # FQDN-only record (proxy / application rule log without the server IP)
            return False
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in nets)

    def accept(self, rec: dict) -> bool:
        if self.exclude and (self._in(rec["src_ip"], self.exclude) or self._in(rec["dst_ip"], self.exclude)):
            return False
        if self.include and not (self._in(rec["src_ip"], self.include) or self._in(rec["dst_ip"], self.include)):
            return False
        ts = rec.get("timestamp")
        if ts is not None:
            if self.since is not None and ts < self.since:
                return False
            if self.until is not None and ts > self.until:
                return False
        return True


class Aggregator:
    """Group records by (src_ip, dst_ip, protocol, dst_port, action, dst_fqdn, fqdn_only[, src_port])."""

    def __init__(self, ignore_src_port: bool = True):
        self.ignore_src_port = ignore_src_port
        self.flows: "OrderedDict[tuple, dict]" = OrderedDict()

    def add(self, rec: dict) -> None:
        key = (rec["src_ip"], rec.get("dst_ip"), rec["protocol"], rec.get("dst_port"), rec["action"],
               rec.get("dst_fqdn"), rec.get("fqdn_only"))
        if not self.ignore_src_port:
            key += (rec.get("src_port"),)
        ts = rec.get("timestamp")
        cur = self.flows.get(key)
        if cur is None:
            cur = dict(rec)
            cur.pop("timestamp", None)
            if self.ignore_src_port:
                cur["src_port"] = None
            cur["first_seen"] = ts
            cur["last_seen"] = ts
            self.flows[key] = cur
            return
        cur["connections"] += rec.get("connections", 1)
        cur["bytes"] += rec.get("bytes", 0)
        cur["packets"] += rec.get("packets", 0)
        if ts is not None:
            if cur["first_seen"] is None or ts < cur["first_seen"]:
                cur["first_seen"] = ts
            if cur["last_seen"] is None or ts >= cur["last_seen"]:
                cur["last_seen"] = ts
        for k in ("device", "rule", "src_zone", "dst_zone", "application_hint", "src_hostname", "dst_hostname",
                  "src_app", "dst_app"):
            if rec.get(k):
                cur[k] = rec[k]

    def __len__(self):
        return len(self.flows)

    def drain(self) -> List[dict]:
        out = list(self.flows.values())
        self.flows = OrderedDict()
        return out


def to_output(rec: dict) -> dict:
    """Canonical dict with ISO timestamps, only canonical keys, None dropped."""
    out = {}
    for k in CANONICAL_FIELDS:
        v = rec.get(k)
        if v is None:
            continue
        out[k] = iso(v) if isinstance(v, datetime) else v
    return out


class Pipeline:
    def __init__(self, parsers: List[Parser], filters: Optional[Filters] = None, aggregate: bool = True,
                 ignore_src_port: bool = True, assume_tz=timezone.utc, sample_limit: Optional[int] = None,
                 reference: Optional[datetime] = None, forced: bool = False):
        self.parsers = parsers
        self.forced = forced  # --format given: try only these parsers, without detection
        self.filters = filters or Filters()
        self.aggregate = aggregate
        self.assume_tz = assume_tz
        self.sample_limit = sample_limit
        self.reference = reference
        self.aggregator = Aggregator(ignore_src_port)
        self.pending: List[dict] = []  # used when not aggregating
        self.stats: Dict[str, ParserStats] = {p.name: ParserStats() for p in parsers}
        self.lines = 0
        self.unmatched = 0
        self.filtered = 0
        self.records = 0
        self.unique_keys = set() if not aggregate else None
        self.emitted = 0
        self._now: Optional[datetime] = None

    @property
    def limit_reached(self) -> bool:
        return self.sample_limit is not None and self.records >= self.sample_limit

    def feed(self, line: str) -> None:
        if not line.strip() or line.startswith("#"):
            return
        self.lines += 1
        if self.limit_reached:
            return
        if self.reference is not None:
            ref = self.reference
        else:
            if self._now is None or self.lines % 10000 == 0:
                self._now = datetime.now(self.assume_tz).replace(tzinfo=None)
            ref = self._now
        env = parse_envelope(line, ref)
        for parser in self.parsers:
            if not self.forced and not parser.detect(env):
                continue
            st = self.stats[parser.name]
            try:
                recs = parser.parse(env)
            except Exception as exc:  # a malformed line must never stop the export
                st.errors += 1
                log.debug("%s parser failed on line %d: %s", parser.name, self.lines, exc)
                recs = []
            if not recs and self.forced:
                continue
            st.matched += 1
            if not recs:
                st.skipped += 1
            for rec in recs:
                st.records += 1
                self._accept(rec)
            return
        self.unmatched += 1
        log.debug("unmatched line %d: %.200s", self.lines, line)

    def feed_many(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.feed(line)

    def _accept(self, rec: dict) -> None:
        rec["timestamp"] = to_utc(rec.get("timestamp"), self.assume_tz)
        if not self.filters.accept(rec):
            self.filtered += 1
            return
        if self.limit_reached:
            return
        self.records += 1
        if self.aggregate:
            self.aggregator.add(rec)
        else:
            out = dict(rec)
            out["first_seen"] = out["last_seen"] = out.get("timestamp")
            self.unique_keys.add((rec["src_ip"], rec.get("dst_ip"), rec["protocol"], rec.get("dst_port"),
                                  rec["action"], rec.get("dst_fqdn")))
            self.pending.append(out)

    def pending_count(self) -> int:
        return len(self.aggregator) if self.aggregate else len(self.pending)

    def drain(self) -> List[dict]:
        if self.aggregate:
            recs = self.aggregator.drain()
        else:
            recs, self.pending = self.pending, []
        self.emitted += len(recs)
        return [to_output(r) for r in recs]

    def summary(self) -> dict:
        unique = len(self.aggregator) + self.emitted if self.aggregate else len(self.unique_keys)
        return {
            "lines": self.lines,
            "unmatched": self.unmatched,
            "records": self.records,
            "filtered": self.filtered,
            "unique_flows": unique,
            "emitted": self.emitted,
            "parsers": {name: st.as_dict() for name, st in self.stats.items() if st.matched or st.errors},
        }
