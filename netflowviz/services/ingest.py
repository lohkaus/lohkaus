"""Normalise canonical flow records and upsert them (aggregated) into the database.

Designed for large imports (100k+ records): records are validated one by one,
aggregated in memory per batch, existing rows for the batch's keys are preloaded
in chunks, and new / changed rows are written with bulk INSERT / UPDATE.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError
from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from ..dbcompat import dialect_name, pair_in
from ..models import Application, DnsRecord, Endpoint, FqdnFlow, Flow, ImportBatch, Source
from ..schemas import FlowRecord, ImportResult
from .formats import _ParseError
from .fqdn import clean_fqdn, host_from_url, port_from_url
from .mapping import apply_mappings, load_matcher

BATCH_SIZE = 20_000
CHUNK = 400  # keys per preload query (2 bound params each for pairs; < 2100 params for SQL Server)
MAX_ERRORS = 50

PROTOCOL_NUMBERS = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmpv6"}
PROTOCOL_ALIASES = {
    "ipv6-icmp": "icmpv6",
    "icmp6": "icmpv6",
    "icmpv6": "icmpv6",
    "ipsec-esp": "esp",
    "ah": "51",
    "sctp": "sctp",
}

ALLOW_WORDS = {"allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed", "built", "close",
               "closed", "ok", "success", "teardown", "start", "end"}
DENY_WORDS = {"deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked", "teardown-denied",
              "reset-both", "reset-client", "reset-server", "discard", "discarded", "refused", "fail", "failed"}


def normalise_protocol(value: Any) -> str:
    if value is None or value == "":
        return "tcp"
    if isinstance(value, bool):
        raise ValueError("invalid protocol")
    if isinstance(value, int):
        return PROTOCOL_NUMBERS.get(value, str(value))
    text = str(value).strip().lower()
    if text.isdigit():
        return PROTOCOL_NUMBERS.get(int(text), str(int(text)))
    return PROTOCOL_ALIASES.get(text, text)[:16]


def normalise_action(value: Any) -> str:
    if value is None:
        return "allow"
    text = str(value).strip().lower()
    if not text:
        return "allow"
    if text in ALLOW_WORDS:
        return "allow"
    if text in DENY_WORDS:
        return "deny"
    if text.startswith(("deny", "drop", "reject", "block", "reset")):
        return "deny"
    if text.startswith(("allow", "accept", "permit", "pass")):
        return "allow"
    return "unknown"


def normalise_ip(value: str) -> str:
    """Return the canonical text form of an IP address; raises ValueError."""
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:  # IPv6 zone id
        text = text.split("%", 1)[0]
    return str(ipaddress.ip_address(text))


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _min(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if a <= b else b


def _max(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if a >= b else b


def _clean(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value[:limit] if value else None


def _error_text(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        parts = []
        for err in exc.errors()[:3]:
            loc = ".".join(str(x) for x in err.get("loc", ())) or "record"
            parts.append(f"{loc}: {err.get('msg')}")
        return "; ".join(parts)
    return str(exc)


class _Importer:
    def __init__(self, db: Session, source: str, source_kind: str):
        self.db = db
        self.default_source = (source or "default").strip() or "default"
        self.source_kind = source_kind or "generic"
        self.sources: dict[str, int] = {}
        self.apps: dict[str, int] = {}
        self.touched_ips: set[str] = set()
        self.received = 0
        self.imported = 0
        self.failed = 0
        self.errors: list[str] = []

    # -- lookups -----------------------------------------------------------------
    def source_id(self, name: str) -> int:
        sid = self.sources.get(name)
        if sid is None:
            src = self.db.scalar(select(Source).where(Source.name == name))
            if src is None:
                src = Source(name=name, kind=self.source_kind)
                self.db.add(src)
                self.db.flush()
            sid = self.sources[name] = src.id
        return sid

    def ensure_apps(self, names: set[str]) -> None:
        missing = [n for n in names if n not in self.apps]
        if not missing:
            return
        for i in range(0, len(missing), CHUNK):
            for app_id, name in self.db.execute(
                select(Application.id, Application.name).where(Application.name.in_(missing[i : i + CHUNK]))
            ):
                self.apps[name] = app_id
        new = [n for n in missing if n not in self.apps]
        if new:
            objs = [Application(name=n, tags={}) for n in new]
            self.db.add_all(objs)
            self.db.flush()
            for obj in objs:
                self.apps[obj.name] = obj.id

    def fail(self, index: int, message: str) -> None:
        self.failed += 1
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(f"record {index}: {message}")

    # -- main loop ---------------------------------------------------------------
    def run(self, records: Iterable[Any], batch_size: int) -> None:
        flows: dict[tuple, dict] = {}
        eps: dict[str, dict] = {}
        self.fqdn_flows: dict[tuple, dict] = {}
        pending = 0
        for raw in records:
            self.received += 1
            idx = self.received
            try:
                if isinstance(raw, _ParseError):
                    raise ValueError(raw.message)
                rec = raw if isinstance(raw, FlowRecord) else FlowRecord.model_validate(raw)
                src_ip = normalise_ip(rec.src_ip)
                dst_ip = normalise_ip(rec.dst_ip) if rec.dst_ip else None
                fqdn = clean_fqdn(rec.dst_fqdn) or host_from_url(rec.url)
                if dst_ip is None and fqdn is None:
                    raise ValueError("no dst_ip and no valid dst_fqdn / url host")
                protocol = normalise_protocol(rec.protocol)
                action = normalise_action(rec.action)
                port = rec.dst_port if rec.dst_port is not None and rec.dst_port >= 0 else -1
                if port < 0 and rec.url:
                    port = port_from_url(rec.url) or -1
                if port > 65535:
                    raise ValueError(f"dst_port out of range: {port}")
            except (ValidationError, ValueError, TypeError) as exc:
                self.fail(idx, _error_text(exc))
                continue

            first = as_utc(rec.first_seen) or as_utc(rec.timestamp) or as_utc(rec.last_seen)
            last = as_utc(rec.last_seen) or as_utc(rec.timestamp) or first
            source_name = (rec.source or self.default_source)[:200]
            counted = dst_ip is not None and not rec.fqdn_only
            if fqdn is not None:
                fkey = (source_name, src_ip, dst_ip or "", fqdn, protocol, port, action)
                fagg = self.fqdn_flows.get(fkey)
                if fagg is None:
                    fagg = self.fqdn_flows[fkey] = {"connections": 0, "bytes": 0, "flow_connections": 0,
                                                    "flow_bytes": 0, "first_seen": first, "last_seen": last}
                fagg["connections"] += rec.connections
                fagg["bytes"] += rec.bytes
                if counted:
                    fagg["flow_connections"] += rec.connections
                    fagg["flow_bytes"] += rec.bytes
                fagg["first_seen"] = _min(fagg["first_seen"], first)
                fagg["last_seen"] = _max(fagg["last_seen"], last)
            if not counted:
                # FQDN evidence only: keep the source host in the inventory, nothing goes to flows.
                ep = eps.setdefault(src_ip, {"hostname": None, "app": None, "first": first, "last": last})
                ep["first"], ep["last"] = _min(ep["first"], first), _max(ep["last"], last)
                if rec.src_app:
                    ep["app"] = _clean(rec.src_app, 200)
                self.imported += 1
                pending += 1
                if pending >= batch_size:
                    self.flush(flows, eps)
                    flows, eps, pending = {}, {}, 0
                continue
            key = (source_name, src_ip, dst_ip, protocol, port, action)
            agg = flows.get(key)
            if agg is None:
                flows[key] = {
                    "connections": rec.connections, "bytes": rec.bytes, "packets": rec.packets,
                    "first_seen": first, "last_seen": last,
                    "device": _clean(rec.device, 200), "rule": _clean(rec.rule, 200),
                    "src_zone": _clean(rec.src_zone, 64), "dst_zone": _clean(rec.dst_zone, 64),
                    "application_hint": _clean(rec.application_hint, 128),
                }
            else:
                agg["connections"] += rec.connections
                agg["bytes"] += rec.bytes
                agg["packets"] += rec.packets
                agg["first_seen"] = _min(agg["first_seen"], first)
                agg["last_seen"] = _max(agg["last_seen"], last)
                for field, val, limit in (("device", rec.device, 200), ("rule", rec.rule, 200),
                                          ("src_zone", rec.src_zone, 64), ("dst_zone", rec.dst_zone, 64),
                                          ("application_hint", rec.application_hint, 128)):
                    val = _clean(val, limit)
                    if val is not None:
                        agg[field] = val
            for ip, host, app in ((src_ip, rec.src_hostname, rec.src_app), (dst_ip, rec.dst_hostname, rec.dst_app)):
                ep = eps.get(ip)
                if ep is None:
                    eps[ip] = {"hostname": _clean(host, 255), "app": _clean(app, 200), "first": first, "last": last}
                else:
                    if host:
                        ep["hostname"] = _clean(host, 255)
                    if app:
                        ep["app"] = _clean(app, 200)
                    ep["first"] = _min(ep["first"], first)
                    ep["last"] = _max(ep["last"], last)
            self.imported += 1
            pending += 1
            if pending >= batch_size:
                self.flush(flows, eps)
                flows, eps, pending = {}, {}, 0
        if pending:
            self.flush(flows, eps)

    # -- writes ------------------------------------------------------------------
    def flush(self, flows: dict[tuple, dict], eps: dict[str, dict]) -> None:
        self._flush_flows(flows)
        self._flush_endpoints(eps)
        if self.fqdn_flows:
            self._flush_fqdn_flows(self.fqdn_flows)
            self.fqdn_flows = {}

    def _flush_fqdn_flows(self, items: dict[tuple, dict]) -> None:
        by_source: dict[int, dict[tuple, dict]] = {}
        for (source_name, *rest), agg in items.items():
            by_source.setdefault(self.source_id(source_name), {})[tuple(rest)] = agg
        dialect = dialect_name(self.db)
        inserts: list[dict] = []
        updates: list[dict] = []
        dns: dict[tuple[str, str], dict] = {}
        for sid, rows in by_source.items():
            existing: dict[tuple, tuple] = {}
            pairs = list({(k[0], k[1]) for k in rows})
            for i in range(0, len(pairs), CHUNK):
                stmt = select(
                    FqdnFlow.id, FqdnFlow.src_ip, FqdnFlow.dst_ip, FqdnFlow.fqdn, FqdnFlow.protocol,
                    FqdnFlow.dst_port, FqdnFlow.action, FqdnFlow.connections, FqdnFlow.bytes,
                    FqdnFlow.flow_connections, FqdnFlow.flow_bytes, FqdnFlow.first_seen, FqdnFlow.last_seen,
                ).where(FqdnFlow.source_id == sid,
                        pair_in(FqdnFlow.src_ip, FqdnFlow.dst_ip, pairs[i : i + CHUNK], dialect))
                for row in self.db.execute(stmt):
                    existing[tuple(row[1:7])] = row
            for key, agg in rows.items():
                if key[1]:
                    d = dns.setdefault((key[2], key[1]), {"hits": 0, "first": agg["first_seen"],
                                                          "last": agg["last_seen"]})
                    d["hits"] += agg["connections"]
                    d["first"], d["last"] = _min(d["first"], agg["first_seen"]), _max(d["last"], agg["last_seen"])
                row = existing.get(key)
                if row is None:
                    inserts.append({"source_id": sid, "src_ip": key[0], "dst_ip": key[1], "fqdn": key[2],
                                    "protocol": key[3], "dst_port": key[4], "action": key[5], **agg})
                else:
                    updates.append({
                        "id": row[0],
                        "connections": (row[7] or 0) + agg["connections"],
                        "bytes": (row[8] or 0) + agg["bytes"],
                        "flow_connections": (row[9] or 0) + agg["flow_connections"],
                        "flow_bytes": (row[10] or 0) + agg["flow_bytes"],
                        "first_seen": _min(as_utc(row[11]), agg["first_seen"]),
                        "last_seen": _max(as_utc(row[12]), agg["last_seen"]),
                    })
        if inserts:
            self.db.execute(insert(FqdnFlow), inserts)
        if updates:
            self.db.execute(update(FqdnFlow), updates)
        if dns:
            upsert_dns(self.db, dns, origin="observed")

    def _flush_flows(self, flows: dict[tuple, dict]) -> None:
        by_source: dict[int, dict[tuple, dict]] = {}
        for (source_name, *rest), agg in flows.items():
            by_source.setdefault(self.source_id(source_name), {})[tuple(rest)] = agg

        inserts: list[dict] = []
        updates: list[dict] = []
        dialect = dialect_name(self.db)
        for sid, items in by_source.items():
            existing: dict[tuple, tuple] = {}
            pairs = list({(k[0], k[1]) for k in items})
            for i in range(0, len(pairs), CHUNK):
                stmt = select(
                    Flow.id, Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action,
                    Flow.connections, Flow.bytes, Flow.packets, Flow.first_seen, Flow.last_seen,
                ).where(Flow.source_id == sid, pair_in(Flow.src_ip, Flow.dst_ip, pairs[i : i + CHUNK], dialect))
                for row in self.db.execute(stmt):
                    existing[(row[1], row[2], row[3], row[4], row[5])] = row
            for key, agg in items.items():
                row = existing.get(key)
                if row is None:
                    inserts.append({"source_id": sid, "src_ip": key[0], "dst_ip": key[1], "protocol": key[2],
                                    "dst_port": key[3], "action": key[4], **agg})
                else:
                    upd = {
                        "id": row[0],
                        "connections": (row[6] or 0) + agg["connections"],
                        "bytes": (row[7] or 0) + agg["bytes"],
                        "packets": (row[8] or 0) + agg["packets"],
                        "first_seen": _min(as_utc(row[9]), agg["first_seen"]),
                        "last_seen": _max(as_utc(row[10]), agg["last_seen"]),
                    }
                    for field in ("device", "rule", "src_zone", "dst_zone", "application_hint"):
                        if agg[field] is not None:
                            upd[field] = agg[field]
                    updates.append(upd)
        if inserts:
            self.db.execute(insert(Flow), inserts)
        if updates:
            # Group by key set: bulk UPDATE by primary key needs uniform dicts.
            groups: dict[tuple, list[dict]] = {}
            for u in updates:
                groups.setdefault(tuple(sorted(u)), []).append(u)
            for group in groups.values():
                self.db.execute(update(Flow), group)

    def _flush_endpoints(self, eps: dict[str, dict]) -> None:
        self.ensure_apps({e["app"] for e in eps.values() if e["app"]})
        ips = list(eps)
        existing: dict[str, tuple] = {}
        for i in range(0, len(ips), CHUNK * 2):
            for row in self.db.execute(
                select(Endpoint.id, Endpoint.ip, Endpoint.hostname, Endpoint.application_id,
                       Endpoint.first_seen, Endpoint.last_seen).where(Endpoint.ip.in_(ips[i : i + CHUNK * 2]))
            ):
                existing[row[1]] = row
        inserts: list[dict] = []
        updates: list[dict] = []
        for ip, e in eps.items():
            app_id = self.apps.get(e["app"]) if e["app"] else None
            row = existing.get(ip)
            if row is None:
                inserts.append({"ip": ip, "hostname": e["hostname"], "application_id": app_id,
                                "current_subnet": None, "external": False, "tags": {},
                                "first_seen": e["first"], "last_seen": e["last"]})
            else:
                updates.append({
                    "id": row[0],
                    "hostname": e["hostname"] or row[2],
                    "application_id": app_id if app_id is not None else row[3],
                    "first_seen": _min(as_utc(row[4]), e["first"]),
                    "last_seen": _max(as_utc(row[5]), e["last"]),
                })
            self.touched_ips.add(ip)
        if inserts:
            self.db.execute(insert(Endpoint), inserts)
        if updates:
            self.db.execute(update(Endpoint), updates)


def upsert_dns(db: Session, items: dict[tuple[str, str], dict], origin: str = "dns") -> int:
    """Add IP -> name evidence: ``{(fqdn, ip): {"hits", "first", "last"}}``. Returns rows written."""
    keys = list(items)
    existing: dict[tuple[str, str], tuple] = {}
    dialect = dialect_name(db)
    for i in range(0, len(keys), CHUNK):
        stmt = select(DnsRecord.id, DnsRecord.fqdn, DnsRecord.ip, DnsRecord.hits, DnsRecord.first_seen,
                      DnsRecord.last_seen).where(pair_in(DnsRecord.fqdn, DnsRecord.ip, keys[i : i + CHUNK], dialect))
        for row in db.execute(stmt):
            existing[(row[1], row[2])] = row
    inserts, updates = [], []
    for key, v in items.items():
        row = existing.get(key)
        if row is None:
            inserts.append({"fqdn": key[0], "ip": key[1], "hits": v.get("hits", 1), "origin": origin,
                            "first_seen": v.get("first"), "last_seen": v.get("last")})
        else:
            updates.append({"id": row[0], "hits": (row[3] or 0) + v.get("hits", 1),
                            "first_seen": _min(as_utc(row[4]), v.get("first")),
                            "last_seen": _max(as_utc(row[5]), v.get("last"))})
    if inserts:
        db.execute(insert(DnsRecord), inserts)
    if updates:
        db.execute(update(DnsRecord), updates)
    return len(inserts) + len(updates)


def ingest_records(
    db: Session,
    records: Iterable[Any],
    source: str = "default",
    source_kind: str = "generic",
    fmt: str = "json",
    batch_size: int = BATCH_SIZE,
    commit: bool = True,
) -> ImportResult:
    """Validate, normalise and upsert records. Invalid records are skipped and reported."""
    imp = _Importer(db, source, source_kind)
    default_sid = imp.source_id(imp.default_source)
    imp.run(records, batch_size)
    if imp.touched_ips:
        apply_mappings(db, overwrite=False, ips=imp.touched_ips, matcher=load_matcher(db))
    batch = ImportBatch(
        source_id=default_sid, format=fmt, received=imp.received, imported=imp.imported,
        failed=imp.failed, errors=imp.errors,
    )
    db.add(batch)
    db.flush()
    if commit:
        db.commit()
    db.expire_all()
    return ImportResult(
        batch_id=batch.id, source=imp.default_source, received=imp.received, imported=imp.imported,
        failed=imp.failed, errors=imp.errors,
    )
