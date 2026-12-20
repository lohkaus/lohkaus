"""Akvorado as a flow source.

`Akvorado <https://github.com/akvorado/akvorado>`_ collects NetFlow / IPFIX / sFlow from
routers and switches, enriches it and stores it in ClickHouse. Instead of running our
own collector we read its raw ``flows`` table over the ClickHouse HTTP interface and
import the result as canonical flow records (source kind ``akvorado``).

One query per time window does the heavy lifting inside ClickHouse:

* **Direction folding.** NetFlow is one-way, so each conversation shows up twice. For
  TCP / UDP / SCTP a record whose source port is lower than its destination port is
  treated as the reply and flipped, so the server side (the lower port) ends up as
  ``dst_ip`` / ``dst_port`` and every conversation is one edge.
* **Sampling.** ``Bytes`` and ``Packets`` are multiplied by ``SamplingRate`` (as
  Akvorado's console does). ``connections`` is the number of request-direction flow
  records, an estimate only: NetFlow has no session count.
* **Action.** IPFIX ``forwardingStatus`` 128-191 (dropped) -> ``deny``, 192-255
  (consumed by the device) -> ``unknown``, everything else (forwarded, or not
  reported = 0) -> ``allow``.
* ``ExporterName`` -> ``device``; optionally ``SrcNetName`` / ``DstNetName`` (Akvorado's
  ``networks`` attribute) -> ``src_app`` / ``dst_app`` or ``src_zone`` / ``dst_zone``.

Only the raw table has addresses and ports; Akvorado keeps it 15 days by default.
Imports are incremental: without ``since`` the window starts at the newest
``last_seen`` already stored for the source, so repeated runs do not double counters.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Flow, Source
from ..schemas import ImportResult
from .ingest import as_utc, ingest_records

SOURCE_KIND = "akvorado"
NETNAME_MODES = ("none", "app", "zone")
DEFAULT_LOOKBACK = timedelta(hours=24)
# ClickHouse inserts arrive in batches; leave the newest minute for the next run.
SETTLE = timedelta(minutes=1)
MAX_ROWS = 500_000
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class AkvoradoError(RuntimeError):
    pass


@dataclass(frozen=True)
class ClickHouseConfig:
    url: str
    user: str = ""
    password: str = field(default="", repr=False)
    database: str = "default"
    table: str = "flows"
    timeout: float = 120.0

    @classmethod
    def from_settings(cls, settings: Any) -> "ClickHouseConfig | None":
        if not settings.akvorado_clickhouse_url:
            return None
        return cls(
            url=settings.akvorado_clickhouse_url,
            user=settings.akvorado_clickhouse_user,
            password=settings.akvorado_clickhouse_password,
            database=settings.akvorado_clickhouse_database or "default",
        )


def build_query(database: str = "default", table: str = "flows", max_rows: int = MAX_ROWS) -> str:
    """Aggregating query; ``{since:DateTime}`` / ``{until:DateTime}`` are ClickHouse query parameters."""
    for ident in (database, table):
        if not _IDENT.match(ident):
            raise AkvoradoError(f"invalid ClickHouse identifier {ident!r}")
    return f"""
SELECT
    replaceRegexpOne(toString(if(rev, DstAddr, SrcAddr)), '^::ffff:', '') AS src_ip,
    replaceRegexpOne(toString(if(rev, SrcAddr, DstAddr)), '^::ffff:', '') AS dst_ip,
    Proto AS protocol,
    if(ported, toInt32(if(rev, SrcPort, DstPort)), -1) AS dst_port,
    multiIf(ForwardingStatus BETWEEN 128 AND 191, 'deny', ForwardingStatus >= 192, 'unknown', 'allow') AS action,
    ExporterName AS device,
    any(if(rev, DstNetName, SrcNetName)) AS src_net,
    any(if(rev, SrcNetName, DstNetName)) AS dst_net,
    greatest(countIf(NOT rev), 1) AS connections,
    sum(Bytes * SamplingRate) AS bytes,
    sum(Packets * SamplingRate) AS packets,
    formatDateTime(min(TimeReceived), '%Y-%m-%dT%H:%i:%SZ', 'UTC') AS first_seen,
    formatDateTime(max(TimeReceived), '%Y-%m-%dT%H:%i:%SZ', 'UTC') AS last_seen
FROM (
    SELECT TimeReceived, SrcAddr, DstAddr, SrcPort, DstPort, Proto, Bytes, Packets, SamplingRate,
           ForwardingStatus, ExporterName, SrcNetName, DstNetName,
           Proto IN (6, 17, 132) AS ported,
           ported AND SrcPort != 0 AND SrcPort < DstPort AS rev
    FROM {database}.{table}
    WHERE TimeReceived > {{since:DateTime}} AND TimeReceived <= {{until:DateTime}}
)
GROUP BY src_ip, dst_ip, protocol, dst_port, action, device
ORDER BY bytes DESC
LIMIT {int(max_rows)}
FORMAT JSONEachRow
""".strip()


def _ch_time(dt: datetime) -> str:
    return as_utc(dt).strftime("%Y-%m-%d %H:%M:%S")


def fetch_rows(
    cfg: ClickHouseConfig, since: datetime, until: datetime, max_rows: int = MAX_ROWS,
    client: httpx.Client | None = None,
) -> list[dict]:
    """Run the aggregating query and return its rows (dicts)."""
    params = {"param_since": _ch_time(since), "param_until": _ch_time(until), "readonly": "1",
              "session_timezone": "UTC"}
    headers = {}
    if cfg.user:
        headers["X-ClickHouse-User"] = cfg.user
        headers["X-ClickHouse-Key"] = cfg.password
    query = build_query(cfg.database, cfg.table, max_rows)
    own = client is None
    client = client or httpx.Client(timeout=cfg.timeout)
    try:
        r = client.post(cfg.url + "/", params=params, content=query.encode(), headers=headers)
    except httpx.HTTPError as exc:
        raise AkvoradoError(f"cannot reach ClickHouse at {cfg.url}: {exc.__class__.__name__}") from exc
    finally:
        if own:
            client.close()
    if r.status_code != 200:
        raise AkvoradoError(f"ClickHouse answered HTTP {r.status_code}: {r.text.strip()[:300]}")
    rows = []
    for line in r.text.splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError as exc:
                raise AkvoradoError(f"unexpected ClickHouse output: {line[:120]!r}") from exc
    return rows


def rows_to_records(rows: list[dict], netname_as: str = "none") -> Iterator[dict]:
    """Aggregated query rows -> canonical flow records."""
    if netname_as not in NETNAME_MODES:
        raise AkvoradoError(f"netname_as must be one of {', '.join(NETNAME_MODES)}")
    for row in rows:
        rec: dict[str, Any] = {
            "src_ip": row.get("src_ip"),
            "dst_ip": row.get("dst_ip"),
            "protocol": row.get("protocol"),
            "dst_port": int(row.get("dst_port") if row.get("dst_port") is not None else -1),
            "action": row.get("action") or "allow",
            "connections": int(row.get("connections") or 1),
            "bytes": int(row.get("bytes") or 0),
            "packets": int(row.get("packets") or 0),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
        }
        if row.get("device"):
            rec["device"] = row["device"]
        if netname_as != "none":
            for side in ("src", "dst"):
                name = (row.get(f"{side}_net") or "").strip()
                if name:
                    rec[f"{side}_{netname_as}"] = name
        yield rec


def last_imported(db: Session, source: str) -> datetime | None:
    sid = db.scalar(select(Source.id).where(Source.name == source))
    if sid is None:
        return None
    return as_utc(db.scalar(select(func.max(Flow.last_seen)).where(Flow.source_id == sid)))


def resolve_window(
    db: Session, source: str, since: datetime | None, until: datetime | None, lookback: timedelta = DEFAULT_LOOKBACK,
) -> tuple[datetime, datetime]:
    until = as_utc(until) if until else datetime.now(timezone.utc) - SETTLE
    if since is None:
        since = last_imported(db, source) or (until - lookback)
    since = as_utc(since)
    if since >= until:
        raise AkvoradoError(f"nothing to import: window start {since.isoformat()} is not before {until.isoformat()}")
    return since, until


def import_from_akvorado(
    db: Session,
    cfg: ClickHouseConfig,
    source: str = "akvorado",
    since: datetime | None = None,
    until: datetime | None = None,
    lookback: timedelta = DEFAULT_LOOKBACK,
    netname_as: str = "none",
    max_rows: int = MAX_ROWS,
    client: httpx.Client | None = None,
) -> tuple[ImportResult, dict]:
    """Fetch one window from Akvorado and import it. Returns (import result, window info)."""
    since, until = resolve_window(db, source, since, until, lookback)
    rows = fetch_rows(cfg, since, until, max_rows, client)
    result = ingest_records(db, rows_to_records(rows, netname_as), source=source, source_kind=SOURCE_KIND,
                            fmt=SOURCE_KIND)
    info = {"since": since.isoformat(), "until": until.isoformat(), "rows": len(rows),
            "truncated": len(rows) >= max_rows, "sampled": True}
    return result, info


__all__ = [
    "AkvoradoError", "ClickHouseConfig", "NETNAME_MODES", "SOURCE_KIND", "build_query", "fetch_rows",
    "import_from_akvorado", "resolve_window", "rows_to_records",
]
