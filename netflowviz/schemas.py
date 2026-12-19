"""Canonical, source-agnostic flow record used for import and export.

Every exporter (syslog parsers, NetFlow collectors, cloud flow logs, CSV from a
spreadsheet...) produces records in this shape. Only ``src_ip`` and ``dst_ip``
are required; everything else has a sensible default.

CSV uses the same field names as column headers. NDJSON is one record per line.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CANONICAL_FIELDS: list[str] = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "action",
    "connections",
    "bytes",
    "packets",
    "first_seen",
    "last_seen",
    "timestamp",
    "src_hostname",
    "dst_hostname",
    "src_app",
    "dst_app",
    "src_zone",
    "dst_zone",
    "device",
    "rule",
    "application_hint",
    "source",
]

Action = Literal["allow", "deny", "unknown"]


class FlowRecord(BaseModel):
    """One observed flow (or an already-aggregated set of identical flows)."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    src_ip: str
    dst_ip: str
    src_port: int | None = None  # informational only; not part of the aggregation key
    dst_port: int | None = None  # None/-1 when not applicable (ICMP...)
    # Name (tcp/udp/icmp/...) or IANA number (6, 17, 1...). Normalised to lowercase name on import.
    protocol: str | int = "tcp"
    # Normalised on import: accept/allow/permit/pass/built/close -> allow; deny/drop/reject/block/teardown-denied -> deny
    action: str = "allow"
    connections: int = Field(default=1, ge=0)  # number of sessions this record represents
    bytes: int = Field(default=0, ge=0)
    packets: int = Field(default=0, ge=0)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    timestamp: datetime | None = None  # single event time; used for first/last_seen when those are absent
    src_hostname: str | None = None
    dst_hostname: str | None = None
    src_app: str | None = None  # application name -> auto-creates Application and maps endpoint
    dst_app: str | None = None
    src_zone: str | None = None  # firewall zone/interface name as seen by the source system
    dst_zone: str | None = None
    device: str | None = None  # firewall / exporter hostname
    rule: str | None = None  # matching firewall rule / policy name
    application_hint: str | None = None  # L7 app id from the source (e.g. "ssl", "ms-sql")
    source: str | None = None  # overrides the import-level source name for this record


class ImportRequest(BaseModel):
    source: str = "default"
    source_kind: str = "generic"
    flows: list[FlowRecord]


class ImportResult(BaseModel):
    batch_id: int
    source: str
    received: int
    imported: int
    failed: int
    errors: list[str] = []  # first 50 error messages, "record N: reason"
