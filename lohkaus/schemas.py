"""Canonical, source-agnostic flow record used for import and export.

Every exporter (syslog parsers, NetFlow collectors, cloud flow logs, CSV from a
spreadsheet...) produces records in this shape. Only ``src_ip`` and ``dst_ip``
are required; everything else has a sensible default.

CSV uses the same field names as column headers. NDJSON is one record per line.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

CANONICAL_FIELDS: list[str] = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "action",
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
    "dst_fqdn",
    "url",
    "fqdn_only",
]

Action = Literal["allow", "deny", "unknown"]


class FlowRecord(BaseModel):
    """One observed flow. Unknown fields, such as traffic counters of the source system, are ignored."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    src_ip: str
    # Required unless ``dst_fqdn`` or ``url`` is given (proxy / application-rule logs may name only a host).
    dst_ip: str | None = None
    src_port: int | None = None  # informational only; not part of the aggregation key
    dst_port: int | None = None  # None/-1 when not applicable (ICMP...)
    # Name (tcp/udp/icmp/...) or IANA number (6, 17, 1...). Normalised to lowercase name on import.
    protocol: str | int = "tcp"
    # Normalised on import: accept/allow/permit/pass/built/close -> allow; deny/drop/reject/block/teardown-denied -> deny
    action: str = "allow"
    # Without any of the three timestamps the import time is used.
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
    # FQDN of the destination as the client asked for it: TLS SNI, HTTP Host, proxy CONNECT host, an
    # application rule's target FQDN. Feeds the internet egress view (see analysis/egress.py).
    dst_fqdn: str | None = None
    url: str | None = None  # requested URL; its host is used when dst_fqdn is empty
    # True when the record is only FQDN evidence for traffic that another source already logs (proxy
    # or URL logs next to firewall traffic logs): it is stored for the egress view, not added to flows.
    fqdn_only: bool = False

    @model_validator(mode="after")
    def _need_destination(self) -> "FlowRecord":
        if not self.dst_ip and not self.dst_fqdn and not self.url:
            raise ValueError("dst_ip is required (or dst_fqdn / url for FQDN-only records)")
        return self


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
    # Raw NSX logs only, where ``received`` counts the flows found in the lines
    files: int | None = None
    log_lines: int | None = None
    skipped_lines: int | None = None  # not NSX firewall packet logs
    skipped_examples: list[str] | None = None
