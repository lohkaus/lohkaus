"""Parse and serialise canonical flow records (CSV / NDJSON / JSON).

Parsing returns plain dicts; validation and normalisation happen in
:mod:`lohkaus.services.ingest`. Empty CSV cells are dropped so the
``FlowRecord`` defaults apply.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any

from ..schemas import CANONICAL_FIELDS

FORMATS = ("csv", "ndjson", "json")

# Fields produced on export (``timestamp`` is import-only: first/last_seen carry the window).
# The FQDN fields live in the egress tables, not on aggregated flows.
EXPORT_FIELDS: list[str] = [f for f in CANONICAL_FIELDS
                            if f not in ("timestamp", "src_port", "dst_fqdn", "url", "fqdn_only")]

MEDIA_TYPES = {
    "csv": "text/csv",
    "ndjson": "application/x-ndjson",
    "json": "application/json",
}


class FormatError(ValueError):
    """Raised when a payload cannot be parsed in the requested format."""


def detect_format(filename: str | None = None, content: bytes | str | None = None) -> str:
    """Guess the format from the file extension, then by sniffing the content."""
    if filename:
        name = filename.lower()
        for suffix, fmt in ((".ndjson", "ndjson"), (".jsonl", "ndjson"), (".json", "json"), (".csv", "csv")):
            if name.endswith(suffix):
                return fmt
    if content is None:
        return "json"
    if isinstance(content, bytes):
        content = content[:65536].decode("utf-8", errors="replace")
    head = content.lstrip("\ufeff \t\r\n")
    if head.startswith("["):
        return "json"
    if head.startswith("{"):
        first_line = head.split("\n", 1)[0].strip()
        try:
            obj = json.loads(first_line)
        except ValueError:
            return "json"  # pretty-printed object, e.g. {"flows": [...]}
        if isinstance(obj, dict) and "flows" in obj:
            return "json"
        return "ndjson"
    return "csv"


def _to_text(data: bytes | str) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8-sig", errors="replace")
    return data.lstrip("\ufeff")


def csv_delimiter(text: str) -> str:
    """``,`` or ``;`` (Excel in many European locales): the one that splits the header row into more columns."""
    return max(",;", key=lambda d: len(next(csv.reader(io.StringIO(text), delimiter=d), [])))


def parse_csv(data: bytes | str) -> Iterator[dict[str, Any]]:
    text = _to_text(data)
    reader = csv.DictReader(io.StringIO(text), delimiter=csv_delimiter(text))
    if reader.fieldnames is None:
        return
    reader.fieldnames = [(f or "").strip().lower() for f in reader.fieldnames]
    for row in reader:
        yield {k: v.strip() for k, v in row.items() if k and isinstance(v, str) and v.strip() != ""}


def parse_ndjson(data: bytes | str) -> Iterator[Any]:
    for lineno, line in enumerate(_to_text(data).splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except ValueError as exc:
            # Yield a marker so the ingest layer reports it as a failed record.
            yield _ParseError(f"line {lineno}: invalid JSON ({exc.msg})")


def parse_json(data: bytes | str) -> list[Any]:
    try:
        obj = json.loads(_to_text(data))
    except ValueError as exc:
        raise FormatError(f"invalid JSON: {exc}") from exc
    if isinstance(obj, dict):
        if isinstance(obj.get("flows"), list):
            return obj["flows"]
        return [obj]
    if isinstance(obj, list):
        return obj
    raise FormatError("JSON must be an array of records or an object with a 'flows' array")


class _ParseError:
    """Placeholder for an unparsable line; ingest counts it as a failed record."""

    def __init__(self, message: str) -> None:
        self.message = message


def parse_records(data: bytes | str, fmt: str | None = None, filename: str | None = None) -> Iterable[Any]:
    """Parse a payload into an iterable of raw record dicts."""
    fmt = (fmt or detect_format(filename, data)).lower()
    if fmt in ("jsonl",):
        fmt = "ndjson"
    if fmt == "csv":
        return parse_csv(data)
    if fmt == "ndjson":
        return parse_ndjson(data)
    if fmt == "json":
        return parse_json(data)
    raise FormatError(f"unsupported format {fmt!r}; use one of {', '.join(FORMATS)}")


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return iso(value)
    raise TypeError(f"not JSON serialisable: {type(value)!r}")


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def serialise_records(records: Iterable[dict[str, Any]], fmt: str, fields: list[str] | None = None) -> Iterator[str]:
    """Serialise records as chunks of text (streamable)."""
    fields = fields or EXPORT_FIELDS
    fmt = fmt.lower()
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        yield buf.getvalue()
        for rec in records:
            buf.seek(0)
            buf.truncate()
            writer.writerow({k: (iso(v) if isinstance(v, datetime) else v) for k, v in rec.items()})
            yield buf.getvalue()
    elif fmt == "ndjson":
        for rec in records:
            yield json.dumps({k: rec.get(k) for k in fields}, default=_json_default) + "\n"
    elif fmt == "json":
        yield "["
        first = True
        for rec in records:
            yield ("" if first else ",\n") + json.dumps({k: rec.get(k) for k in fields}, default=_json_default)
            first = False
        yield "]\n"
    else:
        raise FormatError(f"unsupported format {fmt!r}; use one of {', '.join(FORMATS)}")


def dumps_records(records: Iterable[dict[str, Any]], fmt: str, fields: list[str] | None = None) -> str:
    return "".join(serialise_records(records, fmt, fields))
