"""Outputs: CSV / NDJSON / JSON files (or stdout) and the Netflow Visualizer import API."""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Dict, List, Optional

from . import CANONICAL_FIELDS, __version__

log = logging.getLogger("syslog_exporter")


class OutputError(Exception):
    pass


def detect_format(path: str, explicit: Optional[str] = None) -> str:
    if explicit:
        return explicit
    lower = path.lower()
    for suffix, fmt in ((".csv", "csv"), (".ndjson", "ndjson"), (".jsonl", "ndjson"), (".json", "json")):
        if lower.endswith(suffix) or lower.endswith(suffix + ".gz"):
            return fmt
    return "ndjson"


def render(records: List[dict], fmt: str, source: Optional[str] = None, source_kind: Optional[str] = None,
           header: bool = True) -> str:
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CANONICAL_FIELDS, extrasaction="ignore", lineterminator="\n")
        if header:
            writer.writeheader()
        for r in records:
            writer.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in CANONICAL_FIELDS})
        return buf.getvalue()
    if fmt == "ndjson":
        return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    if fmt == "json":
        # Same shape as the POST /api/v1/flows/import body, so the file can be posted as is.
        body = {"source": source or "syslog", "source_kind": source_kind or "syslog", "flows": records}
        return json.dumps(body, indent=1) + "\n"
    raise OutputError("unknown output format %r" % fmt)


class FileOutput:
    """Write records to a file. ``path`` may contain strftime codes (one file per flush in follow mode).

    Without strftime codes, a repeated flush appends (csv/ndjson) or rewrites (json).
    """

    def __init__(self, path: str, fmt: Optional[str] = None, source: Optional[str] = None,
                 source_kind: Optional[str] = None):
        self.path = path
        self.fmt = detect_format(path, fmt)
        self.source = source
        self.source_kind = source_kind
        self.written = 0
        self.files: List[str] = []
        self._json_cache: List[dict] = []

    def write(self, records: List[dict]) -> None:
        if self.path == "-":
            sys.stdout.write(render(records, self.fmt, self.source, self.source_kind, header=self.written == 0))
            sys.stdout.flush()
            self.written += len(records)
            return
        path = datetime.now().strftime(self.path) if "%" in self.path else self.path
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        if self.fmt == "json":
            if path in self.files:
                self._json_cache.extend(records)
            else:
                self._json_cache = list(records)
            data = render(self._json_cache, "json", self.source, self.source_kind)
            self._atomic_write(path, data)
        elif path in self.files and os.path.exists(path):
            with open(path, "a", encoding="utf-8", newline="") as fh:
                fh.write(render(records, self.fmt, header=False))
        else:
            self._atomic_write(path, render(records, self.fmt))
        if path not in self.files:
            self.files.append(path)
        self.written += len(records)
        log.info("wrote %d records to %s", len(records), path)

    @staticmethod
    def _atomic_write(path: str, data: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(data)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def summary(self) -> dict:
        return {"output": self.path, "format": self.fmt, "written": self.written, "files": self.files}


class ApiOutput:
    """POST batches to ``{api_url}/api/v1/flows/import`` with retry and exponential backoff."""

    RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}

    def __init__(self, api_url: str, source: str, source_kind: str = "syslog", api_key: Optional[str] = None,
                 batch_size: int = 5000, retries: int = 5, backoff: float = 1.0, timeout: float = 60.0,
                 max_backoff: float = 60.0):
        base = api_url.rstrip("/")
        self.url = base if base.endswith("/flows/import") else base + "/api/v1/flows/import"
        self.source = source
        self.source_kind = source_kind
        self.api_key = api_key
        self.batch_size = max(1, batch_size)
        self.retries = retries
        self.backoff = backoff
        self.max_backoff = max_backoff
        self.timeout = timeout
        self.totals: Dict[str, int] = {"batches": 0, "received": 0, "imported": 0, "failed": 0}
        self.errors: List[str] = []
        self.batch_ids: List[int] = []

    def write(self, records: List[dict]) -> None:
        for i in range(0, len(records), self.batch_size):
            self._post(records[i:i + self.batch_size])

    def _post(self, batch: List[dict]) -> None:
        body = json.dumps({"source": self.source, "source_kind": self.source_kind, "flows": batch}).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": "netflowviz-syslog-exporter/%s" % __version__}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    result = json.loads(resp.read().decode("utf-8") or "{}")
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")[:500]
                if exc.code in self.RETRY_STATUS and attempt <= self.retries:
                    delay = self._delay(attempt, exc.headers.get("Retry-After") if exc.headers else None)
                    log.warning("API returned %s, retry %d/%d in %.1fs", exc.code, attempt, self.retries, delay)
                    time.sleep(delay)
                    continue
                raise OutputError("API %s returned HTTP %s: %s" % (self.url, exc.code, detail))
            except (urllib.error.URLError, OSError) as exc:
                if attempt <= self.retries:
                    delay = self._delay(attempt)
                    log.warning("API unreachable (%s), retry %d/%d in %.1fs", exc, attempt, self.retries, delay)
                    time.sleep(delay)
                    continue
                raise OutputError("API %s unreachable: %s" % (self.url, exc))
        self.totals["batches"] += 1
        for k in ("received", "imported", "failed"):
            self.totals[k] += int(result.get(k, 0) or 0)
        if result.get("batch_id") is not None:
            self.batch_ids.append(result["batch_id"])
        for err in result.get("errors") or []:
            if len(self.errors) < 50:
                self.errors.append(str(err))
        log.info("batch %s: received=%s imported=%s failed=%s", result.get("batch_id"), result.get("received"),
                 result.get("imported"), result.get("failed"))

    def _delay(self, attempt: int, retry_after: Optional[str] = None) -> float:
        if retry_after:
            try:
                return min(float(retry_after), self.max_backoff)
            except ValueError:
                pass
        return min(self.backoff * (2 ** (attempt - 1)), self.max_backoff)

    def summary(self) -> dict:
        out = dict(self.totals)
        out.update(api=self.url, source=self.source, batch_ids=self.batch_ids, errors=self.errors)
        return out
