"""Vulnerability scan import (pure): Tenable / Nessus CSV, Qualys CSV and a generic CSV / JSON.

Every format is normalised to findings ``{ip, hostname, cve, cvss, severity, port, protocol, title, plugin}``
(``severity`` in critical | high | medium | low; informational rows are dropped). A row that lists several
CVEs keeps them in one finding (``cve`` = the first, ``cves`` = all).

* **Tenable / Nessus** (``tenable``): ``Plugin ID, CVE, CVSS v3.0 Base Score, CVSS v2.0 Base Score, Risk, Host,
  IP Address, Protocol, Port, Name`` (Nessus Professional and Tenable.io / .sc exports).
* **Qualys** (``qualys``): the scan or host based CSV report; preamble lines before the header row are
  skipped. ``IP, DNS, QID, Title, Severity (1-5), Port, Protocol, CVE ID, CVSS3.1 Base, CVSS Base``.
* **Generic** (``generic``): ``ip, hostname, cve, cvss, severity, port, protocol, title`` (CSV, JSON array or
  NDJSON).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

FORMATS = ("auto", "tenable", "qualys", "generic")
MAX_FINDINGS = 200_000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
QUALYS_SEVERITY = {"5": "critical", "4": "high", "3": "medium", "2": "low", "1": "info"}


class VulnImportError(ValueError):
    pass


def _norm(k: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(k or "").strip().lower()).strip("_")


def _float(v: Any) -> float | None:
    try:
        f = float(str(v).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return None
    return f if 0 <= f <= 10 else None


def _int(v: Any) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def severity_of(cvss: float | None, text: Any = None) -> str:
    t = str(text or "").strip().lower()
    if t in ("critical", "high", "medium", "low"):
        return t
    if t in ("none", "info", "informational"):
        return "info"
    if t in QUALYS_SEVERITY:
        return QUALYS_SEVERITY[t]
    if cvss is None:
        return "info"
    if cvss >= 9:
        return "critical"
    if cvss >= 7:
        return "high"
    if cvss >= 4:
        return "medium"
    if cvss > 0:
        return "low"
    return "info"


def _ip(v: Any) -> str | None:
    s = str(v or "").strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _rows_csv(text: str, header_needles: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    lines = text.splitlines()
    start = 0
    if header_needles:  # Qualys: skip report preamble until the header row
        for i, line in enumerate(lines[:200]):
            low = line.lower()
            if all(n in low for n in header_needles):
                start = i
                break
    return list(csv.DictReader(io.StringIO("\n".join(lines[start:]))))


def detect(text: str) -> str:
    head = text[:5000].lower()
    if "plugin id" in head and ("risk" in head or "cvss" in head):
        return "tenable"
    if "qid" in head and ('"ip"' in head or "ip," in head):
        return "qualys"
    return "generic"


def _finding(ip: str | None, hostname: Any, cves: list[str], cvss: float | None, sev_text: Any, port: Any,
             proto: Any, title: Any, plugin: Any) -> dict[str, Any] | None:
    if not ip:
        return None
    sev = severity_of(cvss, sev_text)
    if sev == "info":
        return None
    p = _int(port)
    return {
        "ip": ip, "hostname": (str(hostname).strip() or None) if hostname else None,
        "cve": cves[0] if cves else None, "cves": cves[:20], "cvss": cvss, "severity": sev,
        "port": p if p and p > 0 else None, "protocol": (str(proto).strip().lower() or None) if proto else None,
        "title": (str(title).strip()[:300] or None) if title else None,
        "plugin": (str(plugin).strip()[:64] or None) if plugin else None,
    }


def parse(data: bytes | str, fmt: str = "auto") -> tuple[list[dict[str, Any]], list[str], str]:
    """Parse a scan export -> (findings, warnings, format used)."""
    text = data.decode("utf-8-sig", errors="replace") if isinstance(data, bytes) else data
    if not text.strip():
        raise VulnImportError("empty file")
    fmt = (fmt or "auto").lower()
    if fmt not in FORMATS:
        raise VulnImportError(f"unknown format {fmt!r}; expected one of {', '.join(FORMATS)}")
    if fmt == "auto":
        fmt = detect(text)
    warnings: list[str] = []
    out: list[dict[str, Any]] = []
    if fmt == "tenable":
        rows = _rows_csv(text)
        for i, raw in enumerate(rows, start=2):
            r = {_norm(k): v for k, v in raw.items()}
            ip = _ip(r.get("ip_address")) or _ip(r.get("host")) or _ip(r.get("ip"))
            if ip is None:
                if len(warnings) < 50:
                    warnings.append(f"row {i}: no IP address ({r.get('host')!r})")
                continue
            cvss = _float(r.get("cvss_v3_0_base_score")) or _float(r.get("cvss_v3_base_score")) \
                or _float(r.get("cvss_v2_0_base_score")) or _float(r.get("cvss"))
            f = _finding(ip, r.get("host") if r.get("host") != ip else r.get("dns_name"),
                         CVE_RE.findall(str(r.get("cve") or "")), cvss, r.get("risk") or r.get("severity"),
                         r.get("port"), r.get("protocol"), r.get("name") or r.get("plugin_name"), r.get("plugin_id"))
            if f:
                out.append(f)
    elif fmt == "qualys":
        rows = _rows_csv(text, ("ip", "qid"))
        for i, raw in enumerate(rows, start=2):
            r = {_norm(k): v for k, v in raw.items()}
            ip = _ip(r.get("ip"))
            if ip is None:
                continue
            cvss = _float(r.get("cvss3_1_base")) or _float(r.get("cvss3_base")) or _float(r.get("cvss_base"))
            f = _finding(ip, r.get("dns") or r.get("fqdn") or r.get("netbios"),
                         CVE_RE.findall(str(r.get("cve_id") or r.get("cve") or "")), cvss, r.get("severity"),
                         r.get("port"), r.get("protocol"), r.get("title"), r.get("qid"))
            if f:
                out.append(f)
    else:
        stripped = text.lstrip()
        if stripped.startswith("["):
            try:
                rows = json.loads(text)
            except json.JSONDecodeError as exc:
                raise VulnImportError(f"invalid JSON: {exc}") from exc
        elif stripped.startswith("{"):
            rows = []
            for n, line in enumerate(text.splitlines(), start=1):
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError as exc:
                        raise VulnImportError(f"line {n}: invalid JSON: {exc}") from exc
        else:
            rows = _rows_csv(text)
        for i, raw in enumerate(rows, start=1):
            if not isinstance(raw, dict):
                continue
            r = {_norm(k): v for k, v in raw.items()}
            ip = _ip(r.get("ip") or r.get("ip_address") or r.get("host"))
            if ip is None:
                if len(warnings) < 50:
                    warnings.append(f"row {i}: no IP address")
                continue
            cves = CVE_RE.findall(str(r.get("cve") or r.get("cves") or ""))
            f = _finding(ip, r.get("hostname") or r.get("dns"), cves, _float(r.get("cvss") or r.get("score")),
                         r.get("severity") or r.get("risk"), r.get("port"), r.get("protocol"),
                         r.get("title") or r.get("name"), r.get("plugin") or r.get("id"))
            if f:
                out.append(f)
    if len(out) > MAX_FINDINGS:
        warnings.append(f"only the first {MAX_FINDINGS} findings were kept")
        out = out[:MAX_FINDINGS]
    if not out:
        warnings.append("no findings with severity low or higher")
    return out, warnings, fmt
