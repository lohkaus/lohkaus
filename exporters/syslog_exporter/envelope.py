"""Syslog envelope (header) parsing.

Handles, per line:

* RFC 5424: ``<PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD...] MSG``
* RFC 3164 / BSD: ``<PRI>Mmm dd hh:mm:ss HOST TAG[pid]: MSG`` (PRI optional, so the
  default rsyslog / syslog-ng file format ``Dec 19 10:00:01 host tag: msg`` works),
  also with a year (``Dec 19 2026 10:00:01`` as Cisco ASA sends it) and without a host.
* ISO-8601 file prefix: ``2026-12-19T10:00:01.123+01:00 host tag: msg``
  (rsyslog ``RSYSLOG_FileFormat`` / syslog-ng ``ts-format(iso)``).
* No header at all (raw vendor payload) - the whole line is the message.

The envelope's host becomes the record's ``device`` unless the payload names
the device itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional

from .common import parse_timestamp


@dataclass
class Envelope:
    raw: str
    message: str
    timestamp: Optional[datetime] = None  # may be naive (no zone in header)
    host: Optional[str] = None
    app: Optional[str] = None  # tag / APP-NAME
    msgid: Optional[str] = None  # RFC 5424 MSGID
    pri: Optional[int] = None
    sd: Dict[str, Dict[str, str]] = field(default_factory=dict)  # RFC 5424 structured data


_PRI_RE = re.compile(r"^<(\d{1,3})>")
_5424_RE = re.compile(r"^(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) ?(.*)$", re.S)
_ISO_TS = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?"
_BSD_TS = r"[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
_TS_RE = re.compile(r"^(%s|%s):?(?:\s+|$)" % (_ISO_TS, _BSD_TS))
_TAG_RE = re.compile(r"^([A-Za-z0-9_./\-]{1,64})(?:\[(\d+)\])?:(?:\s+|$)")
_SD_ELEMENT_RE = re.compile(r'\[([^\s\]="]+)((?:\s+[^\s=\]"]+="(?:[^"\\]|\\.)*")*)\s*\]')
_SD_PARAM_RE = re.compile(r'([^\s=\]"]+)="((?:[^"\\]|\\.)*)"')


def _parse_sd(text: str):
    """Parse RFC 5424 structured data at the start of ``text``; returns (sd, rest) or (None, text)."""
    if text.startswith("-"):
        return {}, text[1:].lstrip()
    sd: Dict[str, Dict[str, str]] = {}
    pos = 0
    while pos < len(text) and text[pos] == "[":
        m = _SD_ELEMENT_RE.match(text, pos)
        if not m:
            return (sd, text[pos:].lstrip()) if sd else (None, text)
        params = {k: re.sub(r'\\([\\"\]])', r"\1", v) for k, v in _SD_PARAM_RE.findall(m.group(2))}
        sd[m.group(1)] = params
        pos = m.end()
    if not sd:
        return None, text
    return sd, text[pos:].lstrip()


def _pick_ts(outer, inner):
    """Prefer the inner (device) timestamp unless it has no zone and the outer (server) one does."""
    if inner is None:
        return outer
    if outer is not None and inner.tzinfo is None and outer.tzinfo is not None:
        return outer
    return inner


def _host_ok(token: str) -> bool:
    if not token or token.endswith(":") or token[0] in "%[<{(":
        return False
    return not any(c in token for c in ',="')


def parse_envelope(line: str, reference: Optional[datetime] = None) -> Envelope:
    raw = line.rstrip("\r\n")
    rest = raw.lstrip("\ufeff")
    env = Envelope(raw=raw, message=rest)

    # Optional file prefix written by the syslog server in front of a raw <PRI> message.
    m = _TS_RE.match(rest)
    if m and rest[m.end():].startswith("<"):
        file_ts = parse_timestamp(m.group(1), reference)
        after = rest[m.end():]
        env2 = parse_envelope(after, reference)
        env2.timestamp = _pick_ts(file_ts, env2.timestamp)
        env2.raw = raw
        return env2
    if m:
        # "TS HOST <PRI>..." (syslog-ng/rsyslog writing the raw payload)
        parts = rest[m.end():].split(" ", 1)
        if len(parts) == 2 and _PRI_RE.match(parts[1]) and _host_ok(parts[0]):
            env2 = parse_envelope(parts[1], reference)
            env2.timestamp = _pick_ts(parse_timestamp(m.group(1), reference), env2.timestamp)
            env2.host = env2.host or parts[0]
            env2.raw = raw
            return env2

    pm = _PRI_RE.match(rest)
    if pm:
        env.pri = int(pm.group(1))
        rest = rest[pm.end():]

    m5 = _5424_RE.match(rest) if pm else None
    if m5 and m5.group(1) == "1":
        _ver, ts, host, app, _procid, msgid, tail = m5.groups()
        env.timestamp = parse_timestamp(ts, reference) if ts != "-" else None
        env.host = None if host == "-" else host
        env.app = None if app == "-" else app
        env.msgid = None if msgid == "-" else msgid
        sd, msg = _parse_sd(tail)
        if sd is None:
            msg = tail
            sd = {}
        env.sd = sd
        if msg.startswith("\ufeff"):  # BOM
            msg = msg[1:]
        env.message = msg
        return env

    m = _TS_RE.match(rest)
    if m:
        env.timestamp = parse_timestamp(m.group(1), reference)
        ts_text = rest[: m.end()].rstrip()
        rest = rest[m.end():]
        if not ts_text.endswith(":"):  # "TS: msg" = no host
            parts = rest.split(" ", 1)
            if parts and _host_ok(parts[0]) and not _TAG_RE.match(rest):
                env.host = parts[0]
                rest = parts[1] if len(parts) > 1 else ""
        rest = rest.lstrip()
        if rest.startswith(": "):  # Cisco "host : %ASA-..."
            rest = rest[2:]
        tm = _TAG_RE.match(rest)
        if tm:
            env.app = tm.group(1)
            rest = rest[tm.end():]
        elif _TS_RE.match(rest) or _PRI_RE.match(rest):
            # Nested header: the server prefixed its own "TS HOST" to the device's full syslog line.
            inner = parse_envelope(rest, reference)
            env.host = inner.host or env.host
            env.app, env.msgid, env.sd = inner.app, inner.msgid, inner.sd
            env.pri = inner.pri if inner.pri is not None else env.pri
            env.timestamp = _pick_ts(env.timestamp, inner.timestamp)
            rest = inner.message
    env.message = rest
    return env
