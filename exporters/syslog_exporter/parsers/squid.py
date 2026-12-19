"""Squid (and Squid-format) web proxy access logs: the FQDN of every request.

Native format::

    1702400000.123    150 10.200.0.15 TCP_TUNNEL/200 5120 CONNECT login.example.com:443 - HIER_DIRECT/203.0.113.10 -
    1702400001.456     20 10.200.0.15 TCP_MISS/200 900 GET http://www.example.com/x - HIER_DIRECT/203.0.113.20 text/html
    1702400002.000      0 10.200.0.15 TCP_DENIED/403 3900 GET http://blocked.example/ - HIER_NONE/- text/html

Source = client address, destination name = the request host, destination IP = the server
address of ``HIER_DIRECT/<ip>`` (missing behind a parent proxy: the record is then FQDN-only).
``TCP_DENIED`` / ``NONE_NONE`` with a 4xx status -> deny. Records are ``fqdn_only``: they name
the destination for the egress view; the connections themselves are counted from firewall logs.
"""

from __future__ import annotations

import re
from typing import List

from ..common import parse_epoch
from .base import Parser, make_record, register

_RE = re.compile(
    r"(?P<ts>\d{9,11}\.\d{3})\s+(?P<elapsed>-?\d+)\s+(?P<client>\S+)\s+(?P<result>[A-Z_]+)/(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+)\s+(?P<method>[A-Z_]+)\s+(?P<url>\S+)\s+\S+\s+(?P<hier>[A-Z_]+)/(?P<peer>\S+)")


@register
class SquidParser(Parser):
    name = "squid"
    description = "Squid web proxy access logs (native format): requested host names"
    priority = 40

    def detect(self, env):
        return "/" in env.message and _RE.search(env.message) is not None

    def parse(self, env) -> List[dict]:
        m = _RE.search(env.message)
        if not m:
            return []
        url = m.group("url")
        if m.group("method") == "CONNECT" and "://" not in url:
            url = "https://" + url
        status = int(m.group("status"))
        denied = m.group("result") in ("TCP_DENIED", "TCP_DENIED_REPLY", "NONE_NONE", "TAG_NONE") and status >= 400
        peer = m.group("peer")
        rec = make_record(env, m.group("client"), peer if peer != "-" else None, None, None, "tcp",
                          "deny" if denied else "allow", bytes_=m.group("bytes"),
                          timestamp=parse_epoch(m.group("ts")) or env.timestamp, url=url, fqdn_only=True,
                          application_hint=m.group("method").lower())
        return [rec] if rec else []
