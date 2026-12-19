"""Linux netfilter (iptables / nftables / UFW / firewalld) kernel log lines.

Example::

    Dec 19 10:00:01 web01 kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=198.51.100.7 DST=10.0.1.5 LEN=60 ... PROTO=TCP SPT=4444 DPT=22 ...

The log prefix (text before ``IN=``) is matched against regexes to find the action:
user rules from ``--iptables-action REGEX=ACTION`` (repeatable, or the
``iptables_actions`` section of ``--mapping``) are tried first, then the defaults
(``block|drop|deny|reject|refuse`` -> deny, ``accept|allow|pass|permit`` -> allow),
else ``--iptables-default-action`` (default ``unknown``).
Each line is one packet: connections=1, packets=1, bytes=LEN. Zones are IN / OUT interfaces.
"""

from __future__ import annotations

import re
from typing import List

from .base import Parser, make_record, register

_FIELD_RE = re.compile(r"\b(IN|OUT|SRC|DST|LEN|PROTO|SPT|DPT)=(\S*)")
_KTIME_RE = re.compile(r"^\s*\[\s*\d+\.\d+\]\s*")


@register
class IptablesParser(Parser):
    name = "iptables"
    description = "Linux iptables/nftables/UFW kernel log (IN= OUT= SRC= DST= PROTO=)"
    priority = 50

    def detect(self, env):
        msg = env.message
        return " SRC=" in msg and " DST=" in msg and "PROTO=" in msg

    def action_for(self, prefix: str) -> str:
        for rx, act in self.ctx.iptables_actions:
            if rx.search(prefix):
                return act
        return self.ctx.iptables_default_action

    def parse(self, env) -> List[dict]:
        msg = env.message
        idx = msg.find("IN=")
        if idx < 0:
            return []
        prefix = _KTIME_RE.sub("", msg[:idx]).strip()
        fields = {}
        for k, v in _FIELD_RE.findall(msg[idx:]):
            fields.setdefault(k, v)
        rec = make_record(env, fields.get("SRC"), fields.get("DST"), fields.get("SPT"), fields.get("DPT"),
                          fields.get("PROTO"), self.action_for(prefix), bytes_=fields.get("LEN"), packets=1,
                          src_zone=fields.get("IN"), dst_zone=fields.get("OUT"),
                          rule=prefix.strip("[]: ") or None)
        return [rec] if rec else []
