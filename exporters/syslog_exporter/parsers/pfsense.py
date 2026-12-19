"""pfSense / OPNsense ``filterlog`` CSV (pf packet filter log).

Common prefix (0-based): 0 rule number, 1 sub rule, 2 anchor, 3 tracker,
4 interface, 5 reason, 6 action (pass/block/reject), 7 direction (in/out), 8 IP version.

IPv4: 9 tos, 10 ecn, 11 ttl, 12 id, 13 offset, 14 flags, 15 protocol id, 16 protocol text,
17 length, 18 src, 19 dst, then for tcp/udp 20 src port, 21 dst port, 22 data length.

IPv6: 9 class, 10 flow label, 11 hop limit, 12 protocol text, 13 protocol id, 14 length,
15 src, 16 dst, then 17 src port, 18 dst port, 19 data length.

Each line is one logged packet (pf logs the first packet of a state), counted
as one connection; ``length`` is used as bytes. ``rule`` = tracker id (or rule number),
zone = interface.
"""

from __future__ import annotations

import re
from typing import List

from .base import Parser, make_record, register

_CSV_HINT = re.compile(r"^\d*,[^,]*,[^,]*,\d*,[\w.\-]+,\w+,(pass|block|reject),(in|out),(4|6),")


@register
class PfSenseParser(Parser):
    name = "pfsense"
    description = "pfSense / OPNsense filterlog CSV"
    priority = 35

    def detect(self, env):
        return (env.app or "").startswith("filterlog") or "filterlog" in env.message[:40] \
            or bool(_CSV_HINT.match(env.message))

    def parse(self, env) -> List[dict]:
        msg = env.message
        if msg.startswith("filterlog"):
            msg = msg.split(":", 1)[-1].strip()
        f = msg.strip().split(",")
        if len(f) < 17:
            return []
        action = {"pass": "allow", "block": "deny", "reject": "deny"}.get(f[6].lower(), "unknown")
        iface = f[4]
        rule = f[3] or f[0]
        if f[8] == "4":
            if len(f) < 20:
                return []
            proto, length, src, dst, ports = f[16], f[17], f[18], f[19], f[20:22]
        elif f[8] == "6":
            proto, length, src, dst, ports = f[12], f[14], f[15], f[16], f[17:19]
        else:
            return []
        sport = dport = None
        if proto.lower() in ("tcp", "udp", "sctp") and len(ports) == 2:
            sport, dport = ports
        direction = f[7].lower()
        rec = make_record(env, src, dst, sport, dport, proto, action, bytes_=length, packets=1,
                          src_zone=iface if direction == "in" else None,
                          dst_zone=iface if direction == "out" else None, rule=rule)
        return [rec] if rec else []
