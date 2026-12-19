"""VMware NSX distributed firewall packet logs (``dfwpktlogs``, NSX-V 6.x, NSX-T 3.x, NSX 4.x).

Examples (after the syslog header, which may carry ``[nsx@6876 ...]`` structured data)::

    2c8e1a4f INET match PASS 3001 IN 60 TCP 10.10.0.11/52000->10.20.0.5/8080 S
    b6507827 INET match PASS mainrs/1024 IN 52 TCP 192.168.4.3/49627->192.168.4.4/49153 SEW
    028cd586 INET match DROP mainrs/1027 IN 36 PROTO 2 0.0.0.0->224.0.0.1
    2c8e1a4f INET TERM 3001 IN TCP FIN 10.10.0.11/52000->10.20.0.5/8080 12/10 1500/9000

Fields: filter hash, INET / INET6, ``match`` + action (PASS / DROP / REJECT) or ``TERM`` (session
end), [rule set/]rule id, direction, packet length (match only), protocol (TCP / UDP / ICMP /
``PROTO n``), src[/port]->dst[/port], TCP flags or counters. TERM records end with
``in/out packets in/out bytes``.

Counted: ``TERM`` (allowed session with packet / byte counts) and ``match DROP|REJECT``.
``match PASS`` (the session start) only with ``--count-session-start``, so a session logged with
both records is counted once. The rule id becomes ``rule`` (the NSX ruleset import keeps the same
numeric id, so hits are counted per rule). Device = the ESXi host from the syslog header.
"""

from __future__ import annotations

import re
from typing import List

from .base import Parser, make_record, register, sum_ints

_HEAD_RE = re.compile(
    r"\bINET6?\s+(?:(?P<reason>match)\s+(?P<action>[A-Z_]+)|(?P<term>TERM))\s+(?:\S+/)?(?P<rule>\d+)\s+"
    r"(?P<dir>IN|OUT)\s+")
_TUPLE_RE = re.compile(
    r"(?P<sip>[0-9a-fA-F:.]+?)(?:/(?P<sport>\d+))?->(?P<dip>[0-9a-fA-F:.]+?)(?:/(?P<dport>\d+))?(?=\s|$)")
_PROTO_RE = re.compile(r"(?:\d+\s+)?(?:PROTO\s+(?P<num>\d+)|(?P<name>TCP|UDP|ICMP6?|IPV6-ICMP|SCTP|GRE|ESP))\b", re.I)
_COUNTS_RE = re.compile(r"^\s*(?P<p1>\d+)/(?P<p2>\d+)\s+(?P<b1>\d+)/(?P<b2>\d+)")


@register
class NsxParser(Parser):
    name = "nsx"
    description = "VMware NSX distributed firewall packet logs (dfwpktlogs: match PASS/DROP/REJECT, TERM)"
    priority = 28

    def detect(self, env):
        msg = env.message
        return "INET" in msg and ("match " in msg or " TERM " in msg) and "->" in msg

    def parse(self, env) -> List[dict]:
        msg = env.message
        hm = _HEAD_RE.search(msg)
        if not hm:
            return []
        if hm.group("term"):
            action = "allow"
        else:
            act = hm.group("action").upper()
            if act == "PASS":
                if not self.ctx.count_session_start:
                    return []
                action = "allow"
            elif act in ("DROP", "REJECT"):
                action = "deny"
            else:  # NAT / PUNT / ... are not traffic decisions
                return []
        rest = msg[hm.end():]
        pm = _PROTO_RE.match(rest)
        proto = None
        if pm:
            proto = pm.group("num") or pm.group("name")
        tm = _TUPLE_RE.search(rest)
        if not tm:
            return []
        packets = bytes_ = None
        if hm.group("term"):
            cm = _COUNTS_RE.match(rest[tm.end():])
            if cm:
                packets = sum_ints(cm.group("p1"), cm.group("p2"))
                bytes_ = sum_ints(cm.group("b1"), cm.group("b2"))
        rec = make_record(env, tm.group("sip"), tm.group("dip"), tm.group("sport"), tm.group("dport"), proto, action,
                          bytes_=bytes_, packets=packets, rule=hm.group("rule"))
        return [rec] if rec else []
