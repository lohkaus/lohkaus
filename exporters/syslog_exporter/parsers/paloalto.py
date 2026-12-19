"""Palo Alto Networks PAN-OS TRAFFIC logs (syslog CSV, default "BSD" format).

Field index map (0-based) for TRAFFIC logs; identical for PAN-OS 8.0 - 11.x for
every field used here (later versions only append fields at the end):

====  ======================  ====  ==========================
idx   field                   idx   field
====  ======================  ====  ==========================
0     FUTURE_USE ("1")        24    Source Port
1     Receive Time            25    Destination Port
2     Serial Number           26    NAT Source Port
3     Type (TRAFFIC)          27    NAT Destination Port
4     Subtype (start/end/     28    Flags
      drop/deny)              29    IP Protocol (tcp/udp/icmp)
5     FUTURE_USE              30    Action
6     Generated Time          31    Bytes
7     Source Address          32    Bytes Sent
8     Destination Address     33    Bytes Received
9     NAT Source IP           34    Packets
10    NAT Destination IP      35    Start Time
11    Rule Name               36    Elapsed Time
12    Source User             37    Category
13    Destination User        39    Sequence Number
14    Application             41    Source Location
15    Virtual System          42    Destination Location
16    Source Zone             44    Packets Sent
17    Destination Zone        45    Packets Received
18    Inbound Interface       46    Session End Reason
19    Outbound Interface      47-50 Device Group Hierarchy 1-4
20    Log Action              51    Virtual System Name
22    Session ID              52    Device Name
23    Repeat Count            53    Action Source
====  ======================  ====  ==========================

``start`` subtype logs are skipped unless ``--count-session-start`` (a session
logged at start and end would otherwise be counted twice). Records are the
pre-NAT addresses (what the policy sees).

THREAT logs of subtype ``url`` (URL filtering) carry the requested URL in field 31: they become
``fqdn_only`` records (the TRAFFIC log of the same session already counts it) that name the
destination for the egress view. Other THREAT subtypes are skipped.

The LEEF and CEF variants are handled by the generic ``leef`` / ``cef`` parsers.
"""

from __future__ import annotations

import csv
from typing import List

from ..common import parse_timestamp
from .base import Parser, make_record, register

IDX = {
    "type": 3, "subtype": 4, "generated_time": 6, "src": 7, "dst": 8, "rule": 11, "src_user": 12,
    "app": 14, "from_zone": 16, "to_zone": 17, "repeat": 23, "sport": 24, "dport": 25, "proto": 29,
    "action": 30, "bytes": 31, "packets": 34, "end_reason": 46, "device_name": 52,
}


@register
class PaloAltoParser(Parser):
    name = "paloalto"
    description = "Palo Alto PAN-OS TRAFFIC logs (syslog CSV, PAN-OS 8.x-11.x)"
    priority = 20

    def detect(self, env):
        head = env.message[:120]
        return ",TRAFFIC," in head or ",THREAT,url," in head

    def parse(self, env) -> List[dict]:
        try:
            fields = next(csv.reader([env.message]))
        except (csv.Error, StopIteration):
            return []
        # Re-align if something (an unparsed header) precedes the CSV: "TRAFFIC" must be field 3.
        kind = "TRAFFIC" if "TRAFFIC" in fields[:12] else "THREAT"
        try:
            pos = fields.index(kind)
        except ValueError:
            return []
        if pos < 3:
            fields = [""] * (3 - pos) + fields
        elif pos > 3:
            fields = fields[pos - 3:]
        if kind == "THREAT":
            return self._url(env, fields)
        if len(fields) < 35:
            return []
        subtype = fields[IDX["subtype"]].lower()
        if subtype == "start" and not self.ctx.count_session_start:
            return []

        def f(key):
            i = IDX[key]
            return fields[i] if i < len(fields) else None

        repeat = f("repeat")
        rec = make_record(
            env, f("src"), f("dst"), f("sport"), f("dport"), f("proto"), f("action") or subtype,
            bytes_=f("bytes"), packets=f("packets"),
            connections=repeat if repeat and repeat.isdigit() and int(repeat) > 0 else 1,
            timestamp=parse_timestamp(f("generated_time")) or env.timestamp,
            src_zone=f("from_zone"), dst_zone=f("to_zone"), rule=f("rule"), application_hint=f("app"),
            device=f("device_name") or env.host,
        )
        return [rec] if rec else []

    def _url(self, env, fields) -> List[dict]:
        if len(fields) < 32 or fields[IDX["subtype"]].lower() != "url":
            return []
        url = fields[31]
        act = fields[IDX["action"]].lower()
        action = "deny" if act.startswith(("block", "drop", "reset", "deny", "override")) else "allow"
        rec = make_record(
            env, fields[IDX["src"]], fields[IDX["dst"]], fields[IDX["sport"]], fields[IDX["dport"]],
            fields[IDX["proto"]], action, bytes_=0, packets=0,
            timestamp=parse_timestamp(fields[IDX["generated_time"]]) or env.timestamp,
            src_zone=fields[IDX["from_zone"]], dst_zone=fields[IDX["to_zone"]], rule=fields[IDX["rule"]],
            application_hint=fields[IDX["app"]], url=url if "://" in url else "http://" + url, fqdn_only=True,
            device=(fields[IDX["device_name"]] if len(fields) > IDX["device_name"] else None) or env.host,
        )
        return [rec] if rec else []
