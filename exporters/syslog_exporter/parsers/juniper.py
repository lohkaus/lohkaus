"""Juniper SRX RT_FLOW session logs.

* Structured (``set system syslog ... structured-data`` / RFC 5424, or BSD with an
  inline ``[junos@2636... key="value" ...]`` block): keys source-address, destination-address,
  source-port, destination-port, protocol-id, policy-name, source-zone-name,
  destination-zone-name, packets-from-client, bytes-from-client, packets-from-server,
  bytes-from-server, application, nested-application, service-name, reason.
* Non-structured ("brief") form::

    RT_FLOW_SESSION_CREATE: session created 10.0.0.5/52000->10.0.1.5/443 0x0 junos-https 10.0.0.5/52000->10.0.1.5/443 0x0 N/A N/A N/A N/A 6 allow-web trust untrust 1234 ...
    RT_FLOW_SESSION_CLOSE: session closed TCP FIN: 10.0.0.5/52000->10.0.1.5/443 0x0 junos-https ... 6 allow-web trust untrust 1234 12(1500) 10(9000) 5 ...
    RT_FLOW_SESSION_DENY: session denied 10.0.0.9/4444->10.0.1.5/23 0x0 junos-telnet 6(0) default-deny trust untrust ...

CLOSE and DENY are counted; CREATE only with ``--count-session-start``.
"""

from __future__ import annotations

import re
from typing import List

from ..common import parse_kv
from .base import Parser, make_record, register, sum_ints

_TUPLE = r"(?P<sip>[0-9a-fA-F:.]+)/(?P<sport>\d+)->(?P<dip>[0-9a-fA-F:.]+)/(?P<dport>\d+)"
_TUPLE_RE = re.compile(_TUPLE)
_NAT_TUPLE_RE = re.compile(r"[0-9a-fA-F:.]+/\d+->[0-9a-fA-F:.]+/\d+")
_AFTER_NAT_RE = re.compile(
    r"\s(?P<proto>\d{1,3})\s(?P<policy>\S+)\s(?P<fz>\S+)\s(?P<tz>\S+)\s(?P<sid>\d+)"
    r"(?:\s(?P<pc>\d+)\((?P<bc>\d+)\)\s(?P<ps>\d+)\((?P<bs>\d+)\))?")
_DENY_RE = re.compile(r"\s(?P<proto>\d{1,3})\(\d+\)\s(?P<policy>\S+)\s(?P<fz>\S+)\s(?P<tz>\S+)")
_EVENT_RE = re.compile(r"RT_FLOW_SESSION_(CREATE|CLOSE|DENY)\w*")
_SERVICE_RE = re.compile(r"->[0-9a-fA-F:.]+/\d+\s+(?:0x\w+\s+)?(?P<svc>[\w.\-]+)")


@register
class JuniperParser(Parser):
    name = "juniper"
    description = "Juniper SRX RT_FLOW_SESSION_CREATE/CLOSE/DENY (structured and brief)"
    priority = 25

    def detect(self, env):
        return "RT_FLOW_SESSION_" in env.message or (env.msgid or "").startswith("RT_FLOW_SESSION_")

    def parse(self, env) -> List[dict]:
        em = _EVENT_RE.search(env.msgid or "") or _EVENT_RE.search(env.message)
        if not em:
            return []
        event = em.group(1)
        if event == "CREATE" and not self.ctx.count_session_start:
            return []
        action = "deny" if event == "DENY" else "allow"

        sd = {}
        for sid, params in env.sd.items():
            if sid.startswith("junos@"):
                sd = params
        if not sd and "[junos@" in env.message:
            sd = parse_kv(env.message[env.message.index("[junos@"):])
        if sd.get("source-address"):
            svc = sd.get("service-name")
            app = sd.get("nested-application") if sd.get("nested-application") not in (None, "UNKNOWN", "N/A") \
                else sd.get("application")
            if app in ("UNKNOWN", "N/A"):
                app = None
            rec = make_record(
                env, sd.get("source-address"), sd.get("destination-address"), sd.get("source-port"),
                sd.get("destination-port"), sd.get("protocol-id"), action,
                bytes_=sum_ints(sd.get("bytes-from-client"), sd.get("bytes-from-server")),
                packets=sum_ints(sd.get("packets-from-client"), sd.get("packets-from-server")),
                src_zone=sd.get("source-zone-name"), dst_zone=sd.get("destination-zone-name"),
                rule=sd.get("policy-name"), application_hint=app or svc,
                device=env.host,
            )
            return [rec] if rec else []

        msg = env.message[em.end():]
        tm = _TUPLE_RE.search(msg)
        if not tm:
            return []
        rest = msg[tm.end():]
        svc_m = _SERVICE_RE.search(msg, tm.start())
        svc = svc_m.group("svc") if svc_m else None
        if event == "DENY":
            dm = _DENY_RE.search(rest)
            if not dm:
                return []
            rec = make_record(env, tm.group("sip"), tm.group("dip"), tm.group("sport"), tm.group("dport"),
                              dm.group("proto"), action, src_zone=dm.group("fz"), dst_zone=dm.group("tz"),
                              rule=dm.group("policy"), application_hint=svc)
            return [rec] if rec else []
        nat = _NAT_TUPLE_RE.search(rest)
        if nat:
            rest = rest[nat.end():]
        am = _AFTER_NAT_RE.search(rest)
        if not am:
            return []
        rec = make_record(
            env, tm.group("sip"), tm.group("dip"), tm.group("sport"), tm.group("dport"), am.group("proto"), action,
            bytes_=sum_ints(am.group("bc"), am.group("bs")), packets=sum_ints(am.group("pc"), am.group("ps")),
            src_zone=am.group("fz"), dst_zone=am.group("tz"), rule=am.group("policy"), application_hint=svc,
        )
        return [rec] if rec else []
