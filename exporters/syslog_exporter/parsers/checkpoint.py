"""Check Point firewall logs exported with Log Exporter (cp_log_export) or legacy LEA/fw1-loggrabber.

Accepted shapes (CEF is handled by the generic ``cef`` parser, which knows the
Check Point CEF labels):

* Log Exporter "syslog" format: ``[action:"Accept"; ifdir:"inbound"; origin:"10.1.1.1"; src:"..."; ...]``
* Log Exporter / LEA key=value: ``action=Accept src=10.0.0.5 dst=10.0.1.5 proto=6 s_port=52000 service=443 ...``

Keys used: action, src, dst, s_port, service (port number, or a name such as
``https``), service_id, proto, origin / originsicname (device), rule_name / rule,
inzone / outzone, ifname, time (epoch), client_inbound/outbound_bytes,
client_inbound/outbound_packets, bytes, packets, src_machine_name, dst_machine_name,
appi_name. Actions Accept/Allow -> allow, Drop/Reject/Block/Prevent -> deny.
Logs without src/dst (e.g. "Key Install", audit) are skipped.
"""

from __future__ import annotations

from typing import List

from ..common import parse_colon_kv, parse_epoch, parse_kv, parse_timestamp, port_value
from .base import Parser, make_record, register, sum_ints


@register
class CheckPointParser(Parser):
    name = "checkpoint"
    description = "Check Point Log Exporter / LEA (key:\"value\"; or key=value)"
    priority = 40

    def detect(self, env):
        msg = env.message
        if 'product:"' in msg or 'origin:"' in msg:
            return True
        return ("s_port=" in msg or "origin=" in msg) and ("src=" in msg) and "CEF:" not in msg

    def parse(self, env) -> List[dict]:
        msg = env.message
        kv = parse_colon_kv(msg) if ':"' in msg else {}
        if not kv:
            kv = parse_kv(msg)
        if not kv.get("src") or not kv.get("dst"):
            return []
        service = kv.get("service")
        dport = port_value(service)
        app_hint = kv.get("appi_name") or kv.get("service_id")
        if dport is None and service and not str(service).isdigit():
            app_hint = app_hint or service
        ts = None
        if kv.get("time"):
            ts = parse_epoch(kv["time"]) if str(kv["time"]).isdigit() else parse_timestamp(kv["time"])
        rec = make_record(
            env, kv.get("src"), kv.get("dst"), kv.get("s_port"), dport, kv.get("proto") or "tcp",
            kv.get("action"),
            bytes_=kv.get("bytes") or sum_ints(kv.get("client_inbound_bytes"), kv.get("client_outbound_bytes")),
            packets=kv.get("packets") or sum_ints(kv.get("client_inbound_packets"),
                                                  kv.get("client_outbound_packets")),
            timestamp=ts or env.timestamp,
            src_zone=kv.get("inzone"), dst_zone=kv.get("outzone"),
            rule=kv.get("rule_name") or kv.get("rule"), application_hint=app_hint,
            src_hostname=kv.get("src_machine_name"), dst_hostname=kv.get("dst_machine_name"),
            device=kv.get("origin") or env.host,
        )
        return [rec] if rec else []
