"""Fortinet FortiGate / FortiOS traffic logs (key=value, ``type="traffic"``).

Used keys: date, time, tz, eventtime, devname, type, subtype, srcip, dstip,
srcport, dstport, proto, action, sentbyte, rcvdbyte, sentpkt, rcvdpkt,
policyid, policyname, srcintf, dstintf, app / service, srcname, dstname,
hostname (HTTP Host / TLS SNI, also the record's ``dst_fqdn``), url.

Actions: accept, close, timeout, server-rst, client-rst -> allow;
deny, blocked, ip-conn, dropped -> deny. ``action=start`` (log at session start)
is skipped unless ``--count-session-start``.
"""

from __future__ import annotations

from typing import List

from ..common import parse_epoch, parse_kv, parse_timestamp, parse_tz
from .base import Parser, make_record, register, sum_ints


def forti_time(kv) -> object:
    if kv.get("eventtime"):
        dt = parse_epoch(kv["eventtime"])
        if dt:
            return dt
    if kv.get("date") and kv.get("time"):
        dt = parse_timestamp("%s %s" % (kv["date"], kv["time"]))
        if dt and kv.get("tz"):
            try:
                dt = dt.replace(tzinfo=parse_tz(kv["tz"]))
            except ValueError:
                pass
        return dt
    return None


@register
class FortinetParser(Parser):
    name = "fortinet"
    description = "Fortinet FortiGate/FortiOS traffic logs (key=value, type=traffic)"
    priority = 30

    def detect(self, env):
        msg = env.message
        return "srcip=" in msg and ("type=traffic" in msg or 'type="traffic"' in msg)

    def parse(self, env) -> List[dict]:
        kv = parse_kv(env.message)
        if kv.get("type", "").lower() != "traffic":
            return []
        action = (kv.get("action") or "").lower()
        if action == "start" and not self.ctx.count_session_start:
            return []
        if action == "start":
            action = "accept"
        if not action:
            action = "accept" if kv.get("utmaction", "").lower() != "block" else "deny"
        rec = make_record(
            env, kv.get("srcip"), kv.get("dstip"), kv.get("srcport"), kv.get("dstport"), kv.get("proto"), action,
            bytes_=sum_ints(kv.get("sentbyte"), kv.get("rcvdbyte")),
            packets=sum_ints(kv.get("sentpkt"), kv.get("rcvdpkt")),
            timestamp=forti_time(kv) or env.timestamp,
            src_zone=kv.get("srcintf"), dst_zone=kv.get("dstintf"),
            rule=kv.get("policyname") or kv.get("policyid"),
            application_hint=kv.get("app") or kv.get("service"),
            src_hostname=kv.get("srcname"), dst_hostname=kv.get("dstname") or kv.get("hostname"),
            device=kv.get("devname") or env.host,
            dst_fqdn=kv.get("hostname"), url=kv.get("url"),
        )
        return [rec] if rec else []
