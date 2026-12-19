"""Cisco ASA / Firepower Threat Defense (FTD) syslog messages.

Supported message IDs:

* 302013/302014 TCP built/teardown, 302015/302016 UDP built/teardown (teardown carries bytes),
  302020/302021 ICMP built/teardown.
  A connection is counted once, on teardown. Built messages are only used to
  learn the direction (inbound/outbound) of a connection id; with
  ``--count-session-start`` built messages are counted instead and teardowns skipped.
  When a teardown arrives without its built message (e.g. a new run), the
  responder is guessed as the side with the lower port.
* 106001 (inbound TCP denied), 106006/106007 (deny inbound UDP), 106015 (deny TCP no connection),
  106023 (deny by access-group), 106100 (access-list permitted/denied, hit-cnt = connections),
  710003 (to-the-box access denied), 710002 (to-the-box access permitted).
  Denies are counted once. 106100 *permitted* is skipped unless
  ``--asa-count-acl-permit`` because the same session is also counted by its teardown.
* FTD 430002 / 430003 connection events (``Key: Value, ...``). 430003 (connection end) is
  counted; 430002 (start) only with ``--count-session-start``.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import List, Optional

from ..common import parse_timestamp, port_value
from .base import Parser, make_record, register, sum_ints

_ID_RE = re.compile(r"%(?:ASA|FTD|FWSM|PIX)(?:-[a-z]+)?-(\d)-(\d{6}):?\s*(.*)$", re.S)
_EP = r"(?P<{0}if>[^:\s]+):(?P<{0}ip>[0-9a-fA-F:.]+)/(?P<{0}port>\d+)"
_BUILT_RE = re.compile(
    r"Built (?P<dir>inbound|outbound) (?P<proto>TCP|UDP|SCTP) connection (?P<id>\d+) for "
    + _EP.format("a") + r"\s*(?:\([^)]*\))?\s*(?:\([^)]*\))?\s*to " + _EP.format("b"), re.I)
_TEARDOWN_RE = re.compile(
    r"Teardown (?P<proto>TCP|UDP|SCTP) connection (?P<id>\d+) for " + _EP.format("a") + r"\s*(?:\([^)]*\))?\s*to "
    + _EP.format("b") + r"(?:\s*\([^)]*\))?(?:.*?\bduration (?P<dur>[\d:]+))?(?:.*?\bbytes (?P<bytes>\d+))?"
    r"(?P<reason>.*)$", re.I)
_ICMP_BUILT_RE = re.compile(
    r"Built (?P<dir>inbound|outbound) (?P<proto>ICMP|ICMPv6) connection for faddr (?P<faddr>[0-9a-fA-F:.]+)/\d+"
    r"(?:\([^)]*\))? gaddr (?P<gaddr>[0-9a-fA-F:.]+)/\d+ laddr (?P<laddr>[0-9a-fA-F:.]+)/\d+", re.I)
_ICMP_TEAR_RE = re.compile(
    r"Teardown (?P<proto>ICMP|ICMPv6) connection for faddr (?P<faddr>[0-9a-fA-F:.]+)/\d+(?:\([^)]*\))? "
    r"gaddr (?P<gaddr>[0-9a-fA-F:.]+)/\d+ laddr (?P<laddr>[0-9a-fA-F:.]+)/\d+", re.I)
_106023_RE = re.compile(
    r"Deny (?P<proto>\S+) src (?P<sif>[^:\s]+):(?P<sip>[0-9a-fA-F:.]+)(?:/(?P<sport>\d+))? "
    r"dst (?P<dif>[^:\s]+):(?P<dip>[0-9a-fA-F:.]+)(?:/(?P<dport>\d+))?.*?by access-group \"(?P<acl>[^\"]+)\"", re.I)
_106100_RE = re.compile(
    r"access-list (?P<acl>\S+) (?P<act>permitted|denied|est-allowed) (?P<proto>\S+) "
    r"(?P<sif>[^/\s]+)/(?P<sip>[0-9a-fA-F:.]+)\((?P<sport>\d+)\)(?:\([^)]*\))? -> "
    r"(?P<dif>[^/\s]+)/(?P<dip>[0-9a-fA-F:.]+)\((?P<dport>\d+)\)(?:\([^)]*\))?(?: hit-cnt (?P<hits>\d+))?", re.I)
_106001_RE = re.compile(
    r"Inbound (?P<proto>TCP|UDP) connection denied from (?P<sip>[0-9a-fA-F:.]+)/(?P<sport>\d+) to "
    r"(?P<dip>[0-9a-fA-F:.]+)/(?P<dport>\d+).*?on interface (?P<if>\S+)", re.I)
_106006_RE = re.compile(
    r"Deny (?:inbound|outbound) (?P<proto>UDP|TCP) from (?P<sip>[0-9a-fA-F:.]+)/(?P<sport>\d+) to "
    r"(?P<dip>[0-9a-fA-F:.]+)/(?P<dport>\d+).*?on interface (?P<if>\S+)", re.I)
_106015_RE = re.compile(
    r"Deny (?P<proto>TCP) \(no connection\) from (?P<sip>[0-9a-fA-F:.]+)/(?P<sport>\d+) to "
    r"(?P<dip>[0-9a-fA-F:.]+)/(?P<dport>\d+).*?on interface (?P<if>\S+)", re.I)
_7100XX_RE = re.compile(
    r"(?P<proto>TCP|UDP|ICMP|ICMPv6) access (?P<act>denied|permitted)(?: by ACL)? from "
    r"(?P<sip>[0-9a-fA-F:.]+)/(?P<sport>\S+) to (?P<dif>[^:\s]+):(?P<dip>[0-9a-fA-F:.]+)/(?P<dport>\S+)", re.I)
_FTD_KV_RE = re.compile(r"(?:^|,\s*)([A-Za-z][A-Za-z0-9 _\-]*?):\s*([^,]*)")

_CACHE_MAX = 200000


@register
class CiscoParser(Parser):
    name = "cisco"
    description = "Cisco ASA / FTD (%ASA-/%FTD- 302013-302021, 106001/6/7/15/23/100, 710002/3, 430002/3)"
    priority = 10

    def __init__(self, ctx):
        super().__init__(ctx)
        self.directions: "OrderedDict[str, str]" = ctx.cache.setdefault("asa_dirs", OrderedDict())

    def detect(self, env):
        msg = env.message
        return "%ASA-" in msg or "%FTD-" in msg or "%FWSM-" in msg or "%PIX-" in msg

    # ------------------------------------------------------------------ helpers
    def _remember(self, key: str, direction: str) -> None:
        self.directions[key] = direction
        self.directions.move_to_end(key)
        if len(self.directions) > _CACHE_MAX:
            self.directions.popitem(last=False)

    def _orient(self, m, direction: Optional[str]):
        """Return (src, dst) endpoint dicts for a built/teardown match."""
        a = {"ip": m.group("aip"), "port": m.group("aport"), "zone": m.group("aif")}
        b = {"ip": m.group("bip"), "port": m.group("bport"), "zone": m.group("bif")}
        if direction == "inbound":
            return a, b
        if direction == "outbound":
            return b, a
        # Unknown direction: the responder normally has the lower port.
        return (b, a) if int(b["port"]) > int(a["port"]) else (a, b)

    def _ts(self, env):
        # ASA's own timestamp often appears in the message ("Dec 19 2026 10:00:01: %ASA-...").
        return env.timestamp

    # ------------------------------------------------------------------ parse
    def parse(self, env) -> List[dict]:
        m = _ID_RE.search(env.message)
        if not m:
            return []
        msgid, body = m.group(2), m.group(3)
        ts = env.timestamp
        if ts is None:
            ts = parse_timestamp(env.message[: m.start()].strip().rstrip(":").strip())
        count_start = self.ctx.count_session_start

        if msgid in ("302013", "302015"):
            bm = _BUILT_RE.search(body)
            if not bm:
                return []
            self._remember(bm.group("id"), bm.group("dir").lower())
            if not count_start:
                return []
            src, dst = self._orient(bm, bm.group("dir").lower())
            rec = make_record(env, src["ip"], dst["ip"], src["port"], dst["port"], bm.group("proto"), "allow",
                              timestamp=ts, src_zone=src["zone"], dst_zone=dst["zone"])
            return [rec] if rec else []

        if msgid in ("302014", "302016"):
            tm = _TEARDOWN_RE.search(body)
            if not tm:
                return []
            direction = self.directions.pop(tm.group("id"), None)
            if count_start:
                return []
            src, dst = self._orient(tm, direction)
            rec = make_record(env, src["ip"], dst["ip"], src["port"], dst["port"], tm.group("proto"), "allow",
                              bytes_=tm.group("bytes"), timestamp=ts, src_zone=src["zone"], dst_zone=dst["zone"])
            return [rec] if rec else []

        if msgid in ("302020", "302021"):
            built = msgid == "302020"
            im = (_ICMP_BUILT_RE if built else _ICMP_TEAR_RE).search(body)
            if not im:
                return []
            key = "icmp|%s|%s" % (im.group("faddr"), im.group("laddr"))
            if built:
                self._remember(key, im.group("dir").lower())
                if not count_start:
                    return []
                direction = im.group("dir").lower()
            else:
                direction = self.directions.pop(key, None)
                if count_start:
                    return []
            if direction == "outbound":
                src, dst = im.group("laddr"), im.group("faddr")
            else:
                src, dst = im.group("faddr"), im.group("laddr")
            rec = make_record(env, src, dst, None, None, im.group("proto"), "allow", timestamp=ts)
            return [rec] if rec else []

        if msgid == "106023":
            dm = _106023_RE.search(body)
            if not dm:
                return []
            rec = make_record(env, dm.group("sip"), dm.group("dip"), dm.group("sport"), dm.group("dport"),
                              dm.group("proto"), "deny", timestamp=ts, src_zone=dm.group("sif"),
                              dst_zone=dm.group("dif"), rule=dm.group("acl"))
            return [rec] if rec else []

        if msgid == "106100":
            am = _106100_RE.search(body)
            if not am:
                return []
            act = am.group("act").lower()
            if act != "denied" and not self.ctx.asa_count_acl_permit:
                return []
            rec = make_record(env, am.group("sip"), am.group("dip"), am.group("sport"), am.group("dport"),
                              am.group("proto"), "deny" if act == "denied" else "allow",
                              connections=am.group("hits") or 1, timestamp=ts, src_zone=am.group("sif"),
                              dst_zone=am.group("dif"), rule=am.group("acl"))
            return [rec] if rec else []

        for mid, rx, rule in (("106001", _106001_RE, "inbound-denied"), ("106006", _106006_RE, None),
                              ("106007", _106006_RE, None), ("106015", _106015_RE, "no-connection")):
            if msgid == mid:
                dm = rx.search(body)
                if not dm:
                    return []
                rec = make_record(env, dm.group("sip"), dm.group("dip"), dm.group("sport"), dm.group("dport"),
                                  dm.group("proto"), "deny", timestamp=ts, src_zone=dm.group("if"), rule=rule)
                return [rec] if rec else []

        if msgid in ("710002", "710003"):
            xm = _7100XX_RE.search(body)
            if not xm:
                return []
            rec = make_record(env, xm.group("sip"), xm.group("dip"), port_value(xm.group("sport")),
                              port_value(xm.group("dport")), xm.group("proto"),
                              "deny" if xm.group("act").lower() == "denied" else "allow", timestamp=ts,
                              dst_zone=xm.group("dif"), rule="to-the-box")
            return [rec] if rec else []

        if msgid in ("430002", "430003"):
            if msgid == "430002" and not count_start:
                return []
            if msgid == "430003" and count_start:
                return []
            kv = {k.strip(): v.strip() for k, v in _FTD_KV_RE.findall(body)}
            action = kv.get("AccessControlRuleAction") or kv.get("PrefilterRuleAction") or "allow"
            ts2 = parse_timestamp(kv.get("FirstPacketSecond")) or ts
            rec = make_record(
                env, kv.get("SrcIP"), kv.get("DstIP"), kv.get("SrcPort"), kv.get("DstPort"), kv.get("Protocol"),
                action, bytes_=sum_ints(kv.get("InitiatorBytes"), kv.get("ResponderBytes")),
                packets=sum_ints(kv.get("InitiatorPackets"), kv.get("ResponderPackets")), timestamp=ts2,
                src_zone=kv.get("IngressZone") or kv.get("IngressInterface"),
                dst_zone=kv.get("EgressZone") or kv.get("EgressInterface"),
                rule=kv.get("AccessControlRuleName"),
                application_hint=kv.get("ApplicationProtocol") or kv.get("Client"),
            )
            return [rec] if rec else []
        return []
