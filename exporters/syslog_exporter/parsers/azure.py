"""Azure Firewall logs (diagnostic settings -> Storage account / Event Hub, or Log Analytics export).

One JSON object per line. Event Hub messages (``{"records": [...]}``) are split into their records.

* Resource-specific tables: ``AZFWNetworkRule``, ``AZFWNatRule`` (``properties`` or a flat Log
  Analytics row with ``Protocol``, ``SourceIp``, ``SourcePort``, ``DestinationIp``,
  ``DestinationPort``, ``Action``, ``Policy``, ``RuleCollectionGroup``, ``RuleCollection``,
  ``Rule``; NAT rows also ``TranslatedIp`` / ``TranslatedPort``).
* Legacy ``AzureFirewallNetworkRule`` / ``AzureFirewallApplicationRule`` with ``properties.msg``::

    TCP request from 10.0.0.4:56532 to 10.1.0.4:443. Action: Allow. Rule Collection Group: rcg. Rule Collection: rc. Rule: r1
    TCP request from 1.2.3.4:5555 to 20.50.10.4:443 was DNAT'ed to 172.16.10.10:443
    ICMP Type=8 request from 10.0.0.4 to 10.1.0.4. Action: Deny.

Every record is one connection. NAT records use the translated address and port as the
destination (the server the traffic really reaches) and count as allow. Application rule
records (``AZFWApplicationRule``: ``Fqdn``, ``TargetUrl``; legacy ``HTTPS request from
10.0.0.4:5555 to www.example.com:443``) name an FQDN, not an IP: they become FQDN-only records
(``dst_fqdn`` without ``dst_ip``) for the egress view. The
device is the firewall name (last part of ``resourceId``); the rule is the ``Rule`` name, which
is what the Azure Firewall ruleset import names its rules.
"""

from __future__ import annotations

import json
import re
from typing import List

from ..common import parse_timestamp
from .base import Parser, make_record, register

_MSG_RE = re.compile(
    r"^(?P<proto>[A-Za-z0-9]+)(?:\s+Type=\d+)?\s+request from\s+(?P<sip>[0-9a-fA-F.:\[\]]+?)(?::(?P<sport>\d+))?"
    r"\s+to\s+(?P<dip>[^\s:]+?|\[[0-9a-fA-F:]+\])(?::(?P<dport>\d+))?"
    r"(?:\s+was DNAT'ed to\s+(?P<tip>[^\s:]+?)(?::(?P<tport>\d+))?)?\.?(?:\s|$)")
_ACTION_RE = re.compile(r"Action:\s*(\w+)")
_RULE_RE = re.compile(r"(?:^|\.\s)Rule:\s*([^.]+?)(?:\.|$)")
_RCG_RE = re.compile(r"Rule Collection Group:\s*([^.]+?)\.")
_RC_RE = re.compile(r"Rule Collection:\s*([^.]+?)\.")
_FLAT_KEYS = ("SourceIp", "sourceIp", "SourceIP")


def _get(d: dict, *keys):
    for k in keys:
        if d.get(k) not in (None, ""):
            return d[k]
    return None


@register
class AzureFirewallParser(Parser):
    name = "azure"
    description = "Azure Firewall diagnostic logs (AZFWNetworkRule / AZFWNatRule, legacy AzureFirewall*Rule JSON)"
    priority = 45

    def detect(self, env):
        msg = env.message
        return msg.lstrip().startswith("{") and ("AZFW" in msg or "AzureFirewall" in msg or
                                                 ("SourceIp" in msg and "DestinationIp" in msg))

    def parse(self, env) -> List[dict]:
        try:
            obj = json.loads(env.message.strip())
        except ValueError:
            return []
        if not isinstance(obj, dict):
            return []
        records = obj.get("records") if isinstance(obj.get("records"), list) else [obj]
        out = []
        for rec in records:
            if isinstance(rec, dict):
                r = self._record(env, rec)
                if r:
                    out.append(r)
        return out

    def _record(self, env, rec: dict):
        category = str(rec.get("category") or rec.get("Type") or rec.get("type") or "")
        props = rec.get("properties") if isinstance(rec.get("properties"), dict) else rec
        ts = parse_timestamp(_get(rec, "time", "TimeGenerated", "timeGenerated") or _get(props, "TimeGenerated"))
        rid = str(_get(rec, "resourceId", "_ResourceId", "ResourceId") or "")
        device = rid.rstrip("/").rsplit("/", 1)[-1].lower() if rid else None
        fqdn_only = "ApplicationRule" in category
        if _get(props, *_FLAT_KEYS):
            dst, dport = _get(props, "DestinationIp", "destinationIp"), _get(props, "DestinationPort", "destinationPort")
            tip = _get(props, "TranslatedIp", "translatedIp")
            action = _get(props, "Action", "action")
            if tip:
                dst, dport = tip, _get(props, "TranslatedPort", "translatedPort") or dport
                action = "allow"
            fqdn = _get(props, "Fqdn", "fqdn", "DestinationFqdn")
            url = _get(props, "TargetUrl", "targetUrl")
            if not dst and fqdn_only and not (fqdn or url):
                return None
            return make_record(env, _get(props, *_FLAT_KEYS), dst, _get(props, "SourcePort", "sourcePort"), dport,
                               _get(props, "Protocol", "protocol"), action or "unknown", timestamp=ts or env.timestamp,
                               rule=_get(props, "Rule", "rule"), device=device or env.host,
                               application_hint=fqdn, dst_fqdn=fqdn, url=url)
        msg = props.get("msg") if isinstance(props.get("msg"), str) else None
        if not msg:
            return None
        m = _MSG_RE.match(msg.strip())
        if not m:
            return None
        dst, dport = m.group("dip"), m.group("dport")
        am = _ACTION_RE.search(msg)
        action = am.group(1) if am else "unknown"
        if m.group("tip"):
            dst, dport, action = m.group("tip"), m.group("tport") or dport, "allow"
        rm = _RULE_RE.search(msg)
        return make_record(env, m.group("sip").strip("[]"), dst.strip("[]"), m.group("sport"), dport, m.group("proto"),
                           action, timestamp=ts or env.timestamp, rule=rm.group(1).strip() if rm else None,
                           device=device or env.host)
