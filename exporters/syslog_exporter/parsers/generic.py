"""Generic key=value / JSON fallback parser with a configurable field mapping.

Tried last. A line is accepted when its key/value pairs (``key=value``,
``key="quoted"``, ``key:"value";`` or a JSON object) contain a source and a
destination IP under any of the known key names (``DEFAULT_FIELDS``).

``--mapping FILE`` (JSON or INI) extends/overrides the key names and action words::

    {
      "fields":  {"src_ip": ["source"], "dst_ip": ["target"], "rule": ["acl_name"]},
      "actions": {"ok": "allow", "nok": "deny"},
      "match":   "my-firewall",                       # optional regex the line must match
      "replace": false,                               # true = use only the given key names
      "iptables_actions": {"FW-REJECT": "deny"}       # also feeds the iptables parser
    }

INI equivalent: sections ``[fields]`` (``src_ip = source, src``), ``[actions]``,
``[options]`` (``match = ...``, ``replace = false``) and ``[iptables_actions]``.
Key matching is case-insensitive and ignores ``-``/``_``.
"""

from __future__ import annotations

import configparser
import json
import re
from typing import Dict, List, Optional

from ..common import normalize_action, parse_colon_kv, parse_epoch, parse_kv, parse_timestamp
from .base import Parser, make_record, register, sum_ints

DEFAULT_FIELDS: Dict[str, List[str]] = {
    "src_ip": ["src", "srcip", "src_ip", "sourceaddress", "source_address", "sourceip", "source_ip", "saddr",
               "srcaddr", "client_ip", "clientip", "ip_src", "source"],
    "dst_ip": ["dst", "dstip", "dst_ip", "destinationaddress", "destination_address", "destinationip",
               "destination_ip", "dest_ip", "daddr", "dstaddr", "dest", "server_ip", "serverip", "ip_dst",
               "destination"],
    "src_port": ["spt", "srcport", "src_port", "sport", "s_port", "sourceport", "source_port", "srcpt"],
    "dst_port": ["dpt", "dstport", "dst_port", "dport", "d_port", "destinationport", "destination_port",
                 "dest_port", "service_port"],
    "protocol": ["proto", "protocol", "ip_protocol", "transport", "protocol_id", "protoname"],
    "action": ["act", "action", "disposition", "deviceaction", "outcome", "verdict"],
    "bytes": ["bytes", "totalbytes", "total_bytes", "bytes_total"],
    "bytes_in": ["in", "bytesin", "bytes_in", "rcvdbyte", "dstbytes", "received_bytes", "bytes_recv",
                 "bytes_received", "bytesrecv"],
    "bytes_out": ["out", "bytesout", "bytes_out", "sentbyte", "srcbytes", "sent_bytes", "bytes_sent", "bytessent"],
    "packets": ["packets", "totalpackets", "total_packets", "panospackets", "pkts"],
    "packets_in": ["rcvdpkt", "ftntfgtrcvdpkt", "dstpackets", "packets_in", "pkts_in", "packets_received"],
    "packets_out": ["sentpkt", "ftntfgtsentpkt", "srcpackets", "packets_out", "pkts_out", "packets_sent"],
    "connections": ["cnt", "repeatcount", "connections", "hit_count", "hitcount", "count"],
    "timestamp": ["rt", "devtime", "timestamp", "@timestamp", "eventtime", "event_time", "time", "start",
                  "receipttime", "datetime"],
    "src_zone": ["srczone", "src_zone", "sourcezone", "source_zone", "from_zone", "fromzone", "inzone",
                 "srcintf", "src_intf", "deviceinboundinterface", "ingress_interface", "in_interface", "srcif"],
    "dst_zone": ["dstzone", "dst_zone", "destinationzone", "destination_zone", "to_zone", "tozone", "outzone",
                 "dstintf", "dst_intf", "deviceoutboundinterface", "egress_interface", "out_interface", "dstif"],
    "device": ["dvchost", "devname", "device", "devicename", "device_name", "dvc", "origin", "observer",
               "firewall", "fw"],
    "rule": ["rule", "rulename", "rule_name", "policy", "policyname", "policy_name", "policyid", "acl",
             "ruleid", "rule_id", "ftntfgtpolicyname", "ftntfgtpolicyid"],
    "application_hint": ["app", "application", "appname", "application_name", "appi_name", "service",
                         "requestclientapplication", "service_name"],
    "src_hostname": ["shost", "src_host", "srchost", "src_hostname", "srcname", "sourcehostname"],
    "dst_hostname": ["dhost", "dst_host", "dsthost", "dst_hostname", "dstname", "destinationhostname"],
    "src_app": ["src_app"],
    "dst_app": ["dst_app"],
    # Destination host name as requested (TLS SNI, HTTP Host, proxy host); feeds the egress view.
    "dst_fqdn": ["dst_fqdn", "fqdn", "sni", "tls_sni", "ssl_sni", "server_name", "servername", "http_host",
                 "requesthost", "destination_fqdn", "dhost"],
    "url": ["url", "request", "requesturl", "request_url", "full_url", "fullurl"],
}


def _norm_key(key: str) -> str:
    return re.sub(r"[-_.]", "", key.lower())


class FieldMap:
    """Resolve canonical fields from a vendor key/value dict."""

    def __init__(self, mapping: Optional[dict] = None):
        mapping = mapping or {}
        fields = {} if mapping.get("replace") else {k: list(v) for k, v in DEFAULT_FIELDS.items()}
        for canon, keys in (mapping.get("fields") or {}).items():
            if isinstance(keys, str):
                keys = [k.strip() for k in keys.split(",") if k.strip()]
            fields[canon] = list(keys) + [k for k in fields.get(canon, []) if k not in keys]
        self.fields = {canon: [_norm_key(k) for k in keys] for canon, keys in fields.items()}
        self.actions = {str(k).lower(): v for k, v in (mapping.get("actions") or {}).items()}

    def resolve(self, kv: Dict[str, str]) -> Dict[str, str]:
        lowered = {}
        for k, v in kv.items():
            lowered.setdefault(_norm_key(k), v)
        out = {}
        for canon, keys in self.fields.items():
            for k in keys:
                v = lowered.get(k)
                if v not in (None, ""):
                    out[canon] = v
                    break
        return out

    def action(self, value) -> str:
        if value is None:
            return "unknown"
        mapped = self.actions.get(str(value).lower())
        return normalize_action(mapped if mapped is not None else value)


def record_from_fields(env, f: Dict[str, str], fmap: FieldMap, **override) -> Optional[dict]:
    ts = None
    if f.get("timestamp"):
        t = str(f["timestamp"])
        ts = parse_epoch(t) if t.isdigit() else parse_timestamp(t)
    bytes_ = f.get("bytes") or sum_ints(f.get("bytes_in"), f.get("bytes_out"))
    packets = f.get("packets") or sum_ints(f.get("packets_in"), f.get("packets_out"))
    args = dict(
        bytes_=bytes_, packets=packets, connections=f.get("connections") or 1, timestamp=ts or env.timestamp,
        src_zone=f.get("src_zone"), dst_zone=f.get("dst_zone"), device=f.get("device") or env.host,
        rule=f.get("rule"), application_hint=f.get("application_hint"), src_hostname=f.get("src_hostname"),
        dst_hostname=f.get("dst_hostname"), src_app=f.get("src_app"), dst_app=f.get("dst_app"),
        dst_fqdn=f.get("dst_fqdn"), url=f.get("url"),
    )
    action = override.pop("action", None)
    args.update(override)
    return make_record(env, f.get("src_ip"), f.get("dst_ip"), f.get("src_port"), f.get("dst_port"),
                       f.get("protocol"), action if action is not None else fmap.action(f.get("action")), **args)


def load_mapping(path: str) -> dict:
    """Load a JSON or INI mapping file."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if text.lstrip().startswith("{"):
        return json.loads(text)
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    cp.read_string(text)
    out: dict = {}
    if cp.has_section("fields"):
        out["fields"] = {k: [x.strip() for x in v.split(",") if x.strip()] for k, v in cp.items("fields")}
    if cp.has_section("actions"):
        out["actions"] = dict(cp.items("actions"))
    if cp.has_section("iptables_actions"):
        out["iptables_actions"] = dict(cp.items("iptables_actions"))
    if cp.has_section("options"):
        opts = dict(cp.items("options"))
        if "match" in opts:
            out["match"] = opts["match"]
        if "replace" in opts:
            out["replace"] = opts["replace"].strip().lower() in ("1", "true", "yes", "on")
    return out


@register
class GenericKVParser(Parser):
    name = "kv"
    description = "Generic key=value / JSON fallback (configurable with --mapping)"
    priority = 999

    def __init__(self, ctx):
        super().__init__(ctx)
        self.fmap = FieldMap(ctx.mapping)
        match = ctx.mapping.get("match")
        self.match = re.compile(match) if match else None

    def detect(self, env):
        msg = env.message
        if self.match is not None and not self.match.search(env.raw):
            return False
        return "=" in msg or ':"' in msg or msg.lstrip().startswith("{")

    def parse(self, env) -> List[dict]:
        msg = env.message.strip()
        kv: Dict[str, str] = {}
        if msg.startswith("{"):
            try:
                obj = json.loads(msg)
                if isinstance(obj, dict):
                    kv = {k: v for k, v in obj.items() if not isinstance(v, (dict, list))}
            except ValueError:
                kv = {}
        if not kv:
            kv = parse_kv(msg)
        if ':"' in msg:
            for k, v in parse_colon_kv(msg).items():
                kv.setdefault(k, v)
        f = self.fmap.resolve(kv)
        if not f.get("src_ip") or not (f.get("dst_ip") or f.get("dst_fqdn") or f.get("url")):
            return []
        rec = record_from_fields(env, f, self.fmap)
        return [rec] if rec else []
