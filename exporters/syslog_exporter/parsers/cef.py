"""Generic CEF (ArcSight Common Event Format) and LEEF (IBM QRadar) parsers.

CEF: ``CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|key=value ...``.
Standard keys used: src, dst, spt, dpt, proto, act, in, out, cnt, rt/start, dvchost/dvc,
shost, dhost, app, deviceInboundInterface, deviceOutboundInterface, plus
``csN``/``cnN`` custom fields whose ``csNLabel`` says what they are (e.g. PAN-OS
``cs1Label=Rule``, ``cs4Label=Source Zone``; Check Point ``cs2Label=Rule Name``). Unknown
keys go through the generic field map, so vendor keys such as ``inzone`` or
``PanOSPackets`` work too.

The action comes from ``act``, else the header Signature ID / Name (Check Point
puts Accept/Drop there; PAN-OS puts the TRAFFIC subtype). Palo Alto CEF events
whose Name is not ``TRAFFIC`` and session-start events (``start``) are skipped
(start events are counted with ``--count-session-start``).

LEEF 1.0/2.0: ``LEEF:1.0|Vendor|Product|Version|EventID|attr<TAB>attr...``; LEEF 2.0 may name
its delimiter in the 6th header field (char or hex ``x09``/``^``); a ``|`` delimited
payload (PAN-OS LEEF) is detected automatically.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..common import normalize_action
from .base import Parser, register
from .generic import FieldMap, record_from_fields

_CEF_KEY_RE = re.compile(r"(?:^|(?<=\s))([A-Za-z0-9_.\-\[\]]+)=")

LABEL_MAP = {
    "rule": "rule", "rulename": "rule", "rule name": "rule", "policy": "rule", "policy name": "rule",
    "policyname": "rule", "access rule name": "rule", "access control rule name": "rule", "acl": "rule",
    "from zone": "src_zone", "source zone": "src_zone", "src zone": "src_zone", "fromzone": "src_zone",
    "inzone": "src_zone", "ingress zone": "src_zone", "source security zone": "src_zone",
    "to zone": "dst_zone", "destination zone": "dst_zone", "dst zone": "dst_zone", "tozone": "dst_zone",
    "outzone": "dst_zone", "egress zone": "dst_zone", "destination security zone": "dst_zone",
    "application": "application_hint", "app": "application_hint", "application protocol": "application_hint",
    "packets": "packets", "total packets": "packets", "packets total": "packets",
}


def _unescape_header(text: str) -> str:
    return text.replace("\\|", "|").replace("\\\\", "\\")


def split_cef(msg: str) -> Optional[Tuple[List[str], str]]:
    idx = msg.find("CEF:")
    if idx < 0:
        return None
    body = msg[idx + 4:]
    parts, buf, i = [], [], 0
    while i < len(body) and len(parts) < 7:
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            buf.append(body[i:i + 2])
            i += 2
            continue
        if c == "|":
            parts.append(_unescape_header("".join(buf)))
            buf = []
        else:
            buf.append(c)
        i += 1
    if len(parts) < 7:
        return None
    return parts, body[i:]


def parse_cef_extension(ext: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    matches = list(_CEF_KEY_RE.finditer(ext))
    for n, m in enumerate(matches):
        end = matches[n + 1].start() if n + 1 < len(matches) else len(ext)
        value = ext[m.end():end].strip()
        value = value.replace("\\=", "=").replace("\\n", "\n").replace("\\r", "\r").replace("\\\\", "\\")
        out[m.group(1)] = value
    return out


def apply_labels(ext: Dict[str, str]) -> Dict[str, str]:
    """Turn csN/cnN + csNLabel into named keys."""
    out = dict(ext)
    for key, label in ext.items():
        if not key.endswith("Label"):
            continue
        base = key[: -len("Label")]
        canon = LABEL_MAP.get(label.strip().lower())
        if canon and base in ext:
            out["__" + canon] = ext[base]
    return out


class _KVFormat(Parser):
    def __init__(self, ctx):
        super().__init__(ctx)
        self.fmap = FieldMap(ctx.mapping)

    def _fields(self, kv: Dict[str, str]) -> Dict[str, str]:
        f = self.fmap.resolve(kv)
        for canon in ("rule", "src_zone", "dst_zone", "application_hint", "packets"):
            if kv.get("__" + canon):
                f[canon] = kv["__" + canon]
        return f


@register
class CEFParser(_KVFormat):
    name = "cef"
    description = "Generic CEF (Palo Alto, Check Point, Fortinet, others)"
    priority = 5

    def detect(self, env):
        return "CEF:" in env.message

    def parse(self, env) -> List[dict]:
        split = split_cef(env.message)
        if not split:
            return []
        (_ver, vendor, _product, _dver, sig, name, _sev), ext_text = split
        kv = apply_labels(parse_cef_extension(ext_text))
        vendor_l = vendor.lower()
        if "palo alto" in vendor_l and name.upper() != "TRAFFIC":
            return []
        if "start" in (sig.lower(), (kv.get("act") or "").lower()) and not self.ctx.count_session_start:
            return []
        f = self._fields(kv)
        if not f.get("src_ip") or not (f.get("dst_ip") or f.get("dst_fqdn") or f.get("url")):
            return []  # web gateways may log only the requested host (dhost / request)
        action = None
        for cand in (f.get("action"), sig, name):
            if cand and normalize_action(cand) != "unknown":
                action = self.fmap.action(cand)
                break
        rec = record_from_fields(env, f, self.fmap, action=action or "unknown")
        return [rec] if rec else []


@register
class LEEFParser(_KVFormat):
    name = "leef"
    description = "Generic LEEF 1.0/2.0 (Palo Alto LEEF, QRadar-style exports)"
    priority = 6

    def detect(self, env):
        return "LEEF:" in env.message

    def parse(self, env) -> List[dict]:
        msg = env.message[env.message.find("LEEF:"):]
        head = msg.split("|", 5)
        if len(head) < 6:
            return []
        version, vendor, event_id, rest = head[0][5:], head[1], head[4], head[5]
        delim = "\t"
        if version.startswith("2"):
            d, _, payload = rest.partition("|")
            if 0 < len(d) <= 4 and "=" not in d:
                if re.fullmatch(r"(?:0?x)[0-9a-fA-F]{2}", d):
                    delim = chr(int(d.lstrip("0x") or "0", 16))
                else:
                    delim = d
                rest = payload
        if delim == "\t" and "\t" not in rest:
            delim = "|" if "|" in rest else " "
        kv: Dict[str, str] = {}
        if delim == " ":
            kv = parse_cef_extension(rest)
        else:
            for item in rest.split(delim):
                k, sep, v = item.partition("=")
                if sep:
                    kv.setdefault(k.strip(), v.strip())
        if "palo alto" in vendor.lower():
            if (kv.get("cat") or kv.get("Type") or "TRAFFIC").upper() != "TRAFFIC":
                return []
            if (kv.get("Subtype") or "").lower() == "start" and not self.ctx.count_session_start:
                return []
            for key, canon in (("SourceZone", "__src_zone"), ("DestinationZone", "__dst_zone"),
                               ("RuleName", "__rule"), ("Application", "__application_hint"),
                               ("DeviceName", "dvchost")):
                if kv.get(key):
                    kv[canon] = kv[key]
        f = self._fields(kv)
        if not f.get("src_ip") or not f.get("dst_ip"):
            return []
        action = None
        for cand in (f.get("action"), event_id):
            if cand and normalize_action(cand) != "unknown":
                action = self.fmap.action(cand)
                break
        rec = record_from_fields(env, f, self.fmap, action=action or "unknown")
        return [rec] if rec else []
