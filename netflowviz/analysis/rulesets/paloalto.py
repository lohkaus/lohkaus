"""Palo Alto Networks PAN-OS: ``set`` command format and XML configuration export.

Supported: ``address`` (ip-netmask, ip-range, fqdn = unresolved), ``address-group`` static,
``service`` (tcp/udp port lists and ranges), ``service-group``, security rules from
``rulebase`` / ``pre-rulebase`` / ``post-rulebase`` with from/to/source/destination/service/
application/action/disabled/negate-source/negate-destination/description. ``vsys`` /
``device-group`` / ``shared`` prefixes are accepted (objects are merged).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .common import ObjectTable, bracket_list, tokenize
from .model import ANY, ParsedRuleset, Rule, Service, services_for, to_cidrs

PREDEFINED = {
    "service-http": [Service("tcp", 80, 80), Service("tcp", 8080, 8080)],
    "service-https": [Service("tcp", 443, 443)],
}
ACTIONS = {"allow": "allow", "deny": "deny", "drop": "deny", "reset-client": "deny", "reset-server": "deny",
           "reset-both": "deny"}
RULEBASES = ("rulebase", "pre-rulebase", "post-rulebase")


def _table() -> ObjectTable:
    return ObjectTable(predefined_services=dict(PREDEFINED))


def _addr_value(t: ObjectTable, name: str, kind: str, value: str, warnings: list[str], where: str) -> None:
    if kind in ("ip-netmask", "ip-range"):
        try:
            t.addresses[name] = to_cidrs(value)
        except ValueError:
            warnings.append(f"{where}: invalid address {value!r} for object {name!r}")
            t.unresolvable[name] = "invalid"
    else:  # fqdn, ip-wildcard
        t.unresolvable[name] = kind


def _finish_rule(t: ObjectTable, r: Rule, raw: dict, warnings: list[str]) -> Rule:
    r.src_names = raw.get("source") or [ANY]
    r.dst_names = raw.get("destination") or [ANY]
    r.src, r.src_unresolved = t.resolve_addresses(r.src_names)
    r.dst, r.dst_unresolved = t.resolve_addresses(r.dst_names)
    zones = lambda k: [z for z in raw.get(k) or [] if z.lower() != ANY]  # noqa: E731
    r.src_zones, r.dst_zones = zones("from"), zones("to")
    apps = [a for a in raw.get("application") or [] if a.lower() != ANY]
    r.applications = apps
    svc_names = raw.get("service") or [ANY]
    r.service_names = svc_names
    if any(s == "application-default" for s in svc_names):
        r.application_default = True
        r.services = [Service()]
        rest = [s for s in svc_names if s != "application-default"]
        if rest:
            r.services, r.service_unresolved = t.resolve_services(rest)
    else:
        r.services, r.service_unresolved = t.resolve_services(svc_names)
    if not r.services:
        r.services = [Service()]
    for n in r.unresolved:
        warnings.append(f"rule {r.name!r}: object {n!r} could not be resolved to addresses/ports (treated as any)")
    return r


# --------------------------------------------------------------------------- set format
_PREFIX = re.compile(r"^set\s+(?:(?:vsys|device-group|template)\s+\S+\s+|shared\s+)?")


def parse_set(text: str, device: str | None = None) -> ParsedRuleset:
    t = _table()
    warnings: list[str] = []
    rules: dict[str, tuple[Rule, dict]] = {}
    order: list[str] = []
    hostname: str | None = None
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not s.startswith("set "):
            if not s.startswith(("delete ", "edit ", "top", "exit", "configure", "commit")):
                warnings.append(f"line {lineno}: not a set command, ignored: {s[:120]}")
            continue
        m = _PREFIX.match(s)
        body = s[m.end():] if m else s[4:]
        tok = tokenize(body)
        try:
            if not tok:
                continue
            if tok[:3] == ["deviceconfig", "system", "hostname"] and len(tok) > 3:
                hostname = tok[3]
            elif tok[0] == "address" and len(tok) >= 4:
                _addr_value(t, tok[1], tok[2], tok[3], warnings, f"line {lineno}")
            elif tok[0] == "address-group" and len(tok) >= 3:
                if tok[2] == "static":
                    vals, _ = bracket_list(tok, 3)
                    t.addr_groups.setdefault(tok[1], []).extend(vals)
                elif tok[2] == "dynamic":
                    t.unresolvable[tok[1]] = "dynamic address group"
                # description etc. ignored
            elif tok[0] == "service" and len(tok) >= 5 and tok[2] == "protocol":
                proto = tok[3]
                if len(tok) >= 6 and tok[4] == "port":
                    t.services.setdefault(tok[1], []).extend(services_for(proto, tok[5]))
                elif tok[4] == "source-port":
                    pass
            elif tok[0] == "service-group" and len(tok) >= 4 and tok[2] == "members":
                vals, _ = bracket_list(tok, 3)
                t.svc_groups.setdefault(tok[1], []).extend(vals)
            elif tok[0] in RULEBASES and len(tok) >= 5 and tok[1] == "security" and tok[2] == "rules":
                name = tok[3]
                if name not in rules:
                    rules[name] = (Rule(name=name, position=len(order) + 1, group=f"{tok[0]} security",
                                        device=device, line=lineno), {})
                    order.append(name)
                rule, raw = rules[name]
                rule.raw = (rule.raw + "\n" + s).strip()
                i = 4
                while i < len(tok):  # "from dmz to web source [ a b ] ..." - several pairs per line
                    attr = tok[i]
                    vals, i = bracket_list(tok, i + 1)
                    if attr in ("from", "to", "source", "destination", "service", "application"):
                        raw.setdefault(attr, []).extend(vals)
                    elif attr == "action" and vals:
                        rule.action = ACTIONS.get(vals[0].lower(), "deny")
                    elif attr == "disabled" and vals:
                        rule.enabled = vals[0].lower() not in ("yes", "true")
                    elif attr == "negate-source" and vals:
                        rule.src_negate = vals[0].lower() == "yes"
                    elif attr == "negate-destination" and vals:
                        rule.dst_negate = vals[0].lower() == "yes"
                    elif attr == "description" and vals:
                        rule.comment = " ".join(vals)
                    elif attr in ("profile-setting", "log-setting", "tag", "source-user", "category",
                                  "hip-profiles", "log-start", "log-end", "rule-type", "group-tag",
                                  "source-hip", "destination-hip", "schedule", "option", "uuid"):
                        break  # nested / irrelevant attribute: ignore the rest of the line
                    else:
                        warnings.append(f"line {lineno}: unknown rule attribute {attr!r} ignored")
                        break
            elif tok[0] in RULEBASES:
                pass  # nat / decryption rulebases are not security policy
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: {exc}: {s[:120]}")
    out = [_finish_rule(t, *rules[n], warnings) for n in order]
    for r in out:
        r.device = r.device or device or hostname
    return ParsedRuleset("paloalto", out, warnings, device or hostname, {"format": "set", "objects": t.counts()})


# --------------------------------------------------------------------------- XML export
def _members(el: ET.Element | None) -> list[str]:
    if el is None:
        return []
    ms = [m.text.strip() for m in el.findall("member") if m.text and m.text.strip()]
    if not ms and el.text and el.text.strip():
        ms = [el.text.strip()]
    return ms


def parse_xml(text: str, device: str | None = None) -> ParsedRuleset:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("XML with DOCTYPE/ENTITY declarations is not accepted")
    root = ET.fromstring(text)
    t = _table()
    warnings: list[str] = []
    # objects from shared, device-group, vsys scopes (everything that has these children)
    for scope in root.iter():
        for entry in scope.findall("address/entry"):
            name = entry.get("name", "")
            for kind in ("ip-netmask", "ip-range", "fqdn", "ip-wildcard"):
                el = entry.find(kind)
                if el is not None and el.text:
                    _addr_value(t, name, kind, el.text.strip(), warnings, f"address {name}")
        for entry in scope.findall("address-group/entry"):
            name = entry.get("name", "")
            if entry.find("static") is not None:
                t.addr_groups[name] = _members(entry.find("static"))
            elif entry.find("dynamic") is not None:
                t.unresolvable[name] = "dynamic address group"
        for entry in scope.findall("service/entry"):
            name = entry.get("name", "")
            proto_el = entry.find("protocol")
            if proto_el is None:
                continue
            for p in proto_el:
                port = p.findtext("port")
                if port:
                    try:
                        t.services.setdefault(name, []).extend(services_for(p.tag, port))
                    except ValueError:
                        warnings.append(f"service {name}: invalid port {port!r}")
        for entry in scope.findall("service-group/entry"):
            t.svc_groups[entry.get("name", "")] = _members(entry.find("members"))
    lines = text.splitlines()

    def line_of(name: str) -> int | None:
        needle = f'name="{name}"'
        for i, ln in enumerate(lines, 1):
            if needle in ln:
                return i
        return None

    rules: list[Rule] = []
    for rb_name in RULEBASES:
        for rules_el in root.iter(rb_name):
            for entry in rules_el.findall("security/rules/entry"):
                name = entry.get("name", f"rule-{len(rules) + 1}")
                r = Rule(name=name, position=len(rules) + 1, group=f"{rb_name} security", device=device,
                         line=line_of(name), raw=ET.tostring(entry, encoding="unicode")[:4000])
                raw = {k: _members(entry.find(k)) for k in
                       ("from", "to", "source", "destination", "service", "application")}
                r.action = ACTIONS.get((entry.findtext("action") or "allow").strip().lower(), "deny")
                r.enabled = (entry.findtext("disabled") or "no").strip().lower() not in ("yes", "true")
                r.src_negate = (entry.findtext("negate-source") or "no").strip().lower() == "yes"
                r.dst_negate = (entry.findtext("negate-destination") or "no").strip().lower() == "yes"
                r.comment = (entry.findtext("description") or "").strip() or None
                rules.append(_finish_rule(t, r, raw, warnings))
    if not rules:
        warnings.append("no security rules found (expected .../rulebase/security/rules/entry)")
    return ParsedRuleset("paloalto", rules, warnings, device, {"format": "xml", "objects": t.counts()})


def parse(text: str, device: str | None = None) -> ParsedRuleset:
    if text.lstrip().startswith("<"):
        return parse_xml(text, device)
    return parse_set(text, device)
