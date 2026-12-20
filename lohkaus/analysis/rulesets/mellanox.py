"""NVIDIA / Mellanox switch ACLs: Onyx (MLNX-OS) and Cumulus Linux.

Onyx (``show running-config``): ``ipv4 access-list NAME`` followed by rules, either flattened
(``ipv4 access-list NAME seq-number 10 permit tcp ...``) or entered in the ACL context
(``seq-number 10 permit ...`` / ``permit ...`` lines until ``exit``). A rule is
``[seq-number N] permit|deny ip|tcp|udp|tcp-udp|icmp SRC [mask M] DST [mask M] [options]``
with ``any``, a host address, ``a.b.c.d mask m.m.m.m`` or a CIDR on each side. Port options:
``src-port`` / ``src-port-eq`` / ``eq-source`` / ``src-port-range A B`` and ``dest-port`` /
``dest-port-eq`` / ``eq-destination`` / ``dest-port-range A B``; other options (``log``,
``counter``, ``established``, ``ttl``, ...) are kept in the raw text. ``interface <type> <id>
ipv4 port access-group NAME`` (flattened or in the interface context) binds the ACL; the
interface is used as the rule's source zone. ``ipv6 access-list`` works the same way, ``mac
access-list`` is skipped.

Cumulus Linux NVUE: ``nv config show -o commands`` output (``nv set acl NAME rule N match ip
source-ip|dest-ip|protocol|[tcp|udp] source-port|dest-port VALUE``, ``... action
permit|deny``, ``nv set interface swp1 acl NAME inbound|outbound``) or ``nv config show -o json``.
Rules are evaluated in rule-number order per ACL.

Cumulus Linux ``cl-acltool`` policy files (``/etc/cumulus/acl/policy.d/*.rules``): the
``[iptables]`` / ``[ip6tables]`` sections are iptables rules (simple ``NAME = value`` variables
are substituted) and go through the iptables parser; ``[ebtables]`` sections are skipped.
"""

from __future__ import annotations

import json
import re

from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, resolve_port, to_cidrs

ACTIONS = {"permit": "allow", "accept": "allow", "allow": "allow", "deny": "deny", "drop": "deny", "reject": "deny"}
PORT_OPTS_SRC = {"src-port", "src-port-eq", "eq-source", "source-port"}
PORT_OPTS_DST = {"dest-port", "dest-port-eq", "eq-destination", "destination-port"}
PROTOCOLS = {"ip", "ipv4", "ipv6", "tcp", "udp", "tcp-udp", "icmp", "icmpv6", "any"}


def is_onyx(text: str) -> bool:
    return re.search(r"^\s*ipv[46] access-list \S+", text, re.M) is not None


def is_nvue(text: str) -> bool:
    return re.search(r"^\s*nv set acl \S+ ", text, re.M) is not None


def is_acltool(text: str) -> bool:
    return re.search(r"^\s*\[(iptables|ip6tables)\]\s*$", text, re.M) is not None


def is_nvue_json(obj) -> bool:
    return bool(_nvue_root(obj))


def parse(text: str, device: str | None = None, obj=None) -> ParsedRuleset:
    if obj is not None:
        return parse_nvue_json(obj, device)
    if is_nvue(text):
        return parse_nvue(text, device)
    if is_acltool(text):
        return parse_acltool(text, device)
    return parse_onyx(text, device)


# --------------------------------------------------------------------------- Onyx
def _addr(tok: list[str], i: int) -> tuple[list[str], int]:
    """``any`` | ``a.b.c.d [mask m]`` | ``a.b.c.d/len`` at tok[i] -> (cidrs, next index)."""
    v = tok[i]
    if v.lower() == ANY:
        return [ANY], i + 1
    if i + 2 < len(tok) and tok[i + 1] == "mask":
        return to_cidrs(f"{v} {tok[i + 2]}"), i + 3
    return to_cidrs(v), i + 1


def _port(v: str) -> int:
    return resolve_port(v)


def onyx_rule(tok: list[str]) -> dict:
    """Parse the tokens of one Onyx ACL rule (after ``seq-number N``)."""
    action = ACTIONS[tok[0].lower()]
    proto = tok[1].lower()
    if proto not in PROTOCOLS:
        raise ValueError(f"unsupported protocol {tok[1]!r}")
    i = 2
    src, i = _addr(tok, i)
    dst, i = _addr(tok, i)
    dports: list[tuple[int, int]] = []
    while i < len(tok):
        o = tok[i].lower()
        if o in PORT_OPTS_DST and i + 1 < len(tok):
            p = _port(tok[i + 1])
            dports.append((p, p))
            i += 2
        elif o == "dest-port-range" and i + 2 < len(tok):
            dports.append((_port(tok[i + 1]), _port(tok[i + 2])))
            i += 3
        elif o in PORT_OPTS_SRC and i + 1 < len(tok):
            i += 2
        elif o == "src-port-range":
            i += 3
        else:
            i += 1
    return {"action": action, "proto": proto, "src": src, "dst": dst, "dports": dports}


def _services(proto: str, dports: list[tuple[int, int]]) -> list[Service]:
    if proto in ("ip", "ipv4", "ipv6", "any"):
        return [Service()]
    protos = ["tcp", "udp"] if proto == "tcp-udp" else [norm_proto(proto)]
    out: list[Service] = []
    for p in protos:
        if not dports or p not in ("tcp", "udp"):
            out.append(Service(p))
            continue
        for a, b in dports:
            a, b = min(a, b), max(a, b)
            out.append(Service(p) if a <= 1 and b >= 65535 else Service(p, a, b))
    return out


def _rule_from(spec: dict, name: str, group: str, device: str | None, lineno: int | None, raw: str,
               seq: str | None) -> Rule:
    r = Rule(name=name, position=0, action=spec["action"], group=group, device=device, line=lineno, raw=raw,
             rule_id=seq)
    r.src, r.dst = spec["src"], spec["dst"]
    r.src_names, r.dst_names = list(spec["src"]), list(spec["dst"])
    r.services = _services(spec["proto"], spec["dports"])
    r.service_names = [s.label() for s in r.services]
    return r


def parse_onyx(text: str, device: str | None = None) -> ParsedRuleset:
    warnings: list[str] = []
    entries: list[tuple[str, int, list[str], int, str]] = []  # acl, seq, tokens, line, raw
    bindings: dict[str, list[str]] = {}
    acl_ctx: str | None = None
    if_ctx: str | None = None
    hostname = None
    skipped_mac: set[str] = set()
    auto_seq: dict[str, int] = {}

    def add(acl: str, tok: list[str], lineno: int, raw: str) -> None:
        seq = None
        if tok and tok[0] == "seq-number" and len(tok) > 1:
            seq = int(tok[1])
            tok = tok[2:]
        if not tok or tok[0].lower() not in ACTIONS:
            warnings.append(f"line {lineno}: unrecognised ACL statement ignored: {raw[:120]}")
            return
        if seq is None:
            seq = auto_seq.get(acl, 0) + 10
        auto_seq[acl] = max(auto_seq.get(acl, 0), seq)
        entries.append((acl, seq, tok, lineno, raw))

    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "!")):
            continue
        tok = s.split()
        if tok[0] == "no":
            continue
        if tok[0] == "hostname" and len(tok) > 1:
            hostname = tok[1]
            continue
        if tok[0] == "exit":
            acl_ctx = if_ctx = None
            continue
        if len(tok) >= 3 and tok[0] in ("ipv4", "ipv6") and tok[1] == "access-list":
            name = tok[2]
            if len(tok) == 3:
                acl_ctx, if_ctx = name, None
                auto_seq.setdefault(name, 0)
            else:
                add(name, tok[3:], lineno, s)
            continue
        if len(tok) >= 3 and tok[0] == "mac" and tok[1] == "access-list":
            skipped_mac.add(tok[2])
            acl_ctx = None
            continue
        if tok[0] == "interface" and len(tok) >= 3:
            ifname = f"{tok[1]} {tok[2]}"
            rest = tok[3:]
            if len(rest) >= 4 and rest[0] in ("ipv4", "ipv6") and rest[1] == "port" and rest[2] == "access-group":
                bindings.setdefault(rest[3], []).append(ifname)
            elif not rest:
                if_ctx, acl_ctx = ifname, None
            continue
        if if_ctx and len(tok) >= 4 and tok[0] in ("ipv4", "ipv6") and tok[1] == "port" and tok[2] == "access-group":
            bindings.setdefault(tok[3], []).append(if_ctx)
            continue
        if acl_ctx and (tok[0] == "seq-number" or tok[0].lower() in ACTIONS):
            add(acl_ctx, tok, lineno, s)
            continue
        if not line[:1].isspace():
            acl_ctx = if_ctx = None

    rules: list[Rule] = []
    for acl, seq, tok, lineno, raw in sorted(entries, key=lambda e: (e[0], e[1])):
        try:
            spec = onyx_rule(tok)
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: cannot parse ({exc}): {raw[:120]}")
            continue
        r = _rule_from(spec, f"{acl}#{seq}", acl, device or hostname, lineno, raw, str(seq))
        r.src_zones = list(bindings.get(acl, []))
        rules.append(r)
    for i, r in enumerate(rules, 1):
        r.position = i
    if skipped_mac:
        warnings.append(f"MAC access-lists skipped: {', '.join(sorted(skipped_mac))}")
    unbound = sorted({r.group for r in rules} - set(bindings))
    if unbound and bindings:
        warnings.append(f"ACLs not bound to an interface: {', '.join(unbound)}")
    if not rules:
        warnings.append("no 'ipv4 access-list' rules found")
    return ParsedRuleset("mellanox", rules, warnings, device or hostname,
                         {"platform": "onyx", "bindings": bindings})


# --------------------------------------------------------------------------- Cumulus NVUE
def _nvue_ports(v) -> list[tuple[int, int]]:
    vals = list(v.keys()) if isinstance(v, dict) else ([v] if isinstance(v, (str, int)) else list(v or []))
    out = []
    for x in vals:
        s = str(x).strip().lower()
        if s in ("any", "ANY".lower()):
            return []
        lo, _, hi = s.partition("-") if "-" in s else s.partition(":")
        out.append((_port(lo), _port(hi or lo)))
    return out


def _nvue_rules(acls: dict, bindings: dict[str, list[str]], device: str | None, warnings: list[str],
                lines: dict[tuple[str, str], int] | None = None) -> list[Rule]:
    rules: list[Rule] = []
    for acl in sorted(acls):
        body = acls[acl] or {}
        if str(body.get("type", "ipv4")).lower() == "mac":
            warnings.append(f"MAC ACL {acl} skipped")
            continue
        rule_map = body.get("rule") or {}
        for num in sorted(rule_map, key=lambda n: int(n) if str(n).isdigit() else 0):
            rd = rule_map[num] or {}
            match = (rd.get("match") or {}).get("ip") or {}
            act = rd.get("action") or {}
            act_name = next(iter(act), "permit") if isinstance(act, dict) else str(act)
            action = ACTIONS.get(str(act_name).lower(), "other")
            proto = str(match.get("protocol") or "ip").lower()
            dports: list[tuple[int, int]] = []
            try:
                src = to_cidrs(str(match["source-ip"])) if match.get("source-ip") not in (None, "ANY") else [ANY]
                dst = to_cidrs(str(match["dest-ip"])) if match.get("dest-ip") not in (None, "ANY") else [ANY]
                for key in ("tcp", "udp"):
                    if isinstance(match.get(key), dict) and "dest-port" in match[key]:
                        dports += _nvue_ports(match[key]["dest-port"])
                        proto = key if proto == "ip" else proto
                if "dest-port" in match:
                    dports += _nvue_ports(match["dest-port"])
            except (ValueError, KeyError) as exc:
                warnings.append(f"acl {acl} rule {num}: cannot parse ({exc})")
                continue
            spec = {"action": action, "proto": proto, "src": src, "dst": dst, "dports": dports}
            line = (lines or {}).get((acl, str(num)))
            r = _rule_from(spec, f"{acl}#{num}", acl, device, line, json.dumps(rd, sort_keys=True)[:500], str(num))
            r.src_zones = list(bindings.get(acl, []))
            rules.append(r)
    for i, r in enumerate(rules, 1):
        r.position = i
    return rules


def _set_path(root: dict, path: list[str], value) -> None:
    d = root
    for k in path[:-1]:
        nxt = d.get(k)
        if not isinstance(nxt, dict):
            nxt = {}
            d[k] = nxt
        d = nxt
    d[path[-1]] = value


def parse_nvue(text: str, device: str | None = None) -> ParsedRuleset:
    warnings: list[str] = []
    acls: dict = {}
    bindings: dict[str, list[str]] = {}
    lines: dict[tuple[str, str], int] = {}
    hostname = None
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s.startswith("nv set "):
            continue
        tok = s.split()[2:]
        if tok[:2] == ["system", "hostname"] and len(tok) > 2:
            hostname = tok[2]
        elif tok[0] == "acl" and len(tok) >= 3:
            acl = tok[1]
            acls.setdefault(acl, {})
            rest = tok[2:]
            if rest[0] == "rule" and len(rest) >= 2:
                lines.setdefault((acl, rest[1]), lineno)
                sub = rest[2:]
                if len(sub) >= 2 and sub[0] == "action":
                    _set_path(acls[acl], ["rule", rest[1], "action"], {sub[1]: {}})
                elif len(sub) >= 3 and sub[0] == "match" and sub[-2] in ("dest-port", "source-port"):
                    _set_path(acls[acl], ["rule", rest[1], "match"] + sub[1:], {})  # ports accumulate
                elif len(sub) >= 3 and sub[0] == "match":
                    _set_path(acls[acl], ["rule", rest[1], "match"] + sub[1:-1], sub[-1])
                elif sub:
                    _set_path(acls[acl], ["rule", rest[1]] + sub[:-1], sub[-1])
            elif rest[0] == "type" and len(rest) > 1:
                acls[acl]["type"] = rest[1]
        elif tok[0] == "interface" and len(tok) >= 4 and tok[2] == "acl":
            for ifname in tok[1].split(","):
                bindings.setdefault(tok[3], []).append(ifname)
    rules = _nvue_rules(acls, bindings, device or hostname, warnings, lines)
    if not rules:
        warnings.append("no 'nv set acl ... rule' commands found")
    return ParsedRuleset("mellanox", rules, warnings, device or hostname,
                         {"platform": "cumulus-nvue", "bindings": bindings})


def _nvue_root(obj) -> dict | None:
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and isinstance(item.get("set"), dict):
                obj = item["set"]
                break
        else:
            return None
    if isinstance(obj, dict) and isinstance(obj.get("set"), dict):
        obj = obj["set"]
    if isinstance(obj, dict) and isinstance(obj.get("acl"), dict) and \
            any(isinstance(v, dict) and "rule" in v for v in obj["acl"].values()):
        return obj
    return None


def parse_nvue_json(obj, device: str | None = None) -> ParsedRuleset:
    root = _nvue_root(obj) or {}
    warnings: list[str] = []
    bindings: dict[str, list[str]] = {}
    for ifname, body in (root.get("interface") or {}).items():
        for acl in ((body or {}).get("acl") or {}):
            for name in ifname.split(","):
                bindings.setdefault(acl, []).append(name)
    hostname = ((root.get("system") or {}).get("hostname")) if isinstance(root.get("system"), dict) else None
    rules = _nvue_rules(root.get("acl") or {}, bindings, device or hostname, warnings)
    if not rules:
        warnings.append("no ACL rules found in the NVUE JSON")
    return ParsedRuleset("mellanox", rules, warnings, device or hostname,
                         {"platform": "cumulus-nvue", "bindings": bindings})


# --------------------------------------------------------------------------- Cumulus cl-acltool
def parse_acltool(text: str, device: str | None = None) -> ParsedRuleset:
    from .linux import parse_iptables

    section = None
    vars_: dict[str, str] = {}
    keep: list[str] = []
    skipped = 0
    for line in text.splitlines():
        s = line.strip()
        m = re.fullmatch(r"\[(\w+)\]", s)
        if m:
            section = m.group(1).lower()
            keep.append("")
            continue
        if section is None:
            vm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)", s)
            if vm:
                vars_[vm.group(1)] = vm.group(2).strip().strip("\"'")
            keep.append("")
            continue
        if section in ("iptables", "ip6tables") and s and not s.startswith("#"):
            for k in sorted(vars_, key=len, reverse=True):
                s = s.replace(f"${k}", vars_[k]).replace(f"${{{k}}}", vars_[k])
            keep.append(s)
        else:
            if section == "ebtables" and s and not s.startswith("#"):
                skipped += 1
            keep.append("")
    parsed = parse_iptables("\n".join(keep), device)  # same line numbers as the input
    parsed.vendor = "mellanox"
    parsed.meta["platform"] = "cumulus-acltool"
    if skipped:
        parsed.warnings.append(f"{skipped} ebtables rules skipped")
    return parsed
