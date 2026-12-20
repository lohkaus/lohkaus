"""Linux netfilter: ``iptables-save`` / ``ip6tables-save`` output (or ``iptables -A`` scripts) and
``nft list ruleset``.

iptables: the ``filter`` table; ``-A CHAIN`` with ``-s``/``-d`` (``!`` negation), ``-p``,
``--dport``, ``-m multiport --dports``, ``-i``/``-o`` (interfaces used as zones), ``-m comment
--comment`` (used as rule name), ``-m set --match-set NAME`` (ipset: not resolved, treated as any
and flagged), ``-j ACCEPT|DROP|REJECT``; conntrack/state-only rules (ESTABLISHED,RELATED) and
LOG / RETURN / jumps to user chains are kept but not evaluated as policy (action ``other``).
Chain policies (``:FORWARD DROP``) are reported in ``meta.policies``.

nftables: tables, named sets (``elements = { ... }``), chains with ``ip/ip6 saddr/daddr``
(literal, ``{ set }``, ``@named``, ``!=``), ``tcp/udp/th dport`` (single, range, ``{ set }``),
``meta l4proto``, ``ip protocol``, ``iifname/oifname``, ``ct state``, verdicts
accept/drop/reject/jump/goto/return and ``comment``.
"""

from __future__ import annotations

import re
import shlex

from .common import tokenize
from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, resolve_port, services_for, to_cidrs

TARGETS = {"ACCEPT": "allow", "DROP": "deny", "REJECT": "deny"}


def _ports(spec: str) -> str:
    out = []
    for part in spec.split(","):
        a, _, b = part.partition(":")
        a = str(resolve_port(a)) if a else "1"
        b = str(resolve_port(b)) if b else ("65535" if part.endswith(":") else "")
        out.append(f"{a}-{b}" if b else a)
    return ",".join(out)


# --------------------------------------------------------------------------- iptables
def parse_iptables(text: str, device: str | None = None) -> ParsedRuleset:
    warnings: list[str] = []
    rules: list[Rule] = []
    policies: dict[str, str] = {}
    table = "filter"
    counters: dict[str, int] = {}
    ipsets: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("*"):
            table = s[1:].strip()
            continue
        if s == "COMMIT":
            continue
        if s.startswith(":"):
            parts = s[1:].split()
            if table == "filter" and len(parts) >= 2 and parts[1] != "-":
                policies[parts[0]] = TARGETS.get(parts[1], parts[1].lower())
            continue
        s = re.sub(r"^(sudo\s+)?(ip6?tables(-legacy|-nft)?)\s+", "", s)
        tblm = re.search(r"(?:^|\s)-t\s+(\S+)", s)
        if tblm:
            if tblm.group(1) != "filter":
                continue
            s = s[: tblm.start()] + s[tblm.end():]
        try:
            tok = shlex.split(s)
        except ValueError as exc:
            warnings.append(f"line {lineno}: {exc}: {s[:120]}")
            continue
        if not tok or tok[0] not in ("-A", "--append", "-I", "--insert"):
            if tok and tok[0] in ("-P", "--policy") and len(tok) >= 3:
                policies[tok[1]] = TARGETS.get(tok[2], tok[2].lower())
            elif tok and tok[0] not in ("-N", "--new-chain", "-F", "-X", "-Z"):
                warnings.append(f"line {lineno}: unrecognised line ignored: {s[:120]}")
            continue
        if table != "filter":
            continue
        chain = tok[1]
        counters[chain] = counters.get(chain, 0) + 1
        r = Rule(name=f"{chain}#{counters[chain]}", position=0, group=chain, device=device, line=lineno, raw=line.strip())
        src: list[str] = [ANY]
        dst: list[str] = [ANY]
        proto = ANY
        dports: str | None = None
        neg = False
        target = None
        state_only = False
        has_match = False
        i = 2
        try:
            while i < len(tok):
                a = tok[i]
                if a == "!":
                    neg = True
                    i += 1
                    continue
                if a in ("-s", "--source", "--src"):
                    src = [c for v in tok[i + 1].split(",") for c in to_cidrs(v)]
                    r.src_negate, neg, has_match = neg, False, True
                    i += 2
                elif a in ("-d", "--destination", "--dst"):
                    dst = [c for v in tok[i + 1].split(",") for c in to_cidrs(v)]
                    r.dst_negate, neg, has_match = neg, False, True
                    i += 2
                elif a in ("-p", "--protocol"):
                    proto = norm_proto(tok[i + 1])
                    if neg:
                        warnings.append(f"line {lineno}: negated protocol not evaluated")
                    neg, has_match = False, True
                    i += 2
                elif a in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                    dports = _ports(tok[i + 1])
                    if neg:
                        warnings.append(f"line {lineno}: negated port not evaluated")
                    neg, has_match = False, True
                    i += 2
                elif a in ("-i", "--in-interface"):
                    r.src_zones = [tok[i + 1]]
                    i += 2
                elif a in ("-o", "--out-interface"):
                    r.dst_zones = [tok[i + 1]]
                    i += 2
                elif a == "--comment":
                    r.comment = tok[i + 1]
                    i += 2
                elif a == "--match-set":
                    name, flags = tok[i + 1], tok[i + 2] if i + 2 < len(tok) else "src"
                    ipsets.add(name)
                    side = flags.split(",")[0]
                    if side == "dst":
                        r.dst_unresolved.append(name)
                        r.dst_names.append(f"ipset:{name}")
                    else:
                        r.src_unresolved.append(name)
                        r.src_names.append(f"ipset:{name}")
                    neg, has_match = False, True
                    i += 3
                elif a in ("--ctstate", "--state"):
                    states = set(tok[i + 1].upper().split(","))
                    if states <= {"ESTABLISHED", "RELATED"}:
                        state_only = True
                    neg = False
                    i += 2
                elif a in ("-j", "--jump", "-g", "--goto"):
                    target = tok[i + 1]
                    i += 2
                    while i < len(tok) and not tok[i].startswith("-"):
                        i += 1
                elif a in ("-m", "--match"):
                    i += 2
                elif a.startswith("--"):
                    # unknown match option with an argument (e.g. --sport, --icmp-type, --limit)
                    i += 2 if i + 1 < len(tok) and not tok[i + 1].startswith("-") else 1
                    neg = False
                else:
                    i += 1
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: cannot parse ({exc}): {s[:120]}")
            continue
        r.src, r.dst = src, dst
        if not r.src_names:
            r.src_names = src
        if not r.dst_names:
            r.dst_names = dst
        try:
            r.services = services_for(proto, dports) if proto != ANY else [Service()]
        except ValueError as exc:
            warnings.append(f"line {lineno}: {exc}")
            r.services = [Service()]
        r.service_names = [f"{proto}/{dports}" if dports else proto]
        if r.comment and re.fullmatch(r"[\w.:\-/ ]{1,120}", r.comment):
            r.name = r.comment
        if state_only and not has_match:
            r.action = "other"
            r.comment = (r.comment or "") + " [conntrack state rule - not evaluated]"
        elif target in TARGETS:
            r.action = TARGETS[target]
        else:
            r.action = "other"
            if target and target not in ("LOG", "RETURN", "NFLOG", "MARK", "CONNMARK"):
                r.comment = (r.comment or "") + f" [jump to {target} - evaluated as separate group]"
        _loopback(r)
        r.comment = (r.comment or "").strip() or None
        r.position = len(rules) + 1
        rules.append(r)
    if ipsets:
        warnings.append(f"ipsets not resolved (treated as any): {', '.join(sorted(ipsets))}")
    if not rules:
        warnings.append("no filter rules found (expected iptables-save output with -A lines)")
    return ParsedRuleset("iptables", _order_chains(rules), warnings, device, {"policies": policies})


def _loopback(r: Rule) -> None:
    """Rules bound to the loopback interface never see network flows: not evaluated."""
    if r.action in ("allow", "deny") and (set(r.src_zones) | set(r.dst_zones)) & {"lo", "lo0"}:
        r.action = "other"
        r.comment = ((r.comment or "") + " [loopback - not evaluated]").strip()


def _order_chains(rules: list[Rule]) -> list[Rule]:
    """FORWARD first (transit traffic), then INPUT, OUTPUT, user chains; positions renumbered."""
    rank = {"FORWARD": 0, "forward": 0, "INPUT": 1, "input": 1, "OUTPUT": 2, "output": 2}
    out = sorted(rules, key=lambda r: (rank.get(r.group.rsplit("/", 1)[-1], 3), r.position))
    for i, r in enumerate(out, 1):
        r.position = i
    return out


# --------------------------------------------------------------------------- nftables
_SET_START = re.compile(r"^set\s+(\S+)\s*\{")
_CHAIN_START = re.compile(r"^chain\s+(\S+)\s*\{")
_TABLE_START = re.compile(r"^table\s+(?:(\S+)\s+)?(\S+)\s*\{")
VERDICTS = {"accept": "allow", "drop": "deny", "reject": "deny"}


def _values(tok: list[str], i: int) -> tuple[list[str], int]:
    if tok[i] == "{":
        vals = []
        i += 1
        while i < len(tok) and tok[i] != "}":
            if tok[i] != ",":
                vals.append(tok[i])
            i += 1
        return vals, i + 1
    return [tok[i]], i + 1


def parse_nftables(text: str, device: str | None = None) -> ParsedRuleset:
    warnings: list[str] = []
    rules: list[Rule] = []
    sets: dict[str, list[str]] = {}
    policies: dict[str, str] = {}
    lines = text.splitlines()
    table = ""
    chain: str | None = None
    depth = 0
    cur_set: str | None = None
    collecting: list[str] | None = None
    counters: dict[str, int] = {}
    pending: list[tuple[int, str, str, str]] = []  # (line, table, chain, text)
    for lineno, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip() if not line.strip().startswith("comment") else line.strip()
        if not s:
            continue
        if collecting is not None:
            collecting.append(s)
            if "}" in s:
                body = " ".join(collecting)
                inner = body[body.index("{") + 1: body.rindex("}")] if "{" in body else body
                sets[cur_set or ""] = [x.strip() for x in inner.replace("\n", " ").split(",") if x.strip()]
                collecting = None
            continue
        m = _TABLE_START.match(s)
        if m:
            table, depth = f"{m.group(1) or 'ip'} {m.group(2)}", 1
            continue
        m = _SET_START.match(s) or (re.match(r"^map\s+(\S+)\s*\{", s))
        if m:
            cur_set, chain = m.group(1), None
            depth += 1
            continue
        m = _CHAIN_START.match(s)
        if m:
            chain, cur_set = m.group(1), None
            depth += 1
            continue
        if s == "}":
            depth -= 1
            if cur_set is not None:
                cur_set = None
            elif chain is not None:
                chain = None
            continue
        if cur_set is not None:
            if s.startswith("elements"):
                if "}" in s:
                    inner = s[s.index("{") + 1: s.rindex("}")]
                    sets[cur_set] = [x.strip() for x in inner.split(",") if x.strip()]
                else:
                    collecting = [s]
            continue
        if chain is not None:
            if s.startswith("type ") and "hook" in s:
                pm = re.search(r"policy\s+(\w+)", s)
                if pm:
                    policies[f"{table}/{chain}"] = VERDICTS.get(pm.group(1), pm.group(1))
                continue
            if s.startswith(("policy ", "comment ", "devices ")) and ";" in s:
                continue
            pending.append((lineno, table, chain, s))
            continue
        if s.startswith(("flush ", "add ", "delete ", "define ")):
            continue
        warnings.append(f"line {lineno}: unrecognised statement ignored: {s[:120]}")

    for lineno, tbl, ch, s in pending:
        group = f"{tbl}/{ch}"
        counters[group] = counters.get(group, 0) + 1
        r = Rule(name=f"{ch}#{counters[group]}", position=0, group=group, device=device, line=lineno, raw=s)
        try:
            _nft_rule(r, tokenize(s), sets, warnings, lineno)
        except (IndexError, ValueError) as exc:
            warnings.append(f"line {lineno}: cannot parse ({exc}): {s[:120]}")
            continue
        _loopback(r)
        r.position = len(rules) + 1
        rules.append(r)
    if not rules:
        warnings.append("no nftables rules found (expected 'nft list ruleset' output)")
    return ParsedRuleset("nftables", _order_chains(rules), warnings, device,
                         {"policies": policies, "sets": {k: len(v) for k, v in sets.items()}})


def _nft_addrs(vals: list[str], sets: dict[str, list[str]], r: Rule, side: str) -> list[str]:
    out: list[str] = []
    for v in vals:
        if v.startswith("@"):
            name = v[1:]
            if name in sets:
                for e in sets[name]:
                    out.extend(to_cidrs(e))
            else:
                getattr(r, f"{side}_unresolved").append(name)
            getattr(r, f"{side}_names").append(v)
        else:
            out.extend(to_cidrs(v))
            getattr(r, f"{side}_names").append(v)
    return out or [ANY]


def _nft_ports(vals: list[str], sets: dict[str, list[str]]) -> str:
    out = []
    for v in vals:
        items = sets.get(v[1:], []) if v.startswith("@") else [v]
        for it in items:
            a, _, b = it.partition("-")
            a = str(resolve_port(a))
            out.append(f"{a}-{resolve_port(b)}" if b else a)
    return ",".join(out)


def _nft_rule(r: Rule, tok: list[str], sets: dict[str, list[str]], warnings: list[str], lineno: int) -> None:
    protos: list[str] = []
    dports: str | None = None
    verdict: str | None = None
    state_only = False
    has_match = False
    i = 0
    while i < len(tok):
        a = tok[i]
        nxt = tok[i + 1] if i + 1 < len(tok) else ""
        if a in ("ip", "ip6") and nxt in ("saddr", "daddr"):
            i += 2
            negate = False
            if i < len(tok) and tok[i] == "!=":
                negate, i = True, i + 1
            vals, i = _values(tok, i)
            side = "src" if nxt == "saddr" else "dst"
            setattr(r, side, _nft_addrs(vals, sets, r, side))
            setattr(r, f"{side}_negate", negate)
            has_match = True
        elif a in ("ip", "ip6") and nxt in ("protocol", "nexthdr"):
            vals, i = _values(tok, i + 2)
            protos = [norm_proto(v) for v in vals]
            has_match = True
        elif a == "meta" and nxt == "l4proto":
            vals, i = _values(tok, i + 2)
            protos = [norm_proto(v) for v in vals]
            has_match = True
        elif a in ("tcp", "udp", "sctp", "th") and nxt in ("dport", "sport"):
            i += 2
            if i < len(tok) and tok[i] == "!=":
                warnings.append(f"line {lineno}: negated port not evaluated")
                i += 1
            vals, i = _values(tok, i)
            if nxt == "dport":
                dports = _nft_ports(vals, sets)
                if a != "th":
                    protos = [a]
            elif a != "th" and not protos:
                protos = [a]
            has_match = True
        elif a in ("icmp", "icmpv6") and nxt == "type":
            vals, i = _values(tok, i + 2)
            protos = [a]
            has_match = True
        elif a in ("iifname", "iif", "oifname", "oif"):
            vals, i = _values(tok, i + 1)
            if a.startswith("i"):
                r.src_zones = vals
            else:
                r.dst_zones = vals
        elif a == "ct" and nxt == "state":
            vals, i = _values(tok, i + 2)
            if {v.lower() for v in vals} <= {"established", "related"}:
                state_only = True
        elif a == "comment":
            r.comment = nxt
            i += 2
        elif a in VERDICTS:
            verdict = a
            i += 1
        elif a in ("jump", "goto"):
            verdict = a
            r.comment = (r.comment or "") + f" [{a} {nxt} - evaluated as separate group]"
            i += 2
        elif a in ("return", "continue", "counter", "log", "notrack"):
            i += 1
        elif a in ("packets", "bytes", "prefix", "level", "rate", "burst", "over", "limit", "with", "type",
                   "flags", "group", "queue", "num"):
            i += 2
        else:
            i += 1
    r.services = []
    for p in protos or [ANY]:
        r.services.extend(services_for(p, dports) if p != ANY else
                          (services_for("tcp", dports) + services_for("udp", dports) if dports else [Service()]))
    r.service_names = [f"{'/'.join(protos) or 'any'}{('/' + dports) if dports else ''}"]
    if not r.src_names:
        r.src_names = r.src
    if not r.dst_names:
        r.dst_names = r.dst
    if r.comment and re.fullmatch(r"[\w.:\-/ ]{1,120}", r.comment.strip()):
        r.name = r.comment.strip()
    if state_only and not has_match:
        r.action = "other"
        r.comment = ((r.comment or "") + " [conntrack state rule - not evaluated]").strip()
    else:
        r.action = VERDICTS.get(verdict or "", "other")
    if r.comment:
        r.comment = r.comment.strip()
