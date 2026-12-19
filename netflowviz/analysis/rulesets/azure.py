"""Azure Firewall: Firewall Policy rule collection groups and classic firewall rules (JSON).

Accepted input (one JSON document, an array, or several concatenated documents):

* an ARM template export of the resource group (``Microsoft.Network/firewallPolicies``,
  ``.../firewallPolicies/ruleCollectionGroups``, ``Microsoft.Network/ipGroups``,
  ``Microsoft.Network/azureFirewalls``);
* REST / ``az`` CLI output: ``az network firewall policy rule-collection-group list``
  (or ``show``), ``az network ip-group list``, ``az network firewall show`` (classic rules).

Rule collections: ``FirewallPolicyFilterRuleCollection`` (``action.type`` Allow / Deny) with
``NetworkRule`` (``sourceAddresses`` / ``sourceIpGroups``, ``destinationAddresses`` /
``destinationIpGroups`` / ``destinationFqdns``, ``ipProtocols``, ``destinationPorts``) and
``ApplicationRule`` (``protocols`` [{protocolType, port}], ``targetFqdns``, ``fqdnTags``,
``webCategories``, ``targetUrls``); ``FirewallPolicyNatRuleCollection`` (DNAT, evaluated as an
allow rule to ``translatedAddress:translatedPort``, the address the traffic reaches). Classic
``networkRuleCollections`` / ``applicationRuleCollections`` / ``natRuleCollections`` work the
same way. IP groups are resolved when they are in the same input (by resource id or name; ARM
``[resourceId('Microsoft.Network/ipGroups', parameters('x'))]`` expressions included). FQDNs,
FQDN tags, web categories and service tags (``AzureCloud``, ``Storage.WestEurope``...) are kept
by name, unresolved: the side is treated as any and flagged.

Order (Azure processing order): all DNAT rules, then network rules, then application rules;
within each type parent policy before child policy, then rule collection group priority, then
rule collection priority, then rule order. Everything is one first-match table (group = policy
or firewall name); Azure Firewall denies whatever no rule allows. Rules are named by their rule
name (what AZFW logs carry in ``Rule``); ``rule_id`` is ``group/collection/rule``.
"""

from __future__ import annotations

import re

from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, services_for, to_cidrs
from .nsx import load_documents

TYPE_ORDER = {"nat": 0, "network": 1, "application": 2}
APP_PROTO_PORTS = {"http": 80, "https": 443, "mssql": 1433}


def is_azure(text_head: str) -> bool:
    return any(k in text_head for k in ('"ruleCollections"', '"networkRuleCollections"',
                                         '"applicationRuleCollections"', '"natRuleCollections"',
                                         "firewallPolicies/ruleCollectionGroups"))


def _props(d: dict) -> dict:
    p = d.get("properties")
    if isinstance(p, dict):
        merged = dict(d)
        merged.update(p)
        return merged
    return d


def _last(s: str) -> str:
    return str(s).rstrip("/").rsplit("/", 1)[-1]


class _Ctx:
    def __init__(self, params: dict):
        self.params = params

    def ref(self, value) -> str:
        """Resource id / ARM expression / name -> the referenced resource's name."""
        s = str(value or "").strip()
        if s.startswith("[") and s.endswith("]"):
            pm = re.findall(r"parameters\('([^']+)'\)", s)
            if pm:
                default = (self.params.get(pm[-1]) or {}).get("defaultValue")
                if isinstance(default, str):
                    return _last(default)
                return pm[-1]
            lits = re.findall(r"'([^']+)'", s)
            if lits:
                return _last(lits[-1])
        return _last(s)

    def name(self, d: dict) -> str:
        n = d.get("name") or ""
        return self.ref(n) if str(n).startswith("[") else _last(n)


def parse(text: str, device: str | None = None, docs=None) -> ParsedRuleset:
    docs = docs if docs is not None else load_documents(text)
    warnings: list[str] = []
    params: dict = {}
    rcgs: list[tuple[str, dict]] = []  # (policy name, rcg)
    classic: list[tuple[str, dict]] = []  # (firewall name, props)
    ip_groups: dict[str, list[str]] = {}
    base_of: dict[str, str] = {}  # child policy -> parent policy

    def visit(o, depth=0):
        if depth > 12:
            return
        if isinstance(o, list):
            for v in o:
                visit(v, depth + 1)
            return
        if not isinstance(o, dict):
            return
        if isinstance(o.get("parameters"), dict) and "resources" in o:
            params.update(o["parameters"])
        p = _props(o)
        typ = str(o.get("type") or "").lower()
        rid = str(o.get("id") or "")
        if "ruleCollections" in p:
            pol = ""
            raw_name = str(o.get("name") or "")
            if "/" in raw_name and not raw_name.startswith("["):
                pol = raw_name.split("/")[0]
            m = re.search(r"/firewallPolicies/([^/]+)/", rid, re.I)
            if m:
                pol = m.group(1)
            if not pol and raw_name.startswith("["):  # [concat(parameters('pol'), '/rcg')]
                pm = re.findall(r"parameters\('([^']+)'\)", raw_name)
                if pm:
                    pol = ctx.ref(f"[parameters('{pm[0]}')]")
            rcgs.append((pol, o))
            return
        if any(k in p for k in ("networkRuleCollections", "applicationRuleCollections", "natRuleCollections")):
            classic.append((ctx.name(o) or "azure-firewall", p))
            return
        if "ipAddresses" in p and ("ipgroups" in typ or "/ipgroups/" in rid.lower() or "ipgroups" in rid.lower()
                                   or not typ):
            ip_groups[ctx.name(o)] = [str(a) for a in p.get("ipAddresses") or []]
            return
        if "firewallpolicies" in typ and "/" not in typ.split("firewallpolicies", 1)[1].strip("/") \
                and isinstance(p.get("basePolicy"), dict) and p["basePolicy"].get("id"):
            base_of[ctx.name(o)] = ctx.ref(p["basePolicy"]["id"])
        for k, v in o.items():
            if isinstance(v, (dict, list)) and k != "parameters":
                visit(v, depth + 1)

    ctx = _Ctx(params)
    for d in docs:  # parameters first, so names in expressions resolve
        if isinstance(d, dict) and isinstance(d.get("parameters"), dict) and "resources" in d:
            params.update(d["parameters"])
    visit(docs)

    def depth_of(pol: str) -> int:
        n, seen = 0, set()
        while pol in base_of and pol not in seen:
            seen.add(pol)
            pol = base_of[pol]
            n += 1
        return n

    def addresses(values, groups, extras) -> tuple[list[str], list[str], list[str]]:
        cidrs: list[str] = []
        unresolved: list[str] = []
        names: list[str] = []
        for v in values or []:
            s = str(v).strip()
            names.append(s)
            if s == "*":
                cidrs.append(ANY)
                continue
            try:
                cidrs.extend(to_cidrs(s))
            except ValueError:
                unresolved.append(s)  # service tag
        for g in groups or []:
            n = ctx.ref(g)
            names.append(f"ipgroup:{n}")
            if n in ip_groups:
                for a in ip_groups[n]:
                    try:
                        cidrs.extend(to_cidrs(a))
                    except ValueError:
                        unresolved.append(f"{n}:{a}")
            else:
                unresolved.append(n)
        for e in extras:
            names.append(e)
            unresolved.append(e)
        if not names:
            return [ANY], [], [ANY]
        if ANY in cidrs:
            cidrs = [ANY]
        elif not cidrs:
            cidrs = [ANY] if unresolved else []
        return sorted(set(cidrs)), sorted(set(unresolved)), names

    entries: list[tuple[tuple, Rule]] = []

    def add_rule(kind: str, policy: str, pol_depth: int, rcg_name: str, rcg_prio: int, rc: dict, idx: int,
                 rd: dict) -> None:
        rc = _props(rc)
        rd = _props(rd)
        rc_name = rc.get("name") or ""
        rc_prio = int(rc.get("priority") or 65000)
        name = rd.get("name") or f"{rc_name}#{idx + 1}"
        act = rc.get("action") or {}
        act_type = str(act.get("type") if isinstance(act, dict) else act or "Allow").lower()
        action = "allow" if act_type in ("allow", "dnat", "snat") else "deny" if act_type == "deny" else "other"
        r = Rule(name=name, position=0, action=action, group=policy or "azure-firewall", device=device or policy,
                 rule_id="/".join(x for x in (rcg_name, rc_name, name) if x),
                 raw=str({k: v for k, v in rd.items() if k not in ("properties",)})[:1000])
        rtype = str(rd.get("ruleType") or "").lower()
        if kind == "nat":
            dst_vals = [rd.get("translatedAddress")] if rd.get("translatedAddress") else []
            extras = [rd["translatedFqdn"]] if rd.get("translatedFqdn") else []
            r.dst, r.dst_unresolved, r.dst_names = addresses(dst_vals, [], extras)
            protos = rd.get("ipProtocols") or rd.get("protocols") or ["Any"]
            port = rd.get("translatedPort")
            r.services = _services(protos, [str(port)] if port else rd.get("destinationPorts"))
            pub = ", ".join(str(a) for a in rd.get("destinationAddresses") or [])
            r.comment = f"DNAT {pub}:{','.join(str(p) for p in rd.get('destinationPorts') or [])}".strip()
        elif kind == "application" or rtype == "applicationrule":
            extras = [f"fqdn:{f}" for f in rd.get("targetFqdns") or []] + \
                     [f"fqdntag:{f}" for f in rd.get("fqdnTags") or []] + \
                     [f"webcategory:{f}" for f in rd.get("webCategories") or []] + \
                     [f"url:{f}" for f in rd.get("targetUrls") or []]
            r.dst, r.dst_unresolved, r.dst_names = addresses(rd.get("destinationAddresses"), [], extras)
            svcs: list[Service] = []
            for p in rd.get("protocols") or []:
                pt = str((p or {}).get("protocolType") or "").lower()
                port = (p or {}).get("port") or APP_PROTO_PORTS.get(pt)
                svcs.append(Service("tcp", int(port), int(port)) if port else Service("tcp"))
            r.services = svcs or [Service("tcp", 443, 443)]
        else:
            extras = [f"fqdn:{f}" for f in rd.get("destinationFqdns") or []]
            r.dst, r.dst_unresolved, r.dst_names = addresses(rd.get("destinationAddresses"),
                                                             rd.get("destinationIpGroups"), extras)
            protos = rd.get("ipProtocols") or rd.get("protocols") or ["Any"]
            r.services = _services(protos, rd.get("destinationPorts"))
        r.src, r.src_unresolved, r.src_names = addresses(rd.get("sourceAddresses"), rd.get("sourceIpGroups"), [])
        if any(s.any for s in r.services):
            r.services = [Service()]
        r.service_names = [s.label() for s in r.services]
        for n in r.unresolved:
            warnings.append(f"rule {r.rule_id}: {n!r} not resolved to addresses (treated as any)")
        if r.dst == [] or r.src == []:
            warnings.append(f"rule {r.rule_id}: no addresses")
            r.dst = r.dst or [ANY]
            r.src = r.src or [ANY]
        key = (TYPE_ORDER[kind], pol_depth, rcg_prio, rc_prio, rcg_name, rc_name, idx)
        entries.append((key, r))

    for policy, rcg in rcgs:
        p = _props(rcg)
        raw_name = str(rcg.get("name") or "")
        lits = re.findall(r"'([^']+)'", raw_name) if raw_name.startswith("[") else []
        rcg_name = _last(lits[-1]) if lits else _last(raw_name)
        prio = int(p.get("priority") or 65000)
        for rc in p.get("ruleCollections") or []:
            rcp = _props(rc)
            ctype = str(rcp.get("ruleCollectionType") or "")
            for idx, rd in enumerate(rcp.get("rules") or []):
                rtype = str(_props(rd).get("ruleType") or "").lower()
                if "nat" in ctype.lower() or rtype == "natrule":
                    kind = "nat"
                elif rtype == "applicationrule":
                    kind = "application"
                else:
                    kind = "network"
                add_rule(kind, policy, depth_of(policy), rcg_name, prio, rc, idx, rd)
    for fw, p in classic:
        for key, kind in (("natRuleCollections", "nat"), ("networkRuleCollections", "network"),
                          ("applicationRuleCollections", "application")):
            for rc in p.get(key) or []:
                for idx, rd in enumerate(_props(rc).get("rules") or []):
                    add_rule(kind, fw, 0, "", 0, rc, idx, rd)

    entries.sort(key=lambda e: e[0])
    rules = [r for _, r in entries]
    # All rule collection groups of a policy and its parents form one first-match table.
    owners = {r.group for r in rules}
    leaves = sorted(p for p in owners | set(base_of) if p not in set(base_of.values()))
    if len(leaves) == 1:
        for r in rules:
            if r.group != leaves[0]:
                r.comment = "; ".join(x for x in (r.comment, f"inherited from {r.group}") if x)
            r.group = leaves[0]
            r.device = device or leaves[0]
    elif len(owners) > 1:
        warnings.append("several unrelated policies / firewalls in one import: each is analysed as its own table")
    for i, r in enumerate(rules, 1):
        r.position = i
    if not rules:
        warnings.append("no Azure Firewall rules found (expected ruleCollections or classic rule collections)")
    policies = sorted({r.group for r in rules})
    meta = {"firewall_policies": policies, "ip_groups": len(ip_groups), "rule_collection_groups": len(rcgs),
            "policies": {g: "deny" for g in policies}}  # implicit deny at the end
    return ParsedRuleset("azure", rules, warnings, device or (policies[0] if len(policies) == 1 else None), meta)


def _services(protos, ports) -> list[Service]:
    plist = [str(p).lower() for p in protos or ["any"]]
    port_spec = ",".join(str(p).strip() for p in ports or [] if str(p).strip() not in ("*", ""))
    out: list[Service] = []
    for p in plist:
        if p in ("any", "*"):
            if port_spec:
                out += services_for("tcp", port_spec) + services_for("udp", port_spec)
            else:
                out.append(Service())
        elif p in ("tcp", "udp"):
            out += services_for(p, port_spec or None)
        else:
            out.append(Service(norm_proto(p)))
    return out or [Service()]
