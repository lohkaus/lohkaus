"""VMware NSX (NSX-T 3.x / NSX 4.x) distributed and gateway firewall, Policy API JSON.

Accepted input (one JSON document, a JSON array, or several JSON documents concatenated):

* the hierarchical ``GET /policy/api/v1/infra?filter=Type-Domain|Group|Service|SecurityPolicy|Rule``
  (``children`` / ``Child*`` wrappers are walked);
* ``GET .../domains/default/security-policies`` (list response, ``results``). NSX leaves the rules
  out of this list, so add ``GET .../security-policies/<id>`` (policy with embedded ``rules``) or
  ``GET .../security-policies/<id>/rules`` of each policy. The same policy or rule seen in several
  documents is merged, and rules from a ``/rules`` list are joined to their policy by path;
* ``GET .../groups`` and ``GET /policy/api/v1/infra/services`` list responses.

Objects are recognised by ``resource_type``: ``Group`` (``IPAddressExpression``,
``PathExpression`` / ``NestedExpression`` to other groups; tag / VM-name ``Condition``,
segment, MAC and external-id members are dynamic membership: unresolved, the side is treated
as any and flagged), ``Service`` (``L4PortSetServiceEntry``, ``ICMPTypeServiceEntry``,
``IPProtocolServiceEntry``, ``ALGTypeServiceEntry``, ``NestedServiceServiceEntry``; common
predefined services such as HTTPS, SSH, DNS-UDP are built in), ``SecurityPolicy`` /
``GatewayPolicy`` and ``Rule`` (``source_groups`` / ``destination_groups`` with paths, IP
literals or ``ANY``, ``sources_excluded`` / ``destinations_excluded``, ``services``,
inline ``service_entries``, ``action`` ALLOW / DROP / REJECT / JUMP_TO_APPLICATION, ``disabled``,
``rule_id``, ``sequence_number``, ``scope`` = applied-to, ``notes``).

Distributed firewall rules are one ordered table (group ``DFW``): category order Ethernet,
Emergency, Infrastructure, Environment, Application, then policy and rule ``sequence_number``.
Gateway firewall rules go to group ``Gateway``. The numeric ``rule_id`` is what NSX writes in
``dfwpktlogs``, so it is kept as the rule id and counts hits from those logs.
"""

from __future__ import annotations

import json

from .common import ObjectTable
from .model import ANY, ParsedRuleset, Rule, Service, norm_proto, services_for, to_cidrs

S = Service
PREDEFINED: dict[str, list[Service]] = {
    "HTTP": [S("tcp", 80, 80)], "HTTPS": [S("tcp", 443, 443)], "SSH": [S("tcp", 22, 22)],
    "Telnet": [S("tcp", 23, 23)], "FTP": [S("tcp", 21, 21)], "SMTP": [S("tcp", 25, 25)],
    "SMTP_TLS": [S("tcp", 587, 587)], "POP3": [S("tcp", 110, 110)], "IMAP": [S("tcp", 143, 143)],
    "DNS": [S("tcp", 53, 53)], "DNS-TCP": [S("tcp", 53, 53)], "DNS-UDP": [S("udp", 53, 53)],
    "NTP": [S("udp", 123, 123)], "NTP Time Server": [S("udp", 123, 123)], "SNMP": [S("udp", 161, 161)],
    "SNMP-Send": [S("udp", 162, 162)], "Syslog (UDP)": [S("udp", 514, 514)], "Syslog (TCP)": [S("tcp", 514, 514)],
    "LDAP": [S("tcp", 389, 389)], "LDAP-UDP": [S("udp", 389, 389)], "LDAP-over-SSL": [S("tcp", 636, 636)],
    "LDAPS": [S("tcp", 636, 636)], "KERBEROS": [S("tcp", 88, 88)], "KERBEROS-UDP": [S("udp", 88, 88)],
    "MS-SQL-S": [S("tcp", 1433, 1433)], "MySQL": [S("tcp", 3306, 3306)], "Oracle": [S("tcp", 1521, 1521)],
    "PostgreSQL": [S("tcp", 5432, 5432)], "RDP": [S("tcp", 3389, 3389)], "SMB": [S("tcp", 445, 445)],
    "Microsoft-DS-TCP": [S("tcp", 445, 445)], "VMware-ESXi5.x-TCP": [S("tcp", 902, 902)],
    "vCenter": [S("tcp", 443, 443)], "DHCP-Server": [S("udp", 67, 67)], "DHCP-Client": [S("udp", 68, 68)],
    "TFTP": [S("udp", 69, 69)], "BGP": [S("tcp", 179, 179)], "HTTP-ALT": [S("tcp", 8080, 8080)],
    "ICMP ALL": [S("icmp")], "ICMP-ALL": [S("icmp")], "ICMPv6-ALL": [S("icmpv6")], "ICMP Echo Request": [S("icmp")],
    "ICMP Echo Reply": [S("icmp")], "ICMP_Echo_Request": [S("icmp")], "ICMP_Echo_Reply": [S("icmp")],
}
DFW_CATEGORIES = ["ethernet", "emergency", "infrastructure", "environment", "application"]
GW_CATEGORIES = ["emergency", "systemrules", "sharedprerules", "localgatewayrules", "autoservicerules", "default"]
ACTIONS = {"ALLOW": "allow", "DROP": "deny", "REJECT": "deny", "REJECT_WITH_RESPONSE": "deny"}
DYNAMIC = {"Condition", "MACAddressExpression", "ExternalIDExpression", "IdentityGroupExpression"}


def is_nsx(obj) -> bool:
    found = False

    def walk(o, depth=0):
        nonlocal found
        if found or depth > 12:
            return
        if isinstance(o, dict):
            if o.get("resource_type") in ("SecurityPolicy", "GatewayPolicy", "Rule") or \
                    ("source_groups" in o and "destination_groups" in o):
                found = True
                return
            for v in o.values():
                walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o[:2000]:
                walk(v, depth + 1)

    walk(obj)
    return found


def load_documents(text: str):
    """One or more concatenated JSON documents -> list of objects."""
    dec = json.JSONDecoder()
    out, i, n = [], 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        obj, i = dec.raw_decode(text, i)
        out.append(obj)
    return out


def _l4(entry: dict) -> list[Service]:
    proto = norm_proto(entry.get("l4_protocol") or "tcp")
    ports = [str(p) for p in entry.get("destination_ports") or []]
    return services_for(proto, ",".join(ports) if ports else None)


def _entry_services(entry: dict, nested: list[str]) -> list[Service]:
    rt = entry.get("resource_type", "")
    if rt == "L4PortSetServiceEntry":
        return _l4(entry)
    if rt == "ALGTypeServiceEntry":
        ports = [str(p) for p in entry.get("destination_ports") or []]
        alg = str(entry.get("alg") or "").upper()
        proto = "udp" if alg in ("TFTP", "SUN_RPC_UDP", "MS_RPC_UDP") else "tcp"
        return services_for(proto, ",".join(ports) if ports else None)
    if rt == "ICMPTypeServiceEntry":
        return [Service("icmpv6" if "6" in str(entry.get("protocol") or "") else "icmp")]
    if rt == "IPProtocolServiceEntry":
        return [Service(norm_proto(entry.get("protocol_number")))]
    if rt == "NestedServiceServiceEntry" and entry.get("nested_service_path"):
        nested.append(entry["nested_service_path"])
        return []
    if rt in ("EtherTypeServiceEntry",):
        return []
    return [Service()]


def _tail(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


class _Collector:
    def __init__(self):
        self.groups: dict[str, dict] = {}
        self.services: dict[str, dict] = {}
        self.policies: dict[str, tuple[dict, list[dict]]] = {}  # by path
        self.loose_rules: list[dict] = []

    def policy(self, path: str, obj: dict) -> list[dict]:
        """Rules of the policy at ``path``; the fields of ``obj`` are merged into the known ones."""
        known, rules = self.policies.setdefault(path, ({}, []))
        known.update(obj)
        return rules

    def join_rules(self) -> None:
        """Attach rules of ``/rules`` list responses to their policy and drop repeated rules."""
        loose, self.loose_rules = self.loose_rules, []
        for r in loose:
            parent = r.get("parent_path") or str(r.get("path") or "").rpartition("/rules/")[0]
            if not parent:
                self.loose_rules.append(r)
                continue
            stub = {} if parent in self.policies else {
                "id": _tail(parent),
                "resource_type": "GatewayPolicy" if "/gateway-policies/" in parent else "SecurityPolicy"}
            self.policy(parent, stub).append(r)
        for _, rules in self.policies.values():
            unique = {r.get("id") or r.get("path") or f"#{i}": r for i, r in enumerate(rules)}
            rules[:] = unique.values()

    def visit(self, o, policy_rules: list[dict] | None = None, domain: str = "default") -> None:
        if isinstance(o, list):
            for v in o:
                self.visit(v, policy_rules, domain)
            return
        if not isinstance(o, dict):
            return
        rt = o.get("resource_type")
        if rt == "Domain" and o.get("id"):
            domain = o["id"]
        if rt == "Group":
            path = o.get("path") or f"/infra/domains/{domain}/groups/{o.get('id')}"
            self.groups[path] = o
            return
        if rt == "Service":
            path = o.get("path") or f"/infra/services/{o.get('id')}"
            self.services[path] = o
            return
        if rt in ("SecurityPolicy", "GatewayPolicy"):
            kind = "gateway-policies" if rt == "GatewayPolicy" else "security-policies"
            path = o.get("path") or (f"/infra/domains/{domain}/{kind}/{o['id']}" if o.get("id")
                                     else f"#{len(self.policies)}")
            rules = self.policy(path, o)
            for k, v in o.items():
                if k in ("rules", "children"):
                    self.visit(v, rules, domain)
            return
        if rt == "Rule" or ("source_groups" in o and "destination_groups" in o and "action" in o):
            (policy_rules if policy_rules is not None else self.loose_rules).append(o)
            return
        for v in o.values():
            if isinstance(v, (dict, list)):
                self.visit(v, policy_rules, domain)


    def keep_policy(self, path: str) -> None:
        """Drop the other policies, and the groups that the rules of this one do not use."""
        self.policies = {path: self.policies[path]}
        self.loose_rules = []
        by_id = {_tail(p): p for p in self.groups}
        todo = [str(g) for r in self.policies[path][1] for k in ("source_groups", "destination_groups", "scope")
                for g in r.get(k) or []]
        used: set[str] = set()
        while todo:
            ref = todo.pop()
            group = ref if ref in self.groups else by_id.get(_tail(ref)) if ref.startswith("/") else None
            if group and group not in used:
                used.add(group)
                todo.extend(_member_paths(self.groups[group].get("expression")))
        self.groups = {p: g for p, g in self.groups.items() if p in used}


def _member_paths(expression) -> list[str]:
    out: list[str] = []
    for e in expression or []:
        out.extend(str(p) for p in e.get("paths") or [])
        out.extend(_member_paths(e.get("expressions")))
    return out


def _collect(docs) -> _Collector:
    c = _Collector()
    c.visit(docs)
    c.join_rules()
    return c


def count_objects(text: str) -> int:
    """Policies, rules, groups and services in one input file. Raises ValueError when it is not JSON."""
    c = _collect(load_documents(text))
    return len(c.policies) + len(c.loose_rules) + len(c.groups) + len(c.services)


def split_policies(docs, device: str | None = None) -> list[tuple[str, ParsedRuleset]]:
    """One ruleset per policy that has rules, as (policy name, ruleset). Groups and services are shared."""
    policies = _collect(docs).policies
    return [(str(pol.get("display_name") or pol.get("id") or path), parse("", device, docs, policy=path))
            for path, (pol, rules) in policies.items() if rules]


def parse(text: str, device: str | None = None, docs=None, policy: str | None = None) -> ParsedRuleset:
    """``policy``: path of the only policy to read; default all."""
    c = _collect(docs if docs is not None else load_documents(text))
    if policy is not None:
        c.keep_policy(policy)
    warnings: list[str] = []
    t = ObjectTable(predefined_services={}, any_names=(ANY,), case_insensitive_services=True)
    display: dict[str, str] = {}

    # ---- groups
    alias: dict[str, str] = {}
    for path, g in c.groups.items():
        alias[_tail(path)] = path
        if g.get("display_name"):
            display[path] = g["display_name"]
    for path, g in c.groups.items():
        members: list[str] = []
        cidrs: list[str] = []
        dynamic: list[str] = []
        has_and = False

        def expr(items):
            nonlocal has_and
            for e in items or []:
                et = e.get("resource_type")
                if et == "IPAddressExpression":
                    for ip in e.get("ip_addresses") or []:
                        try:
                            cidrs.extend(to_cidrs(str(ip)))
                        except ValueError:
                            warnings.append(f"group {display.get(path, path)}: bad address {ip!r}")
                elif et == "PathExpression":
                    for p in e.get("paths") or []:
                        if "/groups/" in p:
                            members.append(p)
                        else:
                            dynamic.append(_tail(p))
                elif et == "NestedExpression":
                    expr(e.get("expressions"))
                elif et == "ConjunctionOperator":
                    has_and = has_and or str(e.get("conjunction_operator")).upper() == "AND"
                elif et in DYNAMIC:
                    dynamic.append(et)

        expr(g.get("expression"))
        if has_and and (dynamic or members):
            warnings.append(f"group {display.get(path, path)}: AND criteria approximated as a union")
        parts: list[str] = []
        if cidrs:
            t.addresses[path + "#ip"] = cidrs
            parts.append(path + "#ip")
        if dynamic:
            t.unresolvable[path + "#dynamic"] = "dynamic membership"
            parts.append(path + "#dynamic")
        parts.extend(members)
        if not parts:  # empty group: matches nothing - keep it as an unresolvable reference
            t.unresolvable[path + "#empty"] = "empty group"
            parts.append(path + "#empty")
        t.addr_groups[path] = parts

    # ---- services
    for k, v in PREDEFINED.items():
        t.predefined_services[f"/infra/services/{k}"] = v
        t.predefined_services[k] = v
    for path, s in c.services.items():
        nested: list[str] = []
        svcs: list[Service] = []
        for e in s.get("service_entries") or []:
            svcs.extend(_entry_services(e, nested))
        if nested:
            if svcs:
                t.services[path + "#entries"] = svcs
                nested = [path + "#entries"] + nested
            t.svc_groups[path] = nested
        else:
            t.services[path] = svcs or [Service()]
        if s.get("display_name"):
            display[path] = s["display_name"]

    def resolve_side(values: list[str]) -> tuple[list[str], list[str], list[str]]:
        names = [str(v) for v in values or ["ANY"]]
        refs = []
        for n in names:
            if n.upper() == "ANY":
                refs.append(ANY)
            elif n.startswith("/"):
                refs.append(n if n in c.groups or n in t.addr_groups else alias.get(_tail(n), n))
            else:
                refs.append(n)  # IP literal
        cidrs, unresolved = t.resolve_addresses(refs)
        unresolved = sorted({display.get(u.split("#")[0], _tail(u.split("#")[0])) for u in unresolved})
        shown = [display.get(r, _tail(r) if r.startswith("/") else r) for r in refs]
        return cidrs, unresolved, shown

    # ---- policies and rules
    entries: list[tuple[tuple, dict, dict | None]] = []
    without_rules: list[str] = []
    for n, (pol, rules) in enumerate(c.policies.values()):
        if not rules and pol.get("rule_count") != 0:
            without_rules.append(str(pol.get("display_name") or pol.get("id") or "?"))
        gw = pol.get("resource_type") == "GatewayPolicy"
        cats = GW_CATEGORIES if gw else DFW_CATEGORIES
        cat = str(pol.get("category") or "application").lower().replace(" ", "")
        rank = cats.index(cat) if cat in cats else len(cats)
        for r in rules:
            entries.append(((1 if gw else 0, rank, pol.get("sequence_number") or 0, n,
                             r.get("sequence_number") or 0), r, pol))
    for r in c.loose_rules:
        entries.append(((0, len(DFW_CATEGORIES), 0, 0, r.get("sequence_number") or 0), r, None))
    entries.sort(key=lambda e: e[0])

    out: list[Rule] = []
    for key, rd, pol in entries:
        name = rd.get("display_name") or rd.get("id") or f"rule-{len(out) + 1}"
        pname = (pol or {}).get("display_name") or (pol or {}).get("id") or ""
        group = "Gateway" if key[0] == 1 else "DFW"
        rid = rd.get("rule_id")
        r = Rule(name=name, position=len(out) + 1, group=group, device=device,
                 rule_id=str(rid) if rid is not None else None,
                 raw=json.dumps({k: rd.get(k) for k in ("id", "display_name", "rule_id", "source_groups",
                                                        "destination_groups", "services", "action", "scope")
                                 if k in rd})[:1000])
        r.action = ACTIONS.get(str(rd.get("action") or "ALLOW").upper(), "other")
        r.enabled = not rd.get("disabled", False)
        r.src, r.src_unresolved, r.src_names = resolve_side(rd.get("source_groups"))
        r.dst, r.dst_unresolved, r.dst_names = resolve_side(rd.get("destination_groups"))
        r.src_negate = bool(rd.get("sources_excluded"))
        r.dst_negate = bool(rd.get("destinations_excluded"))
        svc_refs = [str(s) for s in rd.get("services") or ["ANY"]]
        inline: list[Service] = []
        for e in rd.get("service_entries") or []:
            inline.extend(_entry_services(e, []))
        if inline and svc_refs == ["ANY"]:
            svc_refs = []
        refs = [ANY if s.upper() == "ANY" else s for s in svc_refs]
        services, unresolved = t.resolve_services(refs) if refs else ([], [])
        if unresolved:
            # predefined services referenced by path but not in the export: try the bare id
            retry, still = t.resolve_services([_tail(u) for u in unresolved])
            services += retry
            unresolved = still
        r.services = services + inline or [Service()]
        if any(s.any for s in r.services):
            r.services = [Service()]
        r.service_unresolved = unresolved
        r.service_names = [display.get(s, _tail(s)) if s.startswith("/") else s for s in svc_refs] + \
            [s.label() for s in inline]
        notes = []
        if pname:
            notes.append(f"policy {pname}")
        scope = [s for s in rd.get("scope") or [] if str(s).upper() != "ANY"]
        if scope:
            notes.append("applied to " + ", ".join(display.get(s, _tail(s)) for s in scope))
        if rd.get("profiles") and [p for p in rd["profiles"] if str(p).upper() != "ANY"]:
            notes.append("context profiles " + ", ".join(_tail(p) for p in rd["profiles"]) + " (not evaluated)")
        if rd.get("notes"):
            notes.append(str(rd["notes"]))
        r.comment = "; ".join(notes) or None
        if r.action == "other":
            r.comment = ((r.comment or "") + f"; action {rd.get('action')} (not evaluated)").strip("; ")
        for n in r.unresolved:
            warnings.append(f"rule {name}: {n!r} could not be resolved to addresses (treated as any)")
        out.append(r)
    # Most useful hints first: the API error and the UI show the start of the list.
    if any(g.startswith("/") and "/groups/" in g and g not in c.groups
           for _, rd, _ in entries for k in ("source_groups", "destination_groups") for g in map(str, rd.get(k) or [])):
        warnings.insert(0, "some groups used by the rules are not in the input: add the response of "
                           "GET /policy/api/v1/infra/domains/default/groups to resolve them to addresses")
    if without_rules:
        shown = ", ".join(without_rules[:5]) + (", ..." if len(without_rules) > 5 else "")
        warnings.insert(0, f"{len(without_rules)} policies have no rules in the input ({shown}): the security-policies "
                           "list response leaves rules out, add the response of GET "
                           "/policy/api/v1/infra/domains/default/security-policies/<policy-id> for each policy")
    if not out:
        warnings.append("no NSX firewall rules found (expected SecurityPolicy / Rule objects)")
    counts = t.counts()
    meta = {"objects": {"groups": len(c.groups), "services": len(c.services), "policies": len(c.policies)},
            "address_objects": counts["addresses"]}
    return ParsedRuleset("nsx", out, warnings, device, meta)
