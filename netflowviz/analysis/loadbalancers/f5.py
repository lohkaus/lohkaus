"""F5 BIG-IP LTM: ``bigip.conf`` (tmsh), iControl REST JSON and AS3 declarations.

* tmsh (``/config/bigip.conf``, ``tmsh list ltm`` / ``list net self``): ``ltm node``, ``ltm pool``
  (``members`` with ``address``), ``ltm virtual`` (``destination``, ``ip-protocol``, ``pool``,
  ``source-address-translation { type automap | snat pool .. }``, ``rules``, ``policies``,
  ``disabled``), ``ltm virtual-address``, ``ltm snatpool``, ``net self`` (automap SNAT addresses),
  ``ltm policy`` (``http-host`` / ``http-uri`` / ``ssl-extension server-name`` conditions with
  ``forward select pool`` / ``virtual`` actions) and ``ltm rule`` (iRules: ``[HTTP::host]`` /
  ``[HTTP::uri]`` comparisons and ``switch`` statements that select a ``pool``, heuristic);
* iControl REST: ``/mgmt/tm/ltm/virtual?expandSubcollections=true``, ``/ltm/pool?expandSubcollections=true``,
  ``/ltm/policy?expandSubcollections=true``, ``/ltm/node``, ``/ltm/snatpool``, ``/ltm/rule``,
  ``/net/self`` responses (one document each, an array, or concatenated);
* AS3: ``ADC`` declarations (``Service_HTTP`` / ``_HTTPS`` / ``_TCP`` / ``_UDP`` / ``_L4`` /
  ``_Generic``, ``Pool``, ``Endpoint_Policy``, ``Snat_Pool``, ``iRule``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .common import balanced, irule_default_pool, irule_routes
from .model import DnsName, Member, ParsedLb, Pool, Route, VirtualServer, clean_ip, is_addressable, to_port, uniq


def is_tmsh(head: str) -> bool:
    return bool(re.search(r"^\s*ltm\s+(virtual|pool|node|rule|policy|snatpool)\s+\S+\s*\{", head, re.M))


def is_icontrol(docs) -> bool:
    return _find(docs, lambda o: isinstance(o.get("kind"), str) and o["kind"].startswith("tm:ltm:"))


def is_as3(docs) -> bool:
    return _find(docs, lambda o: o.get("class") in ("ADC", "AS3"))


def _find(o, pred, depth=0) -> bool:
    if depth > 8:
        return False
    if isinstance(o, list):
        return any(_find(v, pred, depth + 1) for v in o[:200])
    if isinstance(o, dict):
        if pred(o):
            return True
        return any(_find(v, pred, depth + 1) for v in o.values() if isinstance(v, (dict, list)))
    return False


# --------------------------------------------------------------------------- intermediate model
@dataclass
class _Cfg:
    device: str | None = None
    nodes: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)  # name -> (ip, fqdn)
    pools: dict[str, dict] = field(default_factory=dict)  # name -> {"members": [(name, ip, fqdn, port, enabled)], ...}
    virtuals: list[dict] = field(default_factory=list)
    policies: dict[str, list[Route]] = field(default_factory=dict)
    snatpools: dict[str, list[str]] = field(default_factory=dict)
    selfs: list[str] = field(default_factory=list)
    irules: dict[str, str] = field(default_factory=dict)
    vaddrs: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _short(name: str) -> str:
    return str(name).rstrip("/").rsplit("/", 1)[-1]


class _Names:
    """Look up ``/Common/x``, ``x`` or ``/Tenant/App/x`` in a dict keyed by full path."""

    def __init__(self, keys):
        self.keys = list(keys)
        self.by_short: dict[str, str] = {}
        for k in self.keys:
            self.by_short.setdefault(_short(k), k)

    def get(self, name: str | None) -> str | None:
        if not name:
            return None
        name = str(name).strip().strip('"')
        if name in self.keys:
            return name
        if "/Common/" + name in self.keys:
            return "/Common/" + name
        return self.by_short.get(_short(name))


def _split_addr_port(text: str) -> tuple[str, int | None]:
    """``/Common/10.1.1.1:443`` -> ("10.1.1.1", 443); IPv6 ``2001:db8::1.443``; name ``web1:80``."""
    s = _short(text)
    if s.count(":") > 1:  # IPv6: port after the last dot
        if "." in s:
            addr, port = s.rsplit(".", 1)
            return addr, to_port(port)
        return s, None
    if ":" in s:
        addr, port = s.rsplit(":", 1)
        return addr, to_port(port)
    return s, None


# --------------------------------------------------------------------------- tmsh
def _tokens(text: str) -> list[str]:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            out.append("\n")
            i += 1
        elif ch.isspace():
            i += 1
        elif ch in "{}":
            out.append(ch)
            i += 1
        elif ch == "#" and (not out or out[-1] == "\n"):
            while i < n and text[i] != "\n":
                i += 1
        elif ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i + 1:j])
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{}":
                j += 1
            out.append(text[i:j])
            i = j
    return out


def _tree(tokens: list[str], i: int = 0) -> tuple[list[tuple[list[str], list | None]], int]:
    nodes: list[tuple[list[str], list | None]] = []
    words: list[str] = []
    while i < len(tokens):
        t = tokens[i]
        if t == "\n":
            if words:
                nodes.append((words, None))
                words = []
            i += 1
        elif t == "{":
            children, i = _tree(tokens, i + 1)
            nodes.append((words, children))
            words = []
        elif t == "}":
            if words:
                nodes.append((words, None))
            return nodes, i + 1
        else:
            words.append(t)
            i += 1
    if words:
        nodes.append((words, None))
    return nodes, i


def _child(tree, key: str):
    for words, children in tree or []:
        if words and words[0] == key:
            return words, children
    return None, None


def _val(tree, key: str) -> str | None:
    words, _ = _child(tree, key)
    return words[1] if words and len(words) > 1 else None


def _flat(children) -> list[str]:
    out: list[str] = []
    for words, sub in children or []:
        out.extend(words)
        if sub:
            out.extend(_flat(sub))
    return out


def _parse_tmsh(text: str, cfg: _Cfg) -> None:
    i, n = 0, len(text)
    while i < n:
        j = text.find("{", i)
        if j < 0:
            break
        header_start = text.rfind("\n", 0, j) + 1
        header = text[header_start:j].strip()
        body, i = balanced(text, j)
        words = header.split()
        if not words or header.startswith("#"):
            continue
        kind = " ".join(words[:-1]) if len(words) > 1 else words[0]
        name = words[-1].strip('"')
        if header.startswith("sys global-settings"):
            kind = "sys global-settings"
        if kind in ("ltm rule", "rule"):
            cfg.irules[name] = body
            continue
        tree, _ = _tree(_tokens(body))
        if kind == "ltm node":
            ip = clean_ip(_val(tree, "address"))
            _, fq = _child(tree, "fqdn")
            cfg.nodes[name] = (ip, _val(fq, "name") if fq else None)
        elif kind == "ltm pool":
            members = []
            _, mem = _child(tree, "members")
            for mwords, msub in mem or []:
                for mname in (mwords if msub is None else mwords[:1]):
                    addr, port = _split_addr_port(mname)
                    ip = clean_ip(_val(msub, "address")) or clean_ip(addr)
                    _, fq = _child(msub, "fqdn")
                    state = _val(msub, "session") or ""
                    members.append((addr, ip, _val(fq, "name") if fq else None, port,
                                    "disabled" not in state and _val(msub, "state") != "user-down"))
            cfg.pools[name] = {"members": members, "monitor": _val(tree, "monitor")}
        elif kind == "ltm virtual":
            v: dict[str, Any] = {"name": name, "destination": _val(tree, "destination"),
                                 "protocol": _val(tree, "ip-protocol") or "tcp", "pool": _val(tree, "pool"),
                                 "enabled": not any(w == ["disabled"] for w, _ in tree)}
            _, sat = _child(tree, "source-address-translation")
            if sat is not None:
                v["snat_type"], v["snat_pool"] = _val(sat, "type"), _val(sat, "pool")
            elif _val(tree, "snat") == "automap":
                v["snat_type"] = "automap"
            elif _val(tree, "snatpool"):
                v["snat_type"], v["snat_pool"] = "snat", _val(tree, "snatpool")
            _, rules = _child(tree, "rules")
            v["rules"] = _flat(rules)
            _, pols = _child(tree, "policies")
            v["policies"] = _flat(pols)
            cfg.virtuals.append(v)
        elif kind == "ltm virtual-address":
            ip = clean_ip(_val(tree, "address")) or clean_ip(_short(name))
            if ip:
                cfg.vaddrs[name] = ip
        elif kind == "ltm snatpool":
            _, mem = _child(tree, "members")
            cfg.snatpools[name] = uniq(clean_ip(_short(m)) for m in _flat(mem))
        elif kind == "net self":
            ip = clean_ip(str(_val(tree, "address") or "").split("/")[0])
            if ip:
                cfg.selfs.append(ip)
        elif kind == "ltm policy":
            _, rules = _child(tree, "rules")
            routes = []
            for rwords, rsub in rules or []:
                if not rwords:
                    continue
                hosts, paths = [], []
                _, conds = _child(rsub, "conditions")
                for _cw, csub in conds or []:
                    flat = [t for ws, _ in csub or [] for t in ws]
                    vals = next((_flat(sub) for ws, sub in csub or [] if ws and ws[-1] == "values" and sub), [])
                    _policy_condition(flat, vals, hosts, paths)
                pool = vserver = None
                _, acts = _child(rsub, "actions")
                for _aw, asub in acts or []:
                    flat = [t for ws, _ in asub or [] for t in ws]
                    if "forward" in flat:
                        if "pool" in flat and flat.index("pool") + 1 < len(flat):
                            pool = flat[flat.index("pool") + 1]
                        if "virtual" in flat and flat.index("virtual") + 1 < len(flat):
                            vserver = flat[flat.index("virtual") + 1]
                ordinal = _val(rsub, "ordinal")
                routes.append(Route(name=f"{_short(name)}/{rwords[0]}", hosts=hosts, paths=paths, pool=pool,
                                    vserver=vserver, priority=int(ordinal) if ordinal and ordinal.isdigit() else None,
                                    expression="ltm policy"))
            cfg.policies[name] = routes
        elif kind == "sys global-settings":
            cfg.device = cfg.device or _val(tree, "hostname")


_OPS = {"equals": "EQ", "starts-with": "STARTSWITH", "ends-with": "ENDSWITH", "contains": "CONTAINS",
        "startsWith": "STARTSWITH", "endsWith": "ENDSWITH"}


def _apply_op(op: str, value: str, kind: str) -> str:
    from .common import _pattern
    return _pattern(_OPS.get(op, "EQ"), value, kind)


def _policy_condition(flat: list[str], values: list[str], hosts: list[str], paths: list[str]) -> None:
    if "not" in flat:
        return
    op = next((w for w in flat if w in _OPS), "equals")
    if "http-host" in flat or ("ssl-extension" in flat and "server-name" in flat):
        hosts.extend(_apply_op(op, v, "host") for v in values)
    elif "http-uri" in flat and ("path" in flat or "path-segment" not in flat):
        paths.extend(_apply_op(op, v, "path") for v in values)


# --------------------------------------------------------------------------- iControl REST
def _items(o) -> list[dict]:
    if isinstance(o, dict):
        return [x for x in o.get("items") or [] if isinstance(x, dict)]
    if isinstance(o, list):
        return [x for x in o if isinstance(x, dict)]
    return []


def _parse_icontrol(docs, cfg: _Cfg) -> None:
    objs: list[dict] = []

    def walk(o, depth=0):
        if depth > 10:
            return
        if isinstance(o, list):
            for v in o:
                walk(v, depth + 1)
        elif isinstance(o, dict):
            k = o.get("kind")
            if isinstance(k, str) and k.endswith("state") and k.startswith("tm:") \
                    and not k.endswith("collectionstate"):
                objs.append(o)
                return
            for v in o.values():
                if isinstance(v, (dict, list)):
                    walk(v, depth + 1)

    walk(docs)
    for o in objs:
        kind = o["kind"]
        name = o.get("fullPath") or o.get("name") or ""
        if kind == "tm:ltm:node:nodestate":
            fq = o.get("fqdn") or {}
            cfg.nodes[name] = (clean_ip(o.get("address")), fq.get("tmName") if isinstance(fq, dict) else None)
        elif kind == "tm:ltm:pool:poolstate":
            mem = _items(o.get("membersReference")) or _items(o.get("members"))
            members = []
            for m in mem:
                addr, port = _split_addr_port(m.get("name") or m.get("fullPath") or "")
                fq = m.get("fqdn") or {}
                members.append((addr, clean_ip(m.get("address")) or clean_ip(addr),
                                fq.get("tmName") if isinstance(fq, dict) else None, port,
                                m.get("session") != "user-disabled" and m.get("state") != "user-down"))
            cfg.pools[name] = {"members": members, "monitor": o.get("monitor")}
        elif kind == "tm:ltm:virtual:virtualstate":
            sat = o.get("sourceAddressTranslation") or {}
            pols = [p.get("fullPath") or p.get("name") for p in _items(o.get("policiesReference"))]
            cfg.virtuals.append({"name": name, "destination": o.get("destination"),
                                 "protocol": o.get("ipProtocol") or "tcp", "pool": o.get("pool"),
                                 "enabled": not o.get("disabled", False), "snat_type": sat.get("type"),
                                 "snat_pool": sat.get("pool"), "rules": list(o.get("rules") or []),
                                 "policies": [p for p in pols if p]})
        elif kind == "tm:ltm:virtual-address:virtual-addressstate":
            ip = clean_ip(o.get("address"))
            if ip:
                cfg.vaddrs[name] = ip
        elif kind == "tm:ltm:snatpool:snatpoolstate":
            cfg.snatpools[name] = uniq(clean_ip(_short(m)) for m in o.get("members") or [])
        elif kind == "tm:net:self:selfstate":
            ip = clean_ip(str(o.get("address") or "").split("/")[0])
            if ip:
                cfg.selfs.append(ip)
        elif kind == "tm:ltm:rule:rulestate":
            cfg.irules[name] = o.get("apiAnonymous") or ""
        elif kind == "tm:ltm:policy:policystate":
            routes = []
            for r in _items(o.get("rulesReference")) or _items(o.get("rules")):
                hosts, paths = [], []
                for c in _items(r.get("conditionsReference")) or _items(r.get("conditions")):
                    if c.get("not"):
                        continue
                    op = next((k for k in ("startsWith", "endsWith", "contains") if c.get(k)), "equals")
                    vals = [str(v) for v in c.get("values") or []]
                    if c.get("httpHost") or (c.get("sslExtension") and c.get("serverName")):
                        hosts.extend(_apply_op(op, v, "host") for v in vals)
                    elif c.get("httpUri") and c.get("path"):
                        paths.extend(_apply_op(op, v, "path") for v in vals)
                pool = vserver = None
                for a in _items(r.get("actionsReference")) or _items(r.get("actions")):
                    if a.get("forward"):
                        pool = a.get("pool") or pool
                        vserver = a.get("virtual") or vserver
                routes.append(Route(name=f"{_short(name)}/{r.get('name', '')}", hosts=hosts, paths=paths, pool=pool,
                                    vserver=vserver, priority=r.get("ordinal"), expression="ltm policy"))
            cfg.policies[name] = routes
        elif kind == "tm:sys:global-settings:global-settingsstate":
            cfg.device = cfg.device or o.get("hostname")


# --------------------------------------------------------------------------- AS3
_AS3_PORTS = {"Service_HTTP": 80, "Service_HTTPS": 443}


def _use(v) -> str | None:
    if isinstance(v, dict):
        return v.get("use") or v.get("bigip")
    return v if isinstance(v, str) else None


def _parse_as3(docs, cfg: _Cfg) -> None:
    decls = []

    def find(o, depth=0):
        if depth > 6:
            return
        if isinstance(o, list):
            for v in o:
                find(v, depth + 1)
        elif isinstance(o, dict):
            if o.get("class") == "ADC":
                decls.append(o)
                return
            for v in o.values():
                find(v, depth + 1)

    find(docs)
    for decl in decls:
        for tname, tenant in decl.items():
            if not isinstance(tenant, dict) or tenant.get("class") != "Tenant":
                continue
            for aname, app in tenant.items():
                if not isinstance(app, dict) or app.get("class") != "Application":
                    continue
                base = f"/{tname}/{aname}/"
                for oname, obj in app.items():
                    if not isinstance(obj, dict):
                        continue
                    cls = obj.get("class", "")
                    full = base + oname
                    if cls == "Pool":
                        members = []
                        for m in obj.get("members") or []:
                            port = to_port(m.get("servicePort"))
                            for addr in m.get("serverAddresses") or []:
                                members.append((addr, clean_ip(addr), None, port, m.get("enable", True)))
                            if m.get("addressDiscovery") == "fqdn" and m.get("hostname"):
                                members.append((m["hostname"], None, m["hostname"], port, m.get("enable", True)))
                        mon = obj.get("monitors") or []
                        cfg.pools[full] = {"members": members, "monitor": str(mon[0]) if mon else None}
                    elif cls == "Snat_Pool":
                        cfg.snatpools[full] = uniq(clean_ip(a) for a in obj.get("snatAddresses") or [])
                    elif cls == "iRule":
                        cfg.irules[full] = obj.get("iRule") if isinstance(obj.get("iRule"), str) else ""
                    elif cls == "Endpoint_Policy":
                        routes = []
                        for r in obj.get("rules") or []:
                            hosts, paths = [], []
                            for c in r.get("conditions") or []:
                                if c.get("type") == "httpHeader" and str(c.get("name", "")).lower() == "host" or \
                                        c.get("type") == "httpHost":
                                    spec = c.get("all") or c.get("host") or {}
                                    op = spec.get("operand", "equals")
                                    hosts.extend(_apply_op(op, v, "host") for v in spec.get("values") or [])
                                elif c.get("type") == "httpUri":
                                    spec = c.get("path") or c.get("all") or {}
                                    op = spec.get("operand", "equals")
                                    paths.extend(_apply_op(op, v, "path") for v in spec.get("values") or [])
                                elif c.get("type") == "sslExtension":
                                    spec = c.get("serverName") or {}
                                    hosts.extend(_apply_op(spec.get("operand", "equals"), v, "host")
                                                 for v in spec.get("values") or [])
                            pool = None
                            for a in r.get("actions") or []:
                                if a.get("type") == "forward":
                                    sel = a.get("select") or {}
                                    pool = _use(sel.get("pool")) or pool
                            if pool and not pool.startswith("/"):
                                pool = base + pool
                            routes.append(Route(name=f"{oname}/{r.get('name', '')}", hosts=hosts, paths=paths,
                                                pool=pool, expression="Endpoint_Policy"))
                        cfg.policies[full] = routes
                    elif cls.startswith("Service_"):
                        vaddrs = obj.get("virtualAddresses") or []
                        port = obj.get("virtualPort", _AS3_PORTS.get(cls))
                        snat = obj.get("snat", "auto")
                        pool = _use(obj.get("pool"))
                        pol = _use(obj.get("policyEndpoint"))
                        rules = [_use(r) for r in obj.get("iRules") or []]
                        fix = (lambda x: x if not x or x.startswith("/") else base + x)
                        for k, va in enumerate(vaddrs or [None]):
                            addr = va[0] if isinstance(va, list) else _use(va) if isinstance(va, dict) else va
                            v = {"name": full if len(vaddrs) <= 1 else f"{full}-{k + 1}",
                                 "destination": f"{addr}:{port}" if addr else None,
                                 "protocol": "udp" if cls == "Service_UDP" or obj.get("layer4") == "udp" else "tcp",
                                 "pool": fix(pool), "enabled": obj.get("enable", True),
                                 "snat_type": "automap" if snat in ("auto", "self") else "none" if snat == "none"
                                 else "snat", "snat_pool": fix(_use(snat)) if isinstance(snat, dict) else None,
                                 "rules": [fix(r) for r in rules if r], "policies": [fix(pol)] if pol else []}
                            cfg.virtuals.append(v)


# --------------------------------------------------------------------------- build
def parse(text: str, device: str | None = None, docs=None) -> ParsedLb:
    cfg = _Cfg()
    if docs is not None:
        if is_as3(docs):
            _parse_as3(docs, cfg)
        if is_icontrol(docs):
            _parse_icontrol(docs, cfg)
    else:
        _parse_tmsh(text, cfg)
    out = ParsedLb(vendor="f5", device=device or cfg.device, warnings=cfg.warnings)
    pool_names = _Names(cfg.pools)
    for name, p in cfg.pools.items():
        members = []
        for mname, ip, fqdn, port, enabled in p["members"]:
            if ip is None and fqdn is None:
                node = cfg.nodes.get(_Names(cfg.nodes).get(mname) or "")
                if node:
                    ip, fqdn = node
                else:
                    out.warnings.append(f"pool {name}: member {mname!r} has no address")
            members.append(Member(ip=ip, port=port, name=_short(mname), fqdn=fqdn, enabled=bool(enabled)))
        out.pools[name] = Pool(name=name, members=members, monitor=p.get("monitor"))
    snat_names = _Names(cfg.snatpools)
    rule_names = _Names(cfg.irules)
    pol_names = _Names(cfg.policies)
    vs_names = _Names([v["name"] for v in cfg.virtuals])

    def fix_route(r: Route) -> Route:
        if r.pool:
            r.pool = pool_names.get(r.pool) or r.pool
            if r.pool not in out.pools:
                out.warnings.append(f"{r.name}: pool {r.pool!r} is not defined")
        if r.vserver:
            r.vserver = vs_names.get(r.vserver) or r.vserver
        return r

    for v in cfg.virtuals:
        addr, port = _split_addr_port(v.get("destination") or "")
        ip = clean_ip(addr) or cfg.vaddrs.get(_Names(cfg.vaddrs).get(addr) or "")
        proto = str(v.get("protocol") or "tcp").lower()
        vs = VirtualServer(name=v["name"], vip=ip if is_addressable(ip) else None, ports=[port] if port else [],
                           protocol=proto if proto in ("tcp", "udp", "sctp") else "tcp", service_type=proto.upper(),
                           kind="lb", default_pool=pool_names.get(v.get("pool")) if v.get("pool") else None,
                           enabled=bool(v.get("enabled", True)))
        if v.get("pool") and vs.default_pool is None:
            out.warnings.append(f"virtual {v['name']}: pool {v['pool']!r} is not defined")
        st = (v.get("snat_type") or "none").lower()
        if st == "automap":
            vs.snat_mode = "auto"
        elif st == "snat" and v.get("snat_pool"):
            key = snat_names.get(v["snat_pool"])
            vs.snat, vs.snat_mode = (cfg.snatpools.get(key) or []), "pool"
            if key is None:
                out.warnings.append(f"virtual {v['name']}: snatpool {v['snat_pool']!r} is not defined")
        else:
            vs.snat_mode = "none"
        for pol in v.get("policies") or []:
            key = pol_names.get(pol)
            if key is None:
                out.warnings.append(f"virtual {v['name']}: policy {pol!r} is not defined")
                continue
            vs.routes.extend(fix_route(Route(**r.__dict__)) for r in cfg.policies[key])
        for rule in v.get("rules") or []:
            key = rule_names.get(rule)
            if key is None:
                out.warnings.append(f"virtual {v['name']}: iRule {rule!r} is not defined")
                continue
            body = cfg.irules[key]
            found = irule_routes(body, _short(key))
            vs.routes.extend(fix_route(r) for r in found)
            dflt = irule_default_pool(body)
            if dflt and not vs.default_pool:
                vs.default_pool = pool_names.get(dflt)
            if not found and "HTTP::host" in body:
                out.warnings.append(f"iRule {_short(key)}: host logic not recognised, pools it selects are not mapped")
        if vs.routes:
            vs.kind = "cs"
        out.virtual_servers.append(vs)
    out.snat = uniq(cfg.selfs)
    out.dns = [DnsName(fqdn=f, ip=ip, origin="node-fqdn") for (ip, f) in cfg.nodes.values() if ip and f]
    out.meta.update({"virtuals": len(cfg.virtuals), "pools": len(cfg.pools), "nodes": len(cfg.nodes),
                     "policies": len(cfg.policies), "irules": len(cfg.irules), "self_ips": len(cfg.selfs)})
    return out
