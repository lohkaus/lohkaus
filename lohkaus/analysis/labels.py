"""Key/value labels on endpoints (pure helpers, no DB access).

Labels generalise the fixed inventory fields. Every endpoint has the built-in labels

* ``app``  - its application,
* ``env``  - its effective environment,
* ``zone`` - its effective security zone,
* ``type`` - its server type,

* ``domain`` - its DNS / Active Directory domain: the ``domain`` tag, else the domain part of its host name
  (``web01.corp.example.com`` -> ``corp.example.com``), else the application's ``domain`` tag,

plus any number of custom labels (``role``, ``tier``, ``location``, ``owner``, ``core_service``...) stored
in the endpoint's (and application's) ``tags``. Endpoint tags win over application tags. Flag tags
(``{"pci": true}``) become ``pci=true``. ``description`` is not a label.

Writing a built-in label writes the field (``app`` assigns the application, ``env`` the environment ...).

Suggestions
-----------
* ``naming``: from host names, with a regular expression whose named groups are label keys
  (``(?P<location>[a-z]{3})-(?P<env>[a-z]+)-(?P<role>[a-z]+)\\d*``), or with the built-in token rules
  (``prd`` / ``prod`` -> ``env=prod``, ``web`` / ``sql`` / ``dc`` ... -> ``role``).
* ``traffic``: an endpoint without an application whose traffic goes mostly to the endpoints of one
  application gets ``app=<that application>``.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Iterable

_FQDN = re.compile(r"^[a-z0-9_-]+\.((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*)\.?$")
BUILTIN = ("app", "env", "zone", "type")
FIELD_OF = {"app": "application", "env": "environment", "zone": "zone", "type": "server_type"}
NOT_LABELS = {"description"}
KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}$")
MAX_VALUE = 200

ENV_TOKENS = {
    "prod": "prod", "prd": "prod", "production": "prod", "p": None,
    "test": "test", "tst": "test", "tes": "test", "t": None,
    "dev": "dev", "development": "dev", "d": None,
    "qa": "qa", "uat": "uat", "acc": "acc", "stg": "staging", "stage": "staging", "staging": "staging",
    "preprod": "preprod", "pre": "preprod", "sbx": "sandbox", "sandbox": "sandbox", "dr": "dr",
}
ROLE_TOKENS = {
    "web": "web", "www": "web", "fe": "web", "app": "app", "api": "api", "be": "app",
    "db": "db", "sql": "db", "mssql": "db", "pg": "db", "pgsql": "db", "postgres": "db", "mysql": "db",
    "ora": "db", "oracle": "db", "mongo": "db", "redis": "cache", "cache": "cache", "mq": "mq", "kafka": "mq",
    "lb": "lb", "haproxy": "lb", "proxy": "proxy", "prx": "proxy", "dc": "directory", "ad": "directory",
    "ldap": "directory", "dns": "dns", "ntp": "ntp", "bkp": "backup", "backup": "backup", "mon": "monitoring",
    "zbx": "monitoring", "nagios": "monitoring", "log": "logging", "syslog": "logging", "siem": "logging",
    "jmp": "jump", "jump": "jump", "bastion": "jump", "k8s": "k8s-node", "kube": "k8s-node", "node": None,
    "file": "file", "fs": "file", "nfs": "file", "smtp": "mail", "mail": "mail", "ftp": "ftp", "vdi": "vdi",
    "rds": "rds", "citrix": "vdi", "ws": "workstation", "wks": "workstation",
}


def norm_key(key: Any) -> str:
    k = re.sub(r"[\s]+", "_", str(key).strip().lower())
    if k in ("application", "app_name"):
        return "app"
    if k in ("environment",):
        return "env"
    if k in ("server_type",):
        return "type"
    return k


def valid_key(key: str) -> bool:
    return bool(KEY_RE.match(key))


def label_value(v: Any) -> str | None:
    if v is None or v is False or isinstance(v, (dict, list, tuple, set)):
        return None  # structured tags (e.g. the load balancer roles under "lb") are metadata, not labels
    if v is True:
        return "true"
    s = str(v).strip()
    return s[:MAX_VALUE] if s else None


def norm_domain(v: Any) -> str | None:
    """Domain names compare case-insensitively and without a trailing dot."""
    s = label_value(v)
    return (s.lower().strip(".") or None) if s else None


def domain_from_name(hostname: Any) -> str | None:
    """Domain part of a fully qualified host name; None for short names and addresses."""
    m = _FQDN.match(str(hostname or "").strip().lower())
    return m.group(1) if m else None


def from_tags(tags: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(tags, dict):
        return out
    for k, v in tags.items():
        key = str(k).strip()
        if not key or key in NOT_LABELS or key in BUILTIN:
            continue
        val = label_value(v)
        if val is not None:
            out[key] = val
    return out


def effective(ep: dict[str, Any], app_tags: Any = None) -> dict[str, str]:
    """Labels of one endpoint index entry (``services.graph.load_endpoint_index`` shape + ``tags``)."""
    out = from_tags(app_tags)
    own = from_tags(ep.get("tags"))
    if not ep.get("external") and (dom := domain_from_name(ep.get("hostname"))):
        out["domain"] = dom
    out.update(own)
    if "domain" in out:
        out["domain"] = norm_domain(out["domain"]) or ""
        if not out["domain"]:
            del out["domain"]
    for key, field in (("app", "app"), ("env", "environment"), ("zone", "zone"), ("type", "server_type")):
        if ep.get(field):
            out[key] = str(ep[field])
    return dict(sorted(out.items()))


def common(label_sets: Iterable[dict[str, str]]) -> dict[str, str]:
    """Labels every set shares (same key and value)."""
    out: dict[str, str] | None = None
    for ls in label_sets:
        if out is None:
            out = dict(ls or {})
        else:
            out = {k: v for k, v in out.items() if (ls or {}).get(k) == v}
        if not out:
            return {}
    return dict(sorted((out or {}).items()))


def matches(labels: dict[str, str], selector: dict[str, Any] | None) -> bool:
    """``selector``: key -> value or list of values (any of). ``{}`` / None matches nothing.
    A value ``"*"`` means the key is present with any value; ``"!x"`` means the value is not ``x``."""
    if not selector:
        return False
    for key, want in selector.items():
        have = labels.get(norm_key(key))
        wants = want if isinstance(want, (list, tuple)) else [want]
        ok = False
        for w in wants:
            w = str(w)
            if w == "*":
                ok = have is not None
            elif w.startswith("!"):
                ok = have is not None and have != w[1:]
            else:
                ok = have == w
            if ok:
                break
        if not ok:
            return False
    return True


def describe_selector(selector: dict[str, Any] | None) -> str:
    if not selector:
        return "-"
    parts = []
    for k, v in selector.items():
        vals = v if isinstance(v, (list, tuple)) else [v]
        parts.append(f"{k}={'|'.join(str(x) for x in vals)}")
    return ", ".join(parts)


# --------------------------------------------------------------------------- suggestions
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def _tokens(hostname: str) -> list[str]:
    short = hostname.lower().split(".")[0]
    out: list[str] = []
    for part in _TOKEN_SPLIT.split(short):
        if not part:
            continue
        out.append(part)
        m = re.match(r"^([a-z]+?)(\d+)$", part)  # web01 -> web
        if m:
            out.append(m.group(1))
    return out


def suggest_from_name(hostname: str, pattern: re.Pattern | None = None) -> dict[str, str]:
    if not hostname:
        return {}
    if pattern is not None:
        m = pattern.search(hostname)
        if not m:
            return {}
        return {norm_key(k): v.lower() for k, v in m.groupdict().items() if v}
    out: dict[str, str] = {}
    for tok in _tokens(hostname):
        if "env" not in out and ENV_TOKENS.get(tok):
            out["env"] = ENV_TOKENS[tok]
        if "role" not in out and ROLE_TOKENS.get(tok):
            out["role"] = ROLE_TOKENS[tok]
    return out


def compile_pattern(pattern: str | None) -> re.Pattern | None:
    if not pattern:
        return None
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"invalid pattern: {exc}") from exc
    if not rx.groupindex:
        raise ValueError("pattern needs named groups, e.g. (?P<env>[a-z]+)")
    bad = [k for k in rx.groupindex if not valid_key(norm_key(k))]
    if bad:
        raise ValueError(f"invalid label key(s) in pattern: {', '.join(bad)}")
    return rx


def suggest(
    endpoints: dict[str, dict[str, Any]],
    pairs: Iterable[tuple[str, str, int]] = (),
    *,
    pattern: str | None = None,
    sources: Iterable[str] = ("naming", "traffic"),
    traffic_share: float = 0.8,
    include_existing: bool = False,
) -> list[dict[str, Any]]:
    """Label suggestions per endpoint.

    ``endpoints``: ip -> index entry (``hostname``, ``app``, ``external``, ``labels``); ``pairs``: (src ip, dst ip,
    number of flows). Returns ``[{ip, hostname, labels: {k: v}, current: {k: v}, sources: {k: naming|traffic}}]``
    with only labels that differ from the endpoint's current ones (unless ``include_existing``)."""
    sources = set(sources)
    rx = compile_pattern(pattern) if "naming" in sources else None
    out: dict[str, dict[str, Any]] = {}

    def add(ip: str, key: str, value: str, src: str) -> None:
        ep = endpoints[ip]
        cur = ep.get("labels") or {}
        if not include_existing and cur.get(key) == value:
            return
        if key in cur and not include_existing and src == "naming" and key in BUILTIN:
            return  # never suggest overwriting a known app / env / zone / type from a name
        e = out.setdefault(ip, {"ip": ip, "hostname": ep.get("hostname"), "labels": {}, "current": {},
                                "sources": {}})
        e["labels"][key] = value
        e["sources"][key] = src
        if key in cur:
            e["current"][key] = cur[key]

    if "naming" in sources:
        for ip, ep in sorted(endpoints.items()):
            if ep.get("external"):
                continue
            for k, v in suggest_from_name(ep.get("hostname") or "", rx).items():
                if valid_key(k):
                    add(ip, k, v, "naming")

    if "traffic" in sources:
        peers: dict[str, Counter] = defaultdict(Counter)
        for s, d, c in pairs:
            for a, b in ((s, d), (d, s)):
                ea, eb = endpoints.get(a), endpoints.get(b)
                if ea is None or ea.get("app") or ea.get("external") or eb is None:
                    continue
                peers[a][eb.get("app") or ""] += int(c or 0)
        for ip in sorted(peers):
            cnt = peers[ip]
            total = sum(cnt.values())
            apps = [(k, v) for k, v in cnt.items() if k]
            if not total or not apps:
                continue
            app, n = max(apps, key=lambda kv: (kv[1], kv[0]))
            if n / total >= traffic_share:
                add(ip, "app", app, "traffic")

    return sorted(out.values(), key=lambda e: e["ip"])


# --------------------------------------------------------------------------- CMDB import
IP_KEYS = ("ip", "ip_address", "ipaddress", "ips", "address", "primary_ip", "ipv4")
NAME_KEYS = ("name", "hostname", "host_name", "host", "fqdn", "dns_name", "server_name")
SKIP_KEYS = {"sys_id", "sys_class_name", "sys_created_on", "sys_updated_on", "sys_created_by", "sys_updated_by",
             "sys_mod_count", "sys_tags", "sys_domain", "short_description", "description", "comments"}
CMDB_ALIASES = {
    "environment": "env", "used_for": "env", "u_environment": "env", "stage": "env",
    "application": "app", "u_application": "app", "business_service": "service",
    "location": "location", "location_name": "location", "site": "location", "datacenter": "location",
    "support_group": "owner", "owned_by": "owner", "managed_by": "owner", "assignment_group": "owner",
    "os": "os", "operating_system": "os", "classification": "role", "u_role": "role", "server_role": "role",
    "os_domain": "domain", "dns_domain": "domain", "ad_domain": "domain", "windows_domain": "domain",
    "domain_name": "domain",
    "zone": "zone", "security_zone": "zone", "server_type": "type", "type": "type",
}


def cmdb_key(raw: Any) -> str | None:
    """Column name -> label key (ServiceNow friendly: ``u_`` prefix and ``.display_value`` / ``.name`` dropped)."""
    k = re.sub(r"[\s\-/]+", "_", str(raw).strip().lower())
    for suffix in (".display_value", ".name", ".value"):
        if k.endswith(suffix):
            k = k[: -len(suffix)]
    k = k.replace(".", "_")
    if k in SKIP_KEYS or k.startswith("sys_"):
        return None
    if k in CMDB_ALIASES:
        return CMDB_ALIASES[k]
    if k.startswith("u_"):
        k = k[2:]
    return k if valid_key(k) and k not in NOT_LABELS else None


def cmdb_rows(records: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Normalise CMDB / ServiceNow export rows to ``[{row, ips, hostname, labels}]`` (+ errors)."""
    rows, errors = [], []
    for i, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            errors.append(f"row {i}: not an object")
            continue
        low = {re.sub(r"[\s\-/]+", "_", str(k).strip().lower()): v for k, v in rec.items()}
        ips: list[str] = []
        for k in IP_KEYS:
            v = low.get(k)
            if v:
                ips.extend(x for x in re.split(r"[;|,\s]+", str(v)) if x)
        hostname = next((str(low[k]).strip() for k in NAME_KEYS if low.get(k)), None)
        labels: dict[str, str] = {}
        for k, v in rec.items():
            nk = re.sub(r"[\s\-/]+", "_", str(k).strip().lower())
            if nk in IP_KEYS or nk in NAME_KEYS:
                continue
            key = cmdb_key(k)
            val = label_value(v)
            if key and val is not None:
                labels.setdefault(key, val)
        if "domain" not in labels and not domain_from_name(hostname):  # a short name next to an FQDN column
            dom = next((d for k in NAME_KEYS if (d := domain_from_name(low.get(k)))), None)
            if dom:
                labels["domain"] = dom
        if not ips and not hostname:
            errors.append(f"row {i}: no IP address or host name")
            continue
        rows.append({"row": i, "ips": ips, "hostname": hostname, "labels": labels})
    return rows, errors
