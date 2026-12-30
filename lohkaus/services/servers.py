"""Server inventory import / export (CMDB, VM inventory, spreadsheet...).

One row describes a server: ``name, ip, server_type, environment, zone, application,
owner, description, tags`` (plus optional ``current_subnet``). Headers are matched
case-insensitively and common aliases are accepted (see ``ALIASES``). A row may list
several IPs separated by ``;``, ``|`` or whitespace (or the same server may be repeated
on several rows). Endpoints are upserted by IP: only the attributes present in the row
are changed, so a server list can enrich endpoints already created from flows.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..analysis.labels import domain_from_name, norm_domain
from ..models import Application, Endpoint
from .formats import _ParseError, parse_records
from .imports import FileRows, IgnoredIps, change, preview_items
from .ingest import normalise_ip
from .mapping import apply_mappings, load_matcher
from .names import Apps, Names

MAX_ERRORS = 50
CHUNK = 500

SERVER_FIELDS: list[str] = [
    "name", "ip", "server_type", "environment", "zone", "application", "owner", "description", "current_subnet", "tags",
]

ALIASES: dict[str, str] = {}
for canonical, names in {
    "name": ["name", "hostname", "host", "host_name", "server", "server_name", "servername", "fqdn", "dns_name", "vm_name"],
    "ip": ["ip", "ips", "ip_address", "ip_addresses", "ipaddress", "address", "addresses", "ipv4", "ipv6",
           "primary_ip", "mgmt_ip"],
    "server_type": ["server_type", "servertype", "type", "role", "server_role", "kind", "class", "device_type"],
    "environment": ["environment", "env", "stage", "lifecycle"],
    "zone": ["zone", "security_zone", "securityzone", "sec_zone", "segment", "network_zone", "fw_zone"],
    "application": ["application", "app", "app_name", "application_name", "service_name", "system"],
    "owner": ["owner", "team", "responsible", "contact"],
    "description": ["description", "desc", "comment", "comments", "notes", "note"],
    "current_subnet": ["current_subnet", "subnet", "network", "vlan_subnet"],
    "tags": ["tags", "labels"],
    "domain": ["domain", "ad_domain", "dns_domain", "windows_domain", "os_domain", "domain_name"],  # stored as a tag
}.items():
    for n in names:
        ALIASES[n] = canonical

IP_SPLIT = re.compile(r"[;|,\s]+")
LIMITS = {"name": 255, "server_type": 64, "environment": 64, "zone": 64, "application": 200, "owner": 200,
          "description": 1000}


def _norm_key(key: Any) -> str:
    return re.sub(r"[\s\-./]+", "_", str(key).strip().lower()).strip("_")


def canonicalise(raw: dict[str, Any]) -> dict[str, Any]:
    """Map aliased keys to canonical server fields; unknown keys are dropped."""
    out: dict[str, Any] = {}
    fqdn_domain: str | None = None
    for k, v in raw.items():
        canon = ALIASES.get(_norm_key(k))
        if canon is None or v is None or (isinstance(v, str) and not v.strip()):
            continue
        if canon == "ip" and "ip" in out:  # several IP columns -> merge
            out["ip"] = [*_ip_list(out["ip"]), *_ip_list(v)]
            continue
        out.setdefault(canon, v)
        if canon == "name":
            fqdn_domain = fqdn_domain or domain_from_name(v)
    if fqdn_domain and "domain" not in out and not domain_from_name(out["name"]):
        out["domain"] = fqdn_domain  # a short name next to an FQDN column
    return out


def _ip_list(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        items: list[str] = []
        for v in value:
            items.extend(_ip_list(v))
        return items
    return [x for x in IP_SPLIT.split(str(value).strip()) if x]


def parse_tags(value: Any) -> dict[str, Any]:
    """``{"a": 1}`` -> as is; ``["pci", "team=x"]`` / ``"pci, team=x"`` -> ``{"pci": True, "team": "x"}``."""
    if value is None or value == "":
        return {}
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    parts = value if isinstance(value, list) else re.split(r"[,;]", str(value))
    out: dict[str, Any] = {}
    for part in parts:
        part = str(part).strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out[k.strip()] = v.strip()
        else:
            out[part] = True
    return out


def _text(value: Any, field: str) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[: LIMITS.get(field, 255)] if text else None


def _expand(records: Iterable[Any]) -> Iterable[Any]:
    """Accept ``{"servers": [...]}`` wrappers in JSON / NDJSON."""
    for rec in records:
        if isinstance(rec, dict) and isinstance(rec.get("servers"), list) and len(rec) == 1:
            yield from rec["servers"]
        else:
            yield rec


def _wanted_tags(ep: Endpoint | None, row: dict[str, Any]) -> dict[str, Any]:
    tags = dict(ep.tags or {}) if ep is not None else {}
    tags.update(row["tags"])
    tags.update({f: row[f] for f in ("owner", "description") if row.get(f)})
    return tags


def _diff(ep: Endpoint | None, row: dict[str, Any], apps: Apps) -> list[dict[str, Any]]:
    """What ``row`` changes on ``ep`` (None = new endpoint): ``[{field, old, new}]``."""
    old: dict[str, Any] = {}
    if ep is not None:
        old = {"name": ep.hostname, "application": ep.application.name if ep.application else None,
               **{f: getattr(ep, f) for f in ("server_type", "environment", "zone", "current_subnet")}}
    out = [change(f, old.get(f), row[f])
           for f in ("name", "server_type", "environment", "zone", "application", "current_subnet")
           if f in row and row[f] != old.get(f)
           and not (f == "application" and apps.key(row[f]) == apps.key(old.get(f)))]
    tags = (ep.tags or {}) if ep is not None else {}
    out += [change(k, tags.get(k), v) for k, v in _wanted_tags(ep, row).items() if k not in tags or tags[k] != v]
    return out


def _combine(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """One set of attributes from the rows of an address; later rows win."""
    out: dict[str, Any] = {"tags": {}}
    for r in rows:
        out = {**out, **r, "tags": {**out["tags"], **r["tags"]}}
    return out


def import_servers(db: Session, records: Iterable[Any], commit: bool = True, dry_run: bool = False,
                   skip_existing: bool = False, skip: Iterable[str] = (),
                   picks: dict[str, int] | None = None) -> dict[str, Any]:
    """Upsert endpoints from server records.

    ``skip_existing`` leaves endpoints that are already in the inventory alone, ``skip`` the given addresses.
    An address on several rows gets the values of all of them (later rows win), or of the row ``picks`` names.
    ``dry_run`` writes nothing and adds ``changes`` (what every endpoint would get), ``repeated`` (addresses whose
    rows differ) and ``new_applications``."""
    ignored = IgnoredIps(db)
    received = failed = ignored_rows = 0
    errors: list[str] = []
    file_rows = FileRows(picks)

    def fail(idx: int, msg: str) -> None:
        nonlocal failed
        failed += 1
        if len(errors) < MAX_ERRORS:
            errors.append(f"record {idx}: {msg}")

    for raw in _expand(records):
        received += 1
        idx = received
        if isinstance(raw, _ParseError):
            fail(idx, raw.message)
            continue
        if not isinstance(raw, dict):
            fail(idx, "record must be an object")
            continue
        rec = canonicalise(raw)
        ips_raw = _ip_list(rec.get("ip")) if rec.get("ip") is not None else []
        if not ips_raw:
            fail(idx, "ip is required")
            continue
        try:
            ips = [normalise_ip(x) for x in ips_raw]
        except ValueError:
            bad = next(x for x in ips_raw if not _valid_ip(x))
            fail(idx, f"invalid ip {bad!r}")
            continue
        ips = ignored.split(dict.fromkeys(ips), _text(rec.get("name"), "name"))
        if not ips:
            ignored_rows += 1
            continue
        subnet = None
        if rec.get("current_subnet"):
            try:
                subnet = str(ipaddress.ip_network(str(rec["current_subnet"]).strip(), strict=False))
            except ValueError:
                fail(idx, f"invalid current_subnet {rec['current_subnet']!r}")
                continue
        attrs: dict[str, Any] = {}
        for f in ("name", "server_type", "environment", "zone", "application", "owner", "description"):
            v = _text(rec.get(f), f)
            if v is not None:
                attrs[f] = v
        if subnet:
            attrs["current_subnet"] = subnet
        tags = parse_tags(rec.get("tags"))
        if domain := norm_domain(rec.get("domain")):
            tags["domain"] = domain
        for ip in ips:
            file_rows.add(ip, idx, {**attrs, "tags": tags})
    file_rows.check_picks()
    rows = {ip: _combine(file_rows.chosen(ip)) for ip in file_rows.by_ip}

    skip = set(skip)
    wanted = [ip for ip in rows if ip not in skip]
    existing: dict[str, Endpoint] = {}
    for i in range(0, len(wanted), CHUNK):
        for ep in db.scalars(select(Endpoint).options(selectinload(Endpoint.application))
                             .where(Endpoint.ip.in_(wanted[i:i + CHUNK]))):
            existing[ep.ip] = ep
    if skip_existing:
        wanted = [ip for ip in wanted if ip not in existing]
    skipped = len(rows) - len(wanted)
    rows = {ip: rows[ip] for ip in wanted}
    apps = Apps(db)
    creates = {ip: _diff(None, r, apps) for ip, r in rows.items() if ip not in existing}
    updates = {ip: d for ip, r in rows.items() if ip in existing and (d := _diff(existing[ip], r, apps))}
    result = {"received": received, "created": len(creates), "updated": len(updates),
              "unchanged": len(rows) - len(creates) - len(updates), "skipped": skipped, "failed": failed,
              "errors": errors, "repeated_rows": file_rows.repeated_rows,
              "ignored_rows": ignored_rows, **ignored.result()}

    app_names = sorted({r["application"] for r in rows.values() if r.get("application")})
    for i in range(0, len(app_names), CHUNK):
        apps.add(db.scalars(select(Application).where(Application.name.in_(app_names[i:i + CHUNK]))))
    if dry_run:
        names_of = {ip: r.get("name") or (existing[ip].hostname if ip in existing else None) for ip, r in rows.items()}
        repeated = file_rows.repeated(rows, lambda ip, r: {"name": r.get("name"), "fields": _diff(existing.get(ip), r, apps)})
        return {**result, "dry_run": True, "new_applications": [n for n in app_names if n not in apps],
                "repeated": [{**x, "name": names_of[x["ip"]], "action": "update" if x["ip"] in existing else "create"}
                             for x in repeated],
                "changes": preview_items(updates, creates, names_of)}
    for name in app_names:
        if name not in apps:
            app = Application(name=name, tags={})
            db.add(app)
            apps[name] = app
    if app_names:
        db.flush()

    names = Names(db)
    for ip, r in rows.items():
        ep = existing.get(ip)
        if ep is None:
            ep = Endpoint(ip=ip, external=False, tags={})
            db.add(ep)
        if "name" in r:
            ep.hostname = r["name"]
        for f in ("server_type", "environment", "zone", "current_subnet"):
            if f in r:
                names.set(ep, f, r[f])
        if r.get("application"):
            app = apps[r["application"]]
            ep.application_id = app.id
            if r.get("owner") and not app.owner:
                app.owner = r["owner"]
        tags = _wanted_tags(ep, r)
        if tags != (ep.tags or {}):
            ep.tags = tags
    db.flush()
    if creates:
        apply_mappings(db, overwrite=False, ips=creates, matcher=load_matcher(db))
    if commit:
        db.commit()
    db.expire_all()
    return result


def _valid_ip(value: str) -> bool:
    try:
        normalise_ip(value)
        return True
    except ValueError:
        return False


def parse_server_records(data: bytes | str, fmt: str) -> Iterable[Any]:
    """Parse a server list payload (csv / json / ndjson) into raw dicts."""
    if fmt == "json":
        from .formats import parse_json

        # parse_json unwraps {"flows": [...]}; also unwrap {"servers": [...]}
        recs = parse_json(data)
        return list(_expand(recs))
    return parse_records(data, fmt)


def iter_servers(db: Session) -> Iterable[dict[str, Any]]:
    """Endpoints as server records (canonical columns + effective values)."""
    stmt = select(Endpoint).options(selectinload(Endpoint.application)).order_by(Endpoint.ip)
    for ep in db.scalars(stmt):
        tags = dict(ep.tags or {})
        owner = tags.pop("owner", None)
        description = tags.pop("description", None)
        yield {
            "name": ep.hostname,
            "ip": ep.ip,
            "server_type": ep.server_type,
            "environment": ep.environment,
            "zone": ep.zone,
            "application": ep.application.name if ep.application else None,
            "owner": owner,
            "description": description,
            "current_subnet": ep.current_subnet,
            "tags": tags,
            "external": bool(ep.external),
            "effective_environment": ep.effective_environment,
            "effective_zone": ep.effective_zone,
        }


EXPORT_FIELDS = [*SERVER_FIELDS, "external", "effective_environment", "effective_zone"]


def tags_text(tags: dict[str, Any]) -> str:
    return ";".join(k if v is True else f"{k}={v}" for k, v in (tags or {}).items())
