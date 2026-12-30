"""Labels: key/value metadata on endpoints (built-in ``app`` / ``env`` / ``zone`` / ``type`` plus custom keys
stored in endpoint tags), suggestions from naming conventions and traffic, and CMDB import (ServiceNow or any other).

See ``analysis/labels.py``.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload
from starlette.concurrency import run_in_threadpool

from ..analysis import labels as core
from ..audit import record
from ..models import Application, Endpoint, Flow
from ..services.formats import FormatError, detect_format, parse_records
from ..services.graph import load_endpoint_index
from ..services.imports import FileRows, IgnoredIps, change, preview_items, read_upload
from ..services.ingest import normalise_ip
from ..services.mapping import apply_mappings
from ..services.names import Apps, Names
from .common import DB

router = APIRouter(prefix="/api/v1/labels", tags=["labels"])

MAX_IPS = 20000


def _apps(db: Session) -> Apps:
    return Apps(db).add(db.scalars(select(Application)))


def apply_labels(db: Session, ep: Endpoint, set_: dict[str, Any], remove: list[str],
                 apps: Apps, names: Names) -> bool:
    """Set / remove labels on one endpoint; built-in keys write the inventory fields. Returns True if changed."""
    changed = False
    tags = dict(ep.tags or {})
    for raw_key in remove:
        key = core.norm_key(raw_key)
        if key in core.BUILTIN:
            field = core.FIELD_OF[key]
            if key == "app":
                if ep.application_id is not None:
                    ep.application_id = None
                    changed = True
            elif getattr(ep, field) is not None:
                names.set(ep, field, None)
                changed = True
        elif key in tags:
            tags.pop(key)
            changed = True
    for raw_key, raw_val in set_.items():
        key = core.norm_key(raw_key)
        if not core.valid_key(key) or key in core.NOT_LABELS:
            raise HTTPException(422, f"invalid label key {raw_key!r}")
        val = core.label_value(raw_val)
        if val is None:
            continue
        if key == "app":
            app = apps.get(val)
            if app is None:
                app = apps[val] = Application(name=val[:200], tags={})
                db.add(app)
                db.flush()
            if ep.application_id != app.id:
                ep.application_id = app.id
                changed = True
        elif key in core.BUILTIN:
            field = core.FIELD_OF[key]
            if getattr(ep, field) != val[:64].strip():
                names.set(ep, field, val[:64])
                changed = True
        elif tags.get(key) != val:
            tags[key] = val
            changed = True
    if tags != (ep.tags or {}):
        ep.tags = tags
    return changed


@router.get("")
def list_labels(db: Session = DB) -> dict[str, Any]:
    """Label keys in use with their values and endpoint counts (internal endpoints only)."""
    endpoints, _ = load_endpoint_index(db)
    counts: dict[str, Counter] = defaultdict(Counter)
    n = 0
    for ep in endpoints.values():
        if ep["external"] and not ep["app"]:
            continue
        n += 1
        for k, v in (ep.get("labels") or {}).items():
            counts[k][v] += 1
    keys = []
    for k in sorted(counts, key=lambda k: (k not in core.BUILTIN, k)):
        vals = counts[k]
        keys.append({"key": k, "builtin": k in core.BUILTIN, "endpoints": sum(vals.values()),
                     "values": [{"value": v, "count": c} for v, c in sorted(vals.items(), key=lambda kv: (-kv[1], kv[0]))[:200]],
                     "value_count": len(vals)})
    return {"endpoint_count": n, "keys": keys}


class LabelChange(BaseModel):
    ips: list[str] = Field(..., min_length=1, max_length=MAX_IPS)
    set: dict[str, Any] = Field(default_factory=dict)
    remove: list[str] = Field(default_factory=list, max_length=100)


@router.put("")
def set_labels(body: LabelChange, request: Request, db: Session = DB) -> dict[str, Any]:
    """Set and / or remove labels on endpoints. ``app``, ``env``, ``zone`` and ``type`` write the inventory fields
    (``app`` creates the application when it does not exist)."""
    ips = sorted({ip.strip() for ip in body.ips if ip.strip()})
    eps = list(db.scalars(select(Endpoint).where(Endpoint.ip.in_(ips))))
    apps = _apps(db)
    names = Names(db)
    updated = sum(1 for ep in eps if apply_labels(db, ep, body.set, body.remove, apps, names))
    db.commit()
    record(request, "labels.set", f"{len(eps)} endpoints", {"set": body.set, "remove": body.remove})
    return {"matched": len(eps), "updated": updated, "missing": sorted(set(ips) - {e.ip for e in eps})[:100]}


class SuggestBody(BaseModel):
    pattern: str | None = Field(None, max_length=500, description="regex with named groups (label keys) over host names")
    sources: list[Literal["naming", "traffic"]] = Field(default_factory=lambda: ["naming", "traffic"])
    traffic_share: float = Field(0.8, gt=0, le=1)
    limit: int = Field(2000, ge=1, le=20000)


@router.post("/suggest")
def suggest_labels(body: SuggestBody, db: Session = DB) -> dict[str, Any]:
    """Label suggestions from host names (built-in token rules or ``pattern``) and from traffic (unmapped endpoints
    that talk mostly to one application). Nothing is written; apply with ``POST /api/v1/labels/apply``."""
    endpoints, _ = load_endpoint_index(db)
    pairs = []
    if "traffic" in body.sources:
        pairs = list(db.execute(
            select(Flow.src_ip, Flow.dst_ip, func.sum(Flow.connections)).where(Flow.action == "allow")
            .group_by(Flow.src_ip, Flow.dst_ip)
        ))
    try:
        items = core.suggest(endpoints, pairs, pattern=body.pattern, sources=body.sources,
                             traffic_share=body.traffic_share)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"total": len(items), "items": items[: body.limit]}


class ApplyItem(BaseModel):
    ip: str = Field(..., max_length=64)
    labels: dict[str, Any]


class ApplyBody(BaseModel):
    items: list[ApplyItem] = Field(..., min_length=1, max_length=MAX_IPS)


@router.post("/apply")
def apply_suggestions(body: ApplyBody, request: Request, db: Session = DB) -> dict[str, Any]:
    """Apply per-endpoint labels (e.g. accepted suggestions)."""
    by_ip = {i.ip.strip(): i.labels for i in body.items}
    eps = list(db.scalars(select(Endpoint).where(Endpoint.ip.in_(list(by_ip)))))
    apps = _apps(db)
    names = Names(db)
    updated = sum(1 for ep in eps if apply_labels(db, ep, by_ip[ep.ip], [], apps, names))
    db.commit()
    record(request, "labels.apply", f"{len(eps)} endpoints", {"items": len(body.items)})
    return {"matched": len(eps), "updated": updated, "missing": sorted(set(by_ip) - {e.ip for e in eps})[:100]}


@router.post("/import")
async def import_labels(
    request: Request,
    format: Literal["csv", "ndjson", "json"] | None = Query(None),
    create_missing: bool = Query(False, description="create an endpoint for every IP address not in the inventory yet"),
    dry_run: bool = Query(False, description="write nothing; return what the import would change"),
    skip_existing: bool = Query(False, description="leave endpoints that are already in the inventory as they are"),
    db: Session = DB,
) -> dict[str, Any]:
    """Import labels from the export of any CMDB (multipart ``file`` or raw body; CSV separated by commas or
    semicolons, JSON array, NDJSON or a ServiceNow Table API answer ``{"result": [...]}``). Rows match endpoints by
    IP address, else by host name; every other column becomes a label (``u_`` prefixes and ``sys_*`` columns are
    handled). Rows that match nothing are skipped unless ``create_missing`` is set; creating needs an IP address.
    The multipart field ``skip`` lists IP addresses to leave out, ``rows`` (``IP=row number``) the row to use for
    servers that are on several rows."""
    filename, data, skip, picks = await read_upload(request)
    fmt = format or detect_format(filename, data)
    try:
        raw = list(parse_records(data, fmt))
    except FormatError as exc:
        raise HTTPException(422, str(exc)) from exc
    if len(raw) == 1 and isinstance(raw[0], dict) and isinstance(raw[0].get("result"), list):
        raw = raw[0]["result"]  # ServiceNow Table API
    result = await run_in_threadpool(_import_rows, db, raw, create_missing, skip_existing, skip, dry_run, picks)
    if dry_run:
        request.state.audited = True  # nothing was written
    else:
        record(request, "labels.import", fmt, {k: v for k, v in result.items() if isinstance(v, int)})
    return result


def _label_diff(ep: Endpoint, labels: dict[str, str], apps: Apps) -> list[dict[str, Any]]:
    """The labels in ``labels`` that differ from what ``ep`` has: ``[{field, old, new}]``."""
    out = []
    for key, val in labels.items():
        if key == "app":
            old, val = ep.application.name if ep.application else None, val[:200]
            if apps.key(old) == apps.key(val):
                continue
        elif key in core.BUILTIN:
            old, val = getattr(ep, core.FIELD_OF[key]), val[:64].strip()
        else:
            old = core.label_value((ep.tags or {}).get(key))
        if old != val:
            out.append(change(key, old, val))
    return out


def _import_rows(db: Session, raw: list[Any], create_missing: bool, skip_existing: bool, skip: set[str],
                 dry_run: bool, picks: dict[str, int]) -> dict[str, Any]:
    rows, errors = core.cmdb_rows(raw)
    ignored = IgnoredIps(db)
    by_ip = {e.ip: e for e in db.scalars(select(Endpoint).options(selectinload(Endpoint.application)))}
    new: dict[str, Endpoint] = {}
    for row in rows:
        ips = []
        for raw_ip in row["ips"]:
            try:
                ips.append(normalise_ip(raw_ip))
            except ValueError:
                errors.append(f"{row['hostname'] or 'row'}: invalid IP address {raw_ip!r}")
        row["ips"] = ignored.split(dict.fromkeys(ips), row["hostname"])
        for ip in row["ips"] if create_missing else []:
            if ip not in by_ip:
                by_ip[ip] = new[ip] = Endpoint(ip=ip, hostname=(row["hostname"] or "")[:255] or None, external=False, tags={})
    by_name: dict[str, list[Endpoint]] = defaultdict(list)
    for e in by_ip.values():
        if e.hostname:
            by_name[e.hostname.lower()].append(e)
            by_name[e.hostname.lower().split(".")[0]].append(e)
    file_rows = FileRows(picks)
    wanted: dict[str, dict[str, str]] = {}  # ip -> labels
    skipped: set[str] = set()
    unmatched = []
    keys: Counter = Counter()
    for row in rows:
        targets = [by_ip[ip] for ip in row["ips"] if ip in by_ip]
        if not targets and row["hostname"]:
            h = row["hostname"].lower()
            targets = by_name.get(h) or by_name.get(h.split(".")[0]) or []
        if not targets:
            unmatched.append(row["hostname"] or ", ".join(row["ips"]) or "(no valid IP address)")
            continue
        use = False
        for ip in dict.fromkeys(t.ip for t in targets):
            values = {"labels": row["labels"]}
            if ip in new:  # an import does not rename a server that exists
                values["name"] = (row["hostname"] or "")[:255] or None
            file_rows.add(ip, row["row"], values)
            if ip in skip or (skip_existing and ip not in new):
                skipped.add(ip)
            elif file_rows.uses(ip, row["row"]):
                wanted.setdefault(ip, {}).update(row["labels"])
                use = True
                if ip in picks and ip in new:
                    new[ip].hostname = values["name"]
        if use:
            keys.update(row["labels"].keys())
    file_rows.check_picks()
    apps = _apps(db)

    def new_fields(ip: str, name: str | None, labels: dict[str, str]) -> list[dict[str, Any]]:
        return [*([change("name", None, name)] if name else []), *_label_diff(new[ip], labels, apps)]

    creates = {ip: new_fields(ip, new[ip].hostname, lb) for ip, lb in wanted.items() if ip in new}
    updates = {ip: d for ip, lb in wanted.items() if ip not in new and (d := _label_diff(by_ip[ip], lb, apps))}
    matched = len(wanted) - len(creates)
    result = {"received": len(raw), "rows": len(rows), "failed": len(raw) - len(rows),
              "created": len(creates), "matched": matched, "updated": len(updates), "unchanged": matched - len(updates), "skipped": len(skipped), "unmatched": len(unmatched),
              "unmatched_examples": unmatched[:20], "errors": errors[:50], "keys": dict(keys.most_common()),
              "repeated_rows": file_rows.repeated_rows,
              **ignored.result()}
    if dry_run:
        used = {f["new"] for d in (*creates.values(), *updates.values()) for f in d if f["field"] == "app"}
        repeated = file_rows.repeated(wanted, lambda ip, v: {
            "name": v.get("name") or by_ip[ip].hostname,
            "fields": new_fields(ip, v["name"], v["labels"]) if ip in new else _label_diff(by_ip[ip], v["labels"], apps)})
        return {**result, "dry_run": True, "repeated": [
                    {**x, "name": by_ip[x["ip"]].hostname, "action": "create" if x["ip"] in new else "update"} for x in repeated],
                "new_applications": sorted(n for n in used if n not in apps),
                "changes": preview_items(updates, creates, {ip: by_ip[ip].hostname for ip in wanted})}
    db.add_all([new[ip] for ip in creates])
    db.flush()
    names = Names(db)
    for ip in (*creates, *updates):
        apply_labels(db, by_ip[ip], wanted[ip], [], apps, names)
    if creates:
        db.flush()
        apply_mappings(db, ips=creates)  # CIDR mappings fill what the file does not say
    db.commit()
    return result
