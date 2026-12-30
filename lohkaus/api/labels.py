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

from ..analysis import labels as core
from ..audit import record
from ..models import Application, Endpoint, Flow
from ..services.formats import FormatError, detect_format, parse_records
from ..services.graph import load_endpoint_index
from ..services.ingest import normalise_ip
from ..services.mapping import apply_mappings
from ..services.names import Names
from .common import DB

router = APIRouter(prefix="/api/v1/labels", tags=["labels"])

MAX_IPS = 20000


def _apps(db: Session) -> dict[str, Application]:
    return {a.name: a for a in db.scalars(select(Application))}


def apply_labels(db: Session, ep: Endpoint, set_: dict[str, Any], remove: list[str],
                 apps: dict[str, Application], names: Names) -> bool:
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
    db: Session = DB,
) -> dict[str, Any]:
    """Import labels from the export of any CMDB (multipart ``file`` or raw body; CSV separated by commas or
    semicolons, JSON array, NDJSON or a ServiceNow Table API answer ``{"result": [...]}``). Rows match endpoints by
    IP address, else by host name; every other column becomes a label (``u_`` prefixes and ``sys_*`` columns are
    handled). Rows that match nothing are skipped unless ``create_missing`` is set; creating needs an IP address."""
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(422, "multipart field 'file' is required")
        filename, data = upload.filename, await upload.read()
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(422, "empty payload")
    fmt = format or detect_format(filename, data)
    try:
        raw = list(parse_records(data, fmt))
    except FormatError as exc:
        raise HTTPException(422, str(exc)) from exc
    if len(raw) == 1 and isinstance(raw[0], dict) and isinstance(raw[0].get("result"), list):
        raw = raw[0]["result"]  # ServiceNow Table API
    rows, errors = core.cmdb_rows(raw)
    eps = list(db.scalars(select(Endpoint).options(selectinload(Endpoint.application))))
    by_ip = {e.ip: e for e in eps}
    new_ips: set[str] = set()
    for row in rows:
        ips = []
        for raw_ip in row["ips"]:
            try:
                ips.append(normalise_ip(raw_ip))
            except ValueError:
                errors.append(f"{row['hostname'] or 'row'}: invalid IP address {raw_ip!r}")
        row["ips"] = ips
        for ip in ips if create_missing else []:
            if ip not in by_ip:
                ep = by_ip[ip] = Endpoint(ip=ip, hostname=(row["hostname"] or "")[:255] or None, external=False, tags={})
                db.add(ep)
                eps.append(ep)
                new_ips.add(ip)
    db.flush()  # ids for the new endpoints
    by_name: dict[str, list[Endpoint]] = defaultdict(list)
    for e in eps:
        if e.hostname:
            by_name[e.hostname.lower()].append(e)
            by_name[e.hostname.lower().split(".")[0]].append(e)
    apps = _apps(db)
    names = Names(db)
    matched: set[int] = set()
    updated = 0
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
        for ep in {id(t): t for t in targets}.values():
            changed = apply_labels(db, ep, row["labels"], [], apps, names)
            if ep.ip not in new_ips:
                matched.add(ep.id)
                updated += changed
        keys.update(row["labels"].keys())
    if new_ips:
        db.flush()
        apply_mappings(db, ips=new_ips)  # CIDR mappings fill what the file does not say
    db.commit()
    result = {"rows": len(rows), "created": len(new_ips), "matched": len(matched), "updated": updated, "unmatched": len(unmatched),
              "unmatched_examples": unmatched[:20], "errors": errors[:50], "keys": dict(keys.most_common())}
    record(request, "labels.import", fmt, {k: v for k, v in result.items() if isinstance(v, int)})
    return result
