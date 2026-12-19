"""Internet egress (FQDN) view: network ranges, destinations, allowlist, DNS evidence, rule export.

Only mounted when ``NETFLOWVIZ_EGRESS_ENABLED`` is not ``0`` (see main.py). Writing network
ranges needs the admin role; allowlist rules and DNS imports need analyst (deletes: admin).
See ``analysis/egress.py`` for how traffic is classified, named and checked.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..analysis import egress, egress_categories, egress_rules
from ..auth import current_principal
from ..models import DnsRecord, EgressCategory, EgressRule, NetworkRange
from ..services.formats import FormatError, detect_format, iso, parse_records
from ..services.fqdn import clean_fqdn, clean_pattern, parse_ports
from ..services.ingest import as_utc, normalise_ip, upsert_dns
from .common import DB, not_found

router = APIRouter(prefix="/api/v1/egress", tags=["egress"])


def _actor(request: Request) -> str | None:
    p = current_principal(request)
    return (p.name or p.subject) if p is not None else None


# --------------------------------------------------------------------------- network ranges
class RangeBody(BaseModel):
    name: str | None = Field(None, max_length=200)
    cidr: str | None = Field(None, max_length=64)
    kind: Literal["internal", "managed"] | None = None
    description: str | None = Field(None, max_length=2000)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            return str(ipaddress.ip_network(v.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {v!r}") from exc

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        if v.lower() == egress.INTERNET:
            raise ValueError("'internet' is reserved for destinations outside all ranges")
        return v


class RangeCreate(RangeBody):
    name: str = Field(..., max_length=200)
    cidr: str = Field(..., max_length=64)
    kind: Literal["internal", "managed"] = "internal"


def range_out(r: NetworkRange) -> dict[str, Any]:
    return {"id": r.id, "name": r.name, "cidr": r.cidr, "kind": r.kind, "description": r.description,
            "created_by": r.created_by, "created_at": iso(r.created_at)}


@router.get("/ranges")
def list_ranges(db: Session = DB) -> list[dict[str, Any]]:
    return [range_out(r) for r in db.scalars(select(NetworkRange).order_by(NetworkRange.kind, NetworkRange.name))]


@router.post("/ranges", status_code=201)
def create_range(body: RangeCreate, request: Request, db: Session = DB) -> dict[str, Any]:
    r = NetworkRange(name=body.name, cidr=body.cidr, kind=body.kind, description=body.description,
                     created_by=_actor(request))
    db.add(r)
    db.commit()
    return range_out(r)


@router.patch("/ranges/{range_id}")
def update_range(range_id: int, body: RangeBody, db: Session = DB) -> dict[str, Any]:
    r = db.get(NetworkRange, range_id)
    if r is None:
        raise not_found("range", range_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is not None or k == "description":
            setattr(r, k, v)
    db.commit()
    return range_out(r)


@router.delete("/ranges/{range_id}", status_code=204)
def delete_range(range_id: int, db: Session = DB) -> Response:
    r = db.get(NetworkRange, range_id)
    if r is None:
        raise not_found("range", range_id)
    db.delete(r)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- destinations
@router.get("/destinations")
def destinations(
    source: str | None = None,
    application: str | None = Query(None, description="application name; '-' = sources with no application"),
    scope: str | None = Query(None, description="internet or a managed range name"),
    status: Literal["allowed", "denied", "unapproved"] | None = None,
    flag: Literal["new", "ip_only", "nonstandard_port", "blocked"] | None = None,
    category: str | None = Query(None, max_length=64, description="destination category, e.g. file-sharing or uncategorized"),
    q: str | None = Query(None, max_length=200, description="substring of destination, application or DNS name"),
    days_new: int = Query(1, ge=0, le=365, description="first seen within this many days = new"),
    limit: int = Query(2000, ge=1, le=20000),
    db: Session = DB,
) -> dict[str, Any]:
    return egress.analyze(db, source=source, application=application, scope=scope, status=status, flag=flag,
                          q=q, days_new=days_new, category=category, limit=limit)


# --------------------------------------------------------------------------- categories
class CategoryBody(BaseModel):
    name: str | None = Field(None, max_length=64)
    pattern: str | None = Field(None, max_length=255)
    description: str | None = Field(None, max_length=2000)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return egress_categories.clean_name(v) if v is not None else v

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, v: str | None) -> str | None:
        return egress_categories.clean_category_pattern(v) if v is not None else v


class CategoryCreate(CategoryBody):
    name: str = Field(..., max_length=64)
    pattern: str = Field(..., max_length=255)


class BulkCategories(BaseModel):
    categories: list[CategoryCreate] = Field(..., min_length=1, max_length=10000)


@router.get("/categories")
def list_categories(db: Session = DB) -> dict[str, Any]:
    """Custom entries (editable), the built-in catalogue, and every category name in use."""
    custom = egress.custom_categories(db)
    return {"custom": custom, "builtin": egress_categories.BUILTIN,
            "names": sorted(set(egress_categories.BUILTIN) | {c["name"] for c in custom}),
            "uncategorized": egress_categories.UNCATEGORIZED}


def _add_category(db: Session, body: CategoryCreate, actor: str | None, existing: set[tuple]) -> EgressCategory | None:
    if (body.name, body.pattern) in existing:
        return None
    existing.add((body.name, body.pattern))
    c = EgressCategory(name=body.name, pattern=body.pattern, description=body.description, created_by=actor)
    db.add(c)
    return c


@router.post("/categories", status_code=201)
def create_category(body: CategoryCreate, request: Request, db: Session = DB) -> dict[str, Any]:
    existing = {(c.name, c.pattern) for c in db.scalars(select(EgressCategory))}
    c = _add_category(db, body, _actor(request), existing)
    if c is None:
        raise HTTPException(status_code=409, detail=f"{body.pattern} is already in category {body.name}")
    db.commit()
    return next(x for x in egress.custom_categories(db) if x["id"] == c.id)


@router.post("/categories/bulk", status_code=201)
def create_categories(body: BulkCategories, request: Request, db: Session = DB) -> dict[str, Any]:
    """Add many entries (e.g. a list exported from a web filter). Duplicates are skipped."""
    existing = {(c.name, c.pattern) for c in db.scalars(select(EgressCategory))}
    actor = _actor(request)
    created = [c for c in (_add_category(db, b, actor, existing) for b in body.categories) if c is not None]
    db.commit()
    return {"created": len(created), "skipped": len(body.categories) - len(created)}


@router.patch("/categories/{category_id}")
def update_category(category_id: int, body: CategoryBody, db: Session = DB) -> dict[str, Any]:
    c = db.get(EgressCategory, category_id)
    if c is None:
        raise not_found("category entry", category_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is not None or k == "description":
            setattr(c, k, v)
    db.commit()
    return next(x for x in egress.custom_categories(db) if x["id"] == c.id)


@router.delete("/categories/{category_id}", status_code=204)
def delete_category(category_id: int, db: Session = DB) -> Response:
    c = db.get(EgressCategory, category_id)
    if c is None:
        raise not_found("category entry", category_id)
    db.delete(c)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- allowlist rules
class RuleBody(BaseModel):
    application: str | None = Field(None, max_length=200)
    pattern: str | None = Field(None, max_length=255)
    ports: str | list[int] | None = None
    action: Literal["allow", "deny"] | None = None
    scope: str | None = Field(None, max_length=200)
    description: str | None = Field(None, max_length=2000)

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, v: str | None) -> str | None:
        return clean_pattern(v) if v is not None else v

    @field_validator("ports", mode="before")
    @classmethod
    def _ports(cls, v: Any) -> str | None:
        if v is None:
            return v
        if isinstance(v, (list, tuple)):
            v = ",".join(str(x) for x in v)
        return ",".join(str(p) for p in parse_ports(v))

    @field_validator("application", "scope")
    @classmethod
    def _blank(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class RuleCreate(RuleBody):
    pattern: str = Field(..., max_length=255)
    action: Literal["allow", "deny"] = "allow"


class BulkRules(BaseModel):
    rules: list[RuleCreate] = Field(..., min_length=1, max_length=5000)


def _add_rule(db: Session, body: RuleCreate, actor: str | None, existing: set[tuple] | None = None) -> EgressRule | None:
    key = (body.application or "", body.pattern, body.ports or "", body.action, body.scope or "")
    if existing is not None:
        if key in existing:
            return None
        existing.add(key)
    r = EgressRule(application=body.application, pattern=body.pattern, ports=body.ports or "", action=body.action,
                   scope=body.scope or "", description=body.description, created_by=actor)
    db.add(r)
    return r


@router.get("/rules")
def list_rules(db: Session = DB) -> list[dict[str, Any]]:
    rows = db.scalars(select(EgressRule).order_by(EgressRule.application, EgressRule.pattern, EgressRule.id))
    return [egress.rule_dict(r) for r in rows]


@router.post("/rules", status_code=201)
def create_rule(body: RuleCreate, request: Request, db: Session = DB) -> dict[str, Any]:
    r = _add_rule(db, body, _actor(request))
    db.commit()
    return egress.rule_dict(r)


@router.post("/rules/bulk", status_code=201)
def create_rules(body: BulkRules, request: Request, db: Session = DB) -> dict[str, Any]:
    """Add many rules at once (e.g. approve every destination shown). Exact duplicates are skipped."""
    existing = {(r.application or "", r.pattern, r.ports or "", r.action, r.scope or "")
                for r in db.scalars(select(EgressRule))}
    actor = _actor(request)
    created = [r for r in (_add_rule(db, b, actor, existing) for b in body.rules) if r is not None]
    db.commit()
    return {"created": len(created), "skipped": len(body.rules) - len(created),
            "rules": [egress.rule_dict(r) for r in created]}


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: int, body: RuleBody, db: Session = DB) -> dict[str, Any]:
    r = db.get(EgressRule, rule_id)
    if r is None:
        raise not_found("rule", rule_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        if k in ("ports", "scope"):
            setattr(r, k, v or "")
        elif v is not None or k in ("application", "description"):
            setattr(r, k, v)
    db.commit()
    return egress.rule_dict(r)


@router.delete("/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, db: Session = DB) -> Response:
    r = db.get(EgressRule, rule_id)
    if r is None:
        raise not_found("rule", rule_id)
    db.delete(r)
    db.commit()
    return Response(status_code=204)


@router.get("/export")
def export(
    format: str = Query("json", description=", ".join(egress_rules.FORMATS)),
    include_deny: bool = True,
    db: Session = DB,
) -> Response:
    """The allowlist as Azure Firewall / Palo Alto / FortiGate / Squid config (or JSON / CSV)."""
    if format not in egress_rules.FORMATS:
        raise HTTPException(status_code=422, detail=f"format must be one of {', '.join(egress_rules.FORMATS)}")
    text = egress_rules.render(egress.export_rules(db, include_deny=include_deny), format)
    media, ext = egress_rules.FORMAT_INFO[format]
    return Response(text, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="egress-allowlist-{format}.{ext}"'})


# --------------------------------------------------------------------------- DNS evidence
NAME_KEYS = ("fqdn", "name", "query", "qname", "query_name", "domain", "host", "hostname")
IP_KEYS = ("ip", "answer", "address", "rdata", "a", "aaaa", "resolved_ip", "response")
TIME_KEYS = ("timestamp", "time", "ts", "last_seen", "@timestamp")
_DNSMASQ = re.compile(r"\breply\s+(\S+)\s+is\s+([0-9a-fA-F:.]+)\b")


def _first(d: dict, keys: tuple[str, ...]) -> Any:
    lowered = {str(k).lower(): v for k, v in d.items()}
    for k in keys:
        v = lowered.get(k)
        if v not in (None, ""):
            return v
    return None


def _parse_time(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        if isinstance(value, (int, float)) or str(value).replace(".", "", 1).isdigit():
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        return as_utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except (ValueError, OverflowError, OSError):
        return None


def parse_dns(data: bytes, filename: str | None = None) -> tuple[dict[tuple[str, str], dict], list[str]]:
    """CSV / JSON / NDJSON rows with a name and an IP column, or text lines (``name ip``, dnsmasq
    ``reply name is ip``). Answers may list several IPs (comma / space / semicolon separated)."""
    items: dict[tuple[str, str], dict] = {}
    errors: list[str] = []
    text = data.decode("utf-8-sig", errors="replace")
    first_line = text.lstrip().split("\n", 1)[0]
    fmt = detect_format(filename, data)
    rows: list[tuple[Any, Any, Any]] = []
    if fmt != "csv" or "," in first_line:
        try:
            for raw in parse_records(data, fmt):
                if isinstance(raw, dict):
                    rows.append((_first(raw, NAME_KEYS), _first(raw, IP_KEYS), _first(raw, TIME_KEYS)))
        except FormatError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        for line in text.splitlines():
            m = _DNSMASQ.search(line)
            if m:
                rows.append((m.group(1), m.group(2), None))
                continue
            parts = line.split()
            if len(parts) >= 2 and not line.lstrip().startswith("#"):
                rows.append((parts[0], parts[-1], None))
    for n, (name, ips, ts) in enumerate(rows, 1):
        fqdn = clean_fqdn(name)
        if not fqdn or ips in (None, ""):
            if len(errors) < 50:
                errors.append(f"row {n}: needs a host name and an IP")
            continue
        when = _parse_time(ts)
        answers = " ".join(map(str, ips)) if isinstance(ips, list) else str(ips)
        for part in re.split(r"[,;\s]+", answers):
            if not part:
                continue
            try:
                ip = normalise_ip(part)
            except ValueError:
                continue  # CNAME targets, NXDOMAIN, ...
            d = items.setdefault((fqdn, ip), {"hits": 0, "first": when, "last": when})
            d["hits"] += 1
            if when:
                d["first"] = min(d["first"] or when, when)
                d["last"] = max(d["last"] or when, when)
    return items, errors


@router.post("/dns/import")
async def import_dns(request: Request, db: Session = DB) -> dict[str, Any]:
    """Import IP -> name evidence from DNS logs (multipart field ``file`` or the raw body)."""
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename = upload.filename
        data = await upload.read()
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    items, errors = parse_dns(data, filename)

    def _write() -> int:
        n = upsert_dns(db, items, origin="dns") if items else 0
        db.commit()
        return n

    written = await run_in_threadpool(_write)
    return {"records": written, "pairs": len(items), "errors": errors}


@router.get("/dns")
def list_dns(ip: str | None = None, fqdn: str | None = None, limit: int = Query(200, ge=1, le=5000),
             db: Session = DB) -> dict[str, Any]:
    q = select(DnsRecord)
    if ip:
        q = q.where(DnsRecord.ip == ip.strip())
    if fqdn:
        q = q.where(DnsRecord.fqdn.contains(fqdn.strip().lower()))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(DnsRecord.last_seen.desc(), DnsRecord.fqdn).limit(limit))
    return {"total": total, "items": [{"fqdn": r.fqdn, "ip": r.ip, "hits": r.hits, "origin": r.origin,
                                       "first_seen": iso(r.first_seen), "last_seen": iso(r.last_seen)} for r in rows]}


@router.delete("/dns", status_code=204)
def clear_dns(db: Session = DB) -> Response:
    db.execute(delete(DnsRecord))
    db.commit()
    return Response(status_code=204)
