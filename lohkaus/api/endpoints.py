"""Endpoint listing and (bulk) assignment."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session, selectinload

from ..analysis import labels
from ..models import Application, Endpoint, Environment, Zone
from ..services.names import FIELDS, Names, names_in_use
from .common import DB, endpoint_out, not_found, resolve_application
from .regions import region_matcher

router = APIRouter(prefix="/api/v1/endpoints", tags=["endpoints"])


class EndpointPatch(BaseModel):
    application_id: int | None = None
    hostname: str | None = None
    current_subnet: str | None = None
    external: bool | None = None
    server_type: str | None = Field(default=None, max_length=64)
    environment: str | None = Field(default=None, max_length=64)
    zone: str | None = Field(default=None, max_length=64)
    domain: str | None = Field(default=None, max_length=200)  # stored as the tag "domain"
    tags: dict[str, Any] | None = None


class BulkAssign(BaseModel):
    ips: list[str] | None = None
    cidr: str | None = None
    application_id: int | None = None
    application: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "BulkAssign":
        if not self.ips and not self.cidr:
            raise ValueError("either 'ips' or 'cidr' is required")
        return self


def _effective(fk: Any, model: Any, app_column: Any, value: str) -> Any:
    """Endpoints whose own name is ``value``, or that have none and inherit it from their application."""
    return or_(
        fk.in_(select(model.id).where(model.name == value)),
        and_(fk.is_(None), Endpoint.application_id.in_(select(Application.id).where(app_column == value))),
    )


@router.get("/names")
def list_names(db: Session = DB) -> dict[str, list[str]]:
    """Every environment, zone, current subnet and server type in use, for filters and pick lists."""
    return names_in_use(db)


@router.get("")
def list_endpoints(
    application: str | None = None,
    unmapped: bool | None = None,
    q: str | None = None,
    ip: str | None = Query(None, description="exact address"),
    environment: str | None = None,
    zone: str | None = None,
    server_type: str | None = None,
    label: list[str] | None = Query(None, description="key=value (key=* for any value); repeat to AND"),
    limit: int = Query(100, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    db: Session = DB,
) -> dict:
    """List endpoints. ``environment`` / ``zone`` match the *effective* value (endpoint's, else its app's)."""
    regions = region_matcher(db)
    conds = []
    if environment:
        conds.append(_effective(Endpoint.environment_id, Environment, Application.environment, environment))
    if zone:
        conds.append(_effective(Endpoint.zone_id, Zone, Application.zone, zone))
    if server_type:
        conds.append(Endpoint.server_type == server_type)
    if application:
        conds.append(Endpoint.application_id.in_(select(Application.id).where(Application.name == application)))
    if unmapped is True:
        conds.append(Endpoint.application_id.is_(None))
    elif unmapped is False:
        conds.append(Endpoint.application_id.is_not(None))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(Endpoint.ip.like(like), Endpoint.hostname.like(like)))
    if ip:
        conds.append(Endpoint.ip == ip.strip())
    if label:
        selector: dict[str, list[str]] = {}
        for item in label:
            k, sep, v = item.partition("=")
            if not sep or not k.strip():
                raise HTTPException(status_code=422, detail=f"label filter must be key=value, got {item!r}")
            selector.setdefault(labels.norm_key(k), []).append(v.strip())
        everything = db.scalars(
            select(Endpoint).options(selectinload(Endpoint.application)).where(*conds).order_by(Endpoint.ip)
        ).all()
        hits = [o for o in (endpoint_out(e, region=regions.region_of(e.ip)) for e in everything) if labels.matches(o["labels"], selector)]
        return {"total": len(hits), "items": hits[offset: offset + limit]}
    total = db.scalar(select(func.count()).select_from(Endpoint).where(*conds)) or 0
    rows = db.scalars(
        select(Endpoint).options(selectinload(Endpoint.application)).where(*conds)
        .order_by(Endpoint.ip).limit(limit).offset(offset)
    ).all()
    return {"total": total, "items": [endpoint_out(e, region=regions.region_of(e.ip)) for e in rows]}


@router.patch("/{endpoint_id}")
def update_endpoint(endpoint_id: int, body: EndpointPatch, db: Session = DB) -> dict:
    ep = db.get(Endpoint, endpoint_id)
    if ep is None:
        raise not_found("endpoint", endpoint_id)
    data = body.model_dump(exclude_unset=True)
    if data.get("application_id") is not None and db.get(Application, data["application_id"]) is None:
        raise not_found("application", data["application_id"])
    if data.get("current_subnet"):
        try:
            data["current_subnet"] = str(ipaddress.ip_network(data["current_subnet"], strict=False))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid current_subnet: {exc}") from exc
    if "domain" in data:
        tags = dict((data["tags"] if "tags" in data else ep.tags) or {})
        tags.pop("domain", None)
        if domain := labels.norm_domain(data.pop("domain")):
            tags["domain"] = domain
        data["tags"] = tags
    names = Names(db)
    for k, v in data.items():
        if k == "tags" and v is None:
            v = {}
        if k == "external" and v is None:
            v = False
        if k in FIELDS:
            names.set(ep, k, v)
            continue
        if k == "hostname" and isinstance(v, str):
            v = v.strip() or None
        setattr(ep, k, v)
    db.commit()
    db.refresh(ep)
    db.refresh(ep, ["application"])
    return endpoint_out(ep, region=region_matcher(db).region_of(ep.ip))


@router.post("/bulk-assign")
def bulk_assign(body: BulkAssign, db: Session = DB) -> dict:
    app = resolve_application(db, body.application_id, body.application, create=True)
    app_id = app.id if app else None
    ids: list[int] = []
    if body.ips:
        wanted = set()
        for ip in body.ips:
            try:
                wanted.add(str(ipaddress.ip_address(ip.strip())))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"invalid ip {ip!r}") from exc
        wanted_list = list(wanted)
        for i in range(0, len(wanted_list), 500):
            ids += db.scalars(select(Endpoint.id).where(Endpoint.ip.in_(wanted_list[i:i + 500]))).all()
    if body.cidr:
        try:
            net = ipaddress.ip_network(body.cidr.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid cidr {body.cidr!r}") from exc
        for ep_id, ip in db.execute(select(Endpoint.id, Endpoint.ip)):
            try:
                if ipaddress.ip_address(ip) in net:
                    ids.append(ep_id)
            except ValueError:
                continue
    ids = sorted(set(ids))
    if ids:
        db.execute(update(Endpoint), [{"id": i, "application_id": app_id} for i in ids])
    db.commit()
    return {"updated": len(ids)}
