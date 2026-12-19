"""Endpoint listing and (bulk) assignment."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, model_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session, selectinload

from ..models import Application, Endpoint
from .common import DB, endpoint_out, not_found, resolve_application

router = APIRouter(prefix="/api/v1/endpoints", tags=["endpoints"])


class EndpointPatch(BaseModel):
    application_id: int | None = None
    hostname: str | None = None
    current_subnet: str | None = None
    external: bool | None = None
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


@router.get("")
def list_endpoints(
    application: str | None = None,
    unmapped: bool | None = None,
    q: str | None = None,
    limit: int = Query(100, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    db: Session = DB,
) -> dict:
    conds = []
    if application:
        conds.append(Endpoint.application_id.in_(select(Application.id).where(Application.name == application)))
    if unmapped is True:
        conds.append(Endpoint.application_id.is_(None))
    elif unmapped is False:
        conds.append(Endpoint.application_id.is_not(None))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(Endpoint.ip.like(like), Endpoint.hostname.like(like)))
    total = db.scalar(select(func.count()).select_from(Endpoint).where(*conds)) or 0
    rows = db.scalars(
        select(Endpoint).options(selectinload(Endpoint.application)).where(*conds)
        .order_by(Endpoint.ip).limit(limit).offset(offset)
    ).all()
    return {"total": total, "items": [endpoint_out(e) for e in rows]}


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
    for k, v in data.items():
        if k == "tags" and v is None:
            v = {}
        if k == "external" and v is None:
            v = False
        setattr(ep, k, v)
    db.commit()
    db.refresh(ep)
    return endpoint_out(ep)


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
