"""CIDR mappings: address range -> application / current subnet / environment / external."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..models import CidrMapping
from ..services.mapping import apply_mappings, parse_cidr
from .common import DB, mapping_out, not_found, resolve_application

router = APIRouter(prefix="/api/v1/mappings", tags=["mappings"])


class MappingIn(BaseModel):
    cidr: str = Field(min_length=1)
    application_id: int | None = None
    application: str | None = None  # name; created if it does not exist
    is_subnet: bool = False
    environment: str | None = Field(None, max_length=64)
    external: bool = False
    priority: int = 0
    description: str | None = None


@router.get("")
def list_mappings(db: Session = DB) -> list[dict]:
    rows = db.scalars(select(CidrMapping).options(selectinload(CidrMapping.application)).order_by(CidrMapping.id))
    return [mapping_out(m) for m in rows]


@router.post("", status_code=201)
def create_mapping(body: MappingIn, db: Session = DB) -> dict:
    try:
        cidr = str(parse_cidr(body.cidr))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid cidr {body.cidr!r}") from exc
    app = resolve_application(db, body.application_id, body.application, create=True)
    m = CidrMapping(cidr=cidr, application_id=app.id if app else None, is_subnet=body.is_subnet,
                    environment=(body.environment or "").strip() or None,
                    external=body.external, priority=body.priority, description=body.description)
    db.add(m)
    db.commit()
    db.refresh(m)
    return mapping_out(m)


@router.delete("/{mapping_id}", status_code=204)
def delete_mapping(mapping_id: int, db: Session = DB) -> Response:
    m = db.get(CidrMapping, mapping_id)
    if m is None:
        raise not_found("mapping", mapping_id)
    db.delete(m)
    db.commit()
    return Response(status_code=204)


@router.post("/apply")
def apply(overwrite: bool = Query(False), db: Session = DB) -> dict:
    updated = apply_mappings(db, overwrite=overwrite)
    db.commit()
    return {"updated": updated}
