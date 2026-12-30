"""CIDR mappings: address range -> application / current subnet / environment / server type / external."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..models import CidrMapping
from ..services.mapping import apply_mappings, count_ips, parse_cidr
from .common import DB, mapping_out, not_found, resolve_application
from .regions import region_matcher

router = APIRouter(prefix="/api/v1/mappings", tags=["mappings"])


class MappingIn(BaseModel):
    cidr: str
    application_id: int | None = None
    application: str | None = None  # name; created if it does not exist
    is_subnet: bool = False
    environment: str | None = Field(None, max_length=64)
    server_type: str | None = Field(None, max_length=64)
    external: bool = False
    priority: int = 0
    description: str | None = None

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v: str) -> str:
        try:
            return str(parse_cidr(v))
        except ValueError as exc:
            raise ValueError(f"invalid cidr {v!r}") from exc

    @field_validator("environment", "server_type")
    @classmethod
    def _blank(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class MappingPatch(MappingIn):
    """Only the fields in the request change; null clears an optional one."""

    cidr: str = ""  # optional here; never applied unless sent


def _values(db: Session, body: MappingIn) -> dict[str, Any]:
    data = body.model_dump(exclude_unset=True)
    if "application_id" in data or "application" in data:
        app = resolve_application(db, data.pop("application_id", None), data.pop("application", None), create=True)
        data["application_id"] = app.id if app else None
    return data


def _out(db: Session, m: CidrMapping) -> dict:
    db.refresh(m)
    return mapping_out(m, region_matcher(db).region_of_subnet(m.cidr), count_ips(db, [m])[m.id])


@router.get("")
def list_mappings(db: Session = DB) -> list[dict]:
    rows = db.scalars(select(CidrMapping).options(selectinload(CidrMapping.application)).order_by(CidrMapping.id))
    rows = rows.all()  # read before the next query: SQL Server allows one open result
    regions = region_matcher(db)
    counts = count_ips(db, rows)
    return [mapping_out(m, regions.region_of_subnet(m.cidr), counts[m.id]) for m in rows]


@router.post("", status_code=201)
def create_mapping(body: MappingIn, db: Session = DB) -> dict:
    m = CidrMapping(**_values(db, body))
    db.add(m)
    db.commit()
    return _out(db, m)


@router.patch("/{mapping_id}")
def update_mapping(mapping_id: int, body: MappingPatch, db: Session = DB) -> dict:
    """Change a mapping. Endpoints keep what they got from it until the mappings are applied with ``overwrite``."""
    m = db.get(CidrMapping, mapping_id)
    if m is None:
        raise not_found("mapping", mapping_id)
    for k, v in _values(db, body).items():
        setattr(m, k, v)
    db.commit()
    return _out(db, m)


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
