"""Settings admins change in the UI (Admin); every path under /api/v1/settings needs the admin role."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import current_principal
from ..models import IgnoredRange
from ..services.imports import BUILTIN_IGNORED
from .common import DB, iso, not_found

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


class IgnoredRangeIn(BaseModel):
    cidr: str = Field(..., max_length=64, description="CIDR prefix or a single address")
    description: str | None = Field(None, max_length=500)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v: str) -> str:
        net = ipaddress.ip_network(v.strip(), strict=False)
        if net.prefixlen == 0:
            raise ValueError("this range would ignore every address")
        return str(net)


def _out(r: IgnoredRange) -> dict[str, Any]:
    return {"id": r.id, "cidr": r.cidr, "description": r.description, "builtin": False,
            "created_by": r.created_by, "created_at": iso(r.created_at)}


@router.get("/ignored-ranges")
def list_ignored_ranges(db: Session = DB) -> list[dict[str, Any]]:
    """Addresses the server list and CMDB imports ignore: the built-in ranges, then the admins' own."""
    builtin = [{"id": None, "cidr": c, "description": d, "builtin": True, "created_by": None, "created_at": None}
               for c, d in BUILTIN_IGNORED.items()]
    return builtin + [_out(r) for r in db.scalars(select(IgnoredRange).order_by(IgnoredRange.id))]


@router.post("/ignored-ranges", status_code=201)
def add_ignored_range(body: IgnoredRangeIn, request: Request, db: Session = DB) -> dict[str, Any]:
    if body.cidr in BUILTIN_IGNORED or db.scalar(select(IgnoredRange.id).where(IgnoredRange.cidr == body.cidr)):
        raise HTTPException(status_code=409, detail=f"{body.cidr} is already ignored")
    principal = current_principal(request)
    r = IgnoredRange(cidr=body.cidr, description=(body.description or "").strip() or None,
                     created_by=principal.actor if principal else None)
    db.add(r)
    db.commit()
    return _out(r)


@router.delete("/ignored-ranges/{range_id}", status_code=204)
def delete_ignored_range(range_id: int, db: Session = DB) -> Response:
    r = db.get(IgnoredRange, range_id)
    if r is None:
        raise not_found("ignored range", range_id)
    db.delete(r)
    db.commit()
    return Response(status_code=204)
