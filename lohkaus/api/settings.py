"""Settings admins change in the UI (Admin); every path under /api/v1/settings needs the admin role."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import current_principal
from ..analysis import core_services
from ..models import IgnoredRange, RpcRange, SqlPort, utcnow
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


# --------------------------------------------------------------------------- SQL Server ports
class SqlPortIn(BaseModel):
    port: int = Field(..., ge=1, le=65535, description="static TCP port of a SQL Server instance")
    description: str | None = Field(None, max_length=500)


def _sql_out(p: SqlPort) -> dict[str, Any]:
    return {"id": p.id, "protocol": "tcp", "port": p.port, "description": p.description, "builtin": False,
            "created_by": p.created_by, "created_at": iso(p.created_at)}


@router.get("/sql-ports")
def list_sql_ports(db: Session = DB) -> list[dict[str, Any]]:
    """Ports of the core service SQL Server: the built-in ones, then the static ports of the admins."""
    builtin = [{"id": None, "protocol": proto, "port": port, "description": text, "builtin": True, "created_by": None,
                "created_at": None}
               for proto, port, text in (("tcp", 1433, "Default instance"), ("udp", 1434, "SQL Server Browser"),
                                         ("tcp", 135, "MSDTC (RPC), from the SQL server to the application server"))]
    return builtin + [_sql_out(p) for p in db.scalars(select(SqlPort).order_by(SqlPort.port))]


@router.post("/sql-ports", status_code=201)
def add_sql_port(body: SqlPortIn, request: Request, db: Session = DB) -> dict[str, Any]:
    for role in core_services.ROLES:
        if any(("tcp", body.port) in side for side in core_services.role_ports(role)):
            raise HTTPException(status_code=409, detail=f"tcp/{body.port} already belongs to {core_services.role_label(role)}")
    if db.scalar(select(SqlPort.id).where(SqlPort.port == body.port)):
        raise HTTPException(status_code=409, detail=f"tcp/{body.port} is already a SQL Server port")
    principal = current_principal(request)
    p = SqlPort(port=body.port, description=(body.description or "").strip() or None,
                created_by=principal.actor if principal else None)
    db.add(p)
    db.commit()
    return _sql_out(p)


@router.delete("/sql-ports/{port_id}", status_code=204)
def delete_sql_port(port_id: int, db: Session = DB) -> Response:
    p = db.get(SqlPort, port_id)
    if p is None:
        raise not_found("SQL Server port", port_id)
    db.delete(p)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- dynamic RPC ports
class RpcRangeIn(BaseModel):
    environment: str | None = Field(None, max_length=64, description="empty = every environment without its own range")
    port_from: int = Field(..., ge=1024, le=65535)
    port_to: int = Field(..., ge=1024, le=65535)

    @model_validator(mode="after")
    def _order(self) -> "RpcRangeIn":
        if self.port_from >= self.port_to:
            raise ValueError("port_from must be lower than port_to")
        return self


def _rpc_out(r: RpcRange) -> dict[str, Any]:
    return {"id": r.id, "environment": r.environment or None, "port_from": r.port_from, "port_to": r.port_to,
            "builtin": False, "created_by": r.created_by, "created_at": iso(r.created_at)}


@router.get("/rpc-ranges")
def list_rpc_ranges(db: Session = DB) -> list[dict[str, Any]]:
    """Dynamic RPC range of every environment that has its own, after the default (``environment`` null)."""
    rows = [_rpc_out(r) for r in db.scalars(select(RpcRange).order_by(RpcRange.environment))]
    if not rows or rows[0]["environment"]:
        lo, hi = core_services.RPC_RANGE
        rows.insert(0, {"id": None, "environment": None, "port_from": lo, "port_to": hi, "builtin": True,
                        "created_by": None, "created_at": None})
    return rows


@router.put("/rpc-ranges")
def set_rpc_range(body: RpcRangeIn, request: Request, db: Session = DB) -> dict[str, Any]:
    """Set the range of an environment, or the default when ``environment`` is empty; replaces the one it had."""
    env = (body.environment or "").strip()
    r = next((x for x in db.scalars(select(RpcRange)) if x.environment.casefold() == env.casefold()), None)
    if r is None:
        r = RpcRange(environment=env)
        db.add(r)
    principal = current_principal(request)
    r.port_from, r.port_to = body.port_from, body.port_to
    r.created_by, r.created_at = principal.actor if principal else None, utcnow()
    db.commit()
    return _rpc_out(r)


@router.delete("/rpc-ranges/{range_id}", status_code=204)
def delete_rpc_range(range_id: int, db: Session = DB) -> Response:
    """The environment gets the default range again; without a default of their own, admins get the Windows default."""
    r = db.get(RpcRange, range_id)
    if r is None:
        raise not_found("RPC range", range_id)
    db.delete(r)
    db.commit()
    return Response(status_code=204)
