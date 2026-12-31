"""Core services: shared infrastructure (DNS, AD / LDAP, NTP, logging, monitoring, backup, patching, jump hosts)
detected from fan-in / fan-out patterns, and the ``core_service`` label that confirms or rejects a detection.

See ``analysis/core_services.py``. The subnet optimizer gives core services shared-services subnets and
broad-but-explicit firewall rules.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from ..analysis import core_services as core
from ..models import Endpoint, SqlPort
from ..services.graph import build_graph, detect_core_services, load_endpoint_index
from .common import DB

router = APIRouter(prefix="/api/v1/core-services", tags=["core-services"])


@router.get("")
def list_core_services(
    level: Literal["endpoint", "application"] = Query("endpoint"),
    min_clients: int = Query(3, ge=1),
    min_share: float = Query(0.1, ge=0, le=1),
    source: str | None = None,
    db=DB,
) -> dict[str, Any]:
    """Detected and confirmed core services, best first, plus the role catalogue."""
    limits = core.Thresholds(min_clients=min_clients, min_share=min_share)
    sql_ports = sorted(db.scalars(select(SqlPort.port)))
    if level == "endpoint":
        items = detect_core_services(db, load_endpoint_index(db)[0], limits, source)
    else:
        items = core.detect(build_graph(db, level=level, action="allow", source=source, include_external=False, facets=False), limits)
    ports = {r: [[f"{p}/{port}" for p, port in side] for side in core.role_ports(r, sql_ports)] for r in core.ROLES}
    return {
        "level": level,
        "items": items,
        "roles": [{"role": r, "label": d["label"], "in": ports[r][0], "out": ports[r][1]}
                  for r, d in core.ROLES.items()],
    }


class MarkBody(BaseModel):
    ips: list[str] = Field(..., min_length=1, max_length=5000)
    role: str | None = Field(None, max_length=64, description="a role, 'none' to reject a detection, null to clear")


@router.put("")
def mark_core_services(body: MarkBody, db=DB) -> dict[str, Any]:
    """Confirm (role), reject (``none``) or clear (null) the core service mark of endpoints (label ``core_service``)."""
    role = (body.role or "").strip() or None
    if role is not None and role != core.NONE and role not in core.ROLES:
        raise HTTPException(422, f"unknown role {role!r}; expected one of {', '.join(core.ROLE_NAMES)}, none")
    ips = sorted({ip.strip() for ip in body.ips if ip.strip()})
    found = list(db.scalars(select(Endpoint).where(Endpoint.ip.in_(ips))))
    changed = 0
    for ep in found:
        tags = dict(ep.tags or {})
        if role is None:
            if tags.pop("core_service", None) is None:
                continue
        elif tags.get("core_service") == role:
            continue
        else:
            tags["core_service"] = role
        ep.tags = tags
        changed += 1
    db.commit()
    missing = sorted(set(ips) - {ep.ip for ep in found})
    return {"updated": changed, "matched": len(found), "missing": missing[:100], "role": role}
