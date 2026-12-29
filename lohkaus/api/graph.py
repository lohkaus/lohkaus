"""Graph endpoint for the visualization + border-crossing summary."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy.orm import Session

from ..services.graph import build_graph, crossing_summary
from .common import DB

router = APIRouter(prefix="/api/v1", tags=["graph"])


@router.get("/graph")
def graph(
    level: Literal["application", "endpoint"] = Query("application"),
    action: Literal["allow", "deny", "unknown", "all"] = Query("allow"),
    min_connections: int = Query(0, ge=0),
    source: str | None = None,
    include_external: bool = True,
    crossing: Literal["", "zone", "environment", "any"] = Query(
        "", description="only edges crossing a zone / environment / either border (and their nodes)"
    ),
    environment: str | None = Query(None, description="comma-separated effective environments"),
    env_mode: Literal["either", "both"] = Query("either", description="either / both flow ends in `environment`"),
    zone: str | None = Query(None, description="comma-separated effective zones"),
    zone_mode: Literal["either", "both"] = Query("either"),
    applications: str | None = Query(None, description="comma-separated application names"),
    app_mode: Literal["either", "both"] = Query("either"),
    neighbors: bool = Query(True, description="false = only traffic among the selected applications"),
    group_by: Literal["", "none", "zone", "environment", "subnet", "application"] = Query(
        "", description="aggregate nodes into zone / environment / subnet groups"
    ),
    infra: Literal["", "show", "hide"] = Query(
        "", description="hide = leave out infrastructure servers, show = keep and flag them, empty = no detection"
    ),
    db: Session = DB,
) -> dict:
    try:
        return build_graph(db, level=level, action=action, min_connections=min_connections, source=source,
                           include_external=include_external, crossing=crossing or None,
                           environment=environment, env_mode=env_mode, zone=zone, zone_mode=zone_mode,
                           applications=applications, app_mode=app_mode, neighbors=neighbors,
                           group_by=group_by or None, infra=infra or None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/crossings")
def crossings(
    type: Literal["zone", "environment", "any"] = Query("any"),
    action: Literal["allow", "deny", "unknown", "all"] = Query("allow"),
    source: str | None = None,
    limit: int = Query(200, ge=1, le=10000),
    infra: Literal["", "show", "hide"] = Query("", description="hide = leave out infrastructure servers"),
    db: Session = DB,
) -> dict:
    """Traffic crossing zone / environment borders, aggregated per (src, dst) pair."""
    return crossing_summary(db, type=type, action=action, source=source, limit=limit, infra=infra or None)
