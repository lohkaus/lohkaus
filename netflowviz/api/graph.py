"""Graph endpoint for the visualization + border-crossing summary."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Query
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
    db: Session = DB,
) -> dict:
    return build_graph(db, level=level, action=action, min_connections=min_connections, source=source,
                       include_external=include_external, crossing=crossing or None)


@router.get("/crossings")
def crossings(
    type: Literal["zone", "environment", "any"] = Query("any"),
    action: Literal["allow", "deny", "unknown", "all"] = Query("allow"),
    source: str | None = None,
    limit: int = Query(200, ge=1, le=10000),
    db: Session = DB,
) -> dict:
    """Traffic crossing zone / environment borders, aggregated per (src, dst) pair."""
    return crossing_summary(db, type=type, action=action, source=source, limit=limit)
