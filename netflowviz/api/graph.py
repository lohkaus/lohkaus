"""Graph endpoint for the visualization."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Query
from sqlalchemy.orm import Session

from ..services.graph import build_graph
from .common import DB

router = APIRouter(prefix="/api/v1", tags=["graph"])


@router.get("/graph")
def graph(
    level: Literal["application", "endpoint"] = Query("application"),
    action: Literal["allow", "deny", "unknown", "all"] = Query("allow"),
    min_connections: int = Query(0, ge=0),
    source: str | None = None,
    include_external: bool = True,
    db: Session = DB,
) -> dict:
    return build_graph(db, level=level, action=action, min_connections=min_connections, source=source,
                       include_external=include_external)
