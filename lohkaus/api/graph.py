"""Graph endpoint for the visualization + border-crossing summary."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy.orm import Session

from ..services.graph import build_graph, crossing_summary, load_endpoint_index, remember
from .common import DB

router = APIRouter(prefix="/api/v1", tags=["graph"])


@router.get("/graph")
def graph(
    level: Literal["application", "endpoint"] = Query("application"),
    action: Literal["allow", "deny", "unknown", "all"] = Query("allow"),
    min_flows: int = Query(0, ge=0),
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
    external: Literal["each", "group"] = Query("each", description="group = all external addresses are one node"),
    max_edges: int = Query(0, ge=0, description="only the biggest edges; `hidden_edges` tells how many are left out. 0 = all"),
    max_nodes: int = Query(0, ge=0, description="nodes with a returned edge and the biggest others up to this many; "
                                                "`hidden_nodes` tells how many are left out. 0 = all"),
    db: Session = DB,
) -> dict:
    params = dict(level=level, action=action, min_flows=min_flows, source=source, include_external=include_external,
                  crossing=crossing or None, environment=environment, env_mode=env_mode, zone=zone, zone_mode=zone_mode,
                  applications=applications, app_mode=app_mode, neighbors=neighbors, group_by=group_by or None,
                  infra=infra or None, group_external=external == "group", max_edges=max_edges, max_nodes=max_nodes)
    index = load_endpoint_index(db)

    def calculate() -> dict:
        return build_graph(db, **params, index=index)

    try:  # all edges can be hundreds of MB: only what the map shows is kept
        return remember(db, index, "graph", tuple(params.values()), calculate) if max_edges else calculate()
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
