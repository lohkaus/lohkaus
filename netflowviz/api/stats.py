"""Health and summary statistics."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import __version__
from ..models import Application, Endpoint, Flow, Recommendation, SegmentationPolicy, Source
from ..services.graph import crossing_summary
from .common import DB

router = APIRouter(prefix="/api/v1", tags=["stats"])


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@router.get("/stats")
def stats(db: Session = DB) -> dict:
    def count(model) -> int:
        return db.scalar(select(func.count()).select_from(model)) or 0

    total_conn, total_bytes = db.execute(
        select(func.coalesce(func.sum(Flow.connections), 0), func.coalesce(func.sum(Flow.bytes), 0))
    ).one()
    crossing = crossing_summary(db, type="any", action="all", limit=100000)
    unmapped = db.scalar(
        select(func.count()).select_from(Endpoint).where(Endpoint.application_id.is_(None), Endpoint.external == False)  # noqa: E712 (T-SQL has no IS 0)
    ) or 0
    return {
        "flows": count(Flow),
        "endpoints": count(Endpoint),
        "applications": count(Application),
        "sources": count(Source),
        "policies": count(SegmentationPolicy),
        "recommendations": count(Recommendation),
        "total_connections": int(total_conn),
        "total_bytes": int(total_bytes),
        "unmapped_endpoints": int(unmapped),
        "zone_crossing_connections": crossing["crossing_connections"]["zone"],
        "environment_crossing_connections": crossing["crossing_connections"]["environment"],
        "zone_crossing_pairs": sum(1 for r in crossing["rows"] if r["kind"] == "zone"),
        "environment_crossing_pairs": sum(1 for r in crossing["rows"] if r["kind"] == "environment"),
    }
