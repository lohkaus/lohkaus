"""Recommendation endpoints: subnet optimizer (+ optional AI refinement) and firewall rules."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import firewall
from .common import aerleon_response
from ..audit import record
from ..auth import current_principal
from ..analysis.service import run_recommendation
from ..db import get_db
from ..models import Recommendation

router = APIRouter(prefix="/api/v1/recommendations", tags=["recommendations"])


class RecommendationRequest(BaseModel):
    name: str = "proposal"
    base_cidr: str = "10.0.0.0/16"
    level: Literal["application", "endpoint"] = "application"
    max_hosts_per_subnet: int = Field(250, ge=1)
    min_prefix: int = Field(28, ge=1, le=128)
    headroom: float = Field(0.5, ge=0, le=10)
    use_ai: bool = True
    include_deny: bool = False
    min_connections: int = Field(0, ge=0)
    source: str | None = None
    resolution: float = Field(1.0, gt=0, le=10, description="Higher = more, smaller subnets")
    core_services: Literal["auto", "confirmed", "off"] = Field(
        "auto", description="Core services (DNS, AD, NTP, monitoring, jump hosts...): auto = detected + confirmed, "
        "confirmed = only endpoints labelled core_service, off = no special handling",
    )
    ai_model: str | None = Field(
        None, max_length=200, pattern=r"^[A-Za-z0-9._:/@+-]+$",
        description="Override LOHKAUS_AI_MODEL for this run (provider, base URL and key are server-side only)",
    )


class RecommendationOut(BaseModel):
    id: int
    name: str
    status: str
    params: dict[str, Any]
    result: dict[str, Any]
    error: str | None
    created_at: datetime | None
    approved_by: str | None = None
    approved_at: datetime | None = None


class RecommendationSummary(BaseModel):
    id: int
    name: str
    status: str
    created_at: datetime | None
    metrics: dict[str, Any] | None
    error: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None


def _out(r: Recommendation) -> RecommendationOut:
    return RecommendationOut(
        id=r.id, name=r.name, status=r.status, params=r.params or {}, result=r.result or {},
        error=r.error, created_at=r.created_at, approved_by=r.approved_by, approved_at=r.approved_at,
    )


def _get(db: Session, rec_id: int) -> Recommendation:
    r = db.get(Recommendation, rec_id)
    if r is None:
        raise HTTPException(status_code=404, detail=f"recommendation {rec_id} not found")
    return r


@router.post("", response_model=RecommendationOut, status_code=201)
def create_recommendation(body: RecommendationRequest | None = None, db: Session = Depends(get_db)):
    body = body or RecommendationRequest()
    return _out(run_recommendation(db, body.model_dump()))


@router.get("", response_model=list[RecommendationSummary])
def list_recommendations(db: Session = Depends(get_db)):
    rows = db.execute(select(Recommendation).order_by(Recommendation.id.desc())).scalars()
    return [
        RecommendationSummary(
            id=r.id, name=r.name, status=r.status, created_at=r.created_at,
            metrics=(r.result or {}).get("metrics"), error=r.error,
            approved_by=r.approved_by, approved_at=r.approved_at,
        )
        for r in rows
    ]


@router.get("/{rec_id}", response_model=RecommendationOut)
def get_recommendation(rec_id: int, db: Session = Depends(get_db)):
    return _out(_get(db, rec_id))


@router.delete("/{rec_id}", status_code=204)
def delete_recommendation(rec_id: int, db: Session = Depends(get_db)):
    db.delete(_get(db, rec_id))
    db.commit()
    return Response(status_code=204)


@router.post("/{rec_id}/approve", response_model=RecommendationOut)
def approve_recommendation(rec_id: int, request: Request, db: Session = Depends(get_db)):
    """Mark a completed recommendation as approved (admin). Idempotent: re-approving keeps the first approval."""
    r = _get(db, rec_id)
    if r.status != "completed":
        raise HTTPException(status_code=409, detail=f"recommendation {rec_id} has status {r.status}")
    if r.approved_at is None:
        p = current_principal(request)
        r.approved_by = p.actor if p else "anonymous"
        r.approved_at = datetime.now(timezone.utc)
        db.commit()
        record(request, "recommendation.approve", rec_id, {"name": r.name})
    return _out(r)


@router.get("/{rec_id}/firewall-rules")
def get_firewall_rules(
    rec_id: int,
    format: str = Query("json", pattern="^(json|csv|iptables|nftables|paloalto|fortigate|cisco-asa|labels|aerleon)$"),
    aerleon_targets: str | None = Query(
        None, description="aerleon format: comma-separated Aerleon targets (default cisco,juniper,arista)"
    ),
    db: Session = Depends(get_db),
):
    r = _get(db, rec_id)
    if r.status != "completed":
        raise HTTPException(status_code=409, detail=f"recommendation {rec_id} has status {r.status}: {r.error}")
    rules = (r.result or {}).get("firewall_rules") or []
    if format == "json":
        return rules
    if format == "aerleon":
        return aerleon_response(rules, re.sub(r"[^A-Za-z0-9_.-]+", "-", r.name).strip("-") or "recommendation", aerleon_targets, lambda slug: f"{slug}-{rec_id}-aerleon.zip")
    media, ext = firewall.FORMAT_INFO[format]
    body = firewall.render(rules, format)
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", r.name).strip("-") or "recommendation"
    filename = f"{slug}-{rec_id}-{format}.{ext}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if format == "csv":
        return Response(content=body, media_type="text/csv", headers=headers)
    return PlainTextResponse(content=body, media_type=media, headers=headers)
