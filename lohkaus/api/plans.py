"""Subnet plans: user-driven re-subnetting, compared with the current subnets and a recommendation.

See ``analysis/plans.py`` for the plan format and how layouts are evaluated.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import firewall
from .common import aerleon_response
from ..analysis.plans import PlanError, compare, plan_layout, endpoint_index, seed_plan
from ..analysis.service import load_policies
from ..auth import current_principal
from ..db import get_db
from ..models import Recommendation, SubnetPlan

router = APIRouter(prefix="/api/v1/plans", tags=["plans"])

MAX_SUBNETS = 2000
MAX_ASSIGNMENTS = 100000


class PlanSubnet(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    cidr: str | None = Field(None, max_length=64)
    zone: str | None = Field(None, max_length=64)
    environment: str | None = Field(None, max_length=64)
    description: str | None = Field(None, max_length=2000)

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("cidr", "zone", "environment")
    @classmethod
    def _blank_none(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class PlanBody(BaseModel):
    name: str | None = Field(None, max_length=200)
    description: str | None = Field(None, max_length=4000)
    base_cidr: str | None = Field(None, max_length=64)
    recommendation_id: int | None = None
    subnets: list[PlanSubnet] | None = Field(None, max_length=MAX_SUBNETS)
    assignments: dict[str, str] | None = None

    @field_validator("assignments")
    @classmethod
    def _keys(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        if v is None:
            return v
        if len(v) > MAX_ASSIGNMENTS:
            raise ValueError(f"at most {MAX_ASSIGNMENTS} assignments")
        bad = [k for k in v if not (k.startswith("app:") or k.startswith("ip:"))]
        if bad:
            raise ValueError(f"assignment keys must start with app: or ip: ({bad[0]!r})")
        return {k: s for k, s in v.items() if s}


class PlanCreate(PlanBody):
    name: str = Field("my plan", min_length=1, max_length=200)
    seed: Literal["current", "recommendation", "empty"] = Field(
        "current",
        description="current = today's subnets, nothing moved; recommendation = copy recommendation_id's layout; empty",
    )


class CompareRequest(BaseModel):
    plan: PlanBody
    recommendation_id: int | None = None


class PlanOut(BaseModel):
    id: int
    name: str
    description: str | None
    base_cidr: str
    recommendation_id: int | None
    seed: str | None
    subnets: list[dict[str, Any]]
    assignments: dict[str, str]
    created_by: str | None
    created_at: datetime | None
    updated_at: datetime | None


class PlanSummary(BaseModel):
    id: int
    name: str
    recommendation_id: int | None
    seed: str | None
    subnet_count: int
    assignment_count: int
    created_by: str | None
    updated_at: datetime | None


def _out(p: SubnetPlan) -> PlanOut:
    return PlanOut(
        id=p.id, name=p.name, description=p.description, base_cidr=p.base_cidr, recommendation_id=p.recommendation_id,
        seed=p.seed, subnets=list(p.subnets or []), assignments=dict(p.assignments or {}), created_by=p.created_by,
        created_at=p.created_at, updated_at=p.updated_at,
    )


def _get(db: Session, plan_id: int) -> SubnetPlan:
    p = db.get(SubnetPlan, plan_id)
    if p is None:
        raise HTTPException(status_code=404, detail=f"plan {plan_id} not found")
    return p


def _graph(db: Session) -> dict[str, Any]:
    from ..services.graph import build_graph

    return build_graph(db, level="endpoint", action="allow", include_external=True, facets=False)


def _recommendation(db: Session, rec_id: int | None, strict: bool = False) -> Recommendation | None:
    if not rec_id:
        return None
    r = db.get(Recommendation, rec_id)
    if r is None or r.status != "completed":
        if strict:
            raise HTTPException(status_code=404 if r is None else 409,
                                detail=f"recommendation {rec_id} {'not found' if r is None else 'did not complete'}")
        return None
    return r


def _plan_dict(p: SubnetPlan | None, body: PlanBody | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if p is not None:
        out = {"name": p.name, "base_cidr": p.base_cidr, "subnets": list(p.subnets or []),
               "assignments": dict(p.assignments or {}), "recommendation_id": p.recommendation_id}
    if body is not None:
        data = body.model_dump(exclude_unset=True)
        if "subnets" in data and data["subnets"] is not None:
            data["subnets"] = [s.model_dump() if hasattr(s, "model_dump") else s for s in body.subnets or []]
        out.update({k: v for k, v in data.items() if v is not None or k == "recommendation_id"})
    out.setdefault("base_cidr", "10.0.0.0/16")
    out.setdefault("subnets", [])
    out.setdefault("assignments", {})
    return out


def _validate(db: Session, plan: dict[str, Any], graph: dict[str, Any] | None = None) -> None:
    try:
        plan_layout(endpoint_index(graph if graph is not None else _graph(db)), plan)
    except PlanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _compare(db: Session, plan: dict[str, Any], rec_id: int | None) -> dict[str, Any]:
    rec = _recommendation(db, rec_id)
    try:
        out = compare(_graph(db), load_policies(db), plan, rec.result if rec else None)
    except PlanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    out["recommendation"] = {"id": rec.id, "name": rec.name} if rec else None
    # full rule lists only for the plan (the others are summarised by their metrics)
    for label in ("current", "recommendation"):
        if out["layouts"].get(label):
            out["layouts"][label].pop("firewall_rules", None)
    return out


@router.get("", response_model=list[PlanSummary])
def list_plans(db: Session = Depends(get_db)):
    rows = db.execute(select(SubnetPlan).order_by(SubnetPlan.id.desc())).scalars()
    return [
        PlanSummary(id=p.id, name=p.name, recommendation_id=p.recommendation_id, seed=p.seed,
                    subnet_count=len(p.subnets or []), assignment_count=len(p.assignments or {}),
                    created_by=p.created_by, updated_at=p.updated_at)
        for p in rows
    ]


@router.post("", response_model=PlanOut, status_code=201)
def create_plan(request: Request, body: PlanCreate | None = None, db: Session = Depends(get_db)):
    body = body or PlanCreate()
    graph = _graph(db)
    rec = _recommendation(db, body.recommendation_id, strict=body.seed == "recommendation")
    if body.seed == "recommendation" and rec is None:
        raise HTTPException(status_code=422, detail="seed 'recommendation' needs recommendation_id")
    seeded = seed_plan(graph, body.seed, rec.result if rec else None)
    plan = {
        "base_cidr": body.base_cidr or ((rec.params or {}).get("base_cidr") if rec else None) or "10.0.0.0/16",
        "subnets": [s.model_dump() for s in body.subnets] if body.subnets is not None else seeded["subnets"],
        "assignments": body.assignments if body.assignments is not None else seeded["assignments"],
    }
    _validate(db, plan, graph)
    p = current_principal(request)
    row = SubnetPlan(
        name=body.name, description=body.description, base_cidr=plan["base_cidr"],
        recommendation_id=rec.id if rec else body.recommendation_id, seed=body.seed,
        subnets=plan["subnets"], assignments=plan["assignments"], created_by=p.actor if p else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _out(row)


@router.post("/compare")
def compare_unsaved(body: CompareRequest, request: Request, db: Session = Depends(get_db)):
    """Evaluate an unsaved plan (live preview while editing). Read-only: viewers may call it, not audited."""
    request.state.audited = True
    plan = _plan_dict(None, body.plan)
    return _compare(db, plan, body.recommendation_id if body.recommendation_id is not None else plan.get("recommendation_id"))


@router.get("/{plan_id}", response_model=PlanOut)
def get_plan(plan_id: int, db: Session = Depends(get_db)):
    return _out(_get(db, plan_id))


@router.put("/{plan_id}", response_model=PlanOut)
def update_plan(plan_id: int, body: PlanBody, db: Session = Depends(get_db)):
    p = _get(db, plan_id)
    plan = _plan_dict(p, body)
    _validate(db, plan)
    if body.name is not None:
        p.name = body.name
    if "description" in body.model_fields_set:
        p.description = body.description
    p.base_cidr = plan["base_cidr"]
    if "recommendation_id" in body.model_fields_set:
        p.recommendation_id = body.recommendation_id
    p.subnets = plan["subnets"]
    p.assignments = plan["assignments"]
    db.commit()
    db.refresh(p)
    return _out(p)


@router.delete("/{plan_id}", status_code=204)
def delete_plan(plan_id: int, db: Session = Depends(get_db)):
    db.delete(_get(db, plan_id))
    db.commit()
    return Response(status_code=204)


@router.get("/{plan_id}/compare")
def compare_plan(plan_id: int, recommendation_id: int | None = Query(None), db: Session = Depends(get_db)):
    """Current subnets vs the recommendation vs this plan, on the same endpoint-level flow graph."""
    p = _get(db, plan_id)
    return _compare(db, _plan_dict(p), recommendation_id if recommendation_id is not None else p.recommendation_id)


@router.get("/{plan_id}/firewall-rules")
def plan_firewall_rules(
    plan_id: int,
    format: str = Query("json", pattern="^(json|csv|iptables|nftables|paloalto|fortigate|cisco-asa|labels|aerleon)$"),
    aerleon_targets: str | None = Query(
        None, description="aerleon format: comma-separated Aerleon targets (default cisco,juniper,arista)"
    ),
    db: Session = Depends(get_db),
):
    p = _get(db, plan_id)
    try:
        res = compare(_graph(db), load_policies(db), _plan_dict(p))
    except PlanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    rules = res["layouts"]["plan"]["firewall_rules"]
    if format == "json":
        return rules
    if format == "aerleon":
        return aerleon_response(rules, re.sub(r"[^A-Za-z0-9_.-]+", "-", p.name).strip("-") or "plan", aerleon_targets, lambda slug: f"{slug}-plan-{plan_id}-aerleon.zip")
    media, ext = firewall.FORMAT_INFO[format]
    body = firewall.render(rules, format)
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", p.name).strip("-") or "plan"
    headers = {"Content-Disposition": f'attachment; filename="{slug}-plan-{plan_id}-{format}.{ext}"'}
    if format == "csv":
        return Response(content=body, media_type="text/csv", headers=headers)
    return PlainTextResponse(content=body, media_type=media, headers=headers)
