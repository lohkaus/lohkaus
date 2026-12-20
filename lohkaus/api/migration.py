"""Phased migration plan for a recommendation (see ``analysis/migration.py``).

The plan is stored inside the recommendation result under ``migration_plan`` (regenerating
replaces it).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import migration
from ..analysis.service import load_policies
from ..db import get_db
from ..models import Application, Endpoint, Recommendation

router = APIRouter(prefix="/api/v1/recommendations", tags=["migration"])

PLAN_KEY = "migration_plan"


class MigrationPlanRequest(BaseModel):
    max_apps_per_wave: int = Field(5, ge=1, le=1000, description="Applications moved per wave")
    max_endpoints_per_wave: int = Field(50, ge=1, le=100000, description="Endpoints re-addressed per wave")
    strategy: Literal["risk"] = "risk"
    infrastructure_last: bool = Field(True, description="Move shared infrastructure (DNS, LDAP, syslog...) in dedicated final waves")
    risk_window: float = Field(10.0, ge=0, le=1000, description="How much riskier a coupled unit may be to join a wave")
    order: list[str] = Field(default_factory=list, max_length=1000, description="Applications to move first, in this order")
    exclude: list[str] = Field(default_factory=list, max_length=1000, description="Applications that stay on their current addresses")
    use_ai: bool = Field(False, description="Ask the configured AI backend to review the wave ordering")
    ai_model: str | None = Field(None, max_length=200, pattern=r"^[A-Za-z0-9._:/@+-]+$")


def _rec(db: Session, rec_id: int) -> Recommendation:
    r = db.get(Recommendation, rec_id)
    if r is None:
        raise HTTPException(status_code=404, detail=f"recommendation {rec_id} not found")
    if r.status != "completed":
        raise HTTPException(status_code=409, detail=f"recommendation {rec_id} has status {r.status}: {r.error}")
    return r


def _plan(db: Session, rec_id: int) -> tuple[Recommendation, dict[str, Any]]:
    r = _rec(db, rec_id)
    plan = (r.result or {}).get(PLAN_KEY)
    if not plan:
        raise HTTPException(status_code=404, detail=f"recommendation {rec_id} has no migration plan yet (POST one)")
    return r, plan


def generate_for(db: Session, r: Recommendation, options: dict[str, Any], ai_client: Any = None) -> dict[str, Any]:
    from ..services.graph import build_graph

    p = r.params or {}
    graph = build_graph(
        db,
        level=p.get("level") or "application",
        action="all" if p.get("include_deny") else "allow",
        min_connections=int(p.get("min_connections") or 0),
        source=p.get("source"),
        include_external=True,
        facets=False,
    )
    app_meta = {
        name: {"criticality": crit, "owner": owner}
        for name, crit, owner in db.execute(select(Application.name, Application.criticality, Application.owner))
    }
    endpoint_info = {
        ip: {"hostname": host, "subnet": subnet}
        for ip, host, subnet in db.execute(select(Endpoint.ip, Endpoint.hostname, Endpoint.current_subnet))
    }
    plan = migration.generate(r.result or {}, graph, load_policies(db), options, app_meta, endpoint_info, ai_client)
    plan["recommendation_id"] = r.id
    plan["generated_at"] = datetime.now(timezone.utc).isoformat()
    return plan


@router.post("/{rec_id}/migration-plan", status_code=201)
def create_migration_plan(rec_id: int, body: MigrationPlanRequest | None = None, db: Session = Depends(get_db)):
    r = _rec(db, rec_id)
    body = body or MigrationPlanRequest()
    try:
        plan = generate_for(db, r, body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    r.result = {**(r.result or {}), PLAN_KEY: plan}  # new dict so the JSON column is flagged dirty
    db.commit()
    return plan


@router.get("/{rec_id}/migration-plan")
def get_migration_plan(rec_id: int, db: Session = Depends(get_db)):
    return _plan(db, rec_id)[1]


def _filename(r: Recommendation, ext: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", r.name or "").strip("-") or "recommendation"
    return f"{slug}-{r.id}-migration-plan.{ext}"


@router.get("/{rec_id}/migration-plan.md", response_class=PlainTextResponse)
def get_migration_plan_markdown(rec_id: int, db: Session = Depends(get_db)):
    r, plan = _plan(db, rec_id)
    body = migration.render_markdown(plan, title=f"Migration plan - {r.name} (#{r.id})")
    return PlainTextResponse(body, media_type="text/markdown",
                             headers={"Content-Disposition": f'attachment; filename="{_filename(r, "md")}"'})


@router.get("/{rec_id}/migration-plan.csv")
def get_migration_plan_csv(rec_id: int, db: Session = Depends(get_db)):
    r, plan = _plan(db, rec_id)
    return Response(content=migration.render_csv(plan), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{_filename(r, "csv")}"'})
