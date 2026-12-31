"""Management summary (UI front page): requirement status and security posture of today's production network vs a
planned target (a re-subnet plan or a recommendation), plus production hygiene numbers from the other views.
Requests only read the stored result; ``services/summary.py`` calculates it in the background."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Flow
from ..services import summary as jobs
from ..services.formats import iso
from .common import DB, not_found

router = APIRouter(prefix="/api/v1/summary", tags=["summary"])

Target = Literal["auto", "plan", "recommendation", "none"]
TARGET = Query("auto", description="auto = the newest re-subnet plan, else the approved (or newest) recommendation")
TARGET_ID = Query(None, description="plan or recommendation id (with target=plan|recommendation)")
ENVIRONMENT = Query("auto", description="environment name; all = every environment; auto = production when an environment has "
                                        "such a name, else all")
EMPTY = {"endpoints": None, "without_environment": None, "current": None, "target": None, "requirements": [], "changes": None, "notes": [],
         "disabled_requirements": 0, "hygiene": None}


def _choose(targets: list[dict[str, Any]], target: str, target_id: int | None) -> dict[str, Any] | None:
    if target == "auto":
        return jobs.default_target(targets)
    if target == "none":
        return None
    if target_id is None:
        raise HTTPException(422, f"target={target} needs target_id")
    chosen = next((t for t in targets if t["type"] == target and t["id"] == target_id), None)
    if chosen is None:
        raise not_found(target, target_id)
    return chosen


def _choose_environment(names: list[str], environment: str) -> str | None:
    if environment in ("auto", ""):
        return jobs.default_environment(names)
    if environment == "all":
        return None
    chosen = next((n for n in names if n.casefold() == environment.casefold()), None)
    if chosen is None:
        raise HTTPException(404, f"environment {environment} not found")
    return chosen


def _job(db: Session, key: str) -> dict[str, Any]:
    row = jobs.get_row(db, key)
    flows = db.scalar(select(func.count()).select_from(Flow)) or 0
    return {"status": row.status if row else "none", "calculated_at": iso(row.calculated_at) if row else None,
            "started_at": iso(row.started_at) if row else None, "seconds": row.seconds if row else None,
            "error": row.error if row and row.status == "failed" else None, "flows": flows,
            "flows_calculated": (row.data or {}).get("flows") if row and row.result else None}


def _wake(request: Request) -> None:
    worker = getattr(request.app.state, "summary_worker", None)
    if worker is not None:
        worker.wake()


@router.get("")
def get_summary(request: Request, target: Target = TARGET, target_id: int | None = TARGET_ID, environment: str = ENVIRONMENT, db: Session = DB) -> dict[str, Any]:
    """Requirement status and security posture of today's network vs a planned target, for managers.

    Returns the last calculated result; ``job`` says when that was and whether a new calculation runs."""
    targets = jobs.list_targets(db)
    chosen = _choose(targets, target, target_id)
    environments = jobs.list_environments(db)
    env = _choose_environment(environments, environment)
    key = jobs.target_key(chosen, env)
    default = jobs.target_key(jobs.default_target(targets), jobs.default_environment(environments))
    # only the default target is kept up to date in the background, others when somebody looks at them
    if get_settings().summary_auto and key != default and jobs.is_due(db, key):
        jobs.enqueue(db, key)
        _wake(request)
    row = jobs.get_row(db, key)
    return {**EMPTY, **((row.result if row else None) or {}), "target_info": chosen, "targets": targets,
            "environment": env, "environments": environments, "job": _job(db, key)}


@router.post("/recalculate", status_code=202)
def recalculate(request: Request, target: Target = TARGET, target_id: int | None = TARGET_ID, environment: str = ENVIRONMENT,
                db: Session = DB) -> dict[str, Any]:
    """Calculate the summary again in the background (admins). Returns the job; poll ``GET /api/v1/summary``."""
    env = _choose_environment(jobs.list_environments(db), environment)
    key = jobs.target_key(_choose(jobs.list_targets(db), target, target_id), env)
    jobs.enqueue(db, key)
    _wake(request)
    return _job(db, key)
