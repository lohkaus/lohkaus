"""Management summary (UI front page): requirement status and security posture of today's production network vs a
planned target (a re-subnet plan or a recommendation), plus production hygiene numbers from the other views.
See ``analysis/summary.py``."""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..analysis import risk
from ..analysis.plans import PlanError
from ..analysis.service import dedicated_zone_policies
from ..analysis.summary import summarize
from ..config import get_settings
from ..models import Endpoint, Recommendation, RulesetAnalysis, SegmentationPolicy, SubnetPlan
from ..services.formats import iso
from ..services.graph import build_graph
from .common import DB, not_found

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/summary", tags=["summary"])


def _targets(db: Session) -> list[dict[str, Any]]:
    plans = db.scalars(select(SubnetPlan).order_by(SubnetPlan.updated_at.desc(), SubnetPlan.id.desc())).all()  # SQL Server allows one open result
    recs = db.scalars(select(Recommendation).where(Recommendation.status == "completed").order_by(Recommendation.id.desc()))
    return ([{"type": "plan", "id": p.id, "name": p.name, "updated_at": iso(p.updated_at or p.created_at)} for p in plans]
            + [{"type": "recommendation", "id": r.id, "name": r.name, "approved": bool(r.approved_at),
                "updated_at": iso(r.approved_at or r.created_at)} for r in recs])


def _default_target(targets: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The newest re-subnet plan; without plans, the approved (else newest) recommendation."""
    plans = [t for t in targets if t["type"] == "plan"]
    if plans:
        return plans[0]
    recs = [t for t in targets if t["type"] == "recommendation"]
    return next((t for t in recs if t.get("approved")), recs[0] if recs else None)


def _hygiene(db: Session, graph: dict[str, Any]) -> dict[str, Any]:
    """Production numbers from the other views; each block is None when its data is missing or fails."""
    out: dict[str, Any] = {}
    internal = db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.external == False)) or 0  # noqa: E712
    unmapped = db.scalar(select(func.count()).select_from(Endpoint).where(
        Endpoint.application_id.is_(None), Endpoint.external == False)) or 0  # noqa: E712
    out["inventory"] = {"endpoints": int(internal), "unmapped": int(unmapped),
                        "mapped_ratio": round(1 - unmapped / internal, 4) if internal else None}
    try:
        from .risk import _findings

        vulns = risk.vuln_summary(_findings(db))
        hosts = risk.host_scores(graph, vulns, risk.risky_crossings(graph, vulns))
        out["risk"] = {"hosts_scored": len(hosts), "hosts_high_risk": sum(1 for h in hosts if h["score"] >= 60),
                       "vulnerable_hosts": len(vulns)}
    except Exception:  # noqa: BLE001 - informational
        log.exception("summary: risk")
        out["risk"] = None
    try:
        from .exposure import _analysis

        ex = _analysis(db)["summary"]
        out["exposure"] = None if not (ex["public_ips"] or ex["services"]) else {
            "public_ips": ex["public_ips"], "services": ex["services"], "open_vulns": ex["vulns"],
            "findings_high": ex["high"], "findings": ex["findings"], "risky_services": ex["risky"]}
    except Exception:  # noqa: BLE001
        log.exception("summary: exposure")
        out["exposure"] = None
    out["egress"] = None
    if get_settings().egress_enabled:
        try:
            from ..analysis import egress

            eg = egress.analyze(db, limit=1)["summary"]
            out["egress"] = None if not eg["destinations"] else {
                "destinations": eg["destinations"], "unapproved": eg["by_status"].get("unapproved", 0),
                "denied": eg["by_status"].get("denied", 0), "allowed": eg["by_status"].get("allowed", 0)}
        except Exception:  # noqa: BLE001
            log.exception("summary: egress")
    try:
        latest = db.execute(select(func.max(RulesetAnalysis.id)).group_by(RulesetAnalysis.ruleset_id)).scalars().all()
        rows = [db.get(RulesetAnalysis, i).summary or {} for i in latest]
        out["rules"] = None if not rows else {
            "rulesets": len(rows), "rules": sum(int(s.get("rules") or 0) for s in rows),
            "unused": sum(int(s.get("unused") or 0) for s in rows),
            "broad_high": sum(int(s.get("broad_high") or 0) for s in rows),
            "shadowed": sum(int(s.get("shadowed") or 0) for s in rows)}
    except Exception:  # noqa: BLE001
        log.exception("summary: rules")
        out["rules"] = None
    return out


@router.get("")
def get_summary(
    target: Literal["auto", "plan", "recommendation", "none"] = Query(
        "auto", description="auto = the newest re-subnet plan, else the approved (or newest) recommendation"),
    target_id: int | None = Query(None, description="plan or recommendation id (with target=plan|recommendation)"),
    db: Session = DB,
) -> dict[str, Any]:
    """Requirement status and security posture of today's network vs a planned target, for managers."""
    targets = _targets(db)
    chosen: dict[str, Any] | None
    if target == "auto":
        chosen = _default_target(targets)
    elif target == "none":
        chosen = None
    else:
        if target_id is None:
            raise HTTPException(422, f"target={target} needs target_id")
        chosen = next((t for t in targets if t["type"] == target and t["id"] == target_id), None)
        if chosen is None:
            raise not_found(target, target_id)

    graph = build_graph(db, level="endpoint", action="allow", include_external=True, facets=False)
    policies = [{"name": p.name, "kind": p.kind, "params": p.params or {}, "enabled": p.enabled,
                 "description": p.description}
                for p in db.scalars(select(SegmentationPolicy).order_by(SegmentationPolicy.id))] + dedicated_zone_policies(db)
    plan = rec = None
    if chosen and chosen["type"] == "plan":
        p = db.get(SubnetPlan, chosen["id"])
        plan = {"name": p.name, "base_cidr": p.base_cidr or "10.0.0.0/16", "subnets": list(p.subnets or []),
                "assignments": dict(p.assignments or {})}
    elif chosen:
        rec = db.get(Recommendation, chosen["id"]).result or {}
    try:
        out = summarize(graph, policies, plan=plan, recommendation=rec)
    except PlanError as exc:
        raise HTTPException(422, f"plan {chosen['id'] if chosen else ''}: {exc}") from exc
    out["disabled_requirements"] = sum(1 for p in policies if not p["enabled"])
    out["target_info"] = chosen
    out["targets"] = targets
    out["hygiene"] = _hygiene(db, graph)
    return out
