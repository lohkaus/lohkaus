"""Glue: graph -> optimizer -> (optional) AI refinement -> firewall rules -> stored Recommendation."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Application, Recommendation, SegmentationPolicy
from . import ai, risk
from .optimizer import OptimizerError, Problem

log = logging.getLogger(__name__)

DEFAULT_PARAMS: dict[str, Any] = {
    "name": "proposal",
    "base_cidr": "10.0.0.0/16",
    "level": "application",
    "max_hosts_per_subnet": 250,
    "min_prefix": 28,
    "headroom": 0.5,
    "use_ai": True,
    "include_deny": False,
    "min_connections": 0,
    "source": None,
    "ai_model": None,
    "core_services": "auto",
}


@dataclass
class ExternalReview:
    """A review written outside the server: ``via`` is ``mcp`` or ``paste``; ``model`` labels the ``ai`` block."""

    proposal: ai.Proposal
    via: str = "chat"
    model: str = "AI chat"


def normalize_params(params: dict[str, Any] | Any) -> dict[str, Any]:
    if hasattr(params, "model_dump"):
        params = params.model_dump()
    return {**DEFAULT_PARAMS, **{k: v for k, v in dict(params or {}).items() if v is not None or k == "source"}}


def build_recommendation_graph(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    from ..services.graph import build_graph

    return build_graph(
        db,
        level=p["level"],
        action="all" if p.get("include_deny") else "allow",
        min_connections=int(p.get("min_connections") or 0),
        source=p.get("source"),
        include_external=True,
    )


def review_context(db: Session, params: dict[str, Any]) -> dict[str, Any]:
    """What the AI review sees for ``params``: the optimizer's proposal and the environment, as JSON.

    Used by the MCP endpoint and the copy/paste prompt; a proposal written from it is submitted with
    ``run_recommendation(..., review=ExternalReview(...))``, which re-runs the (deterministic) optimizer."""
    p = normalize_params(params)
    problem = Problem(build_recommendation_graph(db, p), load_policies(db), p)
    layout = problem.solve()
    return ai.build_summary(problem, layout, problem.name_groups(layout))


def dedicated_zone_policies(db: Session) -> list[dict[str, Any]]:
    """The applications marked "requires a dedicated zone" (Inventory) as one policy; empty when none is."""
    apps = list(db.scalars(
        select(Application.name).where(Application.dedicated_zone == True).order_by(Application.name)  # noqa: E712
    ))
    if not apps:
        return []
    return [{"name": "Dedicated zones", "kind": "dedicated_zone", "params": {"applications": apps}, "enabled": True,
             "description": "Applications marked in the inventory as requiring a dedicated zone"}]


def load_policies(db: Session) -> list[dict[str, Any]]:
    rows = db.execute(
        # ``== True`` (not ``.is_(True)``): T-SQL has no ``IS 1``.
        select(SegmentationPolicy).where(SegmentationPolicy.enabled == True).order_by(SegmentationPolicy.id)  # noqa: E712
    ).scalars()
    return [{"name": p.name, "kind": p.kind, "params": p.params or {}, "enabled": p.enabled} for p in rows] + dedicated_zone_policies(db)


def compute_result(
    graph: dict[str, Any],
    policies: list[dict[str, Any]],
    params: dict[str, Any],
    ai_client: Any = None,
    review: ExternalReview | None = None,
) -> dict[str, Any]:
    """Pure pipeline (no DB): optimizer -> AI -> firewall. Raises OptimizerError on bad input.

    ``review``: a proposal written in an AI chat (MCP or copy/paste) instead of calling the AI backend."""
    problem = Problem(graph, policies, params)
    layout = problem.solve()
    if review is not None:
        outcome = ai.refine(problem, layout, proposal=review.proposal, provider=review.via, model=review.model)
    else:
        outcome = ai.refine(
            problem, layout, use_ai=bool(params.get("use_ai", True)), client=ai_client,
            model=params.get("ai_model") or None,
        )
    result = problem.finalize(outcome.layout, outcome.names, outcome.rationales)
    result["ai"] = outcome.block
    try:
        result["risk"] = risk.recommendation_risk(graph, result)
    except Exception:  # noqa: BLE001 - risk metrics are informational; never fail the recommendation
        log.exception("risk metrics failed")
    result["graph_summary"] = {
        "level": graph.get("level"),
        "nodes": len(graph.get("nodes", [])),
        "edges": len(graph.get("edges", [])),
    }
    return result


def run_recommendation(
    db: Session, params: dict[str, Any] | Any, ai_client: Any = None, review: ExternalReview | None = None,
) -> Recommendation:
    """Build the graph from the DB, run the pipeline and persist a Recommendation row.

    Never raises for analysis errors: the row is stored with status ``failed`` and ``error`` set.
    """
    p = normalize_params(params)
    rec = Recommendation(name=p.get("name") or "proposal", params=p, status="completed", result={})
    try:
        graph = build_recommendation_graph(db, p)
        rec.result = compute_result(graph, load_policies(db), p, ai_client=ai_client, review=review)
    except (OptimizerError, ValueError) as exc:
        rec.status, rec.error = "failed", str(exc)
    except Exception as exc:  # noqa: BLE001 - store the failure instead of a 500
        log.exception("recommendation failed")
        rec.status, rec.error = "failed", f"{type(exc).__name__}: {exc}"
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec
