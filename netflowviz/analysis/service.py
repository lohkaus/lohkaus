"""Glue: graph -> optimizer -> (optional) AI refinement -> firewall rules -> stored Recommendation."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Recommendation, SegmentationPolicy
from . import ai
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
}


def load_policies(db: Session) -> list[dict[str, Any]]:
    rows = db.execute(
        # ``== True`` (not ``.is_(True)``): T-SQL has no ``IS 1``.
        select(SegmentationPolicy).where(SegmentationPolicy.enabled == True).order_by(SegmentationPolicy.id)  # noqa: E712
    ).scalars()
    return [{"name": p.name, "kind": p.kind, "params": p.params or {}, "enabled": p.enabled} for p in rows]


def compute_result(
    graph: dict[str, Any],
    policies: list[dict[str, Any]],
    params: dict[str, Any],
    ai_client: Any = None,
) -> dict[str, Any]:
    """Pure pipeline (no DB): optimizer -> AI -> firewall. Raises OptimizerError on bad input."""
    problem = Problem(graph, policies, params)
    layout = problem.solve()
    outcome = ai.refine(
        problem, layout, use_ai=bool(params.get("use_ai", True)), client=ai_client,
        model=params.get("ai_model") or None,
    )
    result = problem.finalize(outcome.layout, outcome.names, outcome.rationales)
    result["ai"] = outcome.block
    result["graph_summary"] = {
        "level": graph.get("level"),
        "nodes": len(graph.get("nodes", [])),
        "edges": len(graph.get("edges", [])),
    }
    return result


def run_recommendation(db: Session, params: dict[str, Any] | Any, ai_client: Any = None) -> Recommendation:
    """Build the graph from the DB, run the pipeline and persist a Recommendation row.

    Never raises for analysis errors: the row is stored with status ``failed`` and ``error`` set.
    """
    if hasattr(params, "model_dump"):
        params = params.model_dump()
    p = {**DEFAULT_PARAMS, **{k: v for k, v in dict(params or {}).items() if v is not None or k == "source"}}
    rec = Recommendation(name=p.get("name") or "proposal", params=p, status="completed", result={})
    try:
        from ..services.graph import build_graph

        graph = build_graph(
            db,
            level=p["level"],
            action="all" if p.get("include_deny") else "allow",
            min_connections=int(p.get("min_connections") or 0),
            source=p.get("source"),
            include_external=True,
        )
        rec.result = compute_result(graph, load_policies(db), p, ai_client=ai_client)
    except (OptimizerError, ValueError) as exc:
        rec.status, rec.error = "failed", str(exc)
    except Exception as exc:  # noqa: BLE001 - store the failure instead of a 500
        log.exception("recommendation failed")
        rec.status, rec.error = "failed", f"{type(exc).__name__}: {exc}"
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec
