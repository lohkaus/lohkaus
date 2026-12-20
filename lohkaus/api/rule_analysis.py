"""Existing firewall rulesets: import, list, analyse against observed flows, CSV export."""

from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..analysis.rule_analysis import (
    DEFAULT_BROAD_PORT_THRESHOLD,
    FINDING_FIELDS,
    analyze,
    findings_rows,
    load_flows,
)
from ..analysis.rulesets import VENDORS, Rule, RulesetError, normalize_vendor, parse_ruleset
from ..models import Flow, Ruleset, RulesetAnalysis
from .common import DB, iso, not_found

router = APIRouter(prefix="/api/v1/rulesets", tags=["rulesets"])

MAX_RULESET_BYTES = 20 * 1024 * 1024


def ruleset_out(rs: Ruleset, latest: RulesetAnalysis | None = None, with_rules: bool = False) -> dict[str, Any]:
    out = {"id": rs.id, "name": rs.name, "vendor": rs.vendor, "device": rs.device, "source": rs.source,
           "filename": rs.filename, "size": rs.size, "sha256": rs.sha256, "rule_count": rs.rule_count,
           "warning_count": len(rs.warnings or []), "meta": rs.meta or {}, "created_at": iso(rs.created_at),
           "latest_analysis": ({"id": latest.id, "created_at": iso(latest.created_at), "summary": latest.summary}
                               if latest else None)}
    if with_rules:
        out["rules"] = rs.rules or []
        out["warnings"] = rs.warnings or []
    return out


def _latest(db: Session, ruleset_id: int) -> RulesetAnalysis | None:
    return db.scalar(select(RulesetAnalysis).where(RulesetAnalysis.ruleset_id == ruleset_id)
                     .order_by(RulesetAnalysis.id.desc()).limit(1))


def _get(db: Session, ruleset_id: int) -> Ruleset:
    rs = db.get(Ruleset, ruleset_id)
    if rs is None:
        raise not_found("ruleset", ruleset_id)
    return rs


@router.post("/import", status_code=201)
async def import_ruleset(
    request: Request,
    name: str | None = Query(None, max_length=200),
    vendor: str = Query("auto", description="auto | " + " | ".join(VENDORS)),
    device: str | None = Query(None, max_length=200, description="device name as in flow records (Flow.device)"),
    source: str | None = Query(None, max_length=200, description="default flow source to analyse against"),
    db: Session = DB,
) -> dict:
    """Import a configuration export: multipart field ``file`` or the raw request body (max 20 MB).

    Form fields ``name``, ``vendor``, ``device``, ``source`` are accepted as alternatives to the query
    parameters in multipart uploads.
    """
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_RULESET_BYTES + 64 * 1024:
        raise HTTPException(status_code=413, detail=f"ruleset larger than {MAX_RULESET_BYTES // (1024 * 1024)} MB")
    filename: str | None = None
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename = upload.filename
        data = await upload.read(MAX_RULESET_BYTES + 1)
        name = name or _form_str(form, "name")
        vendor = _form_str(form, "vendor") or vendor
        device = device or _form_str(form, "device")
        source = source or _form_str(form, "source")
    else:
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_RULESET_BYTES:
                break
    if len(data) > MAX_RULESET_BYTES:
        raise HTTPException(status_code=413, detail=f"ruleset larger than {MAX_RULESET_BYTES // (1024 * 1024)} MB")
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    try:
        parsed = await run_in_threadpool(parse_ruleset, text, normalize_vendor(vendor), device or None)
    except RulesetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not parsed.rules:
        raise HTTPException(status_code=422, detail={"message": f"no rules found in {parsed.vendor} ruleset",
                                                     "warnings": parsed.warnings[:20]})
    rs = Ruleset(
        name=(name or filename or f"{parsed.vendor} ruleset").strip()[:200], vendor=parsed.vendor,
        device=(device or parsed.device or None), source=source or None, filename=filename, size=len(data),
        sha256=hashlib.sha256(data).hexdigest(), rule_count=len(parsed.rules),
        rules=[r.to_dict() for r in parsed.rules], warnings=parsed.warnings, meta=parsed.meta,
    )
    db.add(rs)
    db.commit()
    return ruleset_out(rs, with_rules=True)


def _form_str(form, key: str) -> str | None:
    v = form.get(key)
    return v.strip()[:200] if isinstance(v, str) and v.strip() else None


@router.get("")
def list_rulesets(db: Session = DB) -> list[dict]:
    out = []
    for rs in db.scalars(select(Ruleset).order_by(Ruleset.id.desc())):
        out.append(ruleset_out(rs, _latest(db, rs.id)))
    return out


@router.get("/{ruleset_id}")
def get_ruleset(ruleset_id: int, db: Session = DB) -> dict:
    rs = _get(db, ruleset_id)
    return ruleset_out(rs, _latest(db, rs.id), with_rules=True)


@router.delete("/{ruleset_id}", status_code=204)
def delete_ruleset(ruleset_id: int, db: Session = DB) -> Response:
    rs = _get(db, ruleset_id)
    db.execute(delete(RulesetAnalysis).where(RulesetAnalysis.ruleset_id == rs.id))
    db.delete(rs)
    db.commit()
    return Response(status_code=204)


def _parse_dt(v: str | None, field: str) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{field}: invalid ISO-8601 timestamp") from exc
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


@router.post("/{ruleset_id}/analyze")
def analyze_ruleset(
    ruleset_id: int,
    window_days: float | None = Query(None, gt=0, le=3650,
                                      description="window ending at the newest observed flow (default: all data)"),
    since: str | None = Query(None, description="ISO-8601 start (overrides window_days)"),
    until: str | None = Query(None, description="ISO-8601 end"),
    source: str | None = Query(None, description="flow source name (default: the ruleset's source)"),
    device: str | None = Query(None, description="Flow.device filter; default: the ruleset's device when flows "
                                                 "carry it, '*' = all devices"),
    broad_port_threshold: int = Query(DEFAULT_BROAD_PORT_THRESHOLD, ge=1, le=65535),
    aggregate_prefix: int = Query(24, ge=0, le=32, description="aggregate suggested sources to /N (0 = hosts)"),
    db: Session = DB,
) -> dict:
    """Evaluate observed flows against the ruleset; stores and returns the analysis result."""
    rs = _get(db, ruleset_id)
    src_filter = source if source is not None else rs.source
    dev_filter = None
    if device == "*":
        dev_filter = None
    elif device:
        dev_filter = device
    elif rs.device and db.scalar(select(func.count()).select_from(Flow).where(Flow.device == rs.device)):
        dev_filter = rs.device
    t_since, t_until = _parse_dt(since, "since"), _parse_dt(until, "until")
    flows = load_flows(db, source=src_filter or None, device=dev_filter)
    if window_days and not t_since:
        anchor = t_until or max((f["last_seen"] for f in flows if f["last_seen"]), default=None)
        if anchor is not None:
            if anchor.tzinfo is None:
                anchor = anchor.replace(tzinfo=timezone.utc)
            t_since = anchor - timedelta(days=window_days)
    rules = [Rule.from_dict(d) for d in rs.rules or []]
    result = analyze(rules, flows, since=t_since, until=t_until, broad_port_threshold=broad_port_threshold,
                     aggregate_prefix=aggregate_prefix or None, group_policies=(rs.meta or {}).get("policies"))
    params = {"window_days": window_days, "since": since, "until": until, "source": src_filter or None,
              "device": dev_filter, "broad_port_threshold": broad_port_threshold, "aggregate_prefix": aggregate_prefix}
    result["params"].update(params)
    result["ruleset"] = {"id": rs.id, "name": rs.name, "vendor": rs.vendor, "device": rs.device}
    run = RulesetAnalysis(ruleset_id=rs.id, params=params, summary=result["summary"], result=result)
    db.add(run)
    db.commit()
    result["id"], result["created_at"] = run.id, iso(run.created_at)
    return result


def _latest_result(db: Session, ruleset_id: int) -> dict:
    _get(db, ruleset_id)
    run = _latest(db, ruleset_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"ruleset {ruleset_id} has not been analysed yet")
    return {**(run.result or {}), "id": run.id, "created_at": iso(run.created_at)}


@router.get("/{ruleset_id}/analysis")
def get_analysis(ruleset_id: int, db: Session = DB) -> dict:
    return _latest_result(db, ruleset_id)


@router.get("/{ruleset_id}/analysis.csv")
def get_analysis_csv(ruleset_id: int, db: Session = DB) -> Response:
    result = _latest_result(db, ruleset_id)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FINDING_FIELDS, extrasaction="ignore")
    w.writeheader()
    for row in findings_rows(result):
        w.writerow({k: _csv_safe(v) for k, v in row.items()})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="rule-analysis-{ruleset_id}.csv"'})


def _csv_safe(v: Any) -> Any:
    """Neutralise spreadsheet formula injection in exported text (rule names come from configs)."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v
