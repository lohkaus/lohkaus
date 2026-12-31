"""Risk scoring: risky ports crossing borders, host risk scores, imported vulnerability scans and the blast
radius of a compromised host today vs. under a recommendation (see ``analysis/risk.py``)."""

from __future__ import annotations

import csv
import io
from collections import Counter
from collections.abc import Iterable
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import exposure
from ..analysis import risk as core
from ..analysis import vuln_import
from ..audit import record
from ..auth import current_principal
from ..models import Recommendation, SqlPort, VulnScan
from ..services.formats import iso
from ..services.graph import build_graph, grouped_graph, load_endpoint_index, load_infra, remember
from .common import DB, not_found

router = APIRouter(prefix="/api/v1/risk", tags=["risk"])

CROSSING_FIELDS = ["score", "service", "protocol", "port", "src", "src_label", "src_application", "src_zone",
                   "src_environment", "dst", "dst_label", "dst_application", "dst_zone", "dst_environment",
                   "crossings", "dst_max_cvss"]


def _findings(db: Session) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for scan in db.scalars(select(VulnScan).order_by(VulnScan.id)):
        out.extend(scan.findings or [])
    return out


def _risky_graph(db: Session, source: str | None, vulns: Iterable[str], index: tuple) -> dict[str, Any]:
    """The part of the graph that crossings and host scores need: a few percent of the flows."""
    services = core.services(db.scalars(select(SqlPort.port)))
    return build_graph(db, level="endpoint", action="allow", source=source, include_external=True, facets=False,
                       services=services, hosts=vulns, index=index)


INFRA = Query("", description="hide = leave out crossings to or from infrastructure servers")

CROSSES = Query("", description="only crossings of these types, comma-separated: " + ", ".join(core.CROSSING_TYPES)
                + "; empty = all")


def _crossing_types(value: str) -> list[str]:
    types = [t.strip() for t in value.split(",") if t.strip()]
    unknown = [t for t in types if t not in core.CROSSING_TYPES]
    if unknown:
        raise HTTPException(422, f"unknown crossing type {unknown[0]!r}; use {', '.join(core.CROSSING_TYPES)}")
    return types


def _without_infra(db: Session, crossings: list[dict[str, Any]], index: tuple) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Crossings between other hosts than infrastructure servers (as the flow map hides them) + what was hidden."""
    infra = load_infra(db, index[0])
    kept = [c for c in crossings if c["src"] not in infra and c["dst"] not in infra]
    servers = {ip for c in crossings for ip in (c["src"], c["dst"]) if ip in infra}
    return kept, {"hidden_servers": len(servers), "hidden_crossings": len(crossings) - len(kept)}


def _scan_out(s: VulnScan) -> dict[str, Any]:
    return {"id": s.id, "name": s.name, "format": s.format, "filename": s.filename, "finding_count": s.finding_count,
            "host_count": s.host_count, "warnings": (s.warnings or [])[:20], "created_by": s.created_by,
            "created_at": iso(s.created_at)}


@router.get("")
def risk_overview(source: str | None = None, limit: int = Query(500, ge=1, le=core.MAX_ROWS),
                  infra: Literal["", "show", "hide"] = INFRA, crosses: str = CROSSES, db: Session = DB):
    """Risky crossings and host scores, highest first, with a summary. ``infra=hide`` and ``crosses`` filter the
    crossings and their summary counts (``crosses`` not the per-border counts); host scores always use all traffic."""
    types = _crossing_types(crosses)
    vulns = core.vuln_summary(_findings(db))
    index = load_endpoint_index(db)
    graph = _risky_graph(db, source, vulns, index)
    msdtc: list[dict[str, Any]] = []
    crossings = core.risky_crossings(graph, vulns, msdtc)
    hosts = core.host_scores(graph, vulns, crossings)
    hidden = {"hidden_servers": 0, "hidden_crossings": 0}
    if infra == "hide":
        crossings, hidden = _without_infra(db, crossings, index)
    by_type = Counter(t for c in crossings for t in core.crossing_types(c))
    total = len(crossings)
    crossings = core.filter_crossings(crossings, types)
    by_service: dict[str, dict[str, int]] = {}
    for c in crossings:
        s = by_service.setdefault(c["service"], {"flows": 0})
        s["flows"] += 1
    return {
        "summary": {
            "risky_crossings": len(crossings),
            "from_internet": by_type["external"],
            "across_environments": by_type["environment"],
            "across_zones": by_type["zone"],
            "hosts_scored": len(hosts),
            "hosts_high_risk": sum(1 for h in hosts if h["score"] >= 60),
            "vulnerable_hosts": len(vulns),
            "by_service": by_service,
        },
        "infra": hidden,
        "msdtc_crossings": len(msdtc),  # left out: expected traffic of SQL servers
        "crosses": {"types": {t: by_type[t] for t in core.CROSSING_TYPES}, "hidden_crossings": total - len(crossings)},
        "crossings": crossings[:limit],
        "hosts": hosts[:limit],
        "ports": [{"protocol": p, "port": port, "service": n, "weight": w} for (p, port), (n, w) in core.RISKY_PORTS.items()],
    }


@router.get("/crossings.csv")
def risky_crossings_csv(source: str | None = None, infra: Literal["", "show", "hide"] = INFRA,
                        crosses: str = CROSSES, db: Session = DB) -> Response:
    types = _crossing_types(crosses)
    index = load_endpoint_index(db)
    graph = _risky_graph(db, source, (), index)
    rows = core.risky_crossings(graph, core.vuln_summary(_findings(db)))
    if infra == "hide":
        rows, _ = _without_infra(db, rows, index)
    rows = core.filter_crossings(rows, types)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CROSSING_FIELDS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({**r, "crossings": ";".join(r["crossings"])})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="risky-crossings.csv"'})


@router.get("/blast-radius")
def blast_radius(ip: str, recommendation_id: int | None = None, db: Session = DB) -> dict[str, Any]:
    """What a compromised ``ip`` could reach today and under a recommendation's target rules."""
    index = load_endpoint_index(db)
    reach = remember(db, index, "reach", (), lambda: core.current_reach(grouped_graph(
        db, lambda n: (n["type"] == "external", n.get("subnet") or n["id"]), only=core.RISKY_PORTS)))
    result = None
    rec_info = None
    if recommendation_id is not None:
        rec = db.get(Recommendation, recommendation_id)
        if rec is None:
            raise not_found("recommendation", recommendation_id)
        if rec.status != "completed":
            raise HTTPException(409, f"recommendation {recommendation_id} has status {rec.status}")
        result, rec_info = rec.result or {}, {"id": rec.id, "name": rec.name}
    out = core.blast_radius(ip.strip(), reach, result)
    if out["current"]["subnet"] is None:
        raise HTTPException(404, f"{ip} is not an internal endpoint seen in flows")
    out["recommendation"] = rec_info
    return out


@router.get("/vulns")
def list_scans(db: Session = DB) -> list[dict[str, Any]]:
    return [_scan_out(s) for s in db.scalars(select(VulnScan).order_by(VulnScan.id.desc()))]


@router.get("/vulns/hosts")
def vulnerable_hosts(db: Session = DB) -> list[dict[str, Any]]:
    """Per host summary of all imported scans, highest CVSS first."""
    s = core.vuln_summary(_findings(db))
    rows = sorted(({"ip": ip, **v} for ip, v in s.items()), key=lambda h: (-h["max_cvss"], -h["count"], h["ip"]))
    for h in rows:
        h["cve_urls"] = {c: exposure.vuln_url(c) for c in h["cves"]}
    return rows


@router.post("/vulns/import", status_code=201)
async def import_scan(
    request: Request,
    format: Literal["auto", "tenable", "qualys", "generic"] = Query("auto"),
    name: str | None = Query(None, max_length=200),
    db: Session = DB,
) -> dict[str, Any]:
    """Import a vulnerability scan: multipart ``file`` or the raw body (Tenable / Nessus CSV, Qualys CSV, or
    a generic CSV / JSON with ip, cve, cvss, severity, port)."""
    filename = None
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(422, "multipart field 'file' is required")
        filename, data = upload.filename, await upload.read()
    else:
        data = await request.body()
    try:
        findings, warnings, used = vuln_import.parse(data, format)
    except vuln_import.VulnImportError as exc:
        raise HTTPException(422, str(exc)) from exc
    p = current_principal(request)
    scan = VulnScan(name=name or filename or f"{used} scan", format=used, filename=filename,
                    finding_count=len(findings), host_count=len({f["ip"] for f in findings}), findings=findings,
                    warnings=warnings[:100], created_by=(p.name or p.subject) if p is not None else None)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    record(request, "risk.vulns.import", scan.id, {"format": used, "findings": len(findings)})
    return _scan_out(scan)


@router.delete("/vulns/{scan_id}", status_code=204)
def delete_scan(scan_id: int, request: Request, db: Session = DB) -> Response:
    scan = db.get(VulnScan, scan_id)
    if scan is None:
        raise not_found("vulnerability scan", scan_id)
    db.delete(scan)
    db.commit()
    record(request, "risk.vulns.delete", scan_id, {})
    return Response(status_code=204)
