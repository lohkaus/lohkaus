"""Flow import / export / query endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import record
from ..auth import current_principal, enforce_source_scope
from ..dbcompat import chunks
from ..models import Application, Endpoint, Flow, ImportBatch, Source
from pydantic import BaseModel

from ..schemas import FlowRecord, ImportResult
from ..services.formats import MEDIA_TYPES, _ParseError, FormatError, detect_format, parse_records, serialise_records
from ..services.ingest import ingest_records, normalise_action, normalise_protocol
from .common import DB, iso

router = APIRouter(prefix="/api/v1", tags=["flows"])

SORTS = {"connections": Flow.connections, "bytes": Flow.bytes, "last_seen": Flow.last_seen}


# --------------------------------------------------------------------------- import
class LenientImportRequest(BaseModel):
    """Same shape as ``schemas.ImportRequest`` but records are validated one by one,
    so a bad record is reported in ``errors`` instead of failing the whole request."""

    source: str = "default"
    source_kind: str = "generic"
    flows: list[FlowRecord | dict[str, Any] | Any]


@router.post("/flows/import", response_model=ImportResult)
def import_flows(body: LenientImportRequest, request: Request, db: Session = DB) -> ImportResult:
    """Import canonical flow records (see ``FlowRecord``). Invalid records are skipped and reported."""
    record_sources = {str(s) for s in map(_record_source, body.flows) if s}
    source = enforce_source_scope(request, body.source, record_sources) or body.source
    result = ingest_records(db, body.flows, source=source, source_kind=body.source_kind, fmt="json")
    _audit_import(request, source, "json", result)
    return result


def _record_source(rec: Any) -> Any:
    return rec.get("source") if isinstance(rec, dict) else getattr(rec, "source", None)


def _audit_import(request: Request, source: str, fmt: str, result: ImportResult) -> None:
    record(request, "flows.import", source, {"format": fmt, "received": result.received,
                                             "imported": result.imported, "failed": result.failed})


@router.post("/flows/import/file", response_model=ImportResult)
async def import_file(
    request: Request,
    source: str = Query("default"),
    source_kind: str = Query("generic"),
    format: Literal["csv", "ndjson", "json"] | None = Query(None),
    db: Session = DB,
) -> ImportResult:
    """Import a file: multipart field ``file`` or the raw request body."""
    filename: str | None = None
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
        filename = upload.filename
        data = await upload.read()
    else:
        data = await request.body()
    if not data.strip():
        raise HTTPException(status_code=422, detail="empty payload")
    source = enforce_source_scope(request, source) or source
    fmt = format or detect_format(filename, data)
    try:
        records = parse_records(data, fmt)
        if fmt == "json":
            records = list(records)
    except FormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    scope = current_principal(request)
    if scope is not None and scope.source_scope:
        records = _pin_source(records, scope.source_scope)
    result = await run_in_threadpool(ingest_records, db, records, source, source_kind, fmt)
    _audit_import(request, source, fmt, result)
    return result


def _pin_source(records, scope: str):
    """Scoped API token: records naming another ``source`` are rejected (reported as failed records)."""
    for rec in records:
        other = _record_source(rec)
        if other and other != scope:
            yield _ParseError(f"source {other!r} not allowed for this API token (scope {scope!r})")
        else:
            yield rec


@router.get("/imports")
def list_imports(limit: int = Query(50, ge=1, le=1000), db: Session = DB) -> list[dict]:
    names = dict(db.execute(select(Source.id, Source.name)).all())
    rows = db.scalars(select(ImportBatch).order_by(ImportBatch.id.desc()).limit(limit))
    return [{"id": b.id, "source": names.get(b.source_id), "format": b.format, "received": b.received,
             "imported": b.imported, "failed": b.failed, "errors": b.errors or [], "created_at": iso(b.created_at)}
            for b in rows]


# --------------------------------------------------------------------------- export
def _endpoint_index(db: Session) -> dict[str, tuple[str | None, str | None]]:
    """ip -> (hostname, application name)."""
    return {
        ip: (host, app)
        for ip, host, app in db.execute(
            select(Endpoint.ip, Endpoint.hostname, Application.name).outerjoin(
                Application, Application.id == Endpoint.application_id
            )
        )
    }


def iter_export_records(db: Session, source: str | None = None):
    eps = _endpoint_index(db)
    stmt = select(Flow, Source.name).outerjoin(Source, Source.id == Flow.source_id).order_by(Flow.id)
    if source:
        stmt = stmt.where(Source.name == source)
    for flow, src_name in db.execute(stmt.execution_options(yield_per=5000)):
        sh, sa = eps.get(flow.src_ip, (None, None))
        dh, da = eps.get(flow.dst_ip, (None, None))
        yield {
            "src_ip": flow.src_ip, "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port if flow.dst_port is not None and flow.dst_port >= 0 else None,
            "protocol": flow.protocol, "action": flow.action, "connections": flow.connections,
            "bytes": flow.bytes, "packets": flow.packets,
            "first_seen": iso(flow.first_seen), "last_seen": iso(flow.last_seen),
            "src_hostname": sh, "dst_hostname": dh, "src_app": sa, "dst_app": da,
            "src_zone": flow.src_zone, "dst_zone": flow.dst_zone, "device": flow.device, "rule": flow.rule,
            "application_hint": flow.application_hint, "source": src_name,
        }


@router.get("/flows/export")
def export_flows(
    format: Literal["csv", "ndjson", "json"] = Query("json"),
    source: str | None = Query(None),
    db: Session = DB,
) -> StreamingResponse:
    records = list(iter_export_records(db, source))
    ext = {"csv": "csv", "ndjson": "ndjson", "json": "json"}[format]
    return StreamingResponse(
        serialise_records(records, format),
        media_type=MEDIA_TYPES[format],
        headers={"Content-Disposition": f'attachment; filename="flows.{ext}"'},
    )


@router.delete("/flows")
def delete_flows(confirm: bool = Query(False), source: str | None = Query(None), db: Session = DB) -> dict:
    if not confirm:
        raise HTTPException(status_code=400, detail="pass confirm=true to delete flows")
    stmt = delete(Flow)
    if source:
        sid = db.scalar(select(Source.id).where(Source.name == source))
        if sid is None:
            return {"deleted": 0}
        stmt = stmt.where(Flow.source_id == sid)
    res = db.execute(stmt)
    db.commit()
    return {"deleted": res.rowcount or 0}


# --------------------------------------------------------------------------- query
def _ip_filter(column, value: str):
    value = value.strip()
    if value.endswith("*"):
        return column.like(value[:-1] + "%")
    return column == value


@router.get("/flows")
def list_flows(
    src: str | None = None,
    dst: str | None = None,
    ip: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    action: str | None = None,
    application: str | None = None,
    source: str | None = None,
    limit: int = Query(100, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    sort: Literal["connections", "bytes", "last_seen"] = Query("connections"),
    db: Session = DB,
) -> dict[str, Any]:
    """List aggregated flows. ``src``/``dst``/``ip`` accept an exact IP or a prefix ending in ``*``."""
    conds = []
    if src:
        conds.append(_ip_filter(Flow.src_ip, src))
    if dst:
        conds.append(_ip_filter(Flow.dst_ip, dst))
    if ip:
        conds.append(or_(_ip_filter(Flow.src_ip, ip), _ip_filter(Flow.dst_ip, ip)))
    if port is not None:
        conds.append(Flow.dst_port == port)
    if protocol:
        conds.append(Flow.protocol == normalise_protocol(protocol))
    if action:
        conds.append(Flow.action == normalise_action(action))
    if application:
        app_ips = (
            select(Endpoint.ip).join(Application, Application.id == Endpoint.application_id)
            .where(Application.name == application)
        )
        conds.append(or_(Flow.src_ip.in_(app_ips), Flow.dst_ip.in_(app_ips)))
    if source:
        conds.append(Flow.source_id.in_(select(Source.id).where(Source.name == source)))

    total = db.scalar(select(func.count()).select_from(Flow).where(*conds)) or 0
    rows = db.execute(
        select(Flow, Source.name).outerjoin(Source, Source.id == Flow.source_id).where(*conds)
        .order_by(SORTS[sort].desc(), Flow.id).limit(limit).offset(offset)
    ).all()
    ips = {f.src_ip for f, _ in rows} | {f.dst_ip for f, _ in rows}
    eps: dict[str, tuple[str | None, str | None]] = {}  # ip -> (hostname, application name)
    if ips:
        for part in chunks(sorted(ips)):  # chunked: SQL Server allows max 2100 bound params
            eps.update({ip_: (host, app) for ip_, host, app in db.execute(
                select(Endpoint.ip, Endpoint.hostname, Application.name)
                .outerjoin(Application, Application.id == Endpoint.application_id).where(Endpoint.ip.in_(part))
            )})
    unknown = (None, None)
    items = [{
        "id": f.id, "source": name, "src_ip": f.src_ip, "dst_ip": f.dst_ip, "protocol": f.protocol,
        "dst_port": f.dst_port, "action": f.action, "connections": f.connections, "bytes": f.bytes,
        "packets": f.packets, "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen),
        "device": f.device, "rule": f.rule, "src_zone": f.src_zone, "dst_zone": f.dst_zone,
        "application_hint": f.application_hint,
        "src_hostname": eps.get(f.src_ip, unknown)[0], "dst_hostname": eps.get(f.dst_ip, unknown)[0],
        "src_app": eps.get(f.src_ip, unknown)[1], "dst_app": eps.get(f.dst_ip, unknown)[1],
    } for f, name in rows]
    return {"total": total, "items": items}
