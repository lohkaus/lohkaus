"""Flow import / export / query endpoints."""

from __future__ import annotations

import io
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import record
from ..auth import current_principal, enforce_source_scope
from ..dbcompat import chunks
from ..models import Application, Endpoint, Flow, FlowSource, ImportBatch, Source
from pydantic import BaseModel

from ..schemas import FlowRecord, ImportResult
from ..services.flowfiles import FlowFile, FlowFiles
from ..services.flows import delete_source_flows, seen_by
from ..services.formats import MEDIA_TYPES, _ParseError, FormatError, serialise_records
from ..services.ingest import SOURCE_FIELDS, ingest_records, normalise_action, normalise_protocol
from .common import DB, iso

router = APIRouter(prefix="/api/v1", tags=["flows"])

MAX_FILES = 5000  # per upload
SORTS = {"last_seen": Flow.last_seen, "first_seen": Flow.first_seen}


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


@router.post("/flows/import/file", response_model=ImportResult, response_model_exclude_none=True)
async def import_file(
    request: Request,
    source: str = Query("default"),
    source_kind: str = Query("generic"),
    format: Literal["csv", "ndjson", "json", "nsx"] | None = Query(None),
    db: Session = DB,
) -> ImportResult:
    """Import files: multipart field ``file`` (repeatable) or one file as the raw request body. Files may be gzip."""
    files: list[FlowFile]
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form(max_files=MAX_FILES)
        files = [(f.filename, f.file) for f in form.getlist("file") if not isinstance(f, str)]
        if not files:
            raise HTTPException(status_code=422, detail="multipart field 'file' is required")
    else:
        files = [(None, io.BytesIO(await request.body()))]
    source = enforce_source_scope(request, source) or source
    scope = current_principal(request)

    def run() -> tuple[str, ImportResult]:
        upload = FlowFiles(files, format)
        records = upload.records
        if scope is not None and scope.source_scope:
            records = _pin_source(records, scope.source_scope)
        return upload.format, upload.report(ingest_records(db, records, source, source_kind, upload.format))

    try:
        fmt, result = await run_in_threadpool(run)
    except FormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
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
    """One record per flow, with what the source that saw it last (or ``source``) logged about it."""
    eps = _endpoint_index(db)
    stmt = (select(Flow, FlowSource, Source.name).outerjoin(FlowSource, FlowSource.flow_id == Flow.id)
            .outerjoin(Source, Source.id == FlowSource.source_id)
            .order_by(Flow.id, FlowSource.last_seen.desc(), FlowSource.source_id))
    if source:
        stmt = stmt.where(Source.name == source)
    previous = None
    for flow, seen, src_name in db.execute(stmt.execution_options(yield_per=5000)):
        if flow.id == previous:
            continue
        previous = flow.id
        sh, sa = eps.get(flow.src_ip, (None, None))
        dh, da = eps.get(flow.dst_ip, (None, None))
        yield {
            "src_ip": flow.src_ip, "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port if flow.dst_port is not None and flow.dst_port >= 0 else None,
            "protocol": flow.protocol, "action": flow.action,
            "first_seen": iso(flow.first_seen), "last_seen": iso(flow.last_seen),
            "src_hostname": sh, "dst_hostname": dh, "src_app": sa, "dst_app": da,
            **{k: getattr(seen, k, None) for k in SOURCE_FIELDS}, "source": src_name,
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
    """Delete all flows, or the ones that only ``source`` saw (flows another source also saw stay)."""
    if not confirm:
        raise HTTPException(status_code=400, detail="pass confirm=true to delete flows")
    if source:
        sid = db.scalar(select(Source.id).where(Source.name == source))
        deleted = delete_source_flows(db, sid) if sid is not None else 0
    else:
        db.execute(delete(FlowSource))
        deleted = db.execute(delete(Flow)).rowcount
    db.commit()
    return {"deleted": deleted or 0}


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
    sort: Literal["last_seen", "first_seen"] = Query("last_seen"),
    db: Session = DB,
) -> dict[str, Any]:
    """List flows, newest first. ``src``/``dst``/``ip`` accept an exact IP or a prefix ending in ``*``."""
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
        conds.append(seen_by(source))

    total = db.scalar(select(func.count()).select_from(Flow).where(*conds)) or 0
    rows = db.scalars(select(Flow).where(*conds).order_by(SORTS[sort].desc(), Flow.id).limit(limit).offset(offset)).all()
    ips = {f.src_ip for f in rows} | {f.dst_ip for f in rows}
    seen: dict[int, list[tuple[str, FlowSource]]] = {f.id: [] for f in rows}  # flow -> its sources, newest first
    for part in chunks(list(seen)):
        for name, s in db.execute(select(Source.name, FlowSource).join(FlowSource, FlowSource.source_id == Source.id)
                                  .where(FlowSource.flow_id.in_(part)).order_by(FlowSource.last_seen.desc(), Source.id)):
            if not source or name == source:
                seen[s.flow_id].append((name, s))
    eps: dict[str, tuple[str | None, str | None]] = {}  # ip -> (hostname, application name)
    if ips:
        for part in chunks(sorted(ips)):  # chunked: SQL Server allows max 2100 bound params
            eps.update({ip_: (host, app) for ip_, host, app in db.execute(
                select(Endpoint.ip, Endpoint.hostname, Application.name)
                .outerjoin(Application, Application.id == Endpoint.application_id).where(Endpoint.ip.in_(part))
            )})
    unknown = (None, None)
    items = [{
        "id": f.id, "sources": [name for name, _ in seen[f.id]], "src_ip": f.src_ip, "dst_ip": f.dst_ip, "protocol": f.protocol,
        "dst_port": f.dst_port, "action": f.action,
        "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen),
        **{k: getattr(seen[f.id][0][1], k) if seen[f.id] else None for k in SOURCE_FIELDS},
        "src_hostname": eps.get(f.src_ip, unknown)[0], "dst_hostname": eps.get(f.dst_ip, unknown)[0],
        "src_app": eps.get(f.src_ip, unknown)[1], "dst_app": eps.get(f.dst_ip, unknown)[1],
    } for f in rows]
    return {"total": total, "items": items}
