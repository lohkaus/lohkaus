"""Server inventory import / export (name, ip, server_type, environment, zone, application...)."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import record
from ..services.formats import MEDIA_TYPES, FormatError, detect_format, serialise_records
from ..services.servers import EXPORT_FIELDS, import_servers, iter_servers, parse_server_records, tags_text
from .common import DB

router = APIRouter(prefix="/api/v1/servers", tags=["servers"])


@router.post("/import")
async def import_server_list(
    request: Request,
    format: Literal["csv", "ndjson", "json"] | None = Query(None),
    db: Session = DB,
) -> dict:
    """Import a server list: multipart field ``file`` or the raw request body (CSV, JSON array or NDJSON)."""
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
    fmt = format or detect_format(filename, data)
    try:
        records = list(parse_server_records(data, fmt))
    except FormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = await run_in_threadpool(import_servers, db, records)
    record(request, "servers.import", fmt, {k: v for k, v in result.items() if isinstance(v, (int, float, str))})
    return result


@router.get("/export")
def export_servers(format: Literal["csv", "ndjson", "json"] = Query("csv"), db: Session = DB) -> StreamingResponse:
    """All endpoints as server records; round-trips through ``POST /servers/import``."""
    rows = list(iter_servers(db))
    if format == "csv":
        rows = [{**r, "tags": tags_text(r["tags"])} for r in rows]
    return StreamingResponse(
        serialise_records(rows, format, EXPORT_FIELDS),
        media_type=MEDIA_TYPES[format],
        headers={"Content-Disposition": f'attachment; filename="servers.{format}"'},
    )
