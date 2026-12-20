"""Akvorado integration: import flows from its ClickHouse, and feed our inventory back to it.

* ``GET  /api/v1/akvorado/status``   is the ClickHouse import configured?
* ``POST /api/v1/akvorado/import``   import one time window (incremental by default)
* ``GET  /api/v1/akvorado/networks`` applications / zones / environments as an Akvorado
  ``network-sources`` feed (``transform: .networks[]``)

The ClickHouse URL and credentials are server settings only
(``NETFLOWVIZ_AKVORADO_CLICKHOUSE_*``); the API never accepts a URL, so it cannot be used
to make the server call arbitrary hosts.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import record
from ..auth import enforce_source_scope
from ..config import get_settings
from ..models import Application, CidrMapping, Endpoint
from ..services import akvorado
from .common import DB

router = APIRouter(prefix="/api/v1/akvorado", tags=["akvorado"])


class AkvoradoImport(BaseModel):
    source: str = Field("akvorado", min_length=1, max_length=200)
    since: datetime | None = Field(None, description="window start; default: newest last_seen of the source, "
                                                     "or now - lookback_hours for a new source")
    until: datetime | None = Field(None, description="window end; default: now - 1 minute")
    lookback_hours: float = Field(24, gt=0, le=24 * 400)
    netname_as: Literal["none", "app", "zone"] = Field(
        "none", description="use Akvorado's SrcNetName / DstNetName as application or zone names")


@router.get("/status")
def status() -> dict:
    cfg = akvorado.ClickHouseConfig.from_settings(get_settings())
    if cfg is None:
        return {"configured": False}
    return {"configured": True, "host": urlsplit(cfg.url).hostname, "database": cfg.database, "table": cfg.table}


@router.post("/import")
async def import_akvorado(body: AkvoradoImport, request: Request, db: Session = DB) -> dict:
    """Import aggregated flows of one time window from Akvorado's ClickHouse (source kind ``akvorado``)."""
    cfg = akvorado.ClickHouseConfig.from_settings(get_settings())
    if cfg is None:
        raise HTTPException(status_code=409, detail="Akvorado import is not configured; set "
                                                    "NETFLOWVIZ_AKVORADO_CLICKHOUSE_URL")
    source = enforce_source_scope(request, body.source) or body.source
    try:
        result, window = await run_in_threadpool(
            akvorado.import_from_akvorado, db, cfg, source, body.since, body.until,
            timedelta(hours=body.lookback_hours), body.netname_as,
        )
    except akvorado.AkvoradoError as exc:
        raise HTTPException(status_code=502 if "ClickHouse" in str(exc) else 422, detail=str(exc)) from exc
    record(request, "flows.import", source, {"format": "akvorado", "received": result.received,
                                             "imported": result.imported, "failed": result.failed, **window})
    return {**result.model_dump(), "window": window}


def _prefix(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return f"{addr}/{addr.max_prefixlen}"


@router.get("/networks")
def networks(db: Session = DB) -> dict:
    """Our inventory as Akvorado network attributes.

    ``name`` = application (or host name), ``role`` = security zone, ``tenant`` = environment,
    ``site`` = current subnet. CIDR mappings to applications come first, single endpoints
    (/32, /128) after them; Akvorado uses the most specific prefix.
    """
    apps = {a.id: a for a in db.scalars(select(Application))}
    out: list[dict] = []
    seen: set[str] = set()

    def add(prefix: str | None, **attrs: str | None) -> None:
        if not prefix or prefix in seen:
            return
        clean = {k: v[:100] for k, v in attrs.items() if v}
        if clean:
            seen.add(prefix)
            out.append({"prefix": prefix, **clean})

    for m in db.scalars(select(CidrMapping).order_by(CidrMapping.cidr)):
        app = apps.get(m.application_id) if m.application_id else None
        if app is None or m.external:
            continue
        try:
            net = ipaddress.ip_network(m.cidr, strict=False)
        except ValueError:
            continue
        add(str(net), name=app.name, role=app.zone, tenant=app.environment)

    for e in db.scalars(select(Endpoint).order_by(Endpoint.ip)):
        if e.external:
            continue
        app = apps.get(e.application_id) if e.application_id else None
        add(_prefix(e.ip), name=app.name if app else e.hostname, role=e.zone or (app.zone if app else None),
            tenant=e.environment or (app.environment if app else None), site=e.current_subnet)
    return {"networks": out}
