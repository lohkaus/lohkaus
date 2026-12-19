"""Shared API helpers: DB dependency, API key check, serialisers."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import Application, CidrMapping, Endpoint, SegmentationPolicy, Source
from ..services.formats import iso

__all__ = ["get_db", "require_api_key", "DB", "iso", "not_found"]

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def require_api_key(request: Request, x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    """Global dependency: non-GET requests need ``X-API-Key`` when NETFLOWVIZ_API_KEY is set."""
    key = get_settings().api_key
    if not key or request.method in SAFE_METHODS:
        return
    if not x_api_key or not secrets.compare_digest(x_api_key, key):
        raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")


DB = Depends(get_db)


def not_found(what: str, ident: Any) -> HTTPException:
    return HTTPException(status_code=404, detail=f"{what} {ident} not found")


def source_out(src: Source, flow_count: int = 0) -> dict[str, Any]:
    return {"id": src.id, "name": src.name, "kind": src.kind, "description": src.description,
            "created_at": iso(src.created_at), "flow_count": flow_count}


def application_out(app: Application, endpoint_count: int = 0) -> dict[str, Any]:
    return {"id": app.id, "name": app.name, "description": app.description, "owner": app.owner,
            "environment": app.environment, "criticality": app.criticality, "zone": app.zone,
            "tags": app.tags or {}, "endpoint_count": endpoint_count}


def endpoint_out(ep: Endpoint, app_name: str | None = None) -> dict[str, Any]:
    if app_name is None and ep.application_id is not None and ep.application is not None:
        app_name = ep.application.name
    app = ep.application if ep.application_id is not None else None
    return {"id": ep.id, "ip": ep.ip, "hostname": ep.hostname, "application_id": ep.application_id,
            "application": app_name, "current_subnet": ep.current_subnet, "external": bool(ep.external),
            "server_type": ep.server_type, "environment": ep.environment, "zone": ep.zone,
            "effective_environment": ep.environment or (app.environment if app is not None else None),
            "effective_zone": ep.zone or (app.zone if app is not None else None),
            "tags": ep.tags or {}, "first_seen": iso(ep.first_seen), "last_seen": iso(ep.last_seen)}


def mapping_out(m: CidrMapping) -> dict[str, Any]:
    return {"id": m.id, "cidr": m.cidr, "application_id": m.application_id,
            "application": m.application.name if m.application else None, "is_subnet": bool(m.is_subnet),
            "external": bool(m.external), "priority": m.priority or 0, "description": m.description}


def policy_out(p: SegmentationPolicy) -> dict[str, Any]:
    return {"id": p.id, "name": p.name, "kind": p.kind, "params": p.params or {}, "enabled": bool(p.enabled),
            "description": p.description}


def resolve_application(db: Session, application_id: int | None, application: str | None,
                        create: bool = False) -> Application | None:
    """Look up an application by id or name (optionally creating it by name)."""
    from sqlalchemy import select

    if application_id is not None:
        app = db.get(Application, application_id)
        if app is None:
            raise not_found("application", application_id)
        return app
    if application:
        app = db.scalar(select(Application).where(Application.name == application))
        if app is None:
            if not create:
                raise not_found("application", application)
            app = Application(name=application, tags={})
            db.add(app)
            db.flush()
        return app
    return None
