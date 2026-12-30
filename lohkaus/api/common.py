"""Shared API helpers: DB dependency, auth dependency, serialisers."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import Depends, HTTPException, Response
from sqlalchemy.orm import Session

from ..analysis import labels
from ..auth import authorize
from ..db import get_db
from ..models import Application, CidrMapping, Endpoint, SegmentationPolicy, Source
from ..services.formats import iso

__all__ = ["get_db", "require_api_key", "DB", "iso", "not_found"]

# Global dependency (see main.py): resolves the caller (session, IdP bearer token, API token or the
# legacy LOHKAUS_API_KEY) and enforces the role matrix. Kept under its old name for compatibility.
require_api_key = authorize


DB = Depends(get_db)


def not_found(what: str, ident: Any) -> HTTPException:
    return HTTPException(status_code=404, detail=f"{what} {ident} not found")


def source_out(src: Source, flow_count: int = 0) -> dict[str, Any]:
    return {"id": src.id, "name": src.name, "kind": src.kind, "description": src.description,
            "created_at": iso(src.created_at), "flow_count": flow_count}


def application_out(app: Application, endpoint_count: int = 0) -> dict[str, Any]:
    return {"id": app.id, "name": app.name, "description": app.description, "owner": app.owner,
            "environment": app.environment, "criticality": app.criticality, "zone": app.zone,
            "dedicated_zone": bool(app.dedicated_zone),
            "tags": app.tags or {}, "endpoint_count": endpoint_count}


def endpoint_out(ep: Endpoint, app_name: str | None = None, region: str | None = None) -> dict[str, Any]:
    if app_name is None and ep.application_id is not None and ep.application is not None:
        app_name = ep.application.name
    app = ep.application if ep.application_id is not None else None
    out = {"id": ep.id, "ip": ep.ip, "hostname": ep.hostname, "application_id": ep.application_id,
            "application": app_name, "current_subnet": ep.current_subnet, "region": region,
            "external": bool(ep.external),
            "server_type": ep.server_type, "environment": ep.environment, "zone": ep.zone,
            "effective_environment": ep.environment or (app.environment if app is not None else None),
            "effective_zone": ep.zone or (app.zone if app is not None else None),
            "tags": ep.tags or {}, "first_seen": iso(ep.first_seen), "last_seen": iso(ep.last_seen),
            "labels": labels.effective(
                {"app": app_name, "environment": ep.environment or (app.environment if app is not None else None),
                 "zone": ep.zone or (app.zone if app is not None else None), "server_type": ep.server_type,
                 "hostname": ep.hostname, "external": ep.external,
                 "tags": ep.tags}, app.tags if app is not None else None)}
    out["domain"] = out["labels"].get("domain")
    return out


def mapping_out(m: CidrMapping, region: str | None, ip_count: int) -> dict[str, Any]:
    return {"id": m.id, "cidr": m.cidr, "application_id": m.application_id,
            "application": m.application.name if m.application else None, "is_subnet": bool(m.is_subnet),
            "environment": m.environment, "server_type": m.server_type, "region": region,
            "ip_count": ip_count, "external": bool(m.external), "priority": m.priority or 0, "description": m.description}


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


def aerleon_response(rules: list[dict], name: str, targets: str | None, filename: Callable[[str], str]) -> Response:
    """Firewall rules as an Aerleon policy zip (policies/, def/), see analysis/aerleon_export."""
    from ..analysis import aerleon_export

    try:
        body = aerleon_export.render_zip(rules, name, aerleon_export.parse_targets(targets))
    except aerleon_export.AerleonExportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    headers = {"Content-Disposition": f'attachment; filename="{filename(name)}"'}
    return Response(content=body, media_type="application/zip", headers=headers)
