"""Application CRUD."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Application, Endpoint
from .common import DB, application_out, not_found

router = APIRouter(prefix="/api/v1/applications", tags=["applications"])


class ApplicationIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = None
    owner: str | None = None
    environment: str | None = None
    criticality: str | None = None
    zone: str | None = None
    dedicated_zone: bool = Field(False, description="The target design must give the application a zone of its own")
    tags: dict[str, Any] = Field(default_factory=dict)


class ApplicationPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    owner: str | None = None
    environment: str | None = None
    criticality: str | None = None
    zone: str | None = None
    dedicated_zone: bool | None = None
    tags: dict[str, Any] | None = None


def _count(db: Session, app_id: int) -> int:
    return db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.application_id == app_id)) or 0


@router.get("")
def list_applications(db: Session = DB) -> list[dict]:
    counts = dict(db.execute(
        select(Endpoint.application_id, func.count()).where(Endpoint.application_id.is_not(None))
        .group_by(Endpoint.application_id)
    ).all())
    return [application_out(a, counts.get(a.id, 0))
            for a in db.scalars(select(Application).order_by(Application.name))]


@router.post("", status_code=201)
def create_application(body: ApplicationIn, db: Session = DB) -> dict:
    if db.scalar(select(Application).where(Application.name == body.name)):
        raise HTTPException(status_code=409, detail=f"application {body.name!r} already exists")
    app = Application(**body.model_dump())
    db.add(app)
    db.commit()
    return application_out(app, 0)


@router.get("/{app_id}")
def get_application(app_id: int, db: Session = DB) -> dict:
    app = db.get(Application, app_id)
    if app is None:
        raise not_found("application", app_id)
    return application_out(app, _count(db, app_id))


@router.patch("/{app_id}")
def update_application(app_id: int, body: ApplicationPatch, db: Session = DB) -> dict:
    app = db.get(Application, app_id)
    if app is None:
        raise not_found("application", app_id)
    data = body.model_dump(exclude_unset=True)
    if "name" in data and data["name"] != app.name:
        if db.scalar(select(Application).where(Application.name == data["name"])):
            raise HTTPException(status_code=409, detail=f"application {data['name']!r} already exists")
    for k, v in data.items():
        if k == "tags" and v is None:
            v = {}
        setattr(app, k, v)
    db.commit()
    return application_out(app, _count(db, app_id))


@router.delete("/{app_id}", status_code=204)
def delete_application(app_id: int, db: Session = DB) -> Response:
    app = db.get(Application, app_id)
    if app is None:
        raise not_found("application", app_id)
    # Unassign endpoints explicitly (ON DELETE SET NULL is not enforced on every backend).
    for ep in db.scalars(select(Endpoint).where(Endpoint.application_id == app_id)):
        ep.application_id = None
    db.delete(app)
    db.commit()
    return Response(status_code=204)
