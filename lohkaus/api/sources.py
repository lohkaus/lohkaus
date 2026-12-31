"""Flow sources (firewalls, collectors, ...)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import FlowSource, Source
from ..services.flows import delete_source_flows
from .common import DB, not_found, source_out

router = APIRouter(prefix="/api/v1/sources", tags=["sources"])


class SourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str = "generic"
    description: str | None = None


@router.get("")
def list_sources(db: Session = DB) -> list[dict]:
    counts = dict(db.execute(select(FlowSource.source_id, func.count()).group_by(FlowSource.source_id)).all())
    return [source_out(s, counts.get(s.id, 0)) for s in db.scalars(select(Source).order_by(Source.name))]


@router.post("", status_code=201)
def create_source(body: SourceIn, db: Session = DB) -> dict:
    if db.scalar(select(Source).where(Source.name == body.name)):
        raise HTTPException(status_code=409, detail=f"source {body.name!r} already exists")
    src = Source(name=body.name, kind=body.kind or "generic", description=body.description)
    db.add(src)
    db.commit()
    return source_out(src, 0)


@router.delete("/{source_id}", status_code=204)
def delete_source(source_id: int, db: Session = DB) -> Response:
    src = db.get(Source, source_id)
    if src is None:
        raise not_found("source", source_id)
    delete_source_flows(db, source_id)
    db.delete(src)
    db.commit()
    return Response(status_code=204)
