"""Queries over flows and the sources that saw them."""

from __future__ import annotations

from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.orm import Session

from ..models import Flow, FlowSource, Source


def seen_by(source: str) -> ColumnElement[bool]:
    """Condition: the source with this name saw the flow."""
    return Flow.id.in_(select(FlowSource.flow_id).join(Source, Source.id == FlowSource.source_id).where(Source.name == source))


def delete_source_flows(db: Session, source_id: int) -> int:
    """Forget what a source saw. Flows that no other source saw are deleted; returns how many."""
    db.execute(delete(FlowSource).where(FlowSource.source_id == source_id))
    seen = select(FlowSource.flow_id).where(FlowSource.flow_id == Flow.id).exists()
    return db.execute(delete(Flow).where(~seen).execution_options(synchronize_session=False)).rowcount
