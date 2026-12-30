"""Names that endpoints refer to: environments, zones, current subnets and server types.

Each kind has its own table; an endpoint stores only the id. Reading stays ``ep.environment`` (also in queries),
writing goes through ``Names``, which adds names that are not in the table yet.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..dbcompat import dialect_name
from ..models import Application, CidrMapping, Endpoint, Environment, ServerType, Subnet, Zone

# endpoint field -> (table, relationship, foreign key)
FIELDS: dict[str, tuple[Any, str, Any]] = {
    "environment": (Environment, "environment_ref", Endpoint.environment_id),
    "zone": (Zone, "zone_ref", Endpoint.zone_id),
    "current_subnet": (Subnet, "subnet_ref", Endpoint.subnet_id),
    "server_type": (ServerType, "server_type_ref", Endpoint.server_type_id),
}


class Apps(dict):
    """Application name -> row. SQL Server compares these names case-insensitively, so there "Shop" finds "shop"
    (adding it as a second application would break the unique index)."""

    def __init__(self, db: Session):
        super().__init__()
        self._fold = dialect_name(db) == "mssql"

    def key(self, name: str | None) -> str | None:
        return name.lower() if self._fold and name else name

    def add(self, rows: Iterable[Application]) -> Apps:
        for a in rows:
            self[a.name] = a
        return self

    def __setitem__(self, name: str, app: Application) -> None:
        super().__setitem__(self.key(name), app)

    def __getitem__(self, name: str) -> Application:
        return super().__getitem__(self.key(name))

    def __contains__(self, name: object) -> bool:
        return super().__contains__(self.key(name))

    def get(self, name: str, default: Any = None) -> Any:
        return super().get(self.key(name), default)


class Names:
    """Name -> row for one operation on one session; every table is read at most once."""

    def __init__(self, db: Session):
        self.db = db
        self._rows: dict[str, dict[str, Any]] = {}

    def row(self, field: str, name: str | None) -> Any:
        """The row of ``name`` (added when missing); None for an empty name."""
        name = (name or "").strip()
        if not name:
            return None
        model = FIELDS[field][0]
        if field not in self._rows:
            self._rows[field] = {r.name: r for r in self.db.scalars(select(model))}
        rows = self._rows[field]
        if name not in rows:
            try:
                with self.db.begin_nested():
                    self.db.execute(insert(model).values(name=name))
            except IntegrityError:
                pass  # another request added it in the meantime
            rows[name] = self.db.scalars(select(model).where(model.name == name)).one()
        return rows[name]

    def id(self, field: str, name: str | None) -> int | None:
        row = self.row(field, name)
        return row.id if row is not None else None

    def set(self, ep: Endpoint, field: str, name: str | None) -> None:
        setattr(ep, FIELDS[field][1], self.row(field, name))


def names_in_use(db: Session) -> dict[str, list[str]]:
    """Names some endpoint refers to, plus the environments and zones endpoints can inherit from applications and
    the server types of CIDR mappings."""
    out: dict[str, set[str]] = {}
    for field, (model, _, fk) in FIELDS.items():
        out[field] = set(db.scalars(select(model.name).where(select(Endpoint.id).where(fk == model.id).exists())))
    out["environment"].update(v for v in db.scalars(select(Application.environment).distinct()) if v)
    out["zone"].update(v for v in db.scalars(select(Application.zone).distinct()) if v)
    out["server_type"].update(v for v in db.scalars(select(CidrMapping.server_type).distinct()) if v)
    return {"environments": sorted(out["environment"]), "zones": sorted(out["zone"]),
            "subnets": sorted(out["current_subnet"]), "server_types": sorted(out["server_type"])}
