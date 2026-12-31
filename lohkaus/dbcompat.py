"""Small helpers that keep queries portable across SQLite, PostgreSQL and Microsoft SQL Server.

* SQL Server caps one statement at 2100 bound parameters, so IN-lists are chunked
  (:func:`chunks`, :data:`MAX_IN_PARAMS`).
* T-SQL has no row-value IN (``(a, b) IN ((?, ?), ...)``) and plans long IN-lists slowly: :func:`row_in` sends the
  rows as JSON there.
* T-SQL has no ``IS 0`` / ``IS 1``: compare booleans with ``==`` (``col == True``), not ``.is_(True)``.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from typing import Any, TypeVar

from sqlalchemy import UnicodeText, bindparam, text, tuple_
from sqlalchemy.dialects import mssql
from sqlalchemy.orm import Session

T = TypeVar("T")

# SQL Server: max 2100 parameters per statement. Leave head room for the other bind params of a query.
MSSQL_MAX_PARAMS = 2100
MAX_IN_PARAMS = 1000


def chunks(seq: Sequence[T], size: int = MAX_IN_PARAMS) -> Iterator[Sequence[T]]:
    size = max(1, min(size, MAX_IN_PARAMS))
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


def dialect_name(db: Session) -> str:
    try:
        return db.get_bind().dialect.name
    except Exception:  # pragma: no cover - unbound session
        return ""


def row_in(cols: Sequence[Any], rows: Sequence[tuple[Any, ...]], dialect: str) -> Any:
    """``(col, ...) IN rows``. SQL Server gets the rows as one JSON parameter (OPENJSON, SQL Server 2016+): a long list
    of parameters takes it 0.1 s and more to plan, every time."""
    if dialect == "mssql":
        columns = [getattr(c, "expression", c) for c in cols]
        shape = ", ".join(f"k{i} {c.type.compile(mssql.dialect())} '$[{i}]'" for i, c in enumerate(columns))
        same = " AND ".join(f"k.k{i} = {c.table.name}.{c.name}" for i, c in enumerate(columns))
        return text(f"EXISTS (SELECT 1 FROM OPENJSON(:row_keys) WITH ({shape}) AS k WHERE {same})").bindparams(
            bindparam("row_keys", json.dumps([list(r) for r in rows]), type_=UnicodeText(), unique=True))
    if len(cols) == 1:
        return cols[0].in_([r[0] for r in rows])
    return tuple_(*cols).in_(list(rows))


def row_chunks(rows: Sequence[T], dialect: str, size: int = 400) -> Iterator[Sequence[T]]:
    """Parts of ``rows`` for :func:`row_in`: ``size`` rows, or many on SQL Server."""
    size = 20_000 if dialect == "mssql" else size
    for i in range(0, len(rows), size):
        yield rows[i : i + size]
