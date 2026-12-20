"""Small helpers that keep queries portable across SQLite, PostgreSQL and Microsoft SQL Server.

* SQL Server caps one statement at 2100 bound parameters, so IN-lists are chunked
  (:func:`chunks`, :data:`MAX_IN_PARAMS`).
* T-SQL has no row-value IN (``(a, b) IN ((?, ?), ...)``): :func:`pair_in` falls back to
  ``(a = ? AND b = ?) OR ...`` there.
* T-SQL has no ``IS 0`` / ``IS 1``: compare booleans with ``==`` (``col == True``), not ``.is_(True)``.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any, TypeVar

from sqlalchemy import and_, or_, tuple_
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


def pair_in(col_a: Any, col_b: Any, pairs: Sequence[tuple[Any, Any]], dialect: str) -> Any:
    """``(col_a, col_b) IN pairs`` that also works on SQL Server."""
    if dialect == "mssql":
        return or_(*[and_(col_a == a, col_b == b) for a, b in pairs])
    return tuple_(col_a, col_b).in_(list(pairs))
