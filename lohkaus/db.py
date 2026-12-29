"""Database engine and session handling."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import JSON, DateTime, String, create_engine, event, inspect, text
from sqlalchemy.engine import Dialect, Engine
from sqlalchemy.types import TypeEngine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def init_engine(url: str | None = None) -> Engine:
    """(Re)initialise the global engine. Tests call this with a temp SQLite URL."""
    global _engine, _SessionLocal
    url = url or get_settings().database_url
    kwargs: dict = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    _engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(_engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(_engine)
    migrate(_engine)
    return _engine


# Columns added after the first release: (table, column, SQLAlchemy type). ``create_all`` never alters
# existing tables, so ``migrate`` adds whatever is missing (idempotent; SQLite, PostgreSQL and SQL Server).
ADDED_COLUMNS: list[tuple[str, str, TypeEngine]] = [
    ("endpoints", "server_type", String(64)),
    ("endpoints", "environment", String(64)),
    ("endpoints", "zone", String(64)),
    ("cidr_mappings", "environment", String(64)),
    ("recommendations", "approved_by", String(200)),
    ("recommendations", "approved_at", DateTime(timezone=True)),
    ("exposure_imports", "queried", JSON()),
]


def add_column_ddl(dialect: Dialect, table: str, column: str, type_: TypeEngine) -> str:
    """``ALTER TABLE .. ADD ..`` for one nullable column, valid on the given dialect.

    T-SQL (SQL Server) has no ``COLUMN`` keyword in ``ADD``; the type is compiled per dialect
    (e.g. ``DateTime(timezone=True)`` -> ``DATETIMEOFFSET`` on SQL Server, ``TIMESTAMP WITH TIME ZONE`` on PostgreSQL).
    """
    prep = dialect.identifier_preparer
    ddl_type = type_.compile(dialect=dialect)
    keyword = "ADD" if dialect.name == "mssql" else "ADD COLUMN"
    return f"ALTER TABLE {prep.quote(table)} {keyword} {prep.quote(column)} {ddl_type} NULL"


def migrate(engine: Engine) -> list[str]:
    """Add missing columns to existing tables. Returns the ``table.column`` names added."""
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    added: list[str] = []
    with engine.begin() as conn:
        for table, column, type_ in ADDED_COLUMNS:
            if table not in tables:
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            if column in existing:
                continue
            conn.execute(text(add_column_ddl(engine.dialect, table, column, type_)))
            added.append(f"{table}.{column}")
    return added


def get_engine() -> Engine:
    if _engine is None:
        init_engine()
    assert _engine is not None
    return _engine


def SessionLocal() -> Session:
    if _SessionLocal is None:
        init_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


def get_db() -> Iterator[Session]:
    """FastAPI dependency."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
