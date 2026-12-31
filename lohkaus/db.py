"""Database engine and session handling."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    and_,
    create_engine,
    event,
    func,
    insert,
    inspect,
    literal,
    select,
    text,
)
from sqlalchemy.engine import Connection, Dialect, Engine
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
    elif url.startswith("mssql+pyodbc"):
        kwargs["fast_executemany"] = True  # else imports send one row or a few hundred parameters at a time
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

    # SQL Server refuses the references of flow_sources while ``flows`` still has its old one to ``sources``
    Base.metadata.create_all(_engine, tables=[t for t in Base.metadata.sorted_tables if t.name != "flow_sources"])
    migrate(_engine)
    Base.metadata.create_all(_engine)
    return _engine


# Columns added after the first release: (table, column, SQLAlchemy type). ``create_all`` never alters
# existing tables, so ``migrate`` adds whatever is missing (idempotent; SQLite, PostgreSQL and SQL Server).
ADDED_COLUMNS: list[tuple[str, str, TypeEngine]] = [
    ("applications", "dedicated_zone", Boolean()),
    ("cidr_mappings", "environment", String(64)),
    ("cidr_mappings", "server_type", String(64)),
    ("recommendations", "approved_by", String(200)),
    ("recommendations", "approved_at", DateTime(timezone=True)),
    ("exposure_imports", "queried", JSON()),
]

# Endpoint text columns that became references to a table of names: (old column, new column, table).
NAME_COLUMNS: list[tuple[str, str, str]] = [
    ("environment", "environment_id", "environments"),
    ("zone", "zone_id", "zones"),
    ("current_subnet", "subnet_id", "subnets"),
    ("server_type", "server_type_id", "server_types"),
]

# Traffic counters that are no longer stored: (table, columns). They were NOT NULL without a default, so they have
# to go before new rows can be written. ``flows`` is rebuilt instead, see ``_rebuild_flows``.
DROPPED_COLUMNS: list[tuple[str, tuple[str, ...]]] = [
    ("fqdn_flows", ("connections", "bytes", "flow_connections", "flow_bytes")),
    ("dns_records", ("hits",)),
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
    """Add missing columns to existing tables, move endpoint names to their own tables, drop the traffic counters
    and store each flow once.

    Returns the ``table.column`` names added."""
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    added: list[str] = []
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN")  # sqlite3 would run ALTER TABLE outside the transaction
        for table, column, type_ in ADDED_COLUMNS:
            if table not in tables:
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            if column in existing:
                continue
            conn.execute(text(add_column_ddl(engine.dialect, table, column, type_)))
            added.append(f"{table}.{column}")
        if "endpoints" in tables:
            existing = {c["name"] for c in insp.get_columns("endpoints")}
            for old, new, table in NAME_COLUMNS:
                if new not in existing:
                    _move_names(conn, old if old in existing else None, new, table)
                    added.append(f"endpoints.{new}")
        for table, columns in DROPPED_COLUMNS:
            existing = {c["name"] for c in insp.get_columns(table)} if table in tables else set()
            for column in columns:
                if column in existing:
                    conn.execute(text(f"ALTER TABLE {table} DROP COLUMN {conn.dialect.identifier_preparer.quote(column)}"))
        if "flows" in tables and "source_id" in {c["name"] for c in insp.get_columns("flows")}:
            _rebuild_flows(conn, [i["name"] for i in insp.get_indexes("flows") if i["name"] != "uq_flow_key"])
        elif "flows" in tables:
            _flow_indexes(conn, {i["name"] for i in insp.get_indexes("flows")})
    return added


def _move_names(conn: Connection, old: str | None, new: str, table: str) -> None:
    """Add ``endpoints.<new>`` -> ``<table>.id`` and fill it from the text column ``<old>``.

    The text column stays, unused, so that the previous version still starts after a rollback."""
    ddl = add_column_ddl(conn.dialect, "endpoints", new, Integer())
    conn.execute(text(f"{ddl} REFERENCES {table} (id)"))
    conn.execute(text(f"CREATE INDEX ix_endpoints_{new} ON endpoints ({new})"))
    if old is None:
        return
    value = f"LTRIM(RTRIM(endpoints.{old}))"
    if conn.dialect.name == "mssql":
        value += " COLLATE Latin1_General_100_BIN2"  # as the name column: keep "Prod" and "prod" apart
    conn.execute(text(f"INSERT INTO {table} (name) SELECT DISTINCT {value} FROM endpoints WHERE {value} <> '' "
                      f"AND NOT EXISTS (SELECT 1 FROM {table} n WHERE n.name = {value})"))
    conn.execute(text(f"UPDATE endpoints SET {new} = (SELECT n.id FROM {table} n WHERE n.name = {value})"))


def _flow_indexes(conn: Connection, existing: set[str | None]) -> None:
    """Add the index by service and drop two that ``uq_flow_key`` covers, which only made imports slower."""
    from .models import Flow

    for index in Flow.__table__.indexes:
        if index.name not in existing:
            index.create(conn)
    for name in ("ix_flow_pair", "ix_flows_src_ip"):
        if name in existing:
            conn.execute(text(f"DROP INDEX {name}" + (" ON flows" if conn.dialect.name == "mssql" else "")))


def _rebuild_flows(conn: Connection, indexes: list[str]) -> None:
    """Merge the flows that were stored once per source, with counters, into one row per flow plus ``flow_sources``.

    Rows without timestamps get the time of the newest import of their source, else the current time."""
    from .models import Flow, FlowSource, ImportBatch, utcnow

    dialect = conn.dialect.name
    for name in indexes:  # index names are unique per database on SQLite and per schema on PostgreSQL
        conn.execute(text(f"DROP INDEX {name}" + (" ON flows" if dialect == "mssql" else "")))
    if dialect != "sqlite":  # there it has no name of its own and goes with the table
        conn.execute(text("ALTER TABLE flows DROP CONSTRAINT uq_flow_key"))
    conn.execute(text("EXEC sp_rename 'flows', 'flows_old'" if dialect == "mssql" else "ALTER TABLE flows RENAME TO flows_old"))
    Flow.__table__.create(conn)
    FlowSource.__table__.create(conn)

    details = ("device", "rule", "src_zone", "dst_zone", "application_hint")
    key = ("src_ip", "dst_ip", "protocol", "dst_port", "action")
    old = Table("flows_old", MetaData(), Column("source_id", Integer), Column("first_seen", DateTime(timezone=True)),
                Column("last_seen", DateTime(timezone=True)), *(Column(c, String) for c in key if c != "dst_port"),
                Column("dst_port", Integer), *(Column(c, String) for c in details))
    imported = select(func.max(ImportBatch.created_at)).where(ImportBatch.source_id == old.c.source_id).scalar_subquery()
    now = literal(utcnow(), DateTime(timezone=True))
    seen = select(*(old.c[c] for c in ("source_id", *key, *details)),
                  func.coalesce(old.c.first_seen, old.c.last_seen, imported, now).label("first_seen"),
                  func.coalesce(old.c.last_seen, old.c.first_seen, imported, now).label("last_seen")).subquery()
    columns = [seen.c[c] for c in key]
    conn.execute(insert(Flow).from_select(
        [*key, "first_seen", "last_seen"],
        select(*columns, func.min(seen.c.first_seen), func.max(seen.c.last_seen)).group_by(*columns)))
    conn.execute(insert(FlowSource).from_select(
        ["flow_id", "source_id", "last_seen", *details],
        select(Flow.id, seen.c.source_id, seen.c.last_seen, *(seen.c[c] for c in details))
        .join(Flow, and_(*(getattr(Flow, c) == seen.c[c] for c in key))).where(seen.c.source_id.is_not(None))))
    conn.execute(text("DROP TABLE flows_old"))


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
