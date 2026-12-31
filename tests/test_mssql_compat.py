"""Microsoft SQL Server compatibility without a server: compile DDL / key statements with the mssql
dialect and check that no statement exceeds SQL Server's 2100 bound-parameter limit."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from sqlalchemy import DateTime, String, event, func, insert, select, update
from sqlalchemy.dialects import mssql
from sqlalchemy.schema import CreateIndex, CreateTable

from lohkaus import db as dbmod
from lohkaus.db import Base, add_column_ddl
from lohkaus.dbcompat import MSSQL_MAX_PARAMS, chunks, row_chunks, row_in
from lohkaus.models import ApiToken, AuditLog, Endpoint, Flow, SegmentationPolicy

DIALECT = mssql.dialect()
PACKAGE = Path(dbmod.__file__).parent


def sql(stmt) -> str:
    return str(stmt.compile(dialect=DIALECT))


def test_create_table_for_every_table():
    from lohkaus import models  # noqa: F401

    assert {"flows", "endpoints", "api_tokens", "audit_log", "recommendations"} <= set(Base.metadata.tables)
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=DIALECT))
        assert "CREATE TABLE" in ddl
        # SQL Server types: no SQLite/PostgreSQL-only spellings
        assert not re.search(r"\b(BOOLEAN|TIMESTAMP WITH TIME ZONE|JSONB|SERIAL)\b", ddl), (table.name, ddl)
        for idx in table.indexes:
            str(CreateIndex(idx).compile(dialect=DIALECT))
        # index / unique keys must fit SQL Server's 900-byte key limit (NVARCHAR = 2 bytes / char)
        keyed = [list(c.columns) for c in table.constraints if c.__class__.__name__ == "UniqueConstraint"]
        keyed += [list(i.columns) for i in table.indexes]
        for cols in keyed:
            size = 0
            for col in cols:
                length = getattr(col.type, "length", None)
                assert not isinstance(col.type, String) or length, f"{table.name}.{col.name}: indexed text needs a length"
                size += 2 * length if length else 8
            assert size <= 900, (table.name, [c.name for c in cols], size)
    flows = str(CreateTable(Flow.__table__).compile(dialect=DIALECT))
    assert "DATETIMEOFFSET" in flows
    assert "BIT" in str(CreateTable(ApiToken.__table__).compile(dialect=DIALECT))
    assert "NVARCHAR(max)" in str(CreateTable(AuditLog.__table__).compile(dialect=DIALECT))  # JSON


def test_add_column_ddl_is_tsql():
    ddl = add_column_ddl(DIALECT, "recommendations", "approved_at", DateTime(timezone=True))
    assert ddl == "ALTER TABLE recommendations ADD approved_at DATETIMEOFFSET NULL"
    assert "COLUMN" not in add_column_ddl(DIALECT, "endpoints", "zone", String(64))
    from sqlalchemy.dialects import postgresql, sqlite

    assert add_column_ddl(sqlite.dialect(), "endpoints", "zone", String(64)) == \
        "ALTER TABLE endpoints ADD COLUMN zone VARCHAR(64) NULL"
    assert "TIMESTAMP WITH TIME ZONE" in add_column_ddl(postgresql.dialect(), "r", "a", DateTime(timezone=True))
    for table, column, type_ in dbmod.ADDED_COLUMNS:
        add_column_ddl(DIALECT, table, column, type_)


def test_key_statements_compile():
    # boolean comparisons must be "= 1" / "= 0", T-SQL has no "IS 1"
    s = sql(select(SegmentationPolicy).where(SegmentationPolicy.enabled == True))  # noqa: E712
    assert " IS 1" not in s and "enabled = 1" in s
    s = sql(select(func.count()).select_from(Endpoint).where(Endpoint.external == False))  # noqa: E712
    assert " IS 0" not in s and "= 0" in s
    # paging needs ORDER BY on SQL Server (ROW_NUMBER() OVER / OFFSET .. FETCH)
    s = sql(select(Flow).order_by(Flow.last_seen.desc(), Flow.id).limit(100).offset(200))
    assert "ORDER BY" in s
    s = sql(select(AuditLog).order_by(AuditLog.id.desc()).limit(10).offset(0))
    assert "ORDER BY" in s
    # row-value IN is not T-SQL: row_in sends the rows as one JSON parameter
    s = sql(select(Flow.id).where(row_in((Flow.src_ip, Flow.dst_ip), [("a", "b"), ("c", "d")], "mssql")))
    assert "IN (" not in s and "OPENJSON(:row_keys_1) WITH (k0 VARCHAR(64) '$[0]', k1 VARCHAR(64) '$[1]')" in s
    assert "k.k0 = flows.src_ip AND k.k1 = flows.dst_ip" in s
    assert "IN" in str(select(Flow.id).where(row_in((Flow.src_ip, Flow.dst_ip), [("a", "b")], "sqlite")))
    # bulk insert / update compile
    sql(insert(Flow))
    sql(update(Endpoint).where(Endpoint.id == 1).values(zone="x"))


def test_no_boolean_is_comparison_in_the_code():
    # ``col.is_(True)`` renders as "IS 1": fine on SQLite and PostgreSQL, a syntax error on SQL Server
    bad = [f"{p.relative_to(PACKAGE)}:{i}" for p in PACKAGE.rglob("*.py")
           for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
           if re.search(r"\.is(_|_not|not)\((True|False|true\(\)|false\(\))\)", line.split("#")[0]) and "``" not in line]
    assert bad == []


def test_chunks_keep_params_below_limit():
    parts = list(chunks(list(range(5000))))
    assert sum(len(p) for p in parts) == 5000 and max(len(p) for p in parts) < MSSQL_MAX_PARAMS
    ips = [f"10.0.{i // 256}.{i % 256}" for i in range(3000)]
    for part in chunks(ips):
        compiled = select(Endpoint.ip).where(Endpoint.ip.in_(part)).compile(dialect=DIALECT)
        assert len(compiled.params) + 10 < MSSQL_MAX_PARAMS
    pairs = [(f"a{i}", f"b{i}") for i in range(30_000)]
    parts = list(row_chunks(pairs, "mssql"))
    assert [len(p) for p in parts] == [20_000, 10_000] and max(map(len, row_chunks(pairs, "sqlite"))) == 400
    # two lists in one statement, one parameter each
    compiled = select(Flow.id).where(row_in((Flow.src_ip, Flow.dst_ip), parts[0], "mssql"),
                                     row_in((Flow.id,), [(1,)], "mssql")).compile(dialect=DIALECT)
    assert len(compiled.params) == 2


@pytest.fixture()
def param_counter(app):
    seen: list[tuple[int, str]] = []

    def count(conn, cursor, statement, parameters, context, executemany):
        # with insertmanyvalues, executemany comes with one dict (PostgreSQL) or flat tuple (SQL Server)
        many = executemany and isinstance(parameters, (list, tuple)) and isinstance(next(iter(parameters), None), (list, tuple, dict))
        rows = parameters if many else [parameters]
        for row in rows or [()]:
            seen.append((len(row or ()), statement.split("\n")[0][:80]))

    engine = dbmod.get_engine()
    event.listen(engine, "before_cursor_execute", count)
    yield seen
    event.remove(engine, "before_cursor_execute", count)


def test_large_import_and_listing_stay_below_param_limit(client, param_counter):
    flows = [{"src_ip": f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}", "dst_ip": f"10.200.{i % 50}.1",
              "dst_port": 443} for i in range(6000)]
    assert client.post("/api/v1/flows/import", json={"source": "big", "flows": flows}).json()["imported"] == 6000
    # re-import: exercises the preload of existing (src, dst) pairs and bulk UPDATE
    assert client.post("/api/v1/flows/import", json={"source": "big", "flows": flows}).json()["imported"] == 6000
    assert len(client.get("/api/v1/flows", params={"limit": 10000}).json()["items"]) == 6000
    servers = "ip,name,application\n" + "".join(f"10.0.{i // 256}.{i % 256},h{i},app{i % 7}\n" for i in range(3000))
    assert client.post("/api/v1/servers/import", content=servers, headers={"Content-Type": "text/csv"}).status_code == 200
    assert client.post("/api/v1/mappings/apply").status_code == 200
    worst = max(param_counter)
    assert worst[0] > 500  # the listener really saw the big IN-lists
    assert worst[0] < MSSQL_MAX_PARAMS, worst
