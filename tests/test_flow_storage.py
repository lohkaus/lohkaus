"""Each flow is stored once, with first / last seen and the sources that saw it, but no traffic counters."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    inspect,
    select,
)

from lohkaus import db as dbmod
from lohkaus.models import DnsRecord, Flow, FlowSource, FqdnFlow, ImportBatch, Source
from lohkaus.services.ingest import as_utc, ingest_records

API = "/api/v1"
REC = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443}
COUNTERS = {"connections", "bytes", "packets", "hits", "flow_connections", "flow_bytes"}


def _imp(client, flows, source="fw1"):
    r = client.post(f"{API}/flows/import", json={"source": source, "flows": flows})
    assert r.status_code == 200 and r.json()["failed"] == 0, r.text


def _one(client):
    (item,) = client.get(f"{API}/flows").json()["items"]
    return item


def test_no_counters_in_the_database(app):
    insp = inspect(dbmod.get_engine())
    for table in insp.get_table_names():
        assert not COUNTERS & {c["name"] for c in insp.get_columns(table)}, table


def test_import_time_is_used_without_timestamps(session):
    start = datetime.now(timezone.utc) - timedelta(seconds=1)
    ingest_records(session, [REC])
    flow = session.scalar(select(Flow))
    first = as_utc(flow.first_seen)
    assert start <= first <= datetime.now(timezone.utc) and as_utc(flow.last_seen) == first
    ingest_records(session, [REC])
    session.expire_all()
    flow = session.scalar(select(Flow))
    assert as_utc(flow.first_seen) == first and as_utc(flow.last_seen) > first


def test_later_import_only_moves_last_seen(client):
    # inside one import the order of the records does not matter
    _imp(client, [{**REC, "timestamp": "2026-03-02T00:00:00Z"}, {**REC, "timestamp": "2026-03-01T00:00:00Z"}])
    assert (_one(client)["first_seen"][:10], _one(client)["last_seen"][:10]) == ("2026-03-01", "2026-03-02")
    _imp(client, [{**REC, "timestamp": "2026-03-05T00:00:00Z"}])
    assert (_one(client)["first_seen"][:10], _one(client)["last_seen"][:10]) == ("2026-03-01", "2026-03-05")
    _imp(client, [{**REC, "timestamp": "2026-02-01T00:00:00Z"}], source="fw2")  # older data moves neither
    assert (_one(client)["first_seen"][:10], _one(client)["last_seen"][:10]) == ("2026-03-01", "2026-03-05")


def test_old_exporters_still_import(client):
    _imp(client, [{**REC, "connections": 5, "bytes": 1000, "packets": 10}])
    assert not COUNTERS & set(_one(client))


def test_two_sources_share_the_flow(client):
    _imp(client, [{**REC, "device": "a", "rule": "ra"}, {**REC, "dst_port": 80}], source="fw-a")
    _imp(client, [{**REC, "device": "b", "rule": "rb"}], source="fw-b")
    items = {i["dst_port"]: i for i in client.get(f"{API}/flows").json()["items"]}
    assert len(items) == 2 and sorted(items[443]["sources"]) == ["fw-a", "fw-b"] and items[80]["sources"] == ["fw-a"]
    assert {s["name"]: s["flow_count"] for s in client.get(f"{API}/sources").json()} == {"fw-a": 2, "fw-b": 1}
    assert client.get(f"{API}/flows", params={"source": "fw-b"}).json()["total"] == 1
    assert client.get(f"{API}/stats").json()["flows"] == 2
    # what only fw-a saw goes with it, the shared flow stays
    sid = next(s["id"] for s in client.get(f"{API}/sources").json() if s["name"] == "fw-a")
    assert client.delete(f"{API}/sources/{sid}").status_code == 204
    assert _one(client)["sources"] == ["fw-b"] and _one(client)["rule"] == "rb"


def _version_0_9_24(engine) -> dict[str, Table]:
    """Put the tables of 0.9.24, with one row per source and traffic counters, in place of the current ones."""
    for model in (FlowSource, Flow, FqdnFlow, DnsRecord):
        model.__table__.drop(engine)
    meta = MetaData()
    Table("sources", meta, Column("id", Integer, primary_key=True))
    seen = lambda: (Column("first_seen", DateTime(timezone=True)), Column("last_seen", DateTime(timezone=True)))  # noqa: E731
    count = lambda name: Column(name, BigInteger, nullable=False)  # noqa: E731
    key = lambda: (Column("src_ip", String(64), nullable=False, index=True),  # noqa: E731
                   Column("dst_ip", String(64), nullable=False, index=True))
    flows = Table(
        "flows", meta, Column("id", Integer, primary_key=True),
        Column("source_id", Integer, ForeignKey("sources.id", ondelete="CASCADE"), index=True), *key(),
        Column("protocol", String(16), nullable=False), Column("dst_port", Integer, nullable=False),
        Column("action", String(16), nullable=False), count("connections"), count("bytes"), count("packets"), *seen(),
        Column("device", String(200)), Column("rule", String(200)), Column("src_zone", String(64)),
        Column("dst_zone", String(64)), Column("application_hint", String(128)),
        UniqueConstraint("source_id", "src_ip", "dst_ip", "protocol", "dst_port", "action", name="uq_flow_key"),
        Index("ix_flow_pair", "src_ip", "dst_ip"))
    fqdn = Table(
        "fqdn_flows", meta, Column("id", Integer, primary_key=True),
        Column("source_id", Integer, ForeignKey("sources.id", ondelete="CASCADE"), index=True), *key(),
        Column("fqdn", String(255), nullable=False), Column("protocol", String(16), nullable=False),
        Column("dst_port", Integer, nullable=False), Column("action", String(16), nullable=False), count("connections"),
        count("bytes"), count("flow_connections"), count("flow_bytes"), *seen())
    dns = Table("dns_records", meta, Column("id", Integer, primary_key=True), Column("fqdn", String(255), nullable=False),
                Column("ip", String(64), nullable=False), Column("origin", String(16), nullable=False), count("hits"), *seen())
    meta.create_all(engine, tables=[flows, fqdn, dns])
    return {"flows": flows, "fqdn": fqdn, "dns": dns}


def _flow_indexes(engine) -> set:
    return {i["name"] for i in inspect(engine).get_indexes("flows")} - {"uq_flow_key"}


def test_upgrade_replaces_flow_indexes(client):
    """0.9.28 and older had an index by address pair and one by source, which the unique key covers."""
    engine = dbmod.get_engine()
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP INDEX ix_flow_service" + (" ON flows" if engine.dialect.name == "mssql" else ""))
        conn.exec_driver_sql("CREATE INDEX ix_flow_pair ON flows (src_ip, dst_ip)")
        conn.exec_driver_sql("CREATE INDEX ix_flows_src_ip ON flows (src_ip)")
    for _ in range(2):
        engine.dispose()  # as at an app start: an open SQLite connection may list the old indexes
        dbmod.migrate(engine)
        assert _flow_indexes(engine) == {"ix_flow_service", "ix_flows_dst_ip"}


def test_upgrade_merges_flows_and_drops_counters(client, session):
    ingest_records(session, [{**REC, "dst_port": 1}], source="a")
    ingest_records(session, [{**REC, "dst_port": 1}], source="b")
    a, b = (session.scalar(select(Source.id).where(Source.name == n)) for n in "ab")
    imported = as_utc(session.scalar(select(ImportBatch.created_at).where(ImportBatch.source_id == a)))
    session.close()
    engine = dbmod.get_engine()
    old = _version_0_9_24(engine)
    day = lambda d: datetime(2026, 3, d, tzinfo=timezone.utc)  # noqa: E731
    row = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "tcp", "action": "allow", "connections": 3, "bytes": 9}
    flow = {**row, "packets": 2, "device": None}
    with engine.begin() as conn:
        conn.execute(old["flows"].insert(), [
            {**flow, "source_id": a, "dst_port": 443, "first_seen": day(2), "last_seen": day(3), "rule": "ra"},
            {**flow, "source_id": b, "dst_port": 443, "first_seen": day(1), "last_seen": day(2), "rule": "rb"},
            {**flow, "source_id": a, "dst_port": 80, "first_seen": None, "last_seen": None, "rule": None},
            {**flow, "source_id": None, "dst_port": 81, "first_seen": None, "last_seen": day(4), "rule": None},
        ])
        named = {**row, "source_id": a, "dst_port": 443, "fqdn": "x.example", "flow_connections": 1, "flow_bytes": 1,
                 "first_seen": day(1), "last_seen": day(1)}
        conn.execute(old["fqdn"].insert(), [named])
        conn.execute(old["dns"].insert(), [{"fqdn": "x.example", "ip": "10.0.0.2", "origin": "dns", "hits": 4,
                                            "first_seen": day(1), "last_seen": day(1)}])
    dbmod.migrate(engine)
    test_no_counters_in_the_database(None)
    assert "flows_old" not in inspect(engine).get_table_names()
    assert _flow_indexes(engine) == {"ix_flow_service", "ix_flows_dst_ip"}

    def stored():
        with dbmod.SessionLocal() as s:
            links = {(f.flow_id, f.source_id): (f.rule, as_utc(f.last_seen)) for f in s.scalars(select(FlowSource))}
            return {f.dst_port: (as_utc(f.first_seen), as_utc(f.last_seen),
                                 {sid: v for (fid, sid), v in links.items() if fid == f.id}) for f in s.scalars(select(Flow))}

    rows = stored()
    assert rows == {
        443: (day(1), day(3), {a: ("ra", day(3)), b: ("rb", day(2))}),
        80: (imported, imported, {a: (None, imported)}),
        81: (day(4), day(4), {}),
    }
    dbmod.migrate(engine)
    assert stored() == rows  # nothing left to do
    # and the upgraded tables take new data
    _imp(client, [{**REC, "timestamp": "2026-03-09T00:00:00Z", "dst_fqdn": "x.example"}, {**REC, "dst_port": 8443}], source="b")
    rows = stored()
    assert set(rows) == {80, 81, 443, 8443} and rows[443][:2] == (day(1), day(9)) and rows[443][2][b] == ("rb", day(9))
