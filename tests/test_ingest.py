from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from lohkaus.models import Application, CidrMapping, Endpoint, Flow, ImportBatch, Source
from lohkaus.sample import generate_records, load_sample
from lohkaus.services.formats import detect_format, dumps_records, parse_records
from lohkaus.services.graph import build_graph
from lohkaus.services.ingest import as_utc, ingest_records, normalise_action, normalise_protocol
from lohkaus.services.mapping import Matcher, apply_mappings


@pytest.mark.parametrize("value,expected", [
    (6, "tcp"), ("6", "tcp"), (17, "udp"), ("1", "icmp"), (58, "icmpv6"), (47, "gre"), (50, "esp"),
    (132, "132"), ("TCP", "tcp"), (" Udp ", "udp"), ("ipv6-icmp", "icmpv6"), (None, "tcp"),
])
def test_normalise_protocol(value, expected):
    assert normalise_protocol(value) == expected


@pytest.mark.parametrize("value,expected", [
    ("accept", "allow"), ("ALLOW", "allow"), ("permit", "allow"), ("pass", "allow"), ("built", "allow"),
    ("close", "allow"), ("drop", "deny"), ("reject", "deny"), ("block", "deny"), ("Deny", "deny"),
    ("reset-both", "deny"), ("weird", "unknown"), (None, "allow"),
])
def test_normalise_action(value, expected):
    assert normalise_action(value) == expected


def test_ingest_basic_and_aggregation(session):
    recs = [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": 6, "action": "accept",
         "bytes": 100, "packets": 2, "timestamp": "2026-01-01T10:00:00Z", "src_app": "web", "dst_app": "api",
         "src_hostname": "web01"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": "TCP", "action": "permit",
         "bytes": 50, "packets": 1, "timestamp": "2026-01-01T12:00:00+02:00", "rule": "r1"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": "tcp", "action": "drop"},
    ]
    res = ingest_records(session, recs, source="fw1")
    assert (res.received, res.imported, res.failed) == (3, 3, 0)
    flows = session.scalars(select(Flow).order_by(Flow.action)).all()
    assert len(flows) == 2
    allow = flows[0]
    assert allow.action == "allow" and allow.connections == 2 and allow.bytes == 150 and allow.packets == 3
    assert allow.rule == "r1"
    # 12:00+02:00 == 10:00Z -> both timestamps equal
    assert as_utc(allow.first_seen) == datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    assert as_utc(allow.last_seen) == datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)

    # Re-import aggregates into the same row and widens the window.
    res2 = ingest_records(session, [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": "tcp", "connections": 5,
         "bytes": 10, "first_seen": "2025-12-31T00:00:00Z", "last_seen": "2026-01-02T00:00:00Z"},
    ], source="fw1")
    assert res2.imported == 1
    session.expire_all()
    allow = session.get(Flow, allow.id)
    assert allow.connections == 7 and allow.bytes == 160
    assert as_utc(allow.first_seen) == datetime(2025, 12, 31, tzinfo=timezone.utc)
    assert as_utc(allow.last_seen) == datetime(2026, 1, 2, tzinfo=timezone.utc)
    assert session.scalar(select(Flow).where(Flow.action == "deny")).connections == 1

    # Endpoints and apps
    ep = session.scalar(select(Endpoint).where(Endpoint.ip == "10.0.0.1"))
    assert ep.hostname == "web01" and ep.application.name == "web" and not ep.external
    assert {a.name for a in session.scalars(select(Application))} == {"web", "api"}
    assert session.scalar(select(Source)).name == "fw1"
    assert len(session.scalars(select(ImportBatch)).all()) == 2


def test_ingest_same_key_different_source_is_separate(session):
    rec = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 22}
    ingest_records(session, [rec], source="a")
    ingest_records(session, [dict(rec, source="b")], source="a")
    assert len(session.scalars(select(Flow)).all()) == 2
    assert {s.name for s in session.scalars(select(Source))} == {"a", "b"}


def test_ingest_invalid_records(session):
    recs = [
        {"src_ip": "10.0.0.1", "dst_ip": "not-an-ip"},
        {"dst_ip": "10.0.0.1"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": "abc"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 70000},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "connections": -1},
        "garbage",
        {"src_ip": "2001:db8::1", "dst_ip": "2001:0db8:0::2", "protocol": 58},
    ]
    res = ingest_records(session, recs)
    assert res.received == 7 and res.imported == 1 and res.failed == 6
    assert res.errors[0].startswith("record 1:")
    assert len(res.errors) == 6
    flow = session.scalar(select(Flow))
    assert flow.dst_ip == "2001:db8::2" and flow.protocol == "icmpv6" and flow.dst_port == -1


def test_public_ip_marked_external_and_mapping(session):
    session.add(CidrMapping(cidr="10.1.0.0/16", is_subnet=True))
    app = Application(name="db", tags={})
    session.add(app)
    session.flush()
    session.add(CidrMapping(cidr="10.1.2.0/24", application_id=app.id))
    session.add(CidrMapping(cidr="145.40.0.0/16", external=True))
    session.commit()
    ingest_records(session, [
        {"src_ip": "8.8.8.8", "dst_ip": "10.1.2.3", "dst_port": 5432},
        {"src_ip": "145.40.1.1", "dst_ip": "10.9.9.9", "dst_port": 80},
        {"src_ip": "10.1.5.5", "dst_ip": "10.1.2.3", "dst_port": 5432},
    ])
    eps = {e.ip: e for e in session.scalars(select(Endpoint))}
    assert eps["8.8.8.8"].external is True
    assert eps["145.40.1.1"].external is True
    assert eps["10.9.9.9"].external is False and eps["10.9.9.9"].application_id is None
    assert eps["10.1.2.3"].application_id == app.id and eps["10.1.2.3"].current_subnet == "10.1.0.0/16"
    assert eps["10.1.5.5"].application_id is None and eps["10.1.5.5"].current_subnet == "10.1.0.0/16"


def test_matcher_longest_prefix_and_priority():
    class M:
        def __init__(self, id, cidr, app=None, is_subnet=False, external=False, priority=0):
            self.id, self.cidr, self.application_id = id, cidr, app
            self.is_subnet, self.external, self.priority = is_subnet, external, priority
            self.environment = self.server_type = None

    m = Matcher([M(1, "10.0.0.0/8", app=1), M(2, "10.1.0.0/16", app=2), M(3, "10.1.0.0/16", app=3, priority=5),
                 M(4, "10.1.1.0/24", is_subnet=True), M(5, "2001:db8::/32", app=9)])
    r = m.match("10.1.1.7")
    assert r.application_id == 3 and r.subnet == "10.1.1.0/24"
    assert m.match("10.200.0.1").application_id == 1
    assert m.match("2001:db8::5").application_id == 9
    assert not m.match("192.168.1.1").matched


def test_apply_mappings_overwrite(session):
    a1, a2 = Application(name="a1", tags={}), Application(name="a2", tags={})
    session.add_all([a1, a2])
    session.flush()
    ingest_records(session, [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_app": "a1"}])
    session.add(CidrMapping(cidr="10.0.0.0/24", application_id=a2.id))
    session.commit()
    assert apply_mappings(session) == 1  # only the unassigned 10.0.0.2
    assert apply_mappings(session, overwrite=True) == 1  # 10.0.0.1 moves a1 -> a2
    session.commit()
    session.expire_all()
    assert {e.application_id for e in session.scalars(select(Endpoint))} == {a2.id}


def test_formats_roundtrip_and_detection():
    recs = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "protocol": "tcp", "action": "allow",
             "connections": 3, "bytes": 10, "packets": 1, "src_app": "a,b"}]
    for fmt in ("csv", "ndjson", "json"):
        text = dumps_records(recs, fmt)
        assert detect_format(None, text) == fmt
        parsed = list(parse_records(text, fmt))
        assert parsed[0]["src_ip"] == "10.0.0.1" and parsed[0]["src_app"] == "a,b"
        assert str(parsed[0]["connections"]) == "3"
    assert detect_format("x.jsonl") == "ndjson"
    assert detect_format(None, '{\n "flows": []\n}') == "json"
    assert detect_format(None, '{"flows": []}') == "json"
    # empty CSV cells are dropped so defaults apply
    parsed = list(parse_records("src_ip,dst_ip,dst_port,action\n10.0.0.1,10.0.0.2,,\n", "csv"))
    assert parsed == [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}]


@pytest.mark.parametrize("text", [
    "name;ip;note\na;10.0.0.1;x, y\n",
    '"name";"ip";"note"\n"a";"10.0.0.1";"x, y"\n',
    'name,ip,note\na,10.0.0.1,"x, y"\n',
    '"name","ip","note"\na,10.0.0.1,"x, y"\n',
])
def test_csv_comma_or_semicolon(text):
    assert list(parse_records(text, "csv")) == [{"name": "a", "ip": "10.0.0.1", "note": "x, y"}]


def test_large_batch_spanning_multiple_flushes(session):
    recs = generate_records(count=3000, seed=7)
    res = ingest_records(session, recs, source="s", batch_size=500)
    assert res.imported == 3000
    total = sum(f.connections for f in session.scalars(select(Flow)))
    assert total == 3000
    # same data in one batch yields identical aggregation
    res = ingest_records(session, recs, source="s2", batch_size=100_000)
    rows_s = session.scalars(select(Flow).join(Source).where(Source.name == "s")).all()
    rows_s2 = session.scalars(select(Flow).join(Source).where(Source.name == "s2")).all()
    assert len(rows_s) == len(rows_s2)


def test_sample_is_deterministic():
    assert generate_records(200, seed=3) == generate_records(200, seed=3)
    assert generate_records(200, seed=3) != generate_records(200, seed=4)


def test_build_graph_with_sample(session):
    summary = load_sample(session, count=2000, seed=1)
    assert summary["import"]["failed"] == 0
    g = build_graph(session)
    ids = {n["id"] for n in g["nodes"]}
    assert "app:web-shop" in ids and "app:monitoring" in ids  # monitoring via CIDR mapping
    types = {n["type"] for n in g["nodes"]}
    assert {"application", "external", "unmapped"} <= types
    for e in g["edges"]:
        assert e["source"] in ids and e["target"] in ids
        assert e["actions"] == ["allow"]
        assert len(e["services"]) <= 20
    pci = next(n for n in g["nodes"] if n["id"] == "app:payment-service")
    assert pci["zone"] == "pci" and pci["subnet"] and pci["endpoint_count"] == len(pci["ips"]) == 3
    deny = build_graph(session, action="deny")
    assert deny["edges"] and all(e["actions"] == ["deny"] for e in deny["edges"])
    no_ext = build_graph(session, include_external=False)
    assert not any(n["type"] == "external" for n in no_ext["nodes"])
    ep = build_graph(session, level="endpoint", min_connections=5)
    assert all(n["id"].startswith("ip:") for n in ep["nodes"])
    assert all(e["connections"] >= 5 for e in ep["edges"])
