"""The flow map lets the database add up flows, groups external addresses and leaves out small edges."""

from __future__ import annotations

import random
from collections import Counter, defaultdict

import pytest
from sqlalchemy import func, select

from lohkaus.models import Endpoint, Flow
from lohkaus.services import graph as mod
from lohkaus.services.graph import build_graph, crossing_summary, load_endpoint_index
from lohkaus.services.ingest import ingest_records

API = "/api/v1"


@pytest.fixture()
def flows(client, session):
    """Applications with several servers, unmapped and external addresses, allowed and denied flows."""
    servers = [{"ip": f"10.0.{a}.{i}", "name": f"srv{a}-{i}", "application": f"app{a}", "zone": f"z{a % 3}",
                "environment": "prod" if (a + i) % 4 else "test"} for a in range(6) for i in range(1, 5)]
    assert client.post(f"{API}/servers/import", json={"servers": servers}).status_code < 300
    r = random.Random(4)
    ips = [s["ip"] for s in servers] + ["10.0.99.1", "10.0.99.2"] + [f"8.8.{i}.{i}" for i in range(1, 9)]
    rows = [{"src_ip": r.choice(ips), "dst_ip": r.choice(ips), "dst_port": r.choice([22, 443, 1433, r.randrange(49200, 49260)]),
             "action": r.choice(["allow", "allow", "deny"])} for _ in range(3000)]
    ingest_records(session, rows, source="fw")
    return list(session.execute(select(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.dst_port, Flow.action)))


def test_sums_match_the_flows(session, flows):
    eps, _ = load_endpoint_index(session)
    assert any(e["app"] for e in eps.values()) and any(e["external"] for e in eps.values())
    node = lambda ip: f"app:{eps[ip]['app']}" if eps[ip]["app"] else f"ip:{ip}"  # noqa: E731
    services, actions = defaultdict(Counter), defaultdict(set)
    for s, d, proto, port, action in flows:
        services[(node(s), node(d))][(proto, port)] += 1
        actions[(node(s), node(d))].add(action)
    g = build_graph(session, action="all")
    assert {(e["source"], e["target"]): (e["flows"], e["actions"]) for e in g["edges"]} == {
        k: (sum(v.values()), sorted(actions[k])) for k, v in services.items()}
    for e in g["edges"]:
        top = sorted(services[(e["source"], e["target"])].items(), key=lambda kv: (-kv[1], kv[0]))[:mod.MAX_SERVICES]
        assert [((sv["protocol"], sv["port"]), sv["flows"]) for sv in e["services"]] == top


def test_external_addresses_as_one_node(session, flows):
    each, one = build_graph(session, action="all"), build_graph(session, action="all", group_external=True)
    ext = {n["id"] for n in each["nodes"] if n["type"] == "external"}
    (node,) = [n for n in one["nodes"] if n["type"] == "external"]
    assert len(ext) == 8 and node["id"] == "external" and node["endpoint_count"] == 8 and node["collapsed"]
    assert sorted(f"ip:{ip}" for ip in node["ips"]) == sorted(ext)
    want = Counter()
    for e in each["edges"]:
        want[tuple("external" if x in ext else x for x in (e["source"], e["target"]))] += e["flows"]
    assert {(e["source"], e["target"]): e["flows"] for e in one["edges"]} == want
    assert [n for n in one["nodes"] if n["type"] == "application"] == [n for n in each["nodes"] if n["type"] == "application"]


def test_a_single_external_address_is_shown_as_itself(client, session):
    ingest_records(session, [{"src_ip": "8.8.8.8", "dst_ip": "10.0.0.1", "dst_port": 443}], source="fw")
    g = build_graph(session, group_external=True)
    assert [e["id"] for e in g["edges"]] == ["ip:8.8.8.8->ip:10.0.0.1"] and g["edges"][0]["services"]
    assert not any(n.get("collapsed") for n in g["nodes"])


@pytest.mark.parametrize("params", [{}, {"crossing": "zone"}, {"group_by": "zone"}, {"level": "endpoint"},
                                    {"zone": "z1"}, {"min_flows": 3}])
def test_only_the_biggest_edges(session, flows, params):
    full = build_graph(session, action="all", **params)
    part = build_graph(session, action="all", max_edges=4, **params)
    between = [e for e in full["edges"] if e["source"] != e["target"]]
    assert len(between) > 4 and part["hidden_edges"] == len(between) - 4
    assert part["edges"] == [e for e in full["edges"] if e["source"] == e["target"] or e in between[:4]]
    assert part["nodes"] == full["nodes"]  # they count all of their flows


def test_flows_of_deleted_endpoints_stay_on_the_map(session, flows):
    total = lambda: sum(e["flows"] for e in build_graph(session, action="all")["edges"])  # noqa: E731
    before = total()
    session.delete(session.scalar(select(Endpoint).where(Endpoint.ip == "10.0.99.1")))
    session.commit()
    assert total() == before == len(flows) == crossing_summary(session, action="all")["total_flows"]


def test_map_is_remembered_until_something_changes(client, session, flows, monkeypatch):
    built = []
    build = mod.build_graph
    monkeypatch.setattr("lohkaus.api.graph.build_graph", lambda *a, **k: built.append(1) or build(*a, **k))
    get = lambda **p: client.get(f"{API}/graph", params={"action": "all", "max_edges": 80, **p}).json()  # noqa: E731
    first = get()
    assert get() == first and len(built) == 1
    assert get(zone="z1") != first and len(built) == 2
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": [{"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 7777}]})
    assert sum(n["flows"] for n in get()["nodes"]) > sum(n["flows"] for n in first["nodes"])
    app = next(a for a in client.get(f"{API}/applications").json() if a["name"] == "app1")
    client.patch(f"{API}/applications/{app['id']}", json={"zone": "new-zone"})
    assert next(n for n in get()["nodes"] if n["id"] == "app:app1")["zone"] == "new-zone"
    assert session.scalar(select(func.count()).select_from(Flow)) == len(flows) + 1
