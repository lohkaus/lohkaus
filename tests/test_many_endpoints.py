"""What makes tens of thousands of endpoints and thousands of subnets work gives the same results as the simple way."""

from __future__ import annotations

import subprocess
import sys
import threading
import time

import pytest
from sqlalchemy import select

from lohkaus.analysis import plans, risk
from lohkaus.models import Endpoint, SummaryResult
from lohkaus.sample import load_sample
from lohkaus.services import summary as jobs
from lohkaus.services.graph import build_graph, grouped_graph

API = "/api/v1"


@pytest.fixture()
def full(client, session):
    load_sample(session, count=1500, seed=5)
    return build_graph(session, level="endpoint", action="allow", facets=False)


def rule(src, dst, port, action="allow", **kw):
    return {"name": "r", "src_cidr": src, "dst_cidr": dst, "protocol": "any" if port is None else "tcp", "port": port, "action": action, **kw}


def test_target_reach_first_match_wins():
    subnets = [{"name": n, "cidr": f"10.0.{i}.0/24", "endpoints": [f"10.0.{i}.1"]} for i, n in enumerate("abcd")]
    reach = lambda *rules: risk.target_reach({"subnets": subnets, "firewall_rules": rules})  # noqa: E731
    everything = rule("any", "any", None, "deny", name="default-deny")
    r = reach(rule("10.0.0.0/24", "10.0.1.0/24", 443, "deny"), rule("10.0.0.0/24", "10.0.0.0/22", 443),
              rule("10.0.1.0/24", "10.0.2.0/24", 445), rule("10.0.2.0/24", "10.0.3.0/24", None, "deny"),
              rule("10.0.2.0/24", "any", 22), rule("10.0.3.0/24", "10.0.0.0/25", 22), everything, rule("any", "any", 22))
    assert {k: v for k, v in r.edges.items() if v} == {"a": {"c", "d"}, "b": {"c"}, "c": {"a", "b"}}
    assert {k: v for k, v in r.risky_edges.items() if v} == {"b": {"c"}, "c": {"a", "b"}}
    assert reach(rule("any", "any", 440, port_end=450), everything).risky_edges["a"] == {"b", "c", "d"}
    assert not reach({**rule("any", "any", 22), "src_subnet": "external"}, everything).edges


def test_target_reach_of_thousands_of_subnets_is_fast():
    cidr = lambda i: f"10.{i // 250}.{i % 250}.0/24"  # noqa: E731
    subnets = [{"name": str(i), "cidr": cidr(i), "endpoints": [str(i)]} for i in range(2000)]
    rules = [rule(cidr(i), cidr((i * 7 + k) % 2000), 22) for i in range(2000) for k in range(10)]
    start = time.monotonic()
    reach = risk.target_reach({"subnets": subnets, "firewall_rules": [*rules, rule("any", "any", None, "deny", name="default-deny")]})
    assert risk.mean_reach(reach)["direct_hosts"] == pytest.approx(10, abs=0.1)
    assert time.monotonic() - start < 20  # every pair of subnets times every rule would be hours


def test_mean_reach_without_subnets(session, full):
    for n in full["nodes"]:
        n["subnet"] = None
    reach = risk.current_reach(full)
    hosts = [reach.describe(ip)["lateral_hosts"] for ip in reach.subnet_of]
    assert risk.mean_reach(reach)["lateral_hosts"] == pytest.approx(sum(hosts) / len(hosts), abs=0.06)


def test_light_evaluation_has_the_same_numbers(session, full):
    index = plans.endpoint_index(full)
    problem = plans._policy_problem([])
    a, b = (plans.evaluate(full, index, plans.current_layout(index), problem, light=light) for light in (False, True))
    skipped = {"violation_count"}
    assert {k: v for k, v in a["metrics"].items() if k not in skipped} == {k: v for k, v in b["metrics"].items() if k not in skipped}
    names = lambda ev: [(r["name"], r["action"], r["flows"]) for r in ev["firewall_rules"]]  # noqa: E731
    assert names(a) == names(b) and len(names(a)) > 5


def test_boundary_with_thousands_of_subnets_is_fast():
    env = lambda i: ["prod", "test", None][i % 3]  # noqa: E731
    index = {f"10.{i // 250}.{i % 250}.1": {"ip": f"10.{i // 250}.{i % 250}.1", "subnet": None, "labels": {"env": env(i)} if env(i) else {}}
             for i in range(20_000)}
    policies = [{"name": "never", "kind": "boundary", "params": {"src": {"env": "lab"}, "dst": {"env": "prod"}}},
                {"name": "envs", "kind": "boundary", "params": {"across": "env", "services": ["tcp/445"]}}]
    start = time.monotonic()
    denies = plans._boundary_denies(plans.current_layout(index), index, plans._policy_problem(policies))
    assert time.monotonic() - start < 20  # every pair of subnets would be an hour
    assert len(denies) == plans.MAX_DENIES and {d["comment"].split(":")[0] for d in denies} == {"boundary envs"}


def test_blast_radius_equals_the_full_graph(client, session, full):
    reach = risk.current_reach(full)
    assert len(reach.subnet_of) > 10
    for ip in reach.subnet_of:
        assert client.get(f"{API}/risk/blast-radius", params={"ip": ip}).json()["current"] == reach.describe(ip)


def test_regions_equal_the_full_graph(client, session, full, monkeypatch):
    ips = sorted(ip for ip in session.scalars(select(Endpoint.ip).where(Endpoint.external == False)))  # noqa: E712
    for name, ip in (("one", ips[0]), ("two", ips[-1])):
        net = ".".join(ip.split(".")[:3]) + ".0/24"
        assert client.post(f"{API}/regions", json={"name": name, "ranges": [{"cidr": net}]}).status_code == 201
    got = client.get(f"{API}/regions/overview").json()
    monkeypatch.setattr("lohkaus.api.regions.grouped_graph", lambda db, group, include_idle: build_graph(
        db, level="endpoint", action="allow", facets=False, include_idle=include_idle))
    want = client.get(f"{API}/regions/overview").json()
    for p in [*want["matrix"], *got["matrix"]]:  # the full graph has only some services of each pair of servers
        assert p.pop("services")
    assert want["matrix"] and got == want


def test_grouped_graph_has_every_node(session, full):
    g = grouped_graph(session, lambda n: n["type"])
    assert [n["id"] for n in g["nodes"]] == [n["id"] for n in full["nodes"]]
    assert sum(e["flows"] for e in g["edges"]) == sum(e["flows"] for e in full["edges"])
    assert sum(e["edges"] for e in g["edges"]) == len(full["edges"])


def test_map_leaves_out_small_nodes(client, session, full):
    get = lambda **p: client.get(f"{API}/graph", params={"level": "endpoint", "max_edges": 3, **p}).json()  # noqa: E731
    every, some = get(), get(max_nodes=12)
    assert every["edges"] == some["edges"] and len(some["nodes"]) == 12 and some["hidden_nodes"] == len(every["nodes"]) - 12
    ends = {e[side] for e in some["edges"] for side in ("source", "target")}
    shown = {n["id"] for n in some["nodes"]}
    assert ends <= shown
    smallest = min(n["flows"] for n in some["nodes"] if n["id"] not in ends)
    assert all(n["flows"] <= smallest for n in every["nodes"] if n["id"] not in shown)
    assert get(max_nodes=1)["nodes"] == [n for n in every["nodes"] if n["id"] in ends]


def test_calculation_stops_when_its_plan_is_deleted(client, session, monkeypatch):
    load_sample(session, count=300, seed=5)
    plan = client.post(f"{API}/plans", json={"name": "draft"}).json()["id"]
    key = f"plan:{plan}"
    jobs.enqueue(session, key)
    _, token = jobs.claim(session)
    popen, procs = subprocess.Popen, []

    def endless(cmd, **kw):
        procs.append(popen([sys.executable, "-c", "import time; time.sleep(60)"]))
        return procs[0]

    monkeypatch.setattr(jobs.subprocess, "Popen", endless)
    monkeypatch.setattr(jobs, "BEAT", 0.1)
    run = threading.Thread(target=jobs.Worker()._run, args=(key, token))
    run.start()
    time.sleep(1.5)
    assert run.is_alive()  # the plan is still there
    client.delete(f"{API}/plans/{plan}")
    run.join(20)
    assert not run.is_alive() and procs[0].poll() is not None
    session.expire_all()
    assert jobs.get_row(session, key).status == "failed"
    jobs.Worker._check(session)
    assert not session.scalar(select(SummaryResult.id).where(SummaryResult.target == key))
