"""The management summary of one environment."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from lohkaus.analysis.summary import summarize
from lohkaus.models import SummaryResult
from lohkaus.sample import load_sample
from lohkaus.services import summary as jobs

API = "/api/v1"


@pytest.mark.parametrize("names, default", [
    (["dev", "Prod", "test"], "Prod"), (["live-eu", "prod-eu", "production"], "production"), (["preprod", "non-production", "test"], None),
    (["PRD_EU", "test"], "PRD_EU"), (["products", "Tuotanto"], "Tuotanto"), ([], None)])
def test_default_environment(names, default):
    assert jobs.default_environment(names) == default


def graph() -> dict:
    """prod and test share 10.0.1.0/24; test is also alone in 10.0.2.0/24, prod in 10.0.3.0/24, one host has no environment."""
    def node(ip, env, app=None):
        return {"id": f"ip:{ip}", "ip": ip, "type": "endpoint", "label": ip, "application": app, "zone": None, "environment": env,
                "subnet": ip.rsplit(".", 1)[0] + ".0/24", "labels": {"env": env} if env else {}}

    def edge(a, b, port, flows=1):
        return {"source": f"ip:{a}", "target": f"ip:{b}", "flows": flows, "services": [{"protocol": "tcp", "port": port, "flows": flows}]}

    return {"nodes": [node("10.0.1.1", "Prod", "shop"), node("10.0.1.2", "test", "shop-test"), node("10.0.2.1", "test", "lab"),
                      node("10.0.2.2", "test", "lab"), node("10.0.3.1", "prod", "db"), node("10.0.4.1", None)],
            "edges": [edge("10.0.1.1", "10.0.3.1", 1433, 5), edge("10.0.2.1", "10.0.4.1", 445, 7), edge("10.0.3.1", "10.0.2.1", 3389, 2),
                      edge("10.0.2.1", "10.0.2.2", 443, 100)]}


POLICIES = [{"name": "envs", "kind": "environment_isolation", "params": {"environments": ["Prod", "prod", "test"]}},
            {"name": "small", "kind": "max_hosts", "params": {"max_hosts": 1}},
            {"name": "no test to other", "kind": "boundary", "params": {"src": {"env": "prod"}, "dst": {"env": "test"}}}]


def test_only_the_endpoints_of_the_environment_are_judged():
    prod, every = summarize(graph(), POLICIES, environment="PROD"), summarize(graph(), POLICIES)
    assert (prod["endpoints"], every["endpoints"], prod["without_environment"]) == (2, 6, 1)
    by = lambda s: {r["name"]: r["current"] for r in s["requirements"]}  # noqa: E731
    # the subnet shared with test is still a finding, the subnet of test alone is not
    assert by(prod)["envs"]["findings"] == 1 and "10.0.1.0/24" in by(prod)["envs"]["details"][0]
    assert by(prod)["small"]["findings"] == 1 and by(every)["small"]["findings"] == 2
    assert by(prod)["no test to other"]["forbidden_flows"] == 2
    sec = prod["current"]["security"]
    assert (sec["total_flows"], sec["subnets"]) == (7, 2) and every["current"]["security"]["total_flows"] == 114
    # reach goes on through the other environments: 1 for 10.0.1.1 (its subnet), 3 for 10.0.3.1 -> 10.0.2.0/24 -> 10.0.4.1
    assert sec["mean_reach"]["lateral_hosts"] == 2.0
    assert sec["risky_paths"] == 1 and every["current"]["security"]["risky_paths"] == 2


def test_the_target_of_one_environment():
    plan = {"subnets": [{"name": "new", "cidr": "10.9.0.0/24"}], "assignments": {"app:shop": "new", "app:lab": "new"}}
    s = summarize(graph(), POLICIES, plan=plan, environment="prod")
    t = s["target"]["security"]
    assert (t["endpoints_moved"], t["subnets"]) == (1, 2)
    envs = next(r for r in s["requirements"] if r["name"] == "envs")
    assert envs["target"]["findings"] == 1 and "new" in envs["target"]["details"][0]
    only_test = summarize(graph(), POLICIES, plan=plan, environment="test")
    assert only_test["target"]["security"]["endpoints_moved"] == 2


def test_a_part_of_everything_is_everything():
    """With every endpoint in the environment the result is the same as without the filter."""
    g = graph()
    for n in g["nodes"]:
        n["environment"] = "prod"
    plan = {"subnets": [{"name": "new", "cidr": "10.9.0.0/24"}], "assignments": {"app:shop": "new"}}
    assert summarize(g, POLICIES, plan=plan, environment="prod") == summarize(g, POLICIES, plan=plan)


def test_api(client, session, fresh_summary):
    load_sample(session, count=1500, seed=5)
    prod, every = fresh_summary(), fresh_summary(environment="all")
    assert prod["environment"] == "prod" and "test" in prod["environments"] and every["environment"] is None
    assert 0 < prod["endpoints"] < every["endpoints"]
    assert client.get(f"{API}/summary", params={"environment": "PROD"}).json()["endpoints"] == prod["endpoints"]
    assert client.get(f"{API}/summary", params={"environment": "test"}).json()["job"]["status"] == "none"  # each has its own result
    for method in (client.get, lambda url, **k: client.post(f"{url}/recalculate", **k)):
        assert method(f"{API}/summary", params={"environment": "gone"}).status_code == 404
    session.add(SummaryResult(target=jobs.target_key(None, "gone"), status="ok"))
    session.commit()
    jobs.Worker._check(session)
    assert set(session.scalars(select(SummaryResult.target))) == {"none", jobs.target_key(None, "prod")}
    assert len(jobs.target_key({"type": "recommendation", "id": 2**31}, "x" * 200)) <= 64
