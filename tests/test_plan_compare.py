"""The comparison of a plan in a process of its own (services/plancompare.py), and what the page gets."""

from __future__ import annotations

import time

import pytest

from lohkaus.sample import load_sample
from lohkaus.services import plancompare

API = "/api/v1"


@pytest.fixture()
def plan(client, session):
    load_sample(session, count=1500, seed=5)
    apps = [a["name"] for a in client.get(f"{API}/applications").json()][:3]
    return {"subnets": [{"name": "new"}], "assignments": {f"app:{a}": "new" for a in apps}}


def compare(client, plan, **params):
    return client.post(f"{API}/plans/compare", json={"plan": plan}, params=params)


def test_page_gets_the_biggest_links_and_the_same_numbers(client, plan, monkeypatch):
    monkeypatch.setattr(plancompare, "MAX_LINKS", 5)
    full, page = compare(client, plan).json(), compare(client, plan, page=True).json()
    assert full["layouts"]["plan"]["firewall_rules"] and "firewall_rules" not in page["layouts"]["plan"]
    for label in ("current", "plan"):
        a, b = full["layouts"][label], page["layouts"][label]
        assert len(a["links"]) == b["link_count"] > 5 and b["links"] == a["links"][:5]
        for key in ("metrics", "subnets", "violations", "warnings"):
            assert a[key] == b[key]
    assert full["nodes"] == page["nodes"] and full["pairs"] == page["pairs"] and full["pairs"]


def test_many_flows_are_compared_in_another_process(client, plan, monkeypatch):
    want = compare(client, plan, page=True).json()
    rules = client.post(f"{API}/plans", json={"name": "p", **plan}).json()
    expected = client.get(f"{API}/plans/{rules['id']}/firewall-rules").json()
    monkeypatch.setattr(plancompare, "MANY_FLOWS", 1)
    monkeypatch.setattr(plancompare, "calculate", None)  # not in this process
    first = compare(client, plan, page=True, wait=0)
    assert first.status_code == 202 and first.json()["status"] == "running"
    end = time.monotonic() + 60
    while (r := compare(client, plan, page=True, wait=1)).status_code == 202 and time.monotonic() < end:
        assert len(plancompare._jobs) == 1  # the same request waits for the same calculation
    assert r.status_code == 200 and r.json() == want and not plancompare._jobs
    assert client.get(f"{API}/plans/{rules['id']}/firewall-rules").json() == expected
    bad = compare(client, {"subnets": [{"name": "x"}, {"name": "x"}]})
    assert bad.status_code == 422 and "duplicate subnet name" in bad.json()["detail"]


def test_comparison_that_dies_is_an_error(client, plan, monkeypatch):
    monkeypatch.setattr(plancompare, "MANY_FLOWS", 1)
    monkeypatch.setattr(plancompare.sys, "executable", "/bin/false")
    r = compare(client, plan)
    assert r.status_code == 500 and "memory" in r.json()["detail"] and not plancompare._running
