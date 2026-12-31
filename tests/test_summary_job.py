"""The management summary is calculated in the background (services/summary.py), never by a request."""

from __future__ import annotations

import logging
import subprocess
import sys
import time
from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from lohkaus import db as dbmod
from lohkaus import slowlog
from lohkaus.auth import required_role
from lohkaus.models import ImportBatch, SummaryResult, utcnow
from lohkaus.sample import load_sample
from lohkaus.services import summary as jobs

API = "/api/v1"


def add_flows(client, start: int, count: int) -> None:
    flows = [{"src_ip": "10.0.0.1", "dst_ip": f"10.0.{i // 250}.{i % 250 + 2}", "dst_port": 443} for i in range(start, start + count)]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).json()["imported"] == count


def age(session, **delta) -> None:
    """Move every import and calculation back in time."""
    ago = utcnow() - timedelta(**delta)
    session.execute(update(ImportBatch).values(created_at=ago))
    session.execute(update(SummaryResult).values(finished_at=ago))
    session.commit()


def test_a_request_never_calculates(client, session, monkeypatch):
    load_sample(session, count=300, seed=5)
    monkeypatch.setattr(jobs, "build_graph", lambda *a, **k: pytest.fail("calculated in a request"))
    s = client.get(f"{API}/summary").json()
    assert s["current"] is None and s["job"]["status"] == "none" and s["job"]["flows"] > 0
    assert client.post(f"{API}/summary/recalculate").json()["status"] == "queued"
    assert client.get(f"{API}/summary").json()["job"]["status"] == "queued"
    assert required_role("POST", f"{API}/summary/recalculate") == "admin"


def test_due_after_enough_new_data(client, session, fresh_summary):
    assert not jobs.is_due(session, "none")  # no data
    add_flows(client, 0, 100)
    assert not jobs.is_due(session, "none")  # the import may still go on
    age(session, minutes=3)
    assert jobs.is_due(session, "none")
    s = fresh_summary()
    assert s["job"]["flows_calculated"] == 100 and s["job"]["calculated_at"]
    age(session, minutes=10)
    assert not jobs.is_due(session, "none")
    add_flows(client, 100, 3)
    age(session, minutes=10)
    assert not jobs.is_due(session, "none")  # 3 % more
    assert client.get(f"{API}/summary").json()["job"]["flows"] == 103
    add_flows(client, 103, 10)
    assert not jobs.is_due(session, "none")
    session.execute(update(SummaryResult).values(finished_at=utcnow() - timedelta(hours=2)))
    session.commit()
    assert jobs.is_due(session, "none")  # imports all the time: once an hour
    age(session, minutes=10)
    assert jobs.is_due(session, "none")


def test_due_after_a_requirement_changed(client, session, fresh_summary):
    add_flows(client, 0, 10)
    fresh_summary()
    age(session, minutes=10)
    assert not jobs.is_due(session, "none")
    client.post(f"{API}/policies", json={"name": "size", "kind": "max_hosts", "params": {"max_hosts": 5}})
    assert jobs.is_due(session, "none")


def test_other_targets_are_calculated_when_opened(client, session, fresh_summary, monkeypatch):
    add_flows(client, 0, 10)
    age(session, minutes=10)
    for name in "ab":
        client.post(f"{API}/plans", json={"name": name, "seed": "current"})
    a = client.get(f"{API}/plans").json()
    ids = sorted(p["id"] for p in (a["items"] if isinstance(a, dict) else a))
    get = lambda i: client.get(f"{API}/summary", params={"target": "plan", "target_id": i}).json()["job"]["status"]  # noqa: E731
    default = jobs.default_target(jobs.list_targets(session))["id"]
    other = next(i for i in ids if i != default)
    assert get(default) == "none"  # the background thread looks after this one
    monkeypatch.delenv("LOHKAUS_SUMMARY_AUTO", raising=False)  # by default only on request
    assert get(other) == "none"
    monkeypatch.setenv("LOHKAUS_SUMMARY_AUTO", "1")
    assert get(other) == "queued"
    client.delete(f"{API}/plans/{other}")
    jobs.Worker._check(session)
    assert set(session.scalars(select(SummaryResult.target))) == {f"plan:{default}"}


def test_one_calculation_at_a_time_and_lost_ones_restart(session):
    load_sample(session, count=300, seed=5)
    jobs.enqueue(session, "none")
    jobs.enqueue(session, "none")
    key, token = jobs.claim(session)
    jobs.enqueue(session, "plan:1")
    assert key == "none" and jobs.claim(session) is None
    lost = {"heartbeat_at": utcnow() - timedelta(minutes=5)}
    jobs.finish(session, token, **lost)
    key, second = jobs.claim(session)
    assert key == "none" and second != token
    jobs.finish(session, token, status="ok", result={"old": 1})  # the lost run must not overwrite the new one
    assert jobs.get_row(session, "none").status == "running"
    jobs.finish(session, second, **lost)
    assert jobs.claim(session)[0] == "plan:1"  # no endless loop when a calculation kills its server
    row = jobs.get_row(session, "none")
    assert row.status == "failed" and "memory" in row.error


def test_failure_keeps_the_last_result(client, session, fresh_summary, monkeypatch):
    add_flows(client, 0, 10)
    fresh_summary()
    monkeypatch.setattr(jobs, "build_graph", lambda *a, **k: 1 / 0)
    client.post(f"{API}/summary/recalculate")
    jobs.run_queued(session)
    s = client.get(f"{API}/summary").json()
    assert s["job"]["status"] == "failed" and "server log" in s["job"]["error"] and s["current"]
    age(session, minutes=10)
    assert not jobs.is_due(session, "none")  # not again until something changes


def test_worker_calculates_in_another_process(session, monkeypatch):
    monkeypatch.setenv("LOHKAUS_SUMMARY_AUTO", "1")
    load_sample(session, count=300, seed=5)
    age(session, minutes=10)
    started = []
    popen = subprocess.Popen
    monkeypatch.setattr(jobs.subprocess, "Popen", lambda cmd, **k: started.append(cmd) or popen(cmd, **k))
    worker = jobs.Worker()
    worker._thread.start()  # conftest turns start() off
    try:
        end = time.monotonic() + 60
        while time.monotonic() < end:
            row = jobs.get_row(session, jobs.target_key(None, "prod"))
            status = row and row.status
            session.rollback()
            if status in ("ok", "failed"):
                break
            time.sleep(0.2)
    finally:
        worker._stop.set()
        worker._wake.set()
        worker._thread.join(15)
    assert status == "ok" and row.result["current"]
    assert len(started) == 1 and started[0][0] == sys.executable
    assert not any("sqlite" in a or "://" in a for a in started[0])  # the database URL can hold a password


def test_slow_requests_are_logged(monkeypatch, caplog):
    monkeypatch.setattr(slowlog, "FIRST", 0.1)
    monkeypatch.setattr(slowlog, "REPEAT", 5)
    app = FastAPI()
    app.add_middleware(slowlog.SlowRequestMiddleware)

    @app.get("/slow")
    def slow():
        time.sleep(0.5)

    @app.get("/fast")
    def fast():
        return 1

    with caplog.at_level(logging.WARNING, "lohkaus.slow"), TestClient(app) as c:
        c.get("/fast")
        c.get("/slow?ip=10.0.0.1")
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "GET /slow has been running" in msg and "10.0.0.1" not in msg


def test_detection_graph_finds_the_same_core_services(client, session):
    from lohkaus.analysis.core_services import Thresholds, detect
    from lohkaus.services.graph import build_graph

    load_sample(session, count=3000, seed=7)
    full = build_graph(session, level="endpoint", action="all", include_external=False, facets=False)
    small = build_graph(session, level="endpoint", action="all", include_external=False, facets=False, detection=Thresholds())
    assert detect(full) and detect(small) == detect(full)


def test_risk_page_reads_only_the_risky_flows(client, session, monkeypatch):
    from lohkaus.api import risk as api
    from lohkaus.services.graph import build_graph

    load_sample(session, count=3000, seed=7)
    scan = "ip,cve,cvss,severity,port\n" + "".join(f"{e['ip']},CVE-2020-1,9.8,critical,445\n" for e in
                                                    client.get(f"{API}/endpoints", params={"limit": 40}).json()["items"])
    assert client.post(f"{API}/risk/vulns/import", content=scan + "10.99.99.99,CVE-2020-2,9.8,critical,445\n").status_code == 201
    graphs = []

    def small(db, **kw):
        graphs.append(build_graph(db, **kw))
        return graphs[-1]

    monkeypatch.setattr(api, "build_graph", small)
    part = client.get(f"{API}/risk").json()
    monkeypatch.setattr(api, "build_graph", lambda db, services, hosts, **kw: build_graph(db, **kw))
    full = client.get(f"{API}/risk").json()
    assert part == full and part["crossings"] and part["summary"]["vulnerable_hosts"] > 10
    assert len(graphs[0]["edges"]) < len(build_graph(session, level="endpoint", facets=False)["edges"]) / 2


def test_edges_with_many_services(client, session):
    from lohkaus.services.graph import MAX_SERVICES, build_graph

    flows = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 50000 + i} for i in range(30)]
    flows += [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.3", "dst_port": 443}]
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows})
    g = build_graph(session, level="endpoint")
    big, small = g["edges"]
    assert big["flows"] == 30 and [s["port"] for s in big["services"]] == list(range(50000, 50000 + MAX_SERVICES))
    assert small["flows"] == 1 and small["services"] == [{"protocol": "tcp", "port": 443, "flows": 1}]
    assert sum(n["flows"] for n in g["nodes"]) == 62


def test_core_services_are_detected_again_after_a_change(client, session, monkeypatch):
    from lohkaus.services import graph

    add = lambda first, n: client.post(f"{API}/flows/import", json={"source": "fw", "flows": [  # noqa: E731
        {"src_ip": f"10.0.1.{i}", "dst_ip": "10.0.0.53", "protocol": "udp", "dst_port": 53} for i in range(first, first + n)]})
    clients = lambda: [i["clients"] for i in client.get(f"{API}/core-services").json()["items"]]  # noqa: E731
    built = []
    build = graph.build_graph
    monkeypatch.setattr(graph, "build_graph", lambda *a, **k: built.append(1) or build(*a, **k))
    add(1, 5)
    assert clients() == [5] and clients() == [5] and len(built) == 1
    add(6, 1)
    assert clients() == [6]
    client.put(f"{API}/core-services", json={"ips": ["10.0.0.53"], "role": "none"})
    assert not client.get(f"{API}/core-services").json()["items"][0]["applied"]


def test_mean_reach_equals_the_blast_radius_of_each_host(client, session):
    from lohkaus.analysis import risk
    from lohkaus.services.graph import build_graph

    load_sample(session, count=1500, seed=5)
    graph = build_graph(session, level="endpoint", action="allow", include_external=True, facets=False)
    reach = risk.current_reach(graph)
    hosts = [reach.describe(ip) for ip in reach.subnet_of]
    mean = risk.mean_reach(risk.current_reach(graph))
    for key in ("direct_hosts", "lateral_hosts"):
        assert mean[key] == pytest.approx(sum(h[key] for h in hosts) / len(hosts), abs=0.06)
