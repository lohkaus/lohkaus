"""Deny-first boundaries: parsing, matching, optimizer placement, violations, deny rules, plans, API."""

from __future__ import annotations

import pytest

from lohkaus.analysis import boundaries as bnd
from lohkaus.analysis import firewall
from lohkaus.analysis.optimizer import recommend

API = "/api/v1"


def app(name, env, n=2):
    return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "zone": "app",
            "environment": env, "endpoint_count": n, "subnet": "10.0.0.0/24",
            "ips": [f"10.{len(name)}.{ord(name[-1])}.{i}" for i in range(n)],
            "labels": {"app": name, "env": env, "zone": "app"}}


def edge(a, b, c, port, proto="tcp"):
    return {"source": f"app:{a}", "target": f"app:{b}", "connections": c, "bytes": c, "actions": ["allow"],
            "services": [{"protocol": proto, "port": port, "connections": c}]}


def graph():
    # test and prod talk a lot, which would normally put them in one subnet
    return {"nodes": [app("shop", "prod"), app("db", "prod"), app("shop-t", "test"), app("db-t", "test")],
            "edges": [edge("shop", "db", 100, 5432), edge("shop-t", "db-t", 100, 5432),
                      edge("shop-t", "db", 80, 5432), edge("shop-t", "db", 5, 445), edge("shop", "shop-t", 400, 443), edge("db", "db-t", 300, 5432)]}


def test_parse_and_validate():
    b = bnd.parse({"across": "environment", "services": "tcp/445, udp/137-139 icmp"})
    assert b.across == "env" and b.services == [("tcp", 445, 445), ("udp", 137, 139), ("icmp", None, None)]
    assert bnd.normalise({"src": {"env": "prod"}, "dst": {"env": ["dev", "test"]}}) == {
        "src": {"env": ["prod"]}, "dst": {"env": ["dev", "test"]}, "across": None, "services": [], "bidirectional": True}
    for bad in ({}, {"services": ["tcp/445"]}, {"across": "env", "services": ["tcp/99999"]}, {"src": "prod"},
                {"src": {"env": ""}}, {"across": "env", "services": ["445/tcp"]}):
        with pytest.raises(bnd.BoundaryError):
            bnd.parse(bad)


def test_matching_semantics():
    prod, test, dev = {"env": "prod"}, {"env": "test"}, {"env": "dev"}
    b = bnd.parse({"src": {"env": "prod"}, "dst": {"env": "dev"}, "bidirectional": False})
    assert b.blocks_pair(prod, dev) and not b.blocks_pair(dev, prod) and not b.blocks_pair(prod, test)
    assert bnd.parse({"src": {"env": "prod"}, "dst": {"env": "dev"}}).blocks_pair(dev, prod)
    nothing_reaches_dev = bnd.parse({"dst": {"env": "dev"}})
    assert nothing_reaches_dev.blocks_pair(prod, dev) and not nothing_reaches_dev.blocks_pair(dev, dict(dev))
    across = bnd.parse({"across": "env", "services": ["tcp/445"]})
    assert across.blocks_pair(prod, test) and not across.blocks_pair(prod, {"env": "prod"})
    assert not across.blocks_pair(prod, {})  # unknown env: no constraint
    assert across.blocks_service("tcp", 445) and not across.blocks_service("tcp", 443)
    assert bnd.parse({"across": "env", "services": ["tcp"]}).blocks_service("tcp", 8080)


def test_without_boundary_prod_and_test_mix():
    s = recommend(graph())["assignments"]
    assert len({s["shop"], s["db"], s["shop-t"], s["db-t"]}) < 4
    assert s["shop-t"] == s["db"] or s["shop"] == s["shop-t"]


def test_service_boundary_separates_sides_and_drops_only_those_services():
    pol = [{"name": "no smb across env", "kind": "boundary", "params": {"across": "env", "services": ["tcp/445", "tcp/3389"]}}]
    res = recommend(graph(), pol)
    assert all(s["environment"] and "environments" not in s for s in res["subnets"])  # envs never mix
    allow = [r for r in res["firewall_rules"] if r["action"] == "allow"]
    assert {r["port"] for r in allow} <= {5432, 443} and 445 not in {r["port"] for r in allow}
    deny = [r for r in res["firewall_rules"] if r["action"] == "deny" and r["name"] != "default-deny"]
    assert {(r["port"], r["protocol"]) for r in deny} == {(445, "tcp"), (3389, "tcp")}
    env = {s["name"]: s["environment"] for s in res["subnets"]}
    assert all(env[r["src_subnet"]] != env[r["dst_subnet"]] for r in deny)
    assert res["firewall_rules"][0]["action"] == "deny" and res["firewall_rules"][-1]["name"] == "default-deny"
    assert deny[0]["comment"].startswith("boundary no smb across env")
    assert [v["kind"] for v in res["violations"]] == ["boundary"] and "tcp/445" in res["violations"][0]["detail"]
    assert any(v["kind"] == "boundary" for v in res["metrics"]["baseline"]["violations"])
    assert res["metrics"]["boundary_deny_rule_count"] == len(deny)
    # deny rules render in every format; nftables must not turn them into a catch-all drop
    nft = firewall.render(res["firewall_rules"], "nftables")
    assert "tcp dport 445 counter drop" in nft
    for fmt in firewall.FORMATS:
        assert firewall.render(res["firewall_rules"], fmt)


def test_full_boundary_blocks_everything_between_sides():
    pol = [{"name": "prod never test", "kind": "boundary", "params": {"src": {"env": "prod"}, "dst": {"env": "test"}}}]
    res = recommend(graph(), pol)
    env = {s["name"]: s["environment"] for s in res["subnets"]}
    allow = [r for r in res["firewall_rules"] if r["action"] == "allow"]
    assert all(env[r["src_subnet"]] == env[r["dst_subnet"]] for r in allow)  # nothing prod <-> test allowed
    deny = [r for r in res["firewall_rules"] if r["name"].startswith("deny_")]
    assert deny and {r["protocol"] for r in deny} == {"any"}
    assert all(env[r["src_subnet"]] != env[r["dst_subnet"]] for r in deny)
    assert {v["kind"] for v in res["violations"]} == {"boundary"} and len(res["violations"]) == 3


def test_api_validates_boundary_and_plans_honour_it(client):
    r = client.post(f"{API}/policies", json={"name": "b", "kind": "boundary", "params": {"services": ["tcp/445"]}})
    assert r.status_code == 422
    r = client.post(f"{API}/policies", json={"name": "no smb", "kind": "boundary",
                                             "params": {"across": "env", "services": "tcp/445"}})
    assert r.status_code == 201 and r.json()["params"]["services"] == ["tcp/445"]
    assert client.get(f"{API}/policies/boundary-presets").json()[0]["params"]["across"] == "env"

    flows = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 445, "connections": 5},
             {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "connections": 5}]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).status_code == 200
    servers = "name,ip,environment,current_subnet\na,10.0.0.1,prod,10.0.0.0/24\nb,10.0.0.2,test,10.0.0.0/24\n"
    assert client.post(f"{API}/servers/import", content=servers, headers={"content-type": "text/csv"}).status_code == 200
    plan = {"name": "p", "base_cidr": "10.9.0.0/16", "subnets": [{"name": "prod"}, {"name": "test"}],
            "assignments": {"ip:10.0.0.1": "prod", "ip:10.0.0.2": "test"}}
    out = client.post(f"{API}/plans/compare", json={"plan": plan}).json()
    cur = out["layouts"]["current"]
    assert any(v["kind"] == "boundary" for v in cur["violations"])
    rules = out["layouts"]["plan"]["firewall_rules"]
    assert [r["port"] for r in rules if r["action"] == "allow"] == [443]
    assert any(r["action"] == "deny" and r["port"] == 445 for r in rules)


def test_server_type_access_is_one_way():
    nodes = [{"id": f"app:{a}", "label": a, "type": "application", "application": a, "endpoint_count": 2, "zone": "z",
              "labels": {"type": t}, "ips": [f"10.0.{i}.{h}" for h in (1, 2)]}
             for i, (a, t) in enumerate((("shop", "WEB"), ("orders", "SQL"), ("batch", "APP")))]
    edge = lambda s, d, port: {"source": f"app:{s}", "target": f"app:{d}", "connections": 10, "actions": ["allow"],  # noqa: E731
                               "services": [{"protocol": "tcp", "port": port, "connections": 10}]}
    g = {"level": "application", "nodes": nodes,
         "edges": [edge("shop", "orders", 1433), edge("orders", "shop", 443), edge("orders", "batch", 8080)]}
    pol = [{"name": "web to sql", "kind": "server_type_access", "params": {"from": ["WEB"], "to": ["SQL"]}}]
    res = recommend(g, pol)
    where = {a: s["name"] for s in res["subnets"] for a in s["applications"]}
    assert where["shop"] != where["orders"]
    allow = {(r["src_subnet"], r["dst_subnet"], r["port"]) for r in res["firewall_rules"] if r["action"] == "allow"}
    assert (where["shop"], where["orders"], 1433) in allow
    assert not any(r[0] == where["orders"] and r[1] == where["shop"] for r in allow)
    deny = [(r["src_subnet"], r["dst_subnet"]) for r in res["firewall_rules"] if r["name"].startswith("deny_")]
    assert deny == [(where["orders"], where["shop"])]
    assert len(res["violations"]) == 1 and "orders -> shop" in res["violations"][0]["detail"]
    # an application with servers of both types can't be covered at application level: say so
    nodes[0].update(labels={}, server_types=["SQL", "WEB"])
    assert any("does not cover shop" in n for n in recommend(g, pol)["notes"])


def test_server_type_access_api_and_summary(client):
    post = lambda params: client.post(f"{API}/policies", json={"name": "web to sql", "kind": "server_type_access",  # noqa: E731
                                                               "params": params})
    for bad in ({}, {"from": ["WEB"]}, {"from": ["WEB"], "to": []}, {"from": ["WEB"], "to": ["SQL", "WEB"]}):
        assert post(bad).status_code == 422
    r = post({"from": [" WEB "], "to": ["SQL"]})
    assert r.status_code == 201 and r.json()["params"] == {"from": ["WEB"], "to": ["SQL"]}
    # the server types come from CIDR mappings
    for cidr, stype in (("10.1.1.0/24", "WEB"), ("10.1.2.0/24", "SQL")):
        client.post(f"{API}/mappings", json={"cidr": cidr, "server_type": stype, "is_subnet": True})
    flows = [{"src_ip": "10.1.1.1", "dst_ip": "10.1.2.1", "dst_port": 1433, "connections": 5}]
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows})
    req = lambda: client.get(f"{API}/summary").json()["requirements"][0]  # noqa: E731
    assert req()["kind_label"] == "Server type access" and req()["current"]["met"] is True
    flows = [{"src_ip": "10.1.2.1", "dst_ip": "10.1.1.1", "dst_port": 443, "connections": 7}]
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows})
    assert req()["current"]["met"] is False and req()["current"]["forbidden_connections"] == 7
