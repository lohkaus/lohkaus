"""GET /graph filters (environment / zone / applications), group_by aggregation and facets."""
from __future__ import annotations

import pytest

from lohkaus.sample import load_sample
from lohkaus.services.graph import FlowFilter, aggregate_groups, build_graph, parse_list

API = "/api/v1"

SERVERS = (
    "name,ip,server_type,environment,zone,application\n"
    "web1,10.0.0.1,web,prod,dmz,web\n"
    "web2,10.0.0.2,web,prod,dmz,web\n"
    "app1,10.0.1.1,app,prod,app,api\n"
    "db1,10.0.2.1,db,prod,data,db\n"
    "t1,10.0.3.1,app,test,app,api-test\n"
    "tdb,10.0.3.2,db,test,data,db-test\n"
)
FLOWS = [
    {"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 8080, "connections": 10},
    {"src_ip": "10.0.0.2", "dst_ip": "10.0.1.1", "dst_port": 8080, "connections": 6},
    {"src_ip": "10.0.1.1", "dst_ip": "10.0.2.1", "dst_port": 5432, "connections": 5},
    {"src_ip": "10.0.3.1", "dst_ip": "10.0.3.2", "dst_port": 5432, "connections": 4},
    {"src_ip": "10.0.3.1", "dst_ip": "10.0.2.1", "dst_port": 5432, "connections": 3},  # test -> prod leak
    {"src_ip": "10.0.9.9", "dst_ip": "10.0.1.1", "dst_port": 8080, "connections": 2},  # unmapped, no zone/env
    {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80, "connections": 1},  # intra web
]


@pytest.fixture()
def env(client):
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": FLOWS}).status_code in (200, 201)
    r = client.post(f"{API}/servers/import", files={"file": ("servers.csv", SERVERS.encode())})
    assert r.json()["failed"] == 0
    return client


def get(client, **params):
    r = client.get(f"{API}/graph", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def edge_ids(g):
    return {e["id"] for e in g["edges"]}


def node_ids(g):
    return {n["id"] for n in g["nodes"]}


# --------------------------------------------------------------------------- helpers

def test_parse_list():
    assert parse_list(None) == [] and parse_list("") == []
    assert parse_list(" prod, test ,prod") == ["prod", "test"]
    assert parse_list(["a,b", "c"]) == ["a", "b", "c"]


def test_flow_filter_modes():
    prod, test, unk = {"environment": "prod"}, {"environment": "test"}, {}
    f = FlowFilter(environment="prod")
    assert f.matches(prod, test) and f.matches(unk, prod) and not f.matches(test, unk)
    f = FlowFilter(environment="prod", env_mode="both")
    assert f.matches(prod, prod) and not f.matches(prod, test)
    with pytest.raises(ValueError):
        FlowFilter(env_mode="bogus")


# --------------------------------------------------------------------------- backward compatibility

def test_defaults_unchanged(env, session):
    g = get(env)
    assert g["level"] == "application" and g["group_by"] is None
    assert node_ids(g) == {"app:web", "app:api", "app:db", "app:api-test", "app:db-test", "ip:10.0.9.9"}
    assert edge_ids(g) == {"app:web->app:api", "app:api->app:db", "app:api-test->app:db-test",
                           "app:api-test->app:db", "ip:10.0.9.9->app:api", "app:web->app:web"}
    assert next(e for e in g["edges"] if e["id"] == "app:web->app:api")["connections"] == 16
    # positional call (as used by analysis/service.py) still works and yields the same graph
    p = build_graph(session, "application", "allow", 0, None, True, None)
    assert edge_ids(p) == edge_ids(g) and node_ids(p) == node_ids(g)
    assert all("ips" in n for n in p["nodes"])
    assert get(env, min_connections=5)["edges"] and all(e["connections"] >= 5 for e in get(env, min_connections=5)["edges"])


def test_available_facets_ignore_filters(env):
    g = get(env, environment="test", applications="db-test")
    av = g["available"]
    envs = {x["name"]: x for x in av["environments"]}
    assert set(envs) == {"prod", "test"}
    assert envs["test"]["endpoints"] == 2 and envs["test"]["connections"] == 7
    assert envs["prod"]["connections"] == 10 + 6 + 5 + 3 + 2 + 1
    assert {x["name"] for x in av["zones"]} == {"dmz", "app", "data"}
    apps = {x["name"]: x for x in av["applications"]}
    assert set(apps) == {"web", "api", "db", "api-test", "db-test"}
    assert apps["web"]["endpoints"] == 2 and apps["web"]["connections"] == 17
    assert g["filters"]["environment"] == ["test"] and g["filters"]["applications"] == ["db-test"]


# --------------------------------------------------------------------------- filters

def test_environment_filter(env):
    assert edge_ids(get(env, environment="test")) == {"app:api-test->app:db-test", "app:api-test->app:db"}
    assert edge_ids(get(env, environment="test", env_mode="both")) == {"app:api-test->app:db-test"}
    both = get(env, environment="prod,test", env_mode="both")
    assert "ip:10.0.9.9" not in node_ids(both)  # unknown environment never matches 'both'
    assert "ip:10.0.9.9" in node_ids(get(env, environment="prod"))
    assert get(env, environment="nope")["edges"] == []


def test_zone_filter(env):
    assert edge_ids(get(env, zone="dmz")) == {"app:web->app:api", "app:web->app:web"}
    assert edge_ids(get(env, zone="data", zone_mode="both")) == set()
    assert edge_ids(get(env, zone="app,data", zone_mode="both")) == {
        "app:api->app:db", "app:api-test->app:db-test", "app:api-test->app:db"}
    assert edge_ids(get(env, zone="dmz", environment="test")) == set()  # filters combine with AND


def test_application_filter(env):
    assert edge_ids(get(env, applications="api")) == {"app:web->app:api", "app:api->app:db", "ip:10.0.9.9->app:api"}
    only = {"app:api->app:db"}
    assert edge_ids(get(env, applications="api,db", neighbors="false")) == only
    assert edge_ids(get(env, applications="api,db", app_mode="both")) == only
    assert edge_ids(get(env, applications="api, db")) >= only | {"app:api-test->app:db"}
    ep = get(env, level="endpoint", applications="web", neighbors="false")
    assert edge_ids(ep) == {"ip:10.0.0.1->ip:10.0.0.2"}


def test_invalid_params(env):
    assert env.get(f"{API}/graph", params={"group_by": "bogus"}).status_code == 422
    assert env.get(f"{API}/graph", params={"env_mode": "bogus"}).status_code == 422
    assert env.get(f"{API}/graph", params={"app_mode": "x"}).status_code == 422


# --------------------------------------------------------------------------- group_by

def test_group_by_environment(env):
    g = get(env, group_by="environment")
    assert g["group_by"] == "environment"
    nodes = {n["id"]: n for n in g["nodes"]}
    assert set(nodes) == {"grp:environment:prod", "grp:environment:test", "ip:10.0.9.9"}
    prod = nodes["grp:environment:prod"]
    assert prod["type"] == "group" and prod["label"] == "prod" and prod["environment"] == "prod"
    assert prod["member_count"] == 3 and prod["endpoint_count"] == 4
    assert {m["id"] for m in prod["members"]} == {"app:web", "app:api", "app:db"}
    assert prod["internal_connections"] == 10 + 6 + 5 + 1
    assert nodes["ip:10.0.9.9"]["type"] == "unmapped"  # no environment -> stays an individual node
    assert edge_ids(g) == {"grp:environment:test->grp:environment:prod", "ip:10.0.9.9->grp:environment:prod"}
    leak = next(e for e in g["edges"] if e["source"] == "grp:environment:test")
    assert leak["connections"] == 3 and leak["crosses_environment"] and leak["crosses_zone"]  # api-test (app) -> db (data)
    assert leak["src_environment"] == "test" and leak["dst_environment"] == "prod"
    assert all(e["source"] != e["target"] for e in g["edges"])  # no self loops
    assert prod["connections"] == 3 + 2


def test_group_by_zone_endpoint_level_and_min_connections(env):
    g = get(env, level="endpoint", group_by="zone")
    nodes = {n["id"]: n for n in g["nodes"]}
    dmz = nodes["grp:zone:dmz"]
    assert {m["id"] for m in dmz["members"]} == {"ip:10.0.0.1", "ip:10.0.0.2"}
    assert dmz["internal_connections"] == 1 and dmz["ips"] == ["10.0.0.1", "10.0.0.2"]
    assert not any(n["id"].startswith("ip:10.0.0.") for n in g["nodes"])
    e = next(x for x in g["edges"] if x["id"] == "grp:zone:dmz->grp:zone:app")
    assert e["connections"] == 16 and e["flow_count"] == 2 and e["member_edges"] == 2 and e["crosses_zone"]
    assert e["services"] == [{"protocol": "tcp", "port": 8080, "connections": 16}]
    # min_connections applies to aggregated edges: member edges (10, 6) are both below 13
    g13 = get(env, level="endpoint", group_by="zone", min_connections=13)
    assert edge_ids(g13) == {"grp:zone:dmz->grp:zone:app"}


def test_group_by_with_filters(env):
    g = get(env, group_by="zone", environment="test")
    assert node_ids(g) == {"grp:zone:app", "grp:zone:data"}
    data = next(n for n in g["nodes"] if n["id"] == "grp:zone:data")
    assert {m["id"] for m in data["members"]} == {"app:db-test", "app:db"}


def test_group_by_application_is_application_level(env):
    g = get(env, level="endpoint", group_by="application")
    assert g["level"] == "application" and edge_ids(g) == edge_ids(get(env))


def test_group_by_subnet_on_sample(session):
    load_sample(session, count=1500, seed=2)
    g = build_graph(session, action="all", group_by="subnet")
    groups = [n for n in g["nodes"] if n["type"] == "group"]
    assert len(groups) >= 3 and all(n["id"] == f"grp:subnet:{n['subnet']}" for n in groups)
    ids = node_ids(g)
    assert not any(i.startswith("app:") for i in ids)  # every app has a subnet
    assert all(e["source"] in ids and e["target"] in ids and e["source"] != e["target"] for e in g["edges"])
    plain = build_graph(session, action="all")
    assert sum(e["connections"] for e in plain["edges"]) == (
        sum(e["connections"] for e in g["edges"]) + sum(n["internal_connections"] for n in groups))


def test_members_are_capped():
    nodes = {f"ip:10.0.{i // 250}.{i % 250}": {"id": f"ip:10.0.{i // 250}.{i % 250}", "label": str(i), "type": "endpoint",
                                               "zone": "z", "endpoint_count": 1, "ips": [f"10.0.{i // 250}.{i % 250}"]}
             for i in range(260)}
    ext = {"id": "ip:8.8.8.8", "label": "8.8.8.8", "type": "external", "zone": None, "endpoint_count": 1, "ips": ["8.8.8.8"]}
    nodes[ext["id"]] = ext
    edges = [{"id": f"{k}->ip:8.8.8.8", "source": k, "target": "ip:8.8.8.8", "connections": 1, "bytes": 1, "flow_count": 1,
              "actions": ["allow"], "services": [], "crosses_zone": False, "crosses_environment": False,
              "border_unknown": True} for k in nodes if k != ext["id"]]
    out_nodes, out_edges = aggregate_groups(nodes, edges, "zone")
    grp = next(n for n in out_nodes if n["type"] == "group")
    assert grp["member_count"] == 260 and len(grp["members"]) == 200 and grp["members_truncated"]
    assert len(out_edges) == 1 and out_edges[0]["connections"] == 260 and out_edges[0]["border_unknown"]


# --------------------------------------------------------------------------- infrastructure servers

INFRA_SERVERS = (
    "name,ip,server_type,environment,zone,application,tags\n"
    "dc1,10.0.8.1,windows,prod,mgmt,ad,core_service=directory\n"
    "mon1,10.0.8.2,Infra,prod,mgmt,monitoring,\n"
    "dns1,10.0.8.3,,prod,mgmt,,\n"
)
INFRA_FLOWS = [
    {"src_ip": "10.0.0.1", "dst_ip": "10.0.8.1", "dst_port": 389, "connections": 100},
    {"src_ip": "10.0.8.2", "dst_ip": "10.0.1.1", "dst_port": 443, "connections": 200},
    *({"src_ip": ip, "dst_ip": "10.0.8.3", "dst_port": 53, "protocol": "udp", "connections": 50}
      for ip in ("10.0.0.1", "10.0.0.2", "10.0.1.1")),
]


@pytest.fixture()
def infra_env(env):
    assert env.post(f"{API}/flows/import", json={"source": "fw", "flows": INFRA_FLOWS}).status_code in (200, 201)
    r = env.post(f"{API}/servers/import", files={"file": ("servers.csv", INFRA_SERVERS.encode())})
    assert r.json()["failed"] == 0
    return env


def test_infra_hidden_or_flagged(infra_env):
    infra = {"app:ad", "app:monitoring", "ip:10.0.8.3"}  # label, server type, detected
    legacy = get(infra_env)
    assert infra <= node_ids(legacy) and "infra" not in legacy and not any("infra" in n for n in legacy["nodes"])
    show = get(infra_env, infra="show")
    assert edge_ids(show) == edge_ids(legacy)
    assert {n["id"]: n["infra"] for n in show["nodes"] if n.get("infra")} == {
        "app:ad": "directory", "app:monitoring": "infra", "ip:10.0.8.3": "dns"}
    assert show["infra"] == {"mode": "show", "servers": 3, "hidden_servers": 0, "hidden_connections": 0}
    hide = get(infra_env, infra="hide")
    assert node_ids(hide) == node_ids(legacy) - infra
    assert hide["infra"] == {"mode": "hide", "servers": 3, "hidden_servers": 3, "hidden_connections": 450}
    assert infra_env.get(f"{API}/graph", params={"infra": "x"}).status_code == 422


def test_infra_application_selected_in_filter_stays(infra_env):
    assert edge_ids(get(infra_env, infra="hide", applications="ad")) == {"app:web->app:ad"}


def test_infra_mark_and_reject(infra_env):
    put = lambda ip, role: infra_env.put(f"{API}/core-services", json={"ips": [ip], "role": role}).json()["updated"]
    assert put("10.0.2.1", "infra") == 1 and put("10.0.8.2", "none") == 1 and put("10.0.8.3", "none") == 1
    ids = node_ids(get(infra_env, infra="hide"))
    assert "app:db" not in ids and {"app:monitoring", "ip:10.0.8.3"} <= ids


def test_infra_crossings(infra_env):
    def pairs(**kw):
        return {(r["src"], r["dst"]) for r in infra_env.get(f"{API}/crossings", params={"type": "zone", **kw}).json()["rows"]}
    assert ("dmz", "mgmt") in pairs()
    hidden = pairs(infra="hide")
    assert ("dmz", "app") in hidden and not any("mgmt" in p for p in hidden)
