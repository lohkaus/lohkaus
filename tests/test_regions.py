"""Regions: admin-defined ranges mapped to data centres / clouds, overview and region migration."""
from __future__ import annotations

import pytest

from lohkaus.analysis import regions as core
from lohkaus.auth import required_role
from lohkaus.sample import load_sample

REGIONS = [
    {"name": "dc", "kind": "on-prem", "ranges": [{"cidr": "10.1.0.0/16"}, {"cidr": "10.1.9.0/24"}]},
    {"name": "dc-mgmt", "kind": "on-prem", "ranges": [{"cidr": "10.1.9.0/25"}]},
    {"name": "azure", "kind": "public-cloud", "provider": "azure", "ranges": [{"cidr": "10.100.0.0/24"}]},
]


def node(ip, app, subnet, zone="app", env="prod", ntype="endpoint"):
    return {"id": f"ip:{ip}", "ip": ip, "type": ntype, "application": app, "subnet": subnet, "zone": zone,
            "environment": env, "label": ip}


def edge(a, b, c=10, port=443):
    return {"source": f"ip:{a}", "target": f"ip:{b}", "connections": c, "bytes": c * 100,
            "services": [{"protocol": "tcp", "port": port, "connections": c}]}


GRAPH = {
    "nodes": [
        node("10.1.0.10", "web", "10.1.0.0/24", zone="dmz"),
        node("10.1.0.11", "web", "10.1.0.0/24", zone="dmz"),
        node("10.1.1.10", "db", "10.1.1.0/24", zone="data"),
        node("10.1.9.5", "ldap", "10.1.9.0/24", zone="mgmt"),
        node("10.100.0.5", "existing", "10.100.0.0/28", zone="app"),
        node("8.8.8.8", None, None, ntype="external"),
    ],
    "edges": [edge("10.1.0.10", "10.1.1.10", 50, 5432), edge("10.1.0.11", "10.1.1.10", 30, 5432),
              edge("10.1.1.10", "10.1.9.5", 20, 389), edge("10.1.0.10", "8.8.8.8", 5, 53),
              edge("10.1.0.10", "10.100.0.5", 7, 443)],
}


def test_matcher_most_specific_range_wins():
    m = core.RegionMatcher(REGIONS)
    assert m.region_of("10.1.0.1") == "dc"
    assert m.region_of("10.1.9.5") == "dc-mgmt"
    assert m.region_of("10.1.9.200") == "dc"
    assert m.region_of("192.168.0.1") is None
    assert m.region_of("not-an-ip") is None


def test_overview_counts_and_matrix():
    o = core.overview(REGIONS, GRAPH)
    rows = {r["name"]: r for r in o["regions"]}
    assert rows["dc"]["endpoints"] == 3 and rows["dc-mgmt"]["endpoints"] == 1 and rows["azure"]["endpoints"] == 1
    assert rows["dc"]["connections_within"] == 80
    assert o["unmapped"]["external_endpoints"] == 1
    pairs = {(p["source"], p["target"]): p["connections"] for p in o["matrix"]}
    assert pairs[("dc", "dc-mgmt")] == 20 and pairs[("dc", "azure")] == 7 and pairs[("dc", core.UNMAPPED)] == 5
    assert o["summary"]["cross_region_connections"] == 32
    # the /24 range of dc counts ldap's subnet in two regions
    assert o["spanning_subnets"] == []


def test_migrate_keep_refactors_subnets_into_target_ranges():
    r = core.migrate(REGIONS, GRAPH, {"target_region": "azure", "applications": ["web", "db"]})
    assert r["summary"]["endpoints"] == 3 and r["summary"]["new_subnets"] == 2
    cidrs = {s["name"]: s["cidr"] for s in r["subnets"]}
    assert set(cidrs) == {"from-10.1.0.0/24", "from-10.1.1.0/24"}
    import ipaddress
    taken = ipaddress.ip_network("10.100.0.0/28")
    for c in cidrs.values():
        n = ipaddress.ip_network(c)
        assert n.subnet_of(ipaddress.ip_network("10.100.0.0/24")) and not n.overlaps(taken)
    moves = {m["ip"]: m for m in r["moves"]}
    # public cloud: .0-.3 reserved, first host is .4
    web_net = ipaddress.ip_network(cidrs["from-10.1.0.0/24"])
    assert moves["10.1.0.10"]["new_ip"] == str(web_net.network_address + 4)
    assert moves["10.1.0.11"]["new_ip"] == str(web_net.network_address + 5)
    # db -> ldap stays behind in another region; web -> existing azure app becomes local
    assert r["left_behind"] == []  # db -> ldap was cross-region already
    assert r["now_local"]["connections"] == 7
    assert r["summary"]["cross_region_before"] == 32
    assert r["summary"]["cross_region_after"] == 25  # db -> ldap (20) and web -> internet (5) stay cross-region
    sugg = {s["label"]: s for s in r["suggestions"]}
    assert sugg["ldap"]["connections"] == 20
    # whole applications move: app-level assignments in the plan
    assert r["plan"]["assignments"] == {"app:web": "from-10.1.0.0/24", "app:db": "from-10.1.1.0/24"}


def test_migrate_left_behind_and_zone_strategy():
    r = core.migrate(REGIONS, GRAPH, {"target_region": "azure", "ips": ["10.1.1.10"], "strategy": "zone"})
    assert [s["name"] for s in r["subnets"]] == ["prod-data"]
    left = {(x["moved"], x["peer"]): x for x in r["left_behind"]}
    assert left[("db", "web")]["connections"] == 80 and left[("db", "web")]["direction"] == "in"
    assert r["summary"]["cross_region_after"] == r["summary"]["cross_region_before"] + 80
    assert r["plan"]["assignments"] == {"app:db": "prod-data"}


def test_migrate_source_region_and_errors():
    r = core.migrate(REGIONS, GRAPH, {"target_region": "azure", "source_region": "dc-mgmt"})
    assert [m["ip"] for m in r["moves"]] == ["10.1.9.5"]
    with pytest.raises(core.RegionError):
        core.migrate(REGIONS, GRAPH, {"target_region": "azure"})
    with pytest.raises(core.RegionError):
        core.migrate(REGIONS, GRAPH, {"target_region": "nope", "source_region": "dc"})
    with pytest.raises(core.RegionError):
        core.migrate(REGIONS, GRAPH, {"target_region": "azure", "source_region": "azure"})
    with pytest.raises(core.RegionError):
        core.migrate(REGIONS, GRAPH, {"target_region": "dc", "source_region": "azure", "strategy": "bogus"})


def test_migrate_reports_when_target_is_full():
    small = [REGIONS[0], {"name": "tiny", "kind": "public-cloud", "ranges": [{"cidr": "10.200.0.0/29"}]}]
    r = core.migrate(small, GRAPH, {"target_region": "tiny", "source_region": "dc", "min_prefix": 29, "headroom": 0})
    assert r["summary"]["unallocated_subnets"] >= 1 and r["warnings"]


def test_migrate_recommendation_strategy():
    rec = {"subnets": [{"name": "prod-web-db", "cidr": "10.50.0.0/24", "zone": "app", "environment": "prod",
                        "endpoints": ["10.1.0.10", "10.1.0.11", "10.1.1.10"]}], "assignments": {}}
    r = core.migrate(REGIONS, GRAPH, {"target_region": "azure", "applications": ["web", "db"],
                                      "strategy": "recommendation"}, rec)
    assert [s["name"] for s in r["subnets"]] == ["prod-web-db"]
    with pytest.raises(core.RegionError):
        core.migrate(REGIONS, GRAPH, {"target_region": "azure", "applications": ["web"], "strategy": "recommendation"})


def test_moves_csv():
    r = core.migrate(REGIONS, GRAPH, {"target_region": "azure", "applications": ["web"]})
    lines = core.moves_csv(r).strip().splitlines()
    assert lines[0].startswith("ip,label,application") and len(lines) == 3


def test_role_matrix():
    assert required_role("GET", "/api/v1/regions") == "viewer"
    assert required_role("POST", "/api/v1/regions") == "admin"
    assert required_role("PATCH", "/api/v1/regions/1") == "admin"
    assert required_role("POST", "/api/v1/regions/migration") == "viewer"
    assert required_role("POST", "/api/v1/regions/migration.csv") == "viewer"
    assert required_role("POST", "/api/v1/regions/migration/plan") == "analyst"


def test_regions_api(client, session):
    r = client.post("/api/v1/regions", json={"name": "dc", "kind": "on-prem",
                                             "ranges": [{"cidr": "10.10.0.0/16", "description": "servers"}]})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert client.post("/api/v1/regions", json={"name": "DC"}).status_code == 409
    assert client.post("/api/v1/regions", json={"name": "x", "ranges": [{"cidr": "10.10.0.0/16"}]}).status_code == 409
    assert client.post("/api/v1/regions", json={"name": "y", "ranges": [{"cidr": "bad"}]}).status_code == 422
    r = client.patch(f"/api/v1/regions/{rid}", json={"location": "Helsinki", "ranges": [{"cidr": "10.10.0.0/16"}, {"cidr": "10.30.0.0/16"}]})
    assert r.status_code == 200 and [x["cidr"] for x in r.json()["ranges"]] == ["10.10.0.0/16", "10.30.0.0/16"]
    assert client.get("/api/v1/regions").json()[0]["location"] == "Helsinki"
    assert client.delete(f"/api/v1/regions/{rid}").status_code == 204
    assert client.get("/api/v1/regions").json() == []


def test_regions_api_with_sample(client, session):
    load_sample(session, count=1500, seed=5)
    o = client.get("/api/v1/regions/overview").json()
    rows = {r["name"]: r for r in o["regions"]}
    assert rows["helsinki-dc"]["endpoints"] > 0 and rows["azure-swedencentral"]["endpoints"] == 0
    body = {"target_region": "azure-swedencentral", "source_region": "helsinki-dc", "strategy": "zone"}
    m = client.post("/api/v1/regions/migration", json=body)
    assert m.status_code == 200, m.text
    m = m.json()
    assert m["summary"]["endpoints"] == rows["helsinki-dc"]["endpoints"]
    assert all(s["cidr"].startswith("10.120.") for s in m["subnets"])
    csv_text = client.post("/api/v1/regions/migration.csv", json=body).text
    assert csv_text.count("\n") == m["summary"]["endpoints"] + 1
    p = client.post("/api/v1/regions/migration/plan", json={**body, "name": "to azure"})
    assert p.status_code == 201, p.text
    plan = client.get(f"/api/v1/plans/{p.json()['id']}").json()
    assert plan["name"] == "to azure" and plan["seed"] == "region-migration"
    assert client.get(f"/api/v1/plans/{plan['id']}/compare").status_code == 200
    assert client.post("/api/v1/regions/migration", json={"target_region": "nope", "source_region": "office"}).status_code == 422
    assert client.post("/api/v1/regions/migration", json={**body, "strategy": "recommendation"}).status_code == 422


def _dc_and_azure(client):
    for name, kind, cidr in (("dc", "on-prem", "10.10.0.0/16"), ("azure", "public-cloud", "10.120.0.0/24")):
        r = client.post("/api/v1/regions", json={"name": name, "kind": kind, "ranges": [{"cidr": cidr}]})
        assert r.status_code == 201, r.text


def _import_servers(client, text):
    r = client.post("/api/v1/servers/import", files={"file": ("servers.csv", text.encode())})
    assert r.status_code == 200 and not r.json()["failed"], r.text


def test_imported_servers_without_flows_count(client):
    _dc_and_azure(client)
    _import_servers(client, "name,ip,application\nweb01,10.10.1.1,shop\nweb02,10.10.1.2,shop\n,10.10.1.3,\n"
                            "az01,10.120.0.5,\nlost,192.168.7.7,\n")
    o = client.get("/api/v1/regions/overview").json()
    rows = {r["name"]: r for r in o["regions"]}
    assert rows["dc"]["endpoints"] == 3 and rows["dc"]["applications"] == 1 and rows["dc"]["ranges"][0]["endpoints"] == 3
    assert rows["azure"]["endpoints"] == 1
    assert o["summary"]["endpoints"] == 5 and o["summary"]["unmapped_endpoints"] == 1 and o["matrix"] == []
    assert o["unmapped"]["servers"] == [{"ip": "192.168.7.7", "label": "lost", "application": None, "environment": None,
                                         "subnet": None, "network": "192.168.7.0/24"}]
    m = client.post("/api/v1/regions/migration", json={"target_region": "azure", "source_region": "dc"}).json()
    assert {x["ip"] for x in m["moves"]} == {"10.10.1.1", "10.10.1.2", "10.10.1.3"}
    assert m["subnets"][0]["cidr"] == "10.120.0.16/28"  # around the idle server already in the target
    assert any("3 moving server(s) have no allowed traffic" in w for w in m["warnings"])
    # the general flow graph still only shows endpoints with flows
    assert client.get("/api/v1/graph", params={"level": "endpoint"}).json()["nodes"] == []


def test_denied_traffic_alone_does_not_make_a_server(client):
    _dc_and_azure(client)
    _import_servers(client, "name,ip\nweb01,10.10.1.1\n")
    flows = [{"src_ip": "10.10.1.50", "dst_ip": ip, "dst_port": 22, "action": "deny", "connections": 1}
             for ip in ("10.10.1.1", "10.10.1.60", "10.10.1.61")]
    flows.append({"src_ip": "10.10.1.70", "dst_ip": "10.10.1.71", "dst_port": 443, "action": "allow", "connections": 4})
    r = client.post("/api/v1/flows/import", json={"flows": flows})
    assert r.status_code < 300, r.text
    rows = {r["name"]: r for r in client.get("/api/v1/regions/overview").json()["regions"]}
    assert rows["dc"]["endpoints"] == 3  # web01 (imported) + the two with allowed traffic
    assert rows["dc"]["connections_within"] == 4


def test_endpoints_show_region(client):
    _dc_and_azure(client)
    _import_servers(client, "name,ip,tags\nweb01,10.10.1.1,role=web\nlost,192.168.7.7,role=web\n")
    want = {"10.10.1.1": "dc", "192.168.7.7": None}
    for params in ({}, {"label": "role=web"}):
        items = client.get("/api/v1/endpoints", params=params).json()["items"]
        assert {e["ip"]: e["region"] for e in items} == want
    ep = next(e for e in items if e["region"])
    assert client.patch(f"/api/v1/endpoints/{ep['id']}", json={"zone": "dmz"}).json()["region"] == "dc"


def test_overview_lists_servers_outside_every_range():
    ips = ["192.168.10.9", "192.168.2.30", "192.168.2.4", "fd00::5"]
    graph = {"nodes": [*GRAPH["nodes"], *(node(ip, None, None, ntype="unmapped") for ip in ips)], "edges": []}
    u = core.overview(REGIONS, graph)["unmapped"]
    assert [s["ip"] for s in u["servers"]] == ["192.168.2.4", "192.168.2.30", "192.168.10.9", "fd00::5"]  # no 8.8.8.8
    assert len(u["servers"]) == u["endpoints"]
    assert u["networks"][0] == {"cidr": "192.168.2.0/24", "endpoints": 2}
    assert {n["cidr"] for n in u["networks"]} == {"192.168.2.0/24", "192.168.10.0/24", "fd00::/64"}


# --------------------------------------------------------------------------- subnet import
def _import_subnets(client, text, **params):
    r = client.post("/api/v1/regions/subnets/import", params=params, files={"file": ("subnets.csv", text.encode())})
    assert r.status_code == 200, r.text
    return r.json()


def _endpoints(client):
    return {e["ip"]: e for e in client.get("/api/v1/endpoints").json()["items"]}


def test_subnet_import_shows_environments_per_region(client):
    _dc_and_azure(client)
    _import_servers(client, "ip,environment\n10.10.1.1,\n10.10.1.2,test\n")
    r = _import_subnets(client, "Subnet;Env;Region;Name\n10.10.1.0/24;prod;;Web\n10.10.2.0/24;test;DC;\n"
                                "10.50.0.0/16;dev;new-site;Site\n10.50.1.0/24;dev;new-site;\n10.99.0.0/24;prod;;\n")
    assert (r["created"], r["failed"], r["servers_updated"]) == (5, 0, 2)
    # 10.10.x is inside dc already, 10.50.1.0/24 inside the range the same file adds
    assert r["regions_created"] == ["new-site"] and r["ranges_added"] == 1
    assert r["outside_regions"] == 1 and r["outside_examples"] == ["10.99.0.0/24"]
    o = client.get("/api/v1/regions/overview").json()
    subnets = {s["cidr"]: s for s in o["subnets"]}
    assert {c: (s["region"], s["environment"]) for c, s in subnets.items()} == {
        "10.10.1.0/24": ("dc", "prod"), "10.10.2.0/24": ("dc", "test"), "10.50.0.0/16": ("new-site", "dev"),
        "10.50.1.0/24": ("new-site", "dev"), "10.99.0.0/24": (None, "prod")}
    web = subnets["10.10.1.0/24"]
    assert web["endpoints"] == 2 and web["description"] == "Web"
    assert {e["environment"]: e["endpoints"] for e in web["server_environments"]} == {"prod": 1, "test": 1}
    assert {x["name"]: x["subnets"] for x in o["regions"]} == {"dc": 2, "azure": 0, "new-site": 2}
    assert o["unmapped"]["subnets"] == 1 and o["summary"]["unmapped_endpoints"] == 0
    eps = _endpoints(client)
    assert eps["10.10.1.1"]["environment"] == "prod" and eps["10.10.1.2"]["environment"] == "test"
    # servers imported later get the environment too
    _import_servers(client, "ip\n10.10.2.9\n")
    assert _endpoints(client)["10.10.2.9"]["environment"] == "test"


def test_subnet_import_again_updates_and_overwrites_only_its_subnets(client):
    _import_servers(client, "ip,environment\n10.10.1.1,old\n10.10.2.1,old\n")
    _import_subnets(client, "subnet,environment,description\n10.10.1.0/24,prod,Web\n10.10.2.0/24,test,\n")
    r = _import_subnets(client, "subnet,environment\n10.10.1.0/24,staging\n", overwrite="true")
    assert (r["created"], r["updated"], r["servers_updated"]) == (0, 1, 1)
    eps = _endpoints(client)
    assert eps["10.10.1.1"]["environment"] == "staging" and eps["10.10.2.1"]["environment"] == "old"
    m = {x["cidr"]: x for x in client.get("/api/v1/mappings").json()}
    assert len(m) == 2 and m["10.10.1.0/24"]["environment"] == "staging" and m["10.10.1.0/24"]["description"] == "Web"


def test_subnet_import_rejects_bad_rows_and_keeps_the_rest(client):
    _dc_and_azure(client)
    r = _import_subnets(client, "network,netmask,region\n10.10.3.0,255.255.255.0,\n10.10.4.0,,\nbad,24,\n,,dc\n"
                                "10.10.0.0,16,azure\n")
    assert r["created"] == 1 and r["failed"] == 4 and len(r["errors"]) == 4
    assert "no prefix length" in r["errors"][0] and "'dc'" in r["errors"][3]
    assert [x["cidr"] for x in client.get("/api/v1/mappings").json()] == ["10.10.3.0/24"]
    assert client.post("/api/v1/regions/subnets/import", content=b"").status_code == 422
    assert required_role("POST", "/api/v1/regions/subnets/import") == "admin"


def test_matcher_region_of_subnet_needs_the_whole_subnet():
    m = core.RegionMatcher(REGIONS)
    assert m.region_of_subnet("10.1.9.0/25") == "dc-mgmt" and m.region_of_subnet("10.1.9.0/24") == "dc"
    assert m.region_of_subnet("10.0.0.0/8") is None and m.region_of_subnet("x") is None


def test_subnet_import_sets_server_type(client):
    _import_servers(client, "ip,server_type\n10.10.1.1,\n10.10.1.2,APP\n")
    _import_subnets(client, "subnet,server_type\n10.10.1.0/24,WEB\n")
    eps = _endpoints(client)
    assert (eps["10.10.1.1"]["server_type"], eps["10.10.1.2"]["server_type"]) == ("WEB", "APP")
