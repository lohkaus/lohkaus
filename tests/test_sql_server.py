"""Core service SQL Server: default and admin-defined ports, MSDTC callbacks, per-subnet rules."""

from __future__ import annotations

from lohkaus.analysis import core_services as core
from lohkaus.analysis.optimizer import recommend
from lohkaus.analysis.plans import compare

API = "/api/v1"
ONE_WAY = {"name": "web to sql", "kind": "server_type_access", "params": {"from": ["WEB"], "to": ["SQL"]}}


def node(name, stype, i, n=2, **extra):
    return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "endpoint_count": n,
            "zone": "z", "labels": {"type": stype}, "ips": [f"10.0.{i}.{h + 1}" for h in range(n)], **extra}


def edge(s, d, *ports):
    return {"source": f"app:{s}", "target": f"app:{d}", "connections": 10 * len(ports), "actions": ["allow"],
            "services": [{"protocol": "tcp", "port": p, "connections": 10} for p in ports]}


def msdtc_graph(sql_port=1433, **extra):
    return {"level": "application", **extra,
            "nodes": [node("shop", "WEB", 0), node("orders", "SQL", 1), node("portal", "WEB", 2)],
            "edges": [edge("shop", "orders", sql_port, 135), edge("orders", "shop", 135), edge("orders", "portal", 135)]}


def test_callback_needs_a_sql_client():
    assert core.msdtc_callbacks(msdtc_graph()) == {("app:orders", "app:shop")}  # portal is no client of orders
    assert core.msdtc_callbacks(msdtc_graph(14330)) == set()
    assert core.msdtc_callbacks(msdtc_graph(14330, sql_ports=[14330])) == {("app:orders", "app:shop")}


def _rules(res):
    return [(r["action"], r["src_subnet"], r["dst_subnet"], r["port"]) for r in res["firewall_rules"]]


def test_one_way_policy_lets_only_the_callback_through():
    g = msdtc_graph()
    g["edges"][1] = edge("orders", "shop", 135, 443)
    res = recommend(g, [ONE_WAY], {"core_services": "off"})
    where = res["assignments"]
    rules = _rules(res)
    back = [r for r in rules if r[1:3] == (where["orders"], where["shop"])]
    assert [(r[0], r[3]) for r in back] == [("allow", 135), ("allow", 49152), ("deny", None)]  # first match wins
    details = " ".join(v["detail"] for v in res["violations"])
    assert "orders -> shop: 10 connections on tcp/443" in details and "orders -> portal" in details

    # an explicit boundary on RPC still wins, in the violations and in the rule order
    rpc = {"name": "no rpc", "kind": "boundary", "params": {"src": {"type": "SQL"}, "dst": {"type": "WEB"},
                                                          "services": ["tcp/135"]}}
    rules = _rules(recommend(g, [ONE_WAY, rpc], {"core_services": "off"}))
    assert not [r for r in rules if r[:2] == ("allow", where["orders"]) and r[3] == 135]


def test_plan_evaluation_allows_the_callback():
    nodes = [{"id": f"ip:{ip}", "label": ip, "type": "endpoint", "ip": ip, "ips": [ip], "endpoint_count": 1, "subnet": sn,
              "labels": {"type": t}} for ip, sn, t in (("10.0.0.1", "10.0.0.0/24", "WEB"), ("10.0.1.1", "10.0.1.0/24", "SQL"))]
    svc = lambda *p: [{"protocol": "tcp", "port": x, "connections": 5} for x in p]  # noqa: E731
    edges = [{"source": "ip:10.0.0.1", "target": "ip:10.0.1.1", "connections": 5, "actions": ["allow"], "services": svc(1433)},
             {"source": "ip:10.0.1.1", "target": "ip:10.0.0.1", "connections": 10, "actions": ["allow"], "services": svc(135, 80)}]
    rules = _rules(compare({"nodes": nodes, "edges": edges}, [ONE_WAY], None)["layouts"]["current"])
    back = [r for r in rules if r[1:3] == ("10.0.1.0/24", "10.0.0.0/24")]
    assert back == [("allow", "10.0.1.0/24", "10.0.0.0/24", 135), ("allow", "10.0.1.0/24", "10.0.0.0/24", 49152),
                    ("deny", "10.0.1.0/24", "10.0.0.0/24", None)]


def test_detected_sql_server_keeps_per_subnet_rules_and_stays_visible():
    g = {"level": "application", "sql_ports": [14330],
         "nodes": [node(f"web{i}", "WEB", i) for i in range(4)] + [node("sql", "SQL", 9)],
         "edges": [edge(f"web{i}", "sql", 14330) for i in range(4)] + [edge("sql", "web0", 135)]}
    (c,) = core.detect(g)
    assert (c["role"], c["applied"], c["services"]) == ("mssql", True, ["tcp/135", "tcp/14330"])
    assert core.infra_ips({}, g) == {} and core.infra_ips({"10.0.9.1": {"core_service": "mssql"}}, g) == {}
    rules = [r for r in recommend(g, options={"core_services": "auto"})["firewall_rules"] if r["action"] == "allow"]
    assert {r["port"] for r in rules} == {14330, 135, 49152}
    assert all("internal" not in (r["src_subnet"], r["dst_subnet"]) for r in rules)


def test_rpc_alone_is_no_sql_server():
    g = {"nodes": [node(f"c{i}", "WEB", i) for i in range(4)] + [node("rpc", "APP", 9)],
         "edges": [edge(f"c{i}", "rpc", 135) for i in range(4)]}
    assert not [c for c in core.detect(g) if c["role"] == "mssql"]


def test_admin_ports_risk_and_summary(client):
    url = f"{API}/settings/sql-ports"
    assert [(p["protocol"], p["port"]) for p in client.get(url).json()] == [("tcp", 1433), ("udp", 1434), ("tcp", 135)]
    for bad, status in ((1433, 409), (445, 409), (0, 422), (70000, 422)):
        assert client.post(url, json={"port": bad}).status_code == status

    for cidr, stype in (("10.1.1.0/24", "WEB"), ("10.1.2.0/24", "SQL")):
        client.post(f"{API}/mappings", json={"cidr": cidr, "server_type": stype, "is_subnet": True})
    assert client.post(f"{API}/policies", json=ONE_WAY).status_code == 201
    flows = [{"src_ip": "10.1.1.1", "dst_ip": "10.1.2.1", "dst_port": 14330, "connections": 5},
             {"src_ip": "10.1.2.1", "dst_ip": "10.1.1.1", "dst_port": 135, "connections": 7},
             {"src_ip": "10.1.2.1", "dst_ip": "10.1.1.2", "dst_port": 135, "connections": 2}]
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows})
    forbidden = lambda: client.get(f"{API}/summary").json()["requirements"][0]["current"]["forbidden_connections"]  # noqa: E731
    hidden = lambda: client.get(f"{API}/risk", params={"infra": "hide"}).json()  # noqa: E731
    assert forbidden() == 9 and hidden()["infra"]["hidden_msdtc"] == 0

    added = client.post(url, json={"port": 14330, "description": "FINANCE"})
    assert added.status_code == 201 and client.post(url, json={"port": 14330}).status_code == 409
    roles = {r["role"]: r for r in client.get(f"{API}/core-services").json()["roles"]}
    assert {"tcp/1433", "tcp/14330", "tcp/135"} <= set(roles["mssql"]["in"]) and roles["mssql"]["out"] == ["tcp/135"]
    assert forbidden() == 2  # the callback to a server that is no client stays forbidden
    risk = hidden()
    assert risk["infra"]["hidden_msdtc"] == 1 and [c["dst"] for c in risk["crossings"]] == ["10.1.1.2"]
    assert len(client.get(f"{API}/risk").json()["crossings"]) == 2

    assert client.delete(f"{url}/{added.json()['id']}").status_code == 204
    assert client.delete(f"{url}/{added.json()['id']}").status_code == 404
    assert forbidden() == 9


def test_dynamic_rpc_range_of_the_destination_environment():
    g = msdtc_graph(rpc_ranges=[{"environment": None, "port_from": 50000, "port_to": 50100},
                                {"environment": "Test", "port_from": 5000, "port_to": 5100}])
    g["nodes"][0]["environment"] = "test"
    g["edges"] = [edge("shop", "orders", 1433, 135, 50007, 50042, 60000), edge("orders", "shop", 135, 5050)]
    for policies in ([], [ONE_WAY]):
        res = recommend(g, policies, {"core_services": "off", "max_hosts_per_subnet": 2})
        where = res["assignments"]
        ports = {(r["src_subnet"], r["port"], r["port_end"], r["connections"]) for r in res["firewall_rules"] if r["action"] == "allow"}
        assert ports == {(where["shop"], 1433, None, 10), (where["shop"], 135, None, 10), (where["shop"], 50000, 50100, 20),
                         (where["shop"], 60000, None, 10), (where["orders"], 135, None, 10), (where["orders"], 5000, 5100, 10)}
        assert not res["violations"]


def test_admin_rpc_ranges(client):
    url = f"{API}/settings/rpc-ranges"
    show = lambda: [(r["environment"], r["port_from"], r["port_to"], r["builtin"]) for r in client.get(url).json()]  # noqa: E731
    assert show() == [(None, 49152, 65535, True)]
    for lo, hi in ((80, 5000), (5000, 5000), (6000, 5000), (5000, 70000)):
        assert client.put(url, json={"port_from": lo, "port_to": hi}).status_code == 422
    assert client.put(url, json={"environment": "prod", "port_from": 50000, "port_to": 50500}).status_code == 200
    assert client.put(url, json={"environment": "PROD", "port_from": 50000, "port_to": 51000}).status_code == 200
    assert show() == [(None, 49152, 65535, True), ("prod", 50000, 51000, False)]
    default = client.put(url, json={"port_from": 5000, "port_to": 6000}).json()
    assert show() == [(None, 5000, 6000, False), ("prod", 50000, 51000, False)]
    assert client.get(f"{API}/graph").json()["rpc_ranges"][1] == {"environment": "prod", "port_from": 50000, "port_to": 51000}
    assert client.delete(f"{url}/{default['id']}").status_code == 204
    assert client.delete(f"{url}/{default['id']}").status_code == 404
    assert show()[0] == (None, 49152, 65535, True)
