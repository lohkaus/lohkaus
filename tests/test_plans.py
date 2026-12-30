"""User-driven re-subnetting (analysis/plans.py + api/plans.py)."""

from __future__ import annotations

import pytest

from lohkaus.analysis import plans
from lohkaus.sample import load_sample

# ----------------------------------------------------------------------------- pure core


def ep(ip, app=None, zone=None, subnet=None, env=None, ext=False):
    return {"id": f"ip:{ip}", "label": ip, "type": "external" if ext else ("endpoint" if app else "unmapped"),
            "application": app, "zone": zone, "environment": env, "subnet": subnet, "ip": ip, "ips": [ip],
            "endpoint_count": 1}


def edge(a, b, c, port=443, actions=("allow",)):
    return {"source": f"ip:{a}", "target": f"ip:{b}", "connections": c, "actions": list(actions),
            "services": [{"protocol": "tcp", "port": port, "connections": c}]}


def graph():
    nodes = [
        ep("10.1.0.10", "web", "dmz", "10.1.0.0/24"), ep("10.1.0.11", "web", "dmz", "10.1.0.0/24"),
        ep("10.2.0.10", "api", "app", "10.2.0.0/24"), ep("10.3.0.10", "db", "data", "10.3.0.0/24"),
        ep("10.2.0.50", None, None, None),  # unmapped, no current subnet
        ep("203.0.113.7", ext=True),
    ]
    edges = [edge("10.1.0.10", "10.2.0.10", 500), edge("10.1.0.11", "10.2.0.10", 100),
             edge("10.2.0.10", "10.3.0.10", 300, 5432), edge("203.0.113.7", "10.1.0.10", 900),
             edge("10.2.0.50", "10.2.0.10", 10, 22)]
    return {"level": "endpoint", "nodes": nodes, "edges": edges}


def test_current_layout_metrics():
    res = plans.compare(graph(), [], None)
    cur = res["layouts"]["current"]
    m = cur["metrics"]
    assert m["total_connections"] == 910 and m["inter_subnet_connections"] == 910
    assert m["external_connections"] == 900
    assert m["subnet_count"] == 3 and m["host_subnets"] == 1
    assert res["layouts"]["plan"] is None and res["layouts"]["recommendation"] is None
    assert any("no current subnet" in w for w in cur["warnings"])


def test_plan_moves_reduce_crossing_and_rules():
    plan = {"base_cidr": "10.50.0.0/16", "subnets": [{"name": "frontend"}],
            "assignments": {"app:web": "frontend", "app:api": "frontend"}}
    res = plans.compare(graph(), [], plan)
    p, cur = res["layouts"]["plan"], res["layouts"]["current"]
    assert p["metrics"]["intra_subnet_connections"] == 600
    assert p["metrics"]["crossing_ratio"] < cur["metrics"]["crossing_ratio"]
    assert p["metrics"]["firewall_rule_count"] < cur["metrics"]["firewall_rule_count"]
    assert p["metrics"]["endpoints_moved"] == 3
    fe = next(s for s in p["subnets"] if s["name"] == "frontend")
    assert fe["cidr"].startswith("10.50.") and fe["auto_cidr"] and fe["endpoint_count"] == 3
    assert fe["applications"] == ["api", "web"]
    # db stays in its current subnet
    assert any(s["name"] == "10.3.0.0/24" and s["kind"] == "current" for s in p["subnets"])
    # the web->api pair crosses today but not in the plan
    pair = next(x for x in res["pairs"] if x["source"] == "web" and x["target"] == "api")
    assert pair["current"]["crossing"] == 600 and pair["plan"]["crossing"] == 0
    row = next(n for n in res["nodes"] if n["key"] == "app:web")
    assert row["assigned"] == "frontend" and row["plan"] == [{"subnet": "frontend", "endpoints": 2}]
    assert row["current"] == [{"subnet": "10.1.0.0/24", "endpoints": 2}]


def test_ip_override_and_auto_cidr_avoids_current_subnets():
    plan = {"base_cidr": "10.1.0.0/16", "subnets": [{"name": "a"}, {"name": "b", "cidr": "10.1.1.0/24"}],
            "assignments": {"app:web": "a", "ip:10.1.0.11": "b"}}
    res = plans.compare(graph(), [], plan)
    subs = {s["name"]: s for s in res["layouts"]["plan"]["subnets"]}
    assert subs["a"]["endpoint_count"] == 1 and subs["b"]["endpoint_count"] == 1
    import ipaddress
    a = ipaddress.ip_network(subs["a"]["cidr"])
    for taken in ("10.1.0.0/24", "10.1.1.0/24"):
        assert not a.overlaps(ipaddress.ip_network(taken))
    row = next(n for n in res["nodes"] if n["key"] == "app:web")
    assert row["overrides"] == {"10.1.0.11": "b"}
    # per-server rows: the moved server has its own assignment, the other follows the application
    eps = {e["ip"]: e for e in row["endpoints"]}
    assert eps["10.1.0.11"]["assigned"] == "b" and eps["10.1.0.11"]["plan"] == "b"
    assert eps["10.1.0.10"]["assigned"] is None and eps["10.1.0.10"]["plan"] == "a"
    assert eps["10.1.0.10"]["current"] == "10.1.0.0/24"
    assert row["plan"] == [{"subnet": "a", "endpoints": 1}, {"subnet": "b", "endpoints": 1}]


def test_move_single_server_without_its_application():
    plan = {"subnets": [{"name": "api-side", "cidr": "10.2.0.0/24"}], "assignments": {"ip:10.1.0.10": "api-side"}}
    res = plans.compare(graph(), [], plan)
    m = res["layouts"]["plan"]["metrics"]
    assert m["endpoints_moved"] == 1
    assert m["intra_subnet_connections"] == 500  # web-1 -> api now stays inside 10.2.0.0/24 ("api-side")
    pair = next(x for x in res["pairs"] if x["source"] == "web" and x["target"] == "api")
    assert pair["current"]["crossing"] == 600 and pair["plan"]["crossing"] == 100


def test_plan_violations_and_warnings():
    pols = [{"name": "pci apart", "kind": "zone_isolation", "params": {"zones": ["data"]}, "enabled": True},
            {"name": "keep web+db", "kind": "together", "params": {"applications": ["web", "db"]}, "enabled": True},
            {"name": "small", "kind": "max_hosts", "params": {"max_hosts": 2}, "enabled": True}]
    plan = {"subnets": [{"name": "flat", "cidr": "10.9.0.0/30"}],
            "assignments": {"app:web": "flat", "app:api": "flat", "app:db": "flat"}}
    res = plans.compare(graph(), pols, plan)
    kinds = {v["kind"] for v in res["layouts"]["plan"]["violations"]}
    assert {"mixed_partition", "max_hosts"} <= kinds
    assert "together" in {v["kind"] for v in res["layouts"]["current"]["violations"]}
    assert any("usable addresses" in w for w in res["layouts"]["plan"]["warnings"])


def test_deny_flow_gets_no_rule():
    pols = [{"name": "no dmz to app", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "app"}, "enabled": True}]
    res = plans.compare(graph(), pols, {"subnets": [], "assignments": {}})
    rules = res["layouts"]["plan"]["firewall_rules"]
    assert not any(r["src_subnet"] == "10.1.0.0/24" and r["dst_subnet"] == "10.2.0.0/24" for r in rules)


def test_plan_errors():
    with pytest.raises(plans.PlanError, match="undefined"):
        plans.compare(graph(), [], {"subnets": [], "assignments": {"app:web": "nope"}})
    with pytest.raises(plans.PlanError, match="duplicate"):
        plans.compare(graph(), [], {"subnets": [{"name": "x"}, {"name": "x"}], "assignments": {}})
    with pytest.raises(plans.PlanError, match="invalid CIDR"):
        plans.compare(graph(), [], {"subnets": [{"name": "x", "cidr": "10.0.0.0/99"}], "assignments": {}})


def test_recommendation_layout_and_seed():
    rec = {"subnets": [{"name": "front", "cidr": "10.0.0.0/28", "zone": "dmz", "endpoints": ["10.1.0.10", "10.1.0.11", "10.2.0.10"]},
                       {"name": "data", "cidr": "10.0.0.16/28", "zone": "data", "endpoints": ["10.3.0.10"]}],
           "assignments": {"web": "front", "api": "front", "db": "data"}}
    res = plans.compare(graph(), [], None, rec)
    r = res["layouts"]["recommendation"]
    assert r["metrics"]["intra_subnet_connections"] == 600
    assert any("not in the recommendation" in w for w in r["warnings"])  # the unmapped endpoint
    seeded = plans.seed_plan(graph(), "recommendation", rec)
    assert seeded["assignments"] == {"app:api": "front", "app:db": "data", "app:web": "front"}
    same = plans.compare(graph(), [], {"base_cidr": "10.0.0.0/16", **seeded}, rec)
    assert same["layouts"]["plan"]["metrics"]["crossing_ratio"] == r["metrics"]["crossing_ratio"]
    cur = plans.seed_plan(graph(), "current")
    assert [s["name"] for s in cur["subnets"]] == ["10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"]
    assert cur["assignments"] == {}


# ----------------------------------------------------------------------------- API


def test_plans_api_roundtrip(client, session):
    load_sample(session, count=1500, seed=5)
    rec = client.post("/api/v1/recommendations", json={"use_ai": False}).json()
    assert rec["status"] == "completed"

    r = client.post("/api/v1/plans", json={"name": "from rec", "seed": "recommendation", "recommendation_id": rec["id"]})
    assert r.status_code == 201, r.text
    plan = r.json()
    assert plan["subnets"] and plan["assignments"] and plan["recommendation_id"] == rec["id"]

    cmp_ = client.get(f"/api/v1/plans/{plan['id']}/compare").json()
    lay = cmp_["layouts"]
    assert lay["plan"]["metrics"]["crossing_ratio"] == lay["recommendation"]["metrics"]["crossing_ratio"]
    assert "firewall_rules" in lay["plan"] and "firewall_rules" not in lay["current"]
    assert cmp_["recommendation"]["id"] == rec["id"] and cmp_["nodes"]

    # move one application into a new subnet and save
    key = cmp_["nodes"][0]["key"]
    subnets = plan["subnets"] + [{"name": "my-new"}]
    r = client.put(f"/api/v1/plans/{plan['id']}", json={"subnets": subnets, "assignments": {**plan["assignments"], key: "my-new"}})
    assert r.status_code == 200, r.text
    assert r.json()["assignments"][key] == "my-new"
    cmp2 = client.get(f"/api/v1/plans/{plan['id']}/compare").json()
    assert any(s["name"] == "my-new" and s["endpoint_count"] for s in cmp2["layouts"]["plan"]["subnets"])

    # unsaved preview
    prev = client.post("/api/v1/plans/compare", json={"plan": {"subnets": [], "assignments": {}}, "recommendation_id": rec["id"]})
    assert prev.status_code == 200
    assert prev.json()["layouts"]["plan"]["metrics"]["crossing_ratio"] == prev.json()["layouts"]["current"]["metrics"]["crossing_ratio"]

    # validation
    bad = client.put(f"/api/v1/plans/{plan['id']}", json={"assignments": {key: "missing"}})
    assert bad.status_code == 422 and "undefined" in bad.text
    bad = client.put(f"/api/v1/plans/{plan['id']}", json={"assignments": {"web": "my-new"}})
    assert bad.status_code == 422

    rules = client.get(f"/api/v1/plans/{plan['id']}/firewall-rules").json()
    assert rules and rules[-1]["action"] == "deny"
    txt = client.get(f"/api/v1/plans/{plan['id']}/firewall-rules", params={"format": "iptables"})
    assert txt.status_code == 200 and "iptables" in txt.text
    z = client.get(f"/api/v1/plans/{plan['id']}/firewall-rules", params={"format": "aerleon", "aerleon_targets": "cisco,nokiasrl"})
    assert z.status_code == 200 and z.headers["content-type"] == "application/zip"
    import io
    import zipfile
    names = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
    assert "def/networks.yaml" in names and "def/services.yaml" in names and any(n.startswith("policies/") for n in names)
    bad_t = client.get(f"/api/v1/plans/{plan['id']}/firewall-rules", params={"format": "aerleon", "aerleon_targets": "nope"})
    assert bad_t.status_code == 422 and "unknown Aerleon target" in bad_t.text

    lst = client.get("/api/v1/plans").json()
    assert lst[0]["id"] == plan["id"] and lst[0]["assignment_count"] >= 1
    assert client.delete(f"/api/v1/plans/{plan['id']}").status_code == 204
    assert client.get(f"/api/v1/plans/{plan['id']}").status_code == 404


def test_plans_api_seed_current_and_errors(client, session):
    load_sample(session, count=800, seed=3)
    r = client.post("/api/v1/plans", json={"name": "as is"})
    assert r.status_code == 201
    p = r.json()
    assert p["seed"] == "current" and p["assignments"] == {} and p["subnets"]
    c = client.get(f"/api/v1/plans/{p['id']}/compare").json()
    assert c["layouts"]["plan"]["metrics"]["endpoints_moved"] == 0
    assert c["layouts"]["recommendation"] is None
    assert client.post("/api/v1/plans", json={"seed": "recommendation"}).status_code == 422
    assert client.post("/api/v1/plans", json={"seed": "recommendation", "recommendation_id": 999}).status_code == 404


def test_plan_compare_is_viewer_level():
    from lohkaus.auth import required_role

    assert required_role("POST", "/api/v1/plans/compare") == "viewer"
    assert required_role("POST", "/api/v1/plans") == "analyst"
    assert required_role("PUT", "/api/v1/plans/1") == "analyst"
    assert required_role("DELETE", "/api/v1/plans/1") == "admin"


# ----------------------------------------------------------------------------- management summary


def test_summary_requirements_today_vs_target():
    from lohkaus.analysis.summary import summarize

    g = graph()
    g["nodes"][3]["zone"] = "app"  # db shares no subnet with api, so zone isolation is met today...
    g["nodes"].append(ep("10.2.0.20", "pay", "pci", "10.2.0.0/24"))  # ...except pci shares api's subnet
    pols = [{"name": "PCI isolation", "kind": "zone_isolation", "params": {"zones": ["pci"]}},
            {"name": "No DMZ to data", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "app"}},
            {"name": "off", "kind": "max_hosts", "params": {"max_hosts": 1}, "enabled": False}]
    plan = {"base_cidr": "10.60.0.0/16", "subnets": [{"name": "pci"}], "assignments": {"app:pay": "pci"}}
    s = summarize(g, pols, plan=plan)
    req = {r["name"]: r for r in s["requirements"]}
    assert set(req) == {"PCI isolation", "No DMZ to data"}  # disabled policies are left out
    assert not req["PCI isolation"]["current"]["met"] and req["PCI isolation"]["target"]["met"]
    assert req["PCI isolation"]["change"] == "fixed"
    # web (dmz) -> api (app) traffic is allowed today: forbidden; the target rules deny it
    dmz = req["No DMZ to data"]
    assert not dmz["current"]["met"] and dmz["current"]["forbidden_connections"] == 600
    assert dmz["target"]["met"] and dmz["target"]["blocked_connections"] == 600
    assert s["current"]["requirements_met"] == 0 and s["current"]["status"] == "bad"
    assert s["target"]["score"] == 1.0 and s["target"]["status"] == "good"
    assert s["changes"] == {"fixed": 2, "broken": 0, "still_open": 0}
    assert s["target"]["security"]["endpoints_moved"] == 1
    only_today = summarize(g, pols)
    assert only_today["target"] is None and only_today["changes"] is None
    assert all(r["target"] is None for r in only_today["requirements"])


def test_summary_api(client, session):
    load_sample(session, count=1500, seed=5)
    s = client.get("/api/v1/summary").json()
    assert s["current"]["requirements_total"] >= 1 and s["target"] is None and s["target_info"] is None
    assert s["hygiene"]["inventory"]["endpoints"] > 0
    rec = client.post("/api/v1/recommendations", json={"name": "r", "use_ai": False}).json()
    s = client.get("/api/v1/summary").json()
    assert s["target_info"]["type"] == "recommendation" and s["target"]["requirements_total"] == s["current"]["requirements_total"]
    p = client.post("/api/v1/plans", json={"name": "p", "seed": "recommendation", "recommendation_id": rec["id"]}).json()
    s = client.get("/api/v1/summary").json()
    assert s["target_info"] == {**s["target_info"], "type": "plan", "id": p["id"]}
    assert client.get("/api/v1/summary", params={"target": "none"}).json()["target"] is None
    assert client.get("/api/v1/summary", params={"target": "plan", "target_id": 999}).status_code == 404
    assert client.get("/api/v1/summary", params={"target": "plan"}).status_code == 422


def test_dedicated_zone_mark_reaches_recommendation_plan_and_summary(client, session):
    from lohkaus.models import Application
    from lohkaus.sample import load_sample

    load_sample(session)
    names = {a["name"]: a for a in client.get("/api/v1/applications").json()}
    assert not any(a["dedicated_zone"] for a in names.values())
    shared = [a for a in names.values() if a["endpoint_count"] and a["zone"]
              and sum(1 for b in names.values() if b["zone"] == a["zone"]) > 1]
    a = shared[0]
    session.query(Application).filter_by(name=a["name"]).update({"dedicated_zone": None})  # row from before the column
    session.commit()

    def summary_row():
        return next((r for r in client.get("/api/v1/summary").json()["requirements"] if r["kind"] == "dedicated_zone"), None)

    before = client.post("/api/v1/recommendations", json={"name": "before", "use_ai": False}).json()
    assert summary_row() is None
    assert client.patch(f"/api/v1/applications/{a['id']}", json={"dedicated_zone": True}).json()["dedicated_zone"] is True
    row = summary_row()
    assert not row["current"]["met"] and not row["target"]["met"]  # that recommendation is older than the mark

    rec = client.post("/api/v1/recommendations", json={"name": "after", "use_ai": False}).json()
    assert rec["status"] == "completed"
    own = [s for s in rec["result"]["subnets"] if a["name"] in s["applications"]]
    zone = own[0]["zone"]
    assert own and all(s["dedicated_zone"] for s in own)
    assert [s["applications"] for s in rec["result"]["subnets"] if s["zone"] == zone] == [[a["name"]]] * len(own)
    assert not any(s["zone"] == zone for s in before["result"]["subnets"])
    row = summary_row()
    assert row["target"]["met"] and row["change"] == "fixed"
    assert client.patch(f"/api/v1/applications/{a['id']}", json={"dedicated_zone": None}).json()["dedicated_zone"] is False
    assert summary_row() is None
