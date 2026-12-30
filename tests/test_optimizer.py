"""Optimizer core: constraints, clustering quality, CIDR allocation, metrics."""

from __future__ import annotations

import ipaddress
import random
import time

import pytest

from lohkaus.analysis.optimizer import AllocationError, Problem, allocate_cidrs, recommend


def app(name, zone=None, n=2, subnet=None):
    return {
        "id": f"app:{name}", "label": name, "type": "application", "application": name,
        "zone": zone, "subnet": subnet, "endpoint_count": n,
        "ips": [f"10.99.{abs(hash(name)) % 250}.{i + 1}" for i in range(n)],
    }


def ext(ip):
    return {"id": f"ip:{ip}", "label": ip, "type": "external", "application": None, "zone": None,
            "endpoint_count": 1, "ip": ip, "ips": [ip]}


def edge(a, b, c, port=443, proto="tcp"):
    return {"source": f"app:{a}" if not a[0].isdigit() else f"ip:{a}",
            "target": f"app:{b}" if not b[0].isdigit() else f"ip:{b}",
            "connections": c, "bytes": c * 10, "actions": ["allow"],
            "services": [{"protocol": proto, "port": port, "connections": c}]}


def two_clusters(zone_a=None, zone_b=None):
    nodes = [app(f"a{i}", zone_a) for i in range(4)] + [app(f"b{i}", zone_b) for i in range(4)]
    edges = []
    for grp in ("a", "b"):
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append(edge(f"{grp}{i}", f"{grp}{j}", 500))
    edges.append(edge("a0", "b0", 3))
    return {"level": "application", "nodes": nodes, "edges": edges}


def subnet_of(res):
    return res["assignments"]


def test_two_dense_groups_become_two_subnets():
    res = recommend(two_clusters())
    s = subnet_of(res)
    assert len({s[f"a{i}"] for i in range(4)}) == 1
    assert len({s[f"b{i}"] for i in range(4)}) == 1
    assert s["a0"] != s["b0"]
    assert res["metrics"]["subnet_count"] == 2
    assert res["metrics"]["inter_subnet_connections"] == 3
    assert res["metrics"]["crossing_ratio"] < 0.01


def test_deterministic():
    g = two_clusters()
    assert recommend(g) == recommend(g)


def test_zone_isolation_never_mixes_zones():
    g = two_clusters()
    # put a0 (heavily tied to the a-cluster) into pci
    g["nodes"][0]["zone"] = "pci"
    res = recommend(g, [{"name": "iso", "kind": "zone_isolation", "params": {"zones": ["pci"]}}])
    for sn in res["subnets"]:
        zones = {n["zone"] or "general" for n in g["nodes"] if n["label"] in sn["units"]}
        assert len(zones) == 1 or "pci" not in zones
    assert res["assignments"]["a0"] != res["assignments"]["a1"]
    pci = [sn for sn in res["subnets"] if sn["zone"] == "pci"]
    assert pci and pci[0]["applications"] == ["a0"]


def test_zone_isolation_all_zones():
    g = two_clusters("x", "y")
    g["nodes"][0]["zone"] = "y"
    res = recommend(g, [{"name": "iso", "kind": "zone_isolation", "params": {"zones": []}}])
    for sn in res["subnets"]:
        assert "zones" not in sn  # no mixed-zone subnet


def test_separate_honoured():
    res = recommend(two_clusters(), [{"name": "sep", "kind": "separate", "params": {"applications": ["a0", "a1"]}}])
    assert res["assignments"]["a0"] != res["assignments"]["a1"]


def test_together_honoured():
    res = recommend(two_clusters(), [{"name": "tog", "kind": "together", "params": {"applications": ["a0", "b3"]}}])
    assert res["assignments"]["a0"] == res["assignments"]["b3"]
    assert not res["violations"]


def test_together_conflict_reported():
    pols = [
        {"name": "tog", "kind": "together", "params": {"applications": ["a0", "a1"]}},
        {"name": "sep", "kind": "separate", "params": {"applications": ["a0", "a1"]}},
    ]
    res = recommend(two_clusters(), pols)
    assert res["assignments"]["a0"] != res["assignments"]["a1"]
    assert any(v["kind"] == "together" and v["policy"] == "tog" for v in res["violations"])


def test_isolate_application():
    res = recommend(two_clusters(), [{"name": "iso", "kind": "isolate_application", "params": {"application": "b1"}}])
    name = res["assignments"]["b1"]
    sn = next(s for s in res["subnets"] if s["name"] == name)
    assert sn["applications"] == ["b1"]


def test_disabled_policy_ignored():
    pol = {"name": "sep", "kind": "separate", "params": {"applications": ["a0", "a1"]}, "enabled": False}
    res = recommend(two_clusters(), [pol])
    assert res["assignments"]["a0"] == res["assignments"]["a1"]


def test_capacity_respected_and_groups_split():
    g = two_clusters()
    for n in g["nodes"]:
        n["endpoint_count"] = 40
        n["ips"] = []
    res = recommend(g, [{"name": "cap", "kind": "max_hosts", "params": {"max_hosts": 100}}])
    assert all(sn["endpoint_count"] <= 100 for sn in res["subnets"])
    assert res["metrics"]["subnet_count"] >= 4


def test_oversized_unit_is_split():
    g = {"nodes": [app("big", n=600), app("db", n=2)], "edges": [edge("big", "db", 100, 5432)]}
    res = recommend(g, [], {"max_hosts_per_subnet": 250})
    assert all(sn["endpoint_count"] <= 250 for sn in res["subnets"])
    assert len(res["split_applications"]["big"]) == 3
    assert sum(sn["endpoint_count"] for sn in res["subnets"]) == 602
    # every piece needs its own rule to db unless it shares db's subnet
    db_sn = res["assignments"]["db"]
    srcs = {r["src_subnet"] for r in res["firewall_rules"] if r["action"] == "allow" and r["dst_subnet"] == db_sn}
    assert len(srcs) == len([p for p in res["split_applications"]["big"] if p != db_sn])
    assert any("split" in n for n in res["notes"])


def test_cidr_non_overlapping_inside_base_and_zone_contiguous():
    g = two_clusters("dmz", "app")
    g["nodes"].append(app("huge", "app", n=200))
    pols = [{"name": "iso", "kind": "zone_isolation", "params": {"zones": []}}]
    res = recommend(g, pols, {"base_cidr": "10.20.0.0/21", "min_prefix": 28})
    base = ipaddress.ip_network("10.20.0.0/21")
    nets = [ipaddress.ip_network(sn["cidr"]) for sn in res["subnets"]]
    for i, a in enumerate(nets):
        assert a.subnet_of(base)
        assert a.prefixlen <= 28
        for b in nets[i + 1:]:
            assert not a.overlaps(b)
    for sn in res["subnets"]:
        need = int(sn["endpoint_count"] * 1.5) + 5
        assert ipaddress.ip_network(sn["cidr"]).num_addresses >= need
        zone = next(z for z in res["zones"] if z["zone"] == sn["zone"])
        assert any(ipaddress.ip_network(sn["cidr"]).subnet_of(ipaddress.ip_network(c)) for c in zone["cidrs"])
    assert all(z["cidr"] for z in res["zones"])  # fits as one block per zone here


def test_allocation_sizes():
    out = allocate_cidrs("10.0.0.0/23", [("a", "z", 3), ("b", "z", 50), ("c", "y", 10)], headroom=0.5, min_prefix=28)
    assert out["subnets"]["a"].endswith("/28")  # 3*1.5+5 = 10 -> /28 (min)
    assert out["subnets"]["b"].endswith("/25")  # 75+5 = 80 -> 128 addresses
    assert out["subnets"]["c"].endswith("/27")  # 15+5 = 20 -> 32
    assert {z["zone"]: z["cidr"] for z in out["zones"]} == {"z": "10.0.0.0/24", "y": "10.0.1.0/27"}


def test_allocation_falls_back_when_blocks_do_not_fit():
    # z needs 128+16 -> padded block 256, y needs 32: 288 > 256 -> contiguous fallback
    out = allocate_cidrs("10.0.0.0/24", [("a", "z", 3), ("b", "z", 50), ("c", "y", 10)], headroom=0.5, min_prefix=28)
    nets = [ipaddress.ip_network(c) for c in out["subnets"].values()]
    assert all(n.subnet_of(ipaddress.ip_network("10.0.0.0/24")) for n in nets)
    assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])


def test_base_too_small_raises():
    with pytest.raises(AllocationError, match="too small"):
        recommend({"nodes": [app("x", n=200)], "edges": []}, [], {"base_cidr": "10.0.0.0/26"})


def test_deny_flow_violation_and_no_rule():
    g = {
        "nodes": [app("web", "dmz"), app("card", "pci"), app("api", "app")],
        "edges": [edge("web", "card", 50, 1433), edge("web", "api", 80, 8443), edge("api", "card", 70, 1433)],
    }
    res = recommend(g, [{"name": "no-dmz-pci", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "pci"}}])
    v = [x for x in res["violations"] if x["kind"] == "deny_flow"]
    assert len(v) == 1 and "web -> card" in v[0]["detail"] and v[0]["policy"] == "no-dmz-pci"
    s = res["assignments"]
    assert s["web"] != s["card"]  # deny zones are partitioned
    rules = res["firewall_rules"]
    assert not any(r["src_subnet"] == s["web"] and r["dst_subnet"] == s["card"] for r in rules)
    assert any(r["src_subnet"] == s["api"] and r["dst_subnet"] == s["card"] and r["port"] == 1433 for r in rules)
    assert rules[-1]["action"] == "deny"


def test_external_not_placed_but_gets_rules():
    g = {"nodes": [app("web", "dmz"), ext("8.8.8.8")], "edges": [edge("web", "8.8.8.8", 10, 53, "udp")]}
    res = recommend(g)
    assert "8.8.8.8" not in res["assignments"]
    assert all("8.8.8.8" not in sn["endpoints"] for sn in res["subnets"])
    r = res["firewall_rules"][0]
    assert r["dst_subnet"] == "external" and r["dst_cidr"] == "any" and r["external_addresses"] == ["8.8.8.8"]
    assert res["metrics"]["external_connections"] == 10


def test_baseline_metrics():
    g = two_clusters()
    for n in g["nodes"]:
        n["subnet"] = "10.0.0.0/24" if n["label"] in ("a0", "a1") else None
    res = recommend(g)
    b = res["metrics"]["baseline"]
    assert b["nodes_without_subnet"] == 6
    assert b["subnet_count"] == 7
    assert 0 < b["crossing_ratio"] <= 1
    assert res["metrics"]["crossing_ratio"] < b["crossing_ratio"]


def test_unique_names_and_none_zone_general():
    g = two_clusters()
    res = recommend(g)
    names = [sn["name"] for sn in res["subnets"]]
    assert len(names) == len(set(names))
    assert all(n.startswith("general-") for n in names)


def test_endpoint_level_graph():
    nodes = [
        {"id": f"ip:10.0.{g}.{i}", "label": f"10.0.{g}.{i}", "type": "endpoint", "application": f"app{g}",
         "zone": None, "endpoint_count": 1, "ip": f"10.0.{g}.{i}", "ips": [f"10.0.{g}.{i}"]}
        for g in range(2) for i in range(3)
    ]
    edges = [{"source": f"ip:10.0.{g}.{i}", "target": f"ip:10.0.{g}.{j}", "connections": 100,
              "services": [{"protocol": "tcp", "port": 80, "connections": 100}]}
             for g in range(2) for i in range(3) for j in range(3) if i != j]
    edges.append({"source": "ip:10.0.0.0", "target": "ip:10.0.1.0", "connections": 1,
                  "services": [{"protocol": "tcp", "port": 22, "connections": 1}]})
    res = recommend({"level": "endpoint", "nodes": nodes, "edges": edges})
    assert res["metrics"]["subnet_count"] == 2
    assert res["assignments"]["10.0.0.1"] == res["assignments"]["10.0.0.2"]


def test_empty_graph():
    res = recommend({"nodes": [], "edges": []})
    assert res["subnets"] == [] and res["metrics"]["subnet_count"] == 0


def test_benchmark_500_nodes_5000_edges():
    r = random.Random(7)
    zones = ["dmz", "app", "db", None, "pci"]
    nodes = [app(f"n{i}", zones[i % 5], n=r.randint(1, 30)) for i in range(500)]
    edges = []
    for _ in range(5000):
        a = r.randrange(500)
        b = (a + r.randint(1, 12)) % 500 if r.random() < 0.8 else r.randrange(500)
        edges.append(edge(f"n{a}", f"n{b}", r.randint(1, 1000), r.choice([80, 443, 5432, 22])))
    pols = [{"name": "iso", "kind": "zone_isolation", "params": {"zones": ["pci"]}},
            {"name": "deny", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "db"}}]
    t = time.perf_counter()
    res = recommend({"nodes": nodes, "edges": edges}, pols, {"base_cidr": "10.0.0.0/12"})
    assert time.perf_counter() - t < 10
    assert all(sn["endpoint_count"] <= 250 for sn in res["subnets"])
    assert res["metrics"]["crossing_ratio"] < res["metrics"]["baseline"]["crossing_ratio"]


def test_problem_constraint_checker_rejects():
    p = Problem(two_clusters(), [{"name": "sep", "kind": "separate", "params": {"applications": ["a0", "a1"]}}])
    lay = p.solve()
    g1 = lay.unit_group["app:a1"]
    assert lay.check_place("app:a0", g1) is not None


def test_baseline_reports_current_segmentation_violations():
    graph = {
        "nodes": [
            {"id": "app:pay", "label": "pay", "type": "application", "application": "pay", "zone": "pci",
             "subnet": "10.0.0.0/24", "endpoint_count": 2},
            {"id": "app:web", "label": "web", "type": "application", "application": "web", "zone": "web",
             "subnet": "10.0.0.0/24", "endpoint_count": 2},
            {"id": "app:db", "label": "db", "type": "application", "application": "db", "zone": "web",
             "subnet": "10.0.1.0/24", "endpoint_count": 2},
        ],
        "edges": [
            {"source": "app:web", "target": "app:pay", "connections": 10, "actions": ["allow"], "services": []},
            {"source": "app:web", "target": "app:db", "connections": 5, "actions": ["allow"], "services": []},
        ],
    }
    policies = [{"name": "pci", "kind": "zone_isolation", "params": {"zones": ["pci"]}, "enabled": True}]
    base = Problem(graph, policies, {"base_cidr": "10.0.0.0/16"}).baseline()
    assert base["violation_count"] == 1
    assert base["violations"][0]["subnet"] == "10.0.0.0/24"
    clean = Problem(graph, [], {"base_cidr": "10.0.0.0/16"}).baseline()
    assert clean["violation_count"] == 0


# --------------------------------------------------------------------------- dedicated zones
def dedicated(*apps):
    return {"name": "Dedicated zones", "kind": "dedicated_zone", "params": {"applications": list(apps)}}


def test_dedicated_zone_holds_only_the_application():
    res = recommend(two_clusters("app", "app"), [dedicated("a1", "a2")])
    zones = {z: sorted(a for s in res["subnets"] if s["zone"] == z for a in s["applications"])
             for z in {s["zone"] for s in res["subnets"]}}
    assert zones["a1"] == ["a1"] and zones["a2"] == ["a2"]
    assert len(zones["app"]) == 6
    assert res["assignments"]["a1"] == "a1"  # not "a1-a1"
    assert {s["zone"] for s in res["subnets"] if s.get("dedicated_zone")} == {"a1", "a2"}
    assert {z["zone"] for z in res["zones"]} == {"a1", "a2", "app"}
    # the traffic that now crosses the zone border has rules
    assert any("a0->a1" in r["applications"] for r in res["firewall_rules"])


def test_dedicated_zone_name():
    g = two_clusters("app", "app")
    g["nodes"][0]["zone"] = "vault"  # a0 is alone in its zone today: the name stays
    g["nodes"][1]["zone"] = "a2"  # a zone named like another application
    zone = {a: s["zone"] for s in recommend(g, [dedicated("a0", "a2")])["subnets"] for a in s["applications"]}
    assert zone["a0"] == "vault"
    assert zone["a2"] == "a2-dedicated" and zone["a1"] != zone["a2"]


def test_dedicated_zone_keeps_zone_policies_of_current_zone():
    g = two_clusters("dmz", "pci")
    pols = [{"name": "no dmz to pci", "kind": "deny_flow", "params": {"src_zone": "dmz", "dst_zone": "pci"}}]
    res = recommend(g, [*pols, dedicated("b0")])
    assert any(v["kind"] == "deny_flow" and "b0" in v["detail"] for v in res["violations"])
    assert not any("a0->b0" in r["applications"] for r in res["firewall_rules"] if r["action"] == "allow")


def test_dedicated_zone_with_environments_split_and_together():
    nodes = [{"id": f"ip:10.0.0.{i}", "label": f"h{i}", "type": "endpoint", "application": a, "zone": "app",
              "environment": env, "endpoint_count": 1, "ip": f"10.0.0.{i}", "ips": [f"10.0.0.{i}"]}
             for i, (a, env) in enumerate([("x", "prod"), ("x", "test"), ("y", "prod"), ("y", "test")], start=1)]
    env_iso = {"name": "env", "kind": "environment_isolation", "params": {}}
    res = recommend({"nodes": nodes, "edges": []}, [env_iso, dedicated("x")])
    x = [s for s in res["subnets"] if s["zone"] == "x"]
    assert len(x) == 2 and all(s["applications"] == ["x"] for s in x)

    big = {"nodes": [app("x", "app", n=25), app("y", "app")], "edges": [edge("x", "y", 5)]}
    res = recommend(big, [dedicated("x")], {"max_hosts_per_subnet": 10})
    assert {s["zone"] for s in res["subnets"] if "x" in s["applications"]} == {"x"}

    res = recommend(two_clusters(), [dedicated("a0"), {"name": "t", "kind": "together", "params": {"applications": ["a0", "a1"]}}])
    assert any(v["kind"] == "together" for v in res["violations"])


def test_dedicated_zone_baseline_violations():
    g = {"nodes": [app("x", "app", subnet="10.1.0.0/24"), app("y", "app", subnet="10.1.0.0/24"),
                   app("z", "data", subnet="10.2.0.0/24")], "edges": [edge("x", "y", 5)]}
    v = [v for v in recommend(g, [dedicated("x", "z")])["metrics"]["baseline"]["violations"] if v["kind"] == "dedicated_zone"]
    assert [(x["subnet"], "zone app" in x["detail"]) for x in v] == [("10.1.0.0/24", False), (None, True)]
