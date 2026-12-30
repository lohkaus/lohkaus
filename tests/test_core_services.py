"""Core services detection (DNS, AD, NTP, jump hosts...) and their handling in the optimizer."""

from __future__ import annotations

from lohkaus.analysis import core_services as core
from lohkaus.analysis.optimizer import recommend


def app(name, zone="app", n=2, **extra):
    return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "zone": zone,
            "endpoint_count": n, "ips": [f"10.{abs(hash(name)) % 200}.0.{i + 1}" for i in range(n)], **extra}


def edge(a, b, c, port=443, proto="tcp"):
    return {"source": f"app:{a}", "target": f"app:{b}", "connections": c, "bytes": c * 10, "actions": ["allow"],
            "services": [{"protocol": proto, "port": port, "connections": c}]}


def shop(**dns_extra):
    """Two dense app clusters that both use DNS, LDAP and a jump host."""
    nodes = [app(f"a{i}") for i in range(4)] + [app(f"b{i}") for i in range(4)]
    nodes += [app("dns", "mgmt", **dns_extra), app("ldap", "mgmt"), app("jump", "mgmt", 1)]
    edges = []
    for grp in ("a", "b"):
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append(edge(f"{grp}{i}", f"{grp}{j}", 100))
    for grp in ("a", "b"):
        for i in range(4):
            edges.append(edge(f"{grp}{i}", "dns", 400, 53, "udp"))
            edges.append(edge(f"{grp}{i}", "ldap", 300, 389))
            edges.append(edge("jump", f"{grp}{i}", 5, 22))
    return {"level": "application", "nodes": nodes, "edges": edges}


def test_detects_fan_in_and_fan_out_roles():
    found = {c["label"]: c for c in core.detect(shop())}
    assert found["dns"]["role"] == "dns" and found["dns"]["applied"]
    assert found["dns"]["clients"] == 16 and found["dns"]["services"] == ["udp/53"]
    assert found["ldap"]["role"] == "directory"
    assert found["jump"]["role"] == "jump" and found["jump"]["direction"] == "out"
    assert "a0" not in found


def test_label_overrides_confirm_and_reject():
    g = shop(core_service="none")
    found = {c["label"]: c for c in core.detect(g)}
    assert found["dns"]["override"] == "none" and not found["dns"]["applied"]
    g["nodes"].append(app("ntp-box", "mgmt", core_service="ntp"))
    found = {c["label"]: c for c in core.detect(g)}
    assert found["ntp-box"]["source"] == "confirmed" and found["ntp-box"]["applied"]
    assert core.applied_roles(core.detect(g), "confirmed") == {"app:ntp-box": "ntp"}


def test_hand_marked_roles_are_never_detected_and_get_no_broad_rule():
    g = shop()
    g["nodes"].append(app("files", "mgmt"))
    g["edges"] += [edge(f"{grp}{i}", "files", 50, 445) for grp in ("a", "b") for i in range(4)]
    assert not next(c for c in core.detect(g) if c["label"] == "files")["applied"]
    for role in ("file", "cicd", "scanner", "vpn"):
        g["nodes"][-1]["core_service"] = role
        found = {c["label"]: c for c in core.detect(g)}
        assert found["files"]["role"] == role and found["files"]["applied"]
        res = recommend(g, options={"core_services": "auto", "base_cidr": "10.50.0.0/16"})
        assert res["assignments"]["files"] == res["assignments"]["dns"]
        smb = [r for r in res["firewall_rules"] if r["port"] == 445 and r["action"] == "allow"]
        assert smb and all(r["src_subnet"] != "internal" for r in smb)


def test_without_core_handling_dns_pulls_clusters_together():
    res = recommend(shop(), options={"core_services": "off"})
    s = res["assignments"]
    assert s["dns"] in (s["a0"], s["b0"])  # DNS ends up inside one of the app groups


def test_core_services_get_shared_subnet_and_broad_rules():
    res = recommend(shop(), options={"core_services": "auto", "base_cidr": "10.50.0.0/16"})
    s = res["assignments"]
    assert s["a0"] != s["b0"]
    assert s["dns"] == s["ldap"] == s["jump"]
    assert s["dns"] not in (s["a0"], s["b0"])
    sub = next(x for x in res["subnets"] if x["name"] == s["dns"])
    assert sub["core_services"] == ["directory", "dns", "jump"]
    assert "core" in sub["name"]
    rules = [r for r in res["firewall_rules"] if r["action"] == "allow"]
    dns = [r for r in rules if r["port"] == 53]
    assert len(dns) == 1  # one broad rule instead of one per client subnet
    assert dns[0]["src_subnet"] == "internal" and dns[0]["src_cidr"] == "10.50.0.0/16"
    assert dns[0]["comment"].startswith("core service")
    ssh = [r for r in rules if r["port"] == 22]
    assert len(ssh) == 1 and ssh[0]["dst_subnet"] == "internal"
    assert res["metrics"]["core_service_count"] == 3


def test_deny_policy_on_core_zone_keeps_per_subnet_rules():
    policies = [{"name": "app never reaches mgmt", "kind": "deny_flow", "params": {"src_zone": "x", "dst_zone": "mgmt"}}]
    res = recommend(shop(), policies, options={"core_services": "auto"})
    dns = [r for r in res["firewall_rules"] if r["port"] == 53]
    assert dns and all(r["src_subnet"] != "internal" for r in dns)


def test_api_lists_and_marks_core_services(client):
    recs = []
    for i in range(6):
        recs.append({"src_ip": f"10.1.0.{i + 10}", "dst_ip": "10.9.0.53", "protocol": "udp", "dst_port": 53,
                     "connections": 10})
    recs.append({"src_ip": "10.1.0.10", "dst_ip": "10.1.0.11", "dst_port": 443, "connections": 5})
    assert client.post("/api/v1/flows/import", json={"source": "fw", "flows": recs}).status_code == 200
    body = client.get("/api/v1/core-services").json()
    item = next(x for x in body["items"] if x["ips"] == ["10.9.0.53"])
    assert item["role"] == "dns" and item["source"] == "detected"
    assert any(r["role"] == "jump" for r in body["roles"])

    r = client.put("/api/v1/core-services", json={"ips": ["10.9.0.53", "10.9.9.9"], "role": "none"})
    assert r.status_code == 200 and r.json()["updated"] == 1 and r.json()["missing"] == ["10.9.9.9"]
    item = next(x for x in client.get("/api/v1/core-services").json()["items"] if x["ips"] == ["10.9.0.53"])
    assert item["override"] == "none" and not item["applied"]
    assert client.put("/api/v1/core-services", json={"ips": ["10.9.0.53"], "role": "bogus"}).status_code == 422
    assert client.put("/api/v1/core-services", json={"ips": ["10.9.0.53"], "role": None}).json()["updated"] == 1
