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


def test_domain_controller_role_covers_dns_and_smb():
    g = shop()
    clients = [f"{grp}{i}" for grp in ("a", "b") for i in range(4)]
    g["nodes"] += [app("dc", "mgmt"), app("files", "mgmt")]
    for i, c in enumerate(clients):
        g["edges"] += [edge(c, "dc", 500, 53, "udp"), edge(c, "dc", 50, 445), edge(c, "files", 50, 445)]
        if i < 4:  # fewer LDAP than DNS clients: still a domain controller, not a DNS server
            g["edges"].append(edge(c, "dc", 20, 389))
    found = {c["label"]: c for c in core.detect(g)}
    assert found["dc"]["role"] == "directory" and found["dc"]["clients"] == 16
    assert found["dc"]["services"] == ["tcp/389", "tcp/445", "udp/53"]
    assert found["dns"]["role"] == "dns"
    assert found["files"]["role"] == core.GENERIC and not found["files"]["applied"]

    rules = [r for r in recommend(g, options={"core_services": "auto", "base_cidr": "10.50.0.0/16"})["firewall_rules"]
             if r["action"] == "allow"]
    to_dc = [r for r in rules if any(a.endswith("->dc") for a in r["applications"])]
    assert {r["port"] for r in to_dc} == {53, 389, 445} and all(r["src_subnet"] == "internal" for r in to_dc)


def test_dns_and_smb_alone_never_make_a_domain_controller():
    g = shop()
    g["nodes"].append(app("box", "mgmt"))
    for grp in ("a", "b"):
        for i in range(4):
            g["edges"] += [edge(f"{grp}{i}", "box", 50, 53, "udp"), edge(f"{grp}{i}", "box", 50, 445)]
    g["edges"].append(edge("a0", "box", 5, 389))  # below the detection threshold
    box = next(c for c in core.detect(g) if c["label"] == "box")
    assert box["role"] == "dns" and box["services"] == ["udp/53"]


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
    directory = next(r for r in body["roles"] if r["role"] == "directory")
    assert {"udp/53", "tcp/53", "tcp/445", "tcp/389"} <= set(directory["in"])

    r = client.put("/api/v1/core-services", json={"ips": ["10.9.0.53", "10.9.9.9"], "role": "none"})
    assert r.status_code == 200 and r.json()["updated"] == 1 and r.json()["missing"] == ["10.9.9.9"]
    item = next(x for x in client.get("/api/v1/core-services").json()["items"] if x["ips"] == ["10.9.0.53"])
    assert item["override"] == "none" and not item["applied"]
    assert client.put("/api/v1/core-services", json={"ips": ["10.9.0.53"], "role": "bogus"}).status_code == 422
    assert client.put("/api/v1/core-services", json={"ips": ["10.9.0.53"], "role": None}).json()["updated"] == 1


# --------------------------------------------------------------------------- Active Directory domains
AD_PORTS = {53, 88, 389, 445}


def two_domains(level="application"):
    """Four clients per domain and two without; every client also uses the other domain's controller."""
    nodes, edges = [app("mon", "mgmt", core_service="monitoring"), app("resolver", "mgmt", core_service="dns")], []
    for d in ("corp.example", "lab.example"):
        nodes.append(app(f"dc-{d[:3]}", "mgmt", core_service="directory", labels={"domain": d}))
        nodes += [app(f"{d[:3]}{i}", labels={"domain": d}) for i in range(4)]
    nodes += [app("linux0"), app("linux1")]
    for c in [f"cor{i}" for i in range(4)] + [f"lab{i}" for i in range(4)] + ["linux0", "linux1"]:
        for dc in ("dc-cor", "dc-lab"):
            edges += [edge(c, dc, 10, 53, "udp"), edge(c, dc, 10, 88), edge(c, dc, 10, 389), edge(c, dc, 10, 445)]
            edges.append(edge(c, dc, 10, 8443))  # not an AD port: not limited to the domain
        edges.append(edge(c, "resolver", 10, 53, "udp"))
        edges.append(edge("cor0", c, 100, 443))  # traffic that would pull the domains into one subnet
    edges.append(edge("dc-cor", "dc-lab", 10, 389))
    return {"level": level, "nodes": nodes, "edges": edges}


def _domains(res, g):
    dom = {n["label"]: (n.get("labels") or {}).get("domain") for n in g["nodes"]}
    out = {}
    for name, sn in res["assignments"].items():
        out.setdefault(sn, set()).add(dom[name])
    return out


def test_ad_ports_only_from_the_same_domain():
    for mode in ("auto", "confirmed", "off"):
        g = two_domains()
        res = recommend(g, options={"core_services": mode, "base_cidr": "10.50.0.0/16"})
        doms, where = _domains(res, g), res["assignments"]
        assert all(len(d) == 1 for d in doms.values())
        for dc, d in (("dc-cor", "corp.example"), ("dc-lab", "lab.example")):
            assert [n for n, sn in where.items() if sn == where[dc]] == [dc]
            rules = [r for r in res["firewall_rules"] if r["dst_subnet"] == where[dc] and r["action"] == "allow"]
            ad = [r for r in rules if r["port"] in AD_PORTS]
            assert {r["port"] for r in ad} == AD_PORTS
            assert all(doms[r["src_subnet"]] == {d} for r in ad)
            assert {d for r in rules if r["port"] == 8443 for d in doms[r["src_subnet"]]} == {
                "corp.example", "lab.example", None}
        found = [v["detail"] for v in res["violations"] if v["kind"] == "ad_domain"]
        assert len(found) == 4  # each DC: the other domain, and the clients without a domain
        assert any("without a known" in x and "linux0" in x for x in found)
        if mode != "off":  # a plain DNS server still serves everyone
            dns = [r for r in res["firewall_rules"] if r["dst_subnet"] == where["resolver"] and r["port"] == 53]
            assert [r["src_subnet"] for r in dns] == ["internal"]


def test_dc_without_domain_is_noted_and_not_limited():
    g = two_domains()
    for n in g["nodes"]:
        n.pop("labels", None)
    res = recommend(g, options={"core_services": "auto", "base_cidr": "10.50.0.0/16"})
    assert not [v for v in res["violations"] if v["kind"] == "ad_domain"]
    assert any("dc-cor, dc-lab" in x for x in res["notes"])
    dc = res["assignments"]["dc-cor"]
    assert {r["src_subnet"] for r in res["firewall_rules"] if r["dst_subnet"] == dc and r["port"] == 88} == {"internal"}


def test_plan_evaluation_limits_ad_ports_to_the_domain():
    from lohkaus.analysis.plans import compare

    def ep(ip, domain, subnet, **extra):
        return {"id": f"ip:{ip}", "label": ip, "type": "endpoint", "ip": ip, "ips": [ip], "endpoint_count": 1,
                "subnet": subnet, "labels": {"domain": domain} if domain else {}, **extra}

    nodes = [ep("10.0.0.1", "corp.example", "10.0.0.0/24", core_service="directory"),
             ep("10.0.1.1", "corp.example", "10.0.1.0/24"), ep("10.0.2.1", "lab.example", "10.0.2.0/24"),
             ep("10.0.3.1", None, "10.0.3.0/24"), ep("10.0.3.2", "corp.example", "10.0.3.0/24")]
    edges = [{"source": f"ip:{c}", "target": "ip:10.0.0.1", "connections": 5, "actions": ["allow"],
              "services": [{"protocol": "tcp", "port": 389, "connections": 5}]}
             for c in ("10.0.1.1", "10.0.2.1", "10.0.3.1")]
    cur = compare({"nodes": nodes, "edges": edges}, [], None)["layouts"]["current"]
    allowed = {r["src_subnet"] for r in cur["firewall_rules"] if r["action"] == "allow"}
    assert allowed == {"10.0.1.0/24"}
    bad = [v for v in cur["violations"] if v["kind"] == "ad_domain"]
    assert [v["subnet"] for v in bad if v.get("subnet")] == ["10.0.3.0/24"] and len(bad) == 3
