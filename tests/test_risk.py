"""Risk scoring: risky crossings, host scores, vulnerability import (Tenable / Qualys), blast radius, API."""

from __future__ import annotations

import pytest

from lohkaus.analysis import risk, vuln_import

API = "/api/v1"


def ep(ip, label, env, zone, subnet, app=None):
    return {"id": f"ip:{ip}", "label": label, "type": "endpoint" if app else "unmapped", "application": app,
            "environment": env, "zone": zone, "subnet": subnet, "ip": ip, "ips": [ip], "endpoint_count": 1}


def edge(a, b, port, c=10, proto="tcp"):
    return {"source": f"ip:{a}", "target": f"ip:{b}", "connections": c, "bytes": c, "actions": ["allow"],
            "services": [{"protocol": proto, "port": port, "connections": c}]}


def graph():
    nodes = [ep("10.0.0.1", "web1", "prod", "dmz", "10.0.0.0/24"), ep("10.0.0.2", "web2", "prod", "dmz", "10.0.0.0/24"),
             ep("10.1.0.1", "db1", "prod", "data", "10.1.0.0/24"), ep("10.2.0.1", "test1", "test", "app", "10.2.0.0/24"),
             {"id": "ip:203.0.113.5", "label": "203.0.113.5", "type": "external", "ip": "203.0.113.5", "ips": ["203.0.113.5"]}]
    edges = [edge("10.0.0.1", "10.1.0.1", 5432), edge("10.0.0.1", "10.1.0.1", 3389, 3),
             edge("10.2.0.1", "10.1.0.1", 445, 7), edge("10.0.0.1", "10.0.0.2", 445, 50),
             edge("203.0.113.5", "10.0.0.2", 22, 2)]
    return {"level": "endpoint", "nodes": nodes, "edges": edges}


def test_risky_crossings_and_scores():
    vulns = risk.vuln_summary([{"ip": "10.1.0.1", "cve": "CVE-2023-1", "cvss": 9.8, "severity": "critical"}])
    rows = risk.risky_crossings(graph(), vulns)
    assert [(r["service"], r["src"], r["dst"]) for r in rows] == [
        ("SMB", "10.2.0.1", "10.1.0.1"), ("RDP", "10.0.0.1", "10.1.0.1"), ("SSH", "203.0.113.5", "10.0.0.2")]
    assert rows[0]["crossings"] == ["environment", "zone", "subnet"] and rows[0]["dst_max_cvss"] == 9.8
    assert all(r["port"] != 5432 for r in rows)  # not a risky port
    assert not any(r["dst"] == "10.0.0.2" and r["service"] == "SMB" for r in rows)  # same subnet: no border
    hosts = {h["ip"]: h for h in risk.host_scores(graph(), vulns)}
    assert hosts["10.1.0.1"]["score"] == pytest.approx(40 * 0.98 + 5 + 6 + 5, abs=0.2)
    assert hosts["10.0.0.2"]["parts"]["internet_exposure"] == 20.0
    assert "10.2.0.1" not in hosts


def test_blast_radius_today_vs_target():
    result = {
        "subnets": [{"name": "dmz", "cidr": "10.9.0.0/28", "endpoints": ["10.0.0.1", "10.0.0.2"]},
                    {"name": "data", "cidr": "10.9.0.16/28", "endpoints": ["10.1.0.1"]},
                    {"name": "test", "cidr": "10.9.0.32/28", "endpoints": ["10.2.0.1"]}],
        "firewall_rules": [
            {"name": "deny_test_to_data", "action": "deny", "src_subnet": "test", "src_cidr": "10.9.0.32/28",
             "dst_subnet": "data", "dst_cidr": "10.9.0.16/28", "protocol": "any", "port": None},
            {"name": "a", "action": "allow", "src_subnet": "dmz", "src_cidr": "10.9.0.0/28", "dst_subnet": "data",
             "dst_cidr": "10.9.0.16/28", "protocol": "tcp", "port": 5432},
            {"name": "x", "action": "allow", "src_subnet": "external", "src_cidr": "any", "dst_subnet": "test",
             "dst_cidr": "10.9.0.32/28", "protocol": "tcp", "port": 22},
            {"name": "default-deny", "action": "deny", "src_subnet": "any", "src_cidr": "any", "dst_subnet": "any",
             "dst_cidr": "any", "protocol": "any", "port": None}]}
    out = risk.blast_radius("10.0.0.1", graph(), result)
    assert out["current"] == {"subnet": "10.0.0.0/24", "direct_hosts": 2, "direct_subnets": 1, "risky_hosts": 2,
                              "lateral_hosts": 2, "lateral_subnets": 1}
    assert out["target"]["direct_hosts"] == 2 and out["target"]["lateral_hosts"] == 1  # 5432 only: no lateral hop
    assert out["lateral_reduction"] == 0.5
    test = risk.blast_radius("10.2.0.1", graph(), result)
    assert test["current"]["lateral_hosts"] == 1 and test["target"]["direct_hosts"] == 0
    m = risk.recommendation_risk(graph(), result)
    assert m["current_risky_crossings"] == 3 and m["target_risky_rules"] == 1  # internet SSH


TENABLE = """Plugin ID,CVE,CVSS v2.0 Base Score,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis
201194,CVE-2024-6387,8.1,8.1,High,10.1.0.1,tcp,22,OpenSSH regreSSHion,x
10287,,,,None,10.1.0.1,udp,0,Traceroute Information,x
97833,"CVE-2017-0143,CVE-2017-0144",9.3,8.1,Critical,10.1.0.2,tcp,445,MS17-010,x
1,,,,Medium,server.example,tcp,80,no ip,x
"""

QUALYS = """"Scan Results","Lohkaus"
"Report Summary"

"IP","DNS","NetBIOS","OS","IP Status","QID","Title","Type","Severity","Port","Protocol","FQDN","SSL","CVE ID","CVSS3.1 Base"
"10.1.0.3","db3.example","DB3","Windows","host scanned","91234","Remote code execution","Vuln","5","3389","tcp","","no","CVE-2019-0708","9.8"
"10.1.0.3","db3.example","DB3","Windows","host scanned","38170","Info","Ig","1","","","","no","",""
"""


def test_vuln_import_formats():
    f, warn, fmt = vuln_import.parse(TENABLE)
    assert fmt == "tenable" and len(f) == 2 and any("no IP" in w for w in warn)
    assert f[1]["cves"] == ["CVE-2017-0143", "CVE-2017-0144"] and f[1]["severity"] == "critical" and f[1]["port"] == 445
    f, _, fmt = vuln_import.parse(QUALYS)
    assert fmt == "qualys" and f == [{"ip": "10.1.0.3", "hostname": "db3.example", "cve": "CVE-2019-0708",
                                      "cves": ["CVE-2019-0708"], "cvss": 9.8, "severity": "critical", "port": 3389,
                                      "protocol": "tcp", "title": "Remote code execution", "plugin": "91234"}]
    f, _, fmt = vuln_import.parse('[{"ip": "10.0.0.9", "cvss": 5.5, "cve": "CVE-2020-1"}]')
    assert fmt == "generic" and f[0]["severity"] == "medium"
    with pytest.raises(vuln_import.VulnImportError):
        vuln_import.parse("")


def test_risk_api(client):
    flows = [{"src_ip": "10.2.0.1", "dst_ip": "10.1.0.1", "dst_port": 445, "connections": 7},
             {"src_ip": "10.0.0.1", "dst_ip": "10.1.0.1", "dst_port": 5432, "connections": 9}]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).status_code == 200
    servers = ("name,ip,environment,zone,current_subnet\nt1,10.2.0.1,test,app,10.2.0.0/24\n"
               "db1,10.1.0.1,prod,data,10.1.0.0/24\nw1,10.0.0.1,prod,dmz,10.0.0.0/24\n")
    assert client.post(f"{API}/servers/import", content=servers, headers={"content-type": "text/csv"}).status_code == 200
    r = client.post(f"{API}/risk/vulns/import", files={"file": ("nessus.csv", TENABLE, "text/csv")})
    assert r.status_code == 201 and r.json()["format"] == "tenable" and r.json()["finding_count"] == 2
    scan_id = r.json()["id"]
    assert client.post(f"{API}/risk/vulns/import", content="ip\n", headers={"content-type": "text/csv"}).json()["finding_count"] == 0

    body = client.get(f"{API}/risk").json()
    assert body["summary"]["risky_crossings"] == 1 and body["summary"]["across_environments"] == 1
    c = body["crossings"][0]
    assert c["service"] == "SMB" and c["dst_max_cvss"] == 8.1
    assert body["hosts"][0]["ip"] == "10.1.0.1" and body["hosts"][0]["cves"] == ["CVE-2024-6387"]
    assert "SMB" in client.get(f"{API}/risk/crossings.csv").text
    assert {h["ip"] for h in client.get(f"{API}/risk/vulns/hosts").json()} == {"10.1.0.1", "10.1.0.2"}

    rec = client.post(f"{API}/recommendations", json={"use_ai": False, "level": "endpoint"}).json()
    assert rec["result"]["risk"]["current_risky_crossings"] == 1
    br = client.get(f"{API}/risk/blast-radius", params={"ip": "10.2.0.1", "recommendation_id": rec["id"]}).json()
    assert br["current"]["subnet"] == "10.2.0.0/24" and br["target"] is not None
    assert br["recommendation"]["id"] == rec["id"]
    assert client.get(f"{API}/risk/blast-radius", params={"ip": "10.99.0.1"}).status_code == 404
    assert client.delete(f"{API}/risk/vulns/{scan_id}").status_code == 204
    assert client.delete(f"{API}/risk/vulns/{scan_id}").status_code == 404


def test_risky_crossings_without_infra_servers(client):
    flows = [{"src_ip": "10.1.0.1", "dst_ip": "10.2.0.1", "dst_port": 445, "connections": 5},
             {"src_ip": "10.9.0.1", "dst_ip": "10.2.0.1", "dst_port": 3389, "connections": 7}]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).status_code in (200, 201)
    assert client.put(f"{API}/core-services", json={"ips": ["10.9.0.1"], "role": "jump"}).json()["updated"] == 1
    full = client.get(f"{API}/risk").json()
    assert {c["src"] for c in full["crossings"]} == {"10.1.0.1", "10.9.0.1"} and full["infra"]["hidden_crossings"] == 0
    body = client.get(f"{API}/risk", params={"infra": "hide"}).json()
    assert [c["src"] for c in body["crossings"]] == ["10.1.0.1"]
    assert body["infra"] == {"hidden_servers": 1, "hidden_crossings": 1, "hidden_msdtc": 0}
    assert body["summary"]["risky_crossings"] == 1 and body["summary"]["risky_connections"] == 5
    assert body["hosts"] == full["hosts"]  # scores still count the infra traffic
    assert "10.9.0.1" in client.get(f"{API}/risk/crossings.csv").text
    assert "10.9.0.1" not in client.get(f"{API}/risk/crossings.csv", params={"infra": "hide"}).text
    assert client.get(f"{API}/risk", params={"infra": "x"}).status_code == 422


def test_risky_crossings_by_type(client):
    ips = {"env": "10.2.0.1", "zone": "10.3.0.1", "same": "10.4.0.1", "bare": "10.5.0.1"}
    flows = [{"src_ip": ip, "dst_ip": "10.1.0.1", "dst_port": 445, "connections": 5} for ip in (*ips.values(), "8.8.8.8")]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).status_code in (200, 201)
    servers = ("name,ip,environment,zone,current_subnet\ndb,10.1.0.1,prod,data,10.1.0.0/24\n"
               "env,10.2.0.1,test,app,10.2.0.0/24\nzone,10.3.0.1,prod,app,10.3.0.0/24\n"
               "same,10.4.0.1,prod,data,10.4.0.0/24\nbare,10.5.0.1,prod,,10.5.0.0/24\n")
    assert client.post(f"{API}/servers/import", content=servers, headers={"content-type": "text/csv"}).status_code == 200

    def get(crosses):
        body = client.get(f"{API}/risk", params={"crosses": crosses}).json()
        return {c["src"] for c in body["crossings"]}, body

    everything, full = get("")
    assert everything == {*ips.values(), "8.8.8.8"} and full["crosses"]["hidden_crossings"] == 0
    assert full["crosses"]["types"] == {"external": 1, "environment": 1, "zone": 2, "subnet_unzoned": 1, "subnet": 1}
    # a subnet border inside one zone is all that goes; a missing zone is not taken for the same zone
    seen, body = get("external,environment,zone,subnet_unzoned")
    assert seen == everything - {ips["same"]} and body["crosses"] == {**full["crosses"], "hidden_crossings": 1}
    assert body["summary"]["risky_crossings"] == 4 and body["summary"]["by_service"]["SMB"]["flows"] == 4
    assert body["hosts"] == full["hosts"]
    assert get("subnet")[0] == {ips["same"]} and get("zone")[0] == {ips["env"], ips["zone"]}
    assert get("subnet")[1]["summary"]["across_zones"] == 2  # counts per border do not follow the filter
    csv = client.get(f"{API}/risk/crossings.csv", params={"crosses": "zone"}).text
    assert ips["zone"] in csv and ips["same"] not in csv
    assert client.get(f"{API}/risk", params={"crosses": "vlan"}).status_code == 422
    assert client.get(f"{API}/risk/crossings.csv", params={"crosses": "vlan"}).status_code == 422
