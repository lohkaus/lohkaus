"""Internet exposure: InternetDB / scan / DNSDumpster import, NAT, mapping to load balancer rules."""
from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from lohkaus.analysis.exposure import analyze, probe_verdict
from lohkaus.analysis.exposure_import import (
    ExposureError,
    detect_kind,
    parse_exposure,
)
from lohkaus.analysis.loadbalancers import parse_lb
from lohkaus.models import DnsRecord

FIX = Path(__file__).parent / "fixtures"
EX = FIX / "exposure"
API = "/api/v1/exposure"


def text(name: str) -> str:
    return (EX / name).read_text()


def fixture_data() -> dict[str, list]:
    out = {}
    for f in ("internetdb.json", "scan.ndjson", "dnsdumpster_example.com.json"):
        kind, recs, warnings, _ = parse_exposure(text(f))
        assert not warnings
        out[kind] = recs
    return out


def lbs():
    return [{"id": 1, "name": "adc", "vendor": "netscaler",
             "parsed": parse_lb((FIX / "loadbalancers" / "netscaler_ns.conf").read_text())}]


# --------------------------------------------------------------------------- parsing
@pytest.mark.parametrize("name,kind", [("internetdb.json", "internetdb"), ("scan.ndjson", "scan"),
                                       ("dnsdumpster_example.com.json", "dns")])
def test_detect(name, kind):
    assert detect_kind(text(name)) == kind


def test_internetdb_formats():
    one = '{"cpes": [], "hostnames": ["a.example.com"], "ip": "8.8.8.8", "ports": [53, 443], "tags": [], "vulns": []}'
    kind, recs, _, fmt = parse_exposure(one)
    assert kind == "internetdb" and recs == [{"ip": "8.8.8.8", "ports": [53, 443], "hostnames": ["a.example.com"],
                                              "cpes": [], "tags": [], "vulns": []}]
    nd = one + "\n" + '{"detail": "No information available"}\n' + one.replace("443", "853")
    _, recs, _, _ = parse_exposure(nd, "internetdb")
    assert recs[0]["ports"] == [53, 443, 853]  # merged per ip
    _, recs, _, fmt = parse_exposure("ip,ports\n1.1.1.1,\"53,443\"\n", "internetdb")
    assert fmt == "csv" and recs[0]["ports"] == [53, 443]
    with pytest.raises(ExposureError):
        parse_exposure('{"detail": "No information available"}', "internetdb")


def test_dnsdumpster():
    _, recs, _, fmt = parse_exposure(text("dnsdumpster_example.com.json"))
    by = {(r["fqdn"], r["type"]): r for r in recs}
    assert fmt == "dnsdumpster" and len(recs) == 11
    shop = by[("shop.example.com", "a")]
    assert shop["ips"] == ["94.237.10.10"] and shop["ptr"] == "edge1.example.com" and shop["asn"] == "EXAMPLE-NET"
    assert shop["banners"]["https"]["names"] == ["shop.example.com", "www.shop.example.com"]
    assert by[("mail.example.com", "mx")]["ips"] == ["94.237.10.30"] and ("ns1.example.net", "ns") in by


def test_dns_csv_and_list():
    _, recs, _, fmt = parse_exposure("Host,IP,Type\nwww.example.org,93.184.215.14,A\nbad name,1.2.3.4,A\n")
    assert fmt == "csv" and [(r["fqdn"], r["ips"]) for r in recs] == [("www.example.org", ["93.184.215.14"])]
    kind, recs, _, fmt = parse_exposure("a.example.org\nb.example.org 1.2.3.4\n# comment\n")
    assert (kind, fmt) == ("dns", "text") and recs[1]["ips"] == ["1.2.3.4"]


def test_scan_httpx():
    line = json.dumps({"timestamp": "2026-12-20T06:00:00Z", "url": "https://94.237.10.10:443", "input": "94.237.10.10",
                       "host": "94.237.10.10", "port": "443", "scheme": "https", "status_code": 200,
                       "title": "Example Shop", "webserver": "nginx",
                       "tls": {"subject_cn": "shop.example.com", "subject_an": ["shop.example.com", "*.example.com"]}})
    kind, recs, _, fmt = parse_exposure(line)
    assert (kind, fmt) == ("scan", "httpx")
    assert recs == [{"ip": "94.237.10.10", "port": 443, "scheme": "https", "probe": "ip-host", "status": 200,
                     "server": "nginx", "title": "Example Shop", "location": None,
                     "tls_names": ["shop.example.com", "*.example.com"], "error": None}]


NMAP = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV --script http-title,ssl-cert -oX - 94.237.10.0/28">
<host><status state="up"/><address addr="94.237.10.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/>
  <script id="http-title" output="Did not follow redirect to https://shop.example.com/"><elem key="redirect_url">https://shop.example.com/</elem></script></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/>
  <script id="http-title" output="Example Shop"><elem key="title">Example Shop</elem></script>
  <script id="ssl-cert" output="Subject: commonName=shop.example.com&#xa;Subject Alternative Name: DNS:shop.example.com, DNS:www.shop.example.com">
    <table key="subject"><elem key="commonName">shop.example.com</elem></table></script></port>
<port protocol="tcp" portid="8080"><state state="closed"/><service name="http-proxy"/></port>
</ports></host></nmaprun>"""


def test_scan_nmap():
    kind, recs, _, fmt = parse_exposure(NMAP)
    assert (kind, fmt) == ("scan", "nmap")
    by = {r["port"]: r for r in recs}
    assert set(by) == {80, 443}
    assert by[80]["status"] == 302 and by[80]["location"] == "https://shop.example.com/" and by[80]["scheme"] == "http"
    assert by[443]["scheme"] == "https" and by[443]["status"] == 200 and by[443]["title"] == "Example Shop"
    assert by[443]["tls_names"] == ["shop.example.com", "www.shop.example.com"] and by[443]["server"] == "nginx"
    with pytest.raises(ExposureError):
        parse_exposure('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', "scan")


def test_scan_csv_and_verdicts():
    _, recs, _, fmt = parse_exposure("ip,port,scheme,probe,status,title\n94.237.10.10,443,https,no-host,403,x\n"
                                     "94.237.10.10,80,http,ip,,\n")
    assert fmt == "csv" and [r["probe"] for r in recs] == ["no-host", "ip-host"]
    assert [probe_verdict(r) for r in recs] == ["forbidden", "no-response"]
    assert probe_verdict({"status": 200}) == "serves" and probe_verdict({"status": 301}) == "redirect"
    assert probe_verdict({"status": 421}) == "rejected" and probe_verdict({"status": 401}) == "auth"
    assert probe_verdict({"status": None, "title": "x"}) == "serves"  # nmap: a title without a status


def test_unknown_format():
    with pytest.raises(ExposureError):
        parse_exposure("hello world!\n")
    with pytest.raises(ExposureError):
        parse_exposure("{}", "nope")


# --------------------------------------------------------------------------- analysis
def test_analysis_maps_to_lb_rules():
    d = fixture_data()
    res = analyze(d["internetdb"], d["scan"], d["dns"], lbs(), [], {"10.10.0.11": {"app": "web-shop"}}, [])
    nat = {n["public_ip"]: n for n in res["nat"]}
    assert nat["94.237.10.10"]["private_ip"] == "172.16.10.10" and nat["94.237.10.10"]["kind"] == "inferred"
    assert set(nat["94.237.10.10"]["sources"]) == {"certificate", "dns", "internetdb", "redirect"}
    assert nat["94.237.10.11"]["private_ip"] == "172.16.10.11" and "94.237.10.12" not in nat  # no LB name points there
    svc = {(s["ip"], s["port"]): s for s in res["services"]}
    https = svc[("94.237.10.10", 443)]
    assert https["target"] == {"ip": "172.16.10.10", "port": 443, "via": "inferred"}
    assert [f["name"] for f in https["frontends"]] == ["cs_www_https"] and https["lb_ip_only"] == "default-pool"
    assert https["frontends"][0]["defaults"][0]["pool"] == "lb_shop"
    assert https["frontends"][0]["defaults"][0]["backend_apps"] == ["web-shop"]
    assert https["verdict"] == "serves" and "ip-only-content" in https["flags"]
    partner = svc[("94.237.10.11", 443)]
    assert partner["lb_ip_only"] == "rejected" and partner["verdict"] == "rejected"
    assert partner["leaked_names"] == ["extranet.example.com"]
    assert svc[("94.237.10.10", 22)]["flags"] == ["disabled-vs"]
    assert svc[("94.237.10.20", 3389)]["flags"] == ["unmapped"] and svc[("94.237.10.20", 3389)]["risky"] == "RDP"
    kinds = {(f["kind"], f["ip"], f["port"], f["severity"]) for f in res["findings"]}
    assert ("ip-only-content", "94.237.10.10", 443, "high") in kinds
    assert ("vulns", "94.237.10.10", None, "high") in kinds
    assert ("unmapped", "94.237.10.20", 3389, "high") in kinds
    assert ("disabled-vs", "94.237.10.10", 22, "high") in kinds
    assert ("ip-only-redirect", "94.237.10.10", 80, "low") in kinds
    names = {n["fqdn"]: n for n in res["names"]}
    assert names["shop.example.com"]["status"] == "host-rule"
    assert names["api.example.com"]["status"] == "default"  # no host rule: falls to lb_shop
    assert names["vpn.example.com"]["status"] == "no-lb"
    sev = {f["name"]: f["severity"] for f in res["findings"] if f["kind"] == "name-default-route"}
    assert sev == {"api.example.com": "medium", "www.example.com": "low"}  # www is a DNS name of the VIP in the config
    lbn = {(n["fqdn"], n["vip"]): n for n in res["lb_names"]}
    assert lbn[("shop.example.com", "172.16.10.10")]["publicly_known"]
    assert lbn[("shop.example.com", "172.16.10.10")]["exposed_via"] == ["94.237.10.10"]
    assert not lbn[("*.cms.example.com", "172.16.10.10")]["publicly_known"]
    assert res["summary"]["ip_only"] == 3 and res["summary"]["lb_names_public"] == 7


def test_explicit_nat_and_direct_vip():
    d = fixture_data()
    nat = [{"id": 1, "public_ip": "94.237.10.12", "public_port": None, "private_ip": "172.16.10.12",
            "private_port": None, "description": None}]
    res = analyze(d["internetdb"], d["scan"], d["dns"], lbs(), nat, {}, [])
    s = next(s for s in res["services"] if s["ip"] == "94.237.10.12")
    assert s["target"]["via"] == "nat" and s["frontends"][0]["name"] == "cs_www_http"
    assert next(n for n in res["names"] if n["fqdn"] == "status.example.com")["status"] == "default"
    # a VIP that is itself public needs no NAT (Azure public IP frontends)
    az = parse_lb((FIX / "loadbalancers" / "azure_lb_appgw_frontdoor.json").read_text())
    vip = next(v.vip for v in az.virtual_servers if v.vip == "20.50.60.70")
    res = analyze([{"ip": vip, "ports": [443], "hostnames": [], "cpes": [], "tags": [], "vulns": []}], [], [],
                  [{"id": 2, "name": "az", "vendor": "azure", "parsed": az}], [], {}, [])
    s = res["services"][0]
    assert s["target"]["via"] == "direct" and s["frontends"]


def test_observed_inbound_and_ambiguous_nat():
    d = fixture_data()
    flows = [{"src_ip": "8.8.8.8", "dst_ip": "172.16.10.10", "dst_port": 443, "action": "allow", "connections": 7},
             {"src_ip": "10.0.0.1", "dst_ip": "172.16.10.10", "dst_port": 443, "action": "allow", "connections": 5}]
    res = analyze(d["internetdb"], d["scan"], d["dns"], lbs(), [], {}, flows)
    s = next(s for s in res["services"] if (s["ip"], s["port"]) == ("94.237.10.10", 443))
    assert s["observed"] == {"allow": 7}  # internal clients don't count
    # portal.example.com has host rules on two VIPs: a public IP known only by that name can't be inferred
    res = analyze([], [], [{"fqdn": "portal.example.com", "type": "a", "ips": ["94.237.10.99"]}], lbs(), [], {}, [])
    n = res["nat"][0]
    assert n["ambiguous"] and {c["vip"] for c in n["candidates"]} == {"172.16.10.10", "172.16.10.12"}
    assert any(f["kind"] == "nat-ambiguous" for f in res["findings"])


# --------------------------------------------------------------------------- API
def test_api_flow(client, session):
    assert client.get(API).json()["summary"]["services"] == 0
    r = client.post("/api/v1/loadbalancers/import",
                    files={"file": ("ns.conf", (FIX / "loadbalancers" / "netscaler_ns.conf").read_bytes())})
    assert r.status_code == 201
    ids = []
    for f in ("internetdb.json", "scan.ndjson", "dnsdumpster_example.com.json"):
        r = client.post(f"{API}/import", files={"file": (f, (EX / f).read_bytes())})
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])
    r = client.post(f"{API}/import?kind=dns&name=raw", content=b"extra.example.com 94.237.10.10\n")
    assert r.status_code == 201 and r.json()["name"] == "raw"
    assert client.post(f"{API}/import", content=b"???").status_code == 422
    assert client.post(f"{API}/import", content=b"").status_code == 422
    assert len(client.get(f"{API}/imports").json()) == 4
    assert client.get(f"{API}/imports/{ids[0]}").json()["records"][0]["ip"] == "94.237.10.10"
    by_name = {i["name"]: i for i in client.get(f"{API}/imports").json()}
    assert by_name["raw"]["ranges"] == ["94.237.10.10"]
    assert all(i["ranges"] for i in by_name.values())
    r = client.post(f"{API}/nat/import", content=(EX / "nat.csv").read_bytes())
    assert r.json() == {"written": 1, "errors": 0, "messages": []}
    assert client.post(f"{API}/nat", json={"public_ip": "1.2.3", "private_ip": "10.0.0.1"}).status_code == 422
    n = client.post(f"{API}/nat", json={"public_ip": "94.237.10.20", "public_port": 8443, "private_ip": "10.9.0.5",
                                        "private_port": 443}).json()
    a = client.get(API).json()
    assert a["summary"]["load_balancers"] == 1 and len(a["imports"]) == 4
    svc = {(s["ip"], s["port"]): s for s in a["services"]}
    assert svc[("94.237.10.12", 80)]["target"]["via"] == "nat"
    assert svc[("94.237.10.20", 8443)]["target"] == {"ip": "10.9.0.5", "port": 443, "via": "nat", "nat_id": n["id"]}
    assert svc[("94.237.10.20", 3389)]["target"]["ip"] is None  # port specific NAT doesn't cover other ports
    assert "94.237.10.10:443 serves content" in client.get(f"{API}/findings.csv").text
    assert "cs_www_https" in client.get(f"{API}/services.csv").text
    r = client.post(f"{API}/apply", json={"dns_records": True, "accept_nat": True}).json()
    assert r["nat_added"] == 2 and r["dns_records"] >= 10
    assert session.scalar(select(DnsRecord).where(DnsRecord.fqdn == "vpn.example.com")).origin == "public-dns"
    assert {x["public_ip"] for x in client.get(f"{API}/nat").json()} >= {"94.237.10.10", "94.237.10.11"}
    assert client.post(f"{API}/apply", json={"dns_records": False, "accept_nat": True}).json()["nat_added"] == 0
    assert client.delete(f"{API}/nat/{n['id']}").status_code == 204
    assert client.delete(f"{API}/imports/{ids[1]}").status_code == 204
    assert client.get(API).json()["summary"]["ip_only"] == 0  # scan gone
    assert client.delete(f"{API}/imports/{ids[1]}").status_code == 404


def test_fetch_disabled(client):
    assert client.post(f"{API}/fetch/internetdb", json={"ips": ["8.8.8.8"]}).status_code == 403
    assert client.post(f"{API}/fetch/dnsdumpster", json={"domain": "example.com"}).status_code == 403
    assert client.get("/api/v1/auth/me").json()["features"]["exposure_fetch"] is False


def test_fetch(client, monkeypatch):
    import lohkaus.api.exposure as ex

    monkeypatch.setenv("LOHKAUS_EXPOSURE_FETCH", "1")
    monkeypatch.setenv("LOHKAUS_DNSDUMPSTER_API_KEY", "k")
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((str(req.url), req.headers.get("x-api-key")))
        if req.url.host == "internetdb.shodan.io":
            ip = req.url.path.strip("/")
            if ip == "8.8.4.4":
                return httpx.Response(404, json={"detail": "No information available"})
            return httpx.Response(200, json={"ip": ip, "ports": [443], "hostnames": [], "cpes": [], "tags": [],
                                             "vulns": []})
        return httpx.Response(200, text=text("dnsdumpster_example.com.json"))

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(ex.httpx, "Client", lambda **kw: real_client(transport=transport, **kw))
    monkeypatch.setattr(ex.httpx, "get", lambda url, **kw: real_client(transport=transport).get(url, **kw))
    r = client.post(f"{API}/fetch/internetdb", json={"ips": ["8.8.8.8", "8.8.4.4", "10.0.0.1"]})
    assert r.status_code == 201, r.text
    assert r.json()["record_count"] == 1 and r.json()["queried"] == 2  # private addresses are never sent
    assert r.json()["ranges"] == ["8.8.4.4", "8.8.8.8", "10.0.0.1"]  # what was asked, also addresses without data
    assert client.post(f"{API}/fetch/internetdb", json={"ips": ["8.0.0.0/8"]}).status_code == 422
    r = client.post(f"{API}/fetch/dnsdumpster", json={"domain": "example.com"})
    assert r.status_code == 201 and r.json()["record_count"] == 11
    assert ("https://api.dnsdumpster.com/domain/example.com", "k") in seen
    assert client.post(f"{API}/fetch/dnsdumpster", json={"domain": "../etc"}).status_code == 422
    # no ips: every public address known to the view
    r = client.post(f"{API}/fetch/internetdb", json={})
    assert r.status_code == 201 and r.json()["queried"] == 7  # 8.8.8.8 + the six DNSDumpster addresses
    assert len(r.json()["ranges"]) <= 7
    assert client.get("/api/v1/auth/me").json()["features"]["dnsdumpster_fetch"] is True


# --------------------------------------------------------------------------- scanner script
def test_exposure_scan_script(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    try:
        import exposure_scan
    finally:
        sys.path.pop(0)

    hosts: list = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hosts.append(self.headers.get("Host"))
            body = b"<html><title>Default site</title></html>"
            self.send_response(200)
            self.send_header("Server", "test")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    out = tmp_path / "scan.ndjson"
    try:
        assert exposure_scan.main(["127.0.0.1", "-p", f"{port},1", "-o", str(out), "-t", "2"]) == 0
    finally:
        srv.shutdown()
    recs = [json.loads(x) for x in out.read_text().splitlines()]
    assert {r["probe"] for r in recs} == {"no-host", "ip-host"} and all(r["port"] == port for r in recs)
    assert all(r["status"] == 200 and r["title"] == "Default site" and r["server"] == "test" for r in recs)
    assert set(hosts) == {None, "127.0.0.1"}
    kind, parsed, _, _ = parse_exposure(out.read_text())
    assert kind == "scan" and len(parsed) == 2


# --------------------------------------------------------------------------- vulnerability status
def test_vuln_links_and_marks_in_analysis():
    d = fixture_data()
    res = analyze(d["internetdb"], [], [], [], [], {}, [])
    v = {x["cve"]: x for x in res["vulns"]}
    assert v["CVE-2023-4966"]["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2023-4966"
    assert v["CVE-2023-4966"]["status"] == "open" and res["summary"]["vulns"] == 2
    f = next(f for f in res["findings"] if f["kind"] == "vulns")
    assert f["links"]["CVE-2023-3519"].endswith("/CVE-2023-3519")

    marks = {("94.237.10.10", "CVE-2023-4966"): {"status": "solved", "note": "patched", "marked_by": "a@x",
                                                  "marked_at": "2026-01-01T00:00:00Z"}}
    res = analyze(d["internetdb"], [], [], [], [], {}, [], marks)
    f = next(f for f in res["findings"] if f["kind"] == "vulns")
    assert f["vulns"] == ["CVE-2023-3519"] and "1 more marked" in f["detail"]
    assert res["vulns"][0]["cve"] == "CVE-2023-3519"  # open first
    assert res["summary"]["vulns"] == 1 and res["summary"]["vulns_solved"] == 1
    marks[("94.237.10.10", "CVE-2023-3519")] = {"status": "risk_accepted", "note": "WAF"}
    res = analyze(d["internetdb"], [], [], [], [], {}, [], marks)
    assert not any(f["kind"] == "vulns" for f in res["findings"])
    assert res["summary"]["vulns_risk_accepted"] == 1


def test_vuln_url():
    from lohkaus.analysis.exposure import vuln_url

    assert vuln_url("cve-2021-44228") == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert vuln_url("GHSA-xxxx") is None and vuln_url("CVE-2021-1\"><script>") is None


def test_api_vuln_marks(client, session):
    from lohkaus.models import AuditLog

    client.post(f"{API}/import", files={"file": ("internetdb.json", (EX / "internetdb.json").read_bytes())})
    ip = "94.237.10.10"
    r = client.put(f"{API}/vulns", json={"items": [{"ip": ip, "cve": "cve-2023-4966", "status": "solved",
                                                    "note": "patched to 14.1-8.50"}]})
    assert r.status_code == 200, r.text
    m = r.json()[0]
    assert m["cve"] == "CVE-2023-4966" and m["status"] == "solved" and m["marked_by"] and m["marked_at"]
    bad = {"items": [{"ip": ip, "cve": "CVE-2023-3519", "status": "risk_accepted"}]}
    assert client.put(f"{API}/vulns", json=bad).status_code == 422  # reason required
    bad["items"][0]["status"] = "ignored"
    assert client.put(f"{API}/vulns", json=bad).status_code == 422
    r = client.put(f"{API}/vulns", json={"items": [{"ip": ip, "cve": "CVE-2023-3519", "status": "risk-accepted",
                                                    "note": "only reachable through the WAF"}]})
    assert r.json()[0]["status"] == "risk_accepted"
    a = client.get(API).json()
    v = {x["cve"]: x for x in a["vulns"]}
    assert v["CVE-2023-4966"]["note"] == "patched to 14.1-8.50" and v["CVE-2023-3519"]["status"] == "risk_accepted"
    assert a["summary"]["vulns"] == 0 and not any(f["kind"] == "vulns" for f in a["findings"])
    csv_text = client.get(f"{API}/vulns.csv").text
    assert "risk_accepted" in csv_text and "nvd.nist.gov" in csv_text
    r = client.put(f"{API}/vulns", json={"items": [{"ip": ip, "cve": "CVE-2023-3519", "status": "open"}]})
    assert r.json()[0]["marked_by"] is None
    assert client.get(API).json()["summary"]["vulns"] == 1
    actions = [x.action for x in session.scalars(select(AuditLog))]
    assert actions.count("exposure.vulns.mark") == 3


def test_collapse_ips():
    from lohkaus.api.exposure import collapse_ips

    ips = [f"94.237.10.{n}" for n in range(256)] + ["8.8.8.8", "2001:db8::1", "bad", "10.0.0.0/30", "10.0.0.4/30"]
    assert collapse_ips(ips) == ["8.8.8.8", "10.0.0.0/29", "94.237.10.0/24", "2001:db8::1"]
