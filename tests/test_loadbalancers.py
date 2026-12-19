"""Load balancer / reverse proxy config import, DNS name mapping and two-leg flow analysis."""
from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest
from sqlalchemy import select

from netflowviz.analysis.lb_analysis import analyze, dns_map, host_match, resolve
from netflowviz.analysis.loadbalancers import LbError, ParsedLb, detect_vendor, parse_lb
from netflowviz.analysis.loadbalancers.common import irule_routes, ns_conditions
from netflowviz.models import DnsRecord, Endpoint
from netflowviz.sample import load_sample

FIX = Path(__file__).parent / "fixtures" / "loadbalancers"
API = "/api/v1/loadbalancers"


def fixture(name: str) -> str:
    return (FIX / name).read_text()


def vs(parsed, name):
    return next(v for v in parsed.virtual_servers if v.name == name)


# --------------------------------------------------------------------------- detection
@pytest.mark.parametrize("name,vendor", [
    ("netscaler_ns.conf", "netscaler"), ("f5_bigip.conf", "f5"), ("f5_icontrol.json", "f5"), ("f5_as3.json", "f5"),
    ("avi_export.json", "avi"), ("azure_lb_appgw_frontdoor.json", "azure"),
])
def test_detect_vendor(name, vendor):
    assert detect_vendor(fixture(name)) == vendor
    assert parse_lb(fixture(name)).vendor == vendor


def test_unknown_format():
    with pytest.raises(LbError):
        parse_lb("hello world\n")
    with pytest.raises(LbError):
        parse_lb("x", vendor="haproxy")
    with pytest.raises(LbError):
        parse_lb("add lb vserver x HTTP 1.2.3.4 80", vendor="avi")  # Avi needs JSON


def test_roundtrip_dict():
    p = parse_lb(fixture("netscaler_ns.conf"))
    q = ParsedLb.from_dict(p.to_dict())
    assert q.to_dict() == p.to_dict()


# --------------------------------------------------------------------------- expressions
def test_netscaler_expressions():
    hosts, paths = ns_conditions('HTTP.REQ.HOSTNAME.SERVER.SET_TEXT_MODE(IGNORECASE).EQ("Shop.Example.com") && '
                                 'HTTP.REQ.URL.PATH.STARTSWITH("/api") || CLIENT.SSL.CLIENT_HELLO.SNI.EQ("b.example.com")')
    assert hosts == ["shop.example.com", "b.example.com"] and paths == ["/api*"]
    hosts, _ = ns_conditions('HTTP.REQ.HEADER("Host").ENDSWITH(".example.org")')
    assert hosts == ["*.example.org"]
    hosts, _ = ns_conditions('HTTP.REQ.HOSTNAME.CONTAINS_ANY("ps")', {"ps": ["a.example.com", "b"]})
    assert hosts == ["*a.example.com*", "*b*"]
    assert host_match("*.example.org", "www.example.org") and not host_match("*.example.org", "example.org")


def test_irule_routes():
    rule = """when HTTP_REQUEST {
      if { [HTTP::host] equals "a.example.com" } { pool pa } elseif { [HTTP::uri] starts_with "/x" } { pool px }
      switch -glob [string tolower [HTTP::host]] { "b.example.com" - "c.example.com" { pool pb } default { pool pd } }
    }"""
    routes = irule_routes(rule, "r")
    assert [(r.hosts, r.paths, r.pool) for r in routes] == [
        (["a.example.com"], [], "pa"), ([], ["/x*"], "px"), (["b.example.com", "c.example.com"], [], "pb")]


# --------------------------------------------------------------------------- NetScaler
def test_netscaler_content_switching():
    p = parse_lb(fixture("netscaler_ns.conf"))
    assert p.device == "adc-dmz-01" and not p.warnings
    assert p.snat == ["172.16.10.10", "172.16.10.11", "172.16.10.12"]  # SNIPs, not the VIP-type address
    cs = vs(p, "cs_www_https")
    assert (cs.vip, cs.ports, cs.kind, cs.default_vserver) == ("172.16.10.10", [443], "cs", "lb_shop")
    assert [r.name for r in cs.routes] == ["cspol_api", "cspol_shop", "cspol_portal", "cspol_cms"]  # by priority
    api = cs.routes[0]
    assert api.hosts == ["shop.example.com"] and api.paths == ["/api/*"] and api.vserver == "lb_api"
    assert cs.routes[1].hosts == ["shop.example.com", "www.shop.example.com"]
    assert cs.routes[3].vserver == "lb_legacy_cms"  # -targetLBVserver on the bind
    assert vs(p, "cs_partner_https").routes[0].hosts == ["partners.example.com", "b2b.example.com"]  # patset
    assert vs(p, "cs_www_http").routes[0].hosts == ["portal.example.com"]  # classic -domain
    lb = vs(p, "lb_shop")
    assert lb.vip is None and lb.default_pool == "lb_shop"
    assert [(m.ip, m.port) for m in p.pools["lb_shop"].members][:2] == [("10.10.0.11", 8080), ("10.10.0.13", 8080)]
    cms = p.pools["lb_legacy_cms"].members[0]
    assert cms.fqdn == "legacy-cms.corp.example.com" and cms.ip is None and not cms.enabled
    assert not vs(p, "lb_ssh_bastion").enabled
    assert ("www.example.com", "172.16.10.10", "gslb") in [(d.fqdn, d.ip, d.origin) for d in p.dns]
    assert ("portal.example.com", "172.16.10.12", "dns-record") in [(d.fqdn, d.ip, d.origin) for d in p.dns]


def test_netscaler_usip_and_netprofile():
    text = """add server s1 10.0.0.1
add service svc1 s1 HTTP 80 -usip YES
add lb vserver lb1 HTTP 10.9.9.1 80
bind lb vserver lb1 svc1
add netProfile np1 -srcIP 10.9.9.200
add server s2 10.0.0.2
add serviceGroup sg2 TCP
bind serviceGroup sg2 s2 *
add lb vserver lb2 TCP 10.9.9.2 * -netProfile np1
bind lb vserver lb2 sg2
"""
    p = parse_lb(text)
    assert vs(p, "lb1").snat_mode == "none"
    lb2 = vs(p, "lb2")
    assert lb2.snat_mode == "pool" and lb2.snat == ["10.9.9.200"] and lb2.ports == []
    assert p.pools["lb2"].members[0].port is None  # same as the frontend port


# --------------------------------------------------------------------------- F5
def test_f5_tmsh():
    p = parse_lb(fixture("f5_bigip.conf"))
    assert p.device == "bigip-int-01.example.com"
    assert p.snat == ["10.50.0.5", "10.50.0.4"]
    www = vs(p, "/Common/vs_www_https")
    assert (www.vip, www.ports, www.default_pool, www.snat_mode) == ("10.50.0.10", [443], "/Common/app_pool", "auto")
    routes = [(r.hosts, r.paths, r.pool) for r in www.routes]
    assert (["api.example.com"], [], "/Common/api_pool") in routes
    assert (["www.example.com"], ["/static*", "/images*"], "/Common/static_pool") in routes
    assert (["reports.example.com", "bi.example.com"], [], "/Common/api_pool") in routes  # iRule switch
    ldap = vs(p, "/Common/vs_ldaps")
    assert ldap.vip == "10.50.0.11" and ldap.snat == ["10.50.0.200", "10.50.0.201"] and ldap.snat_mode == "pool"
    assert not vs(p, "/Common/vs_dns").enabled and vs(p, "/Common/vs_dns").protocol == "udp"
    assert [m.enabled for m in p.pools["/Common/app_pool"].members] == [True, False]
    assert [(m.ip, m.port) for m in p.pools["/Common/static_pool"].members] == [("10.50.3.31", 80)]
    assert any("legacy_pool" in w for w in p.warnings) and any("missing_pool" in w for w in p.warnings)


def test_f5_icontrol_and_as3():
    p = parse_lb(fixture("f5_icontrol.json"))
    shop = vs(p, "/Common/vs_shop")
    assert shop.vip == "192.0.2.80" and p.snat == ["10.60.0.5"]
    assert [(r.hosts, r.paths, r.pool) for r in shop.routes] == [
        (["shop.example.net"], ["/checkout*"], "/Common/checkout_pool"), (["*.m.example.net"], [], "/Common/checkout_pool")]
    assert [(m.ip, m.port, m.enabled) for m in p.pools["/Common/shop_pool"].members] == [
        ("10.60.0.11", 8080, True), ("10.60.0.12", 8080, False)]
    a = parse_lb(fixture("f5_as3.json"))
    blog = vs(a, "/Tenant_Web/App_Blog/vs_blog")
    assert (blog.vip, blog.ports, blog.snat) == ("198.51.100.20", [443], ["10.70.0.250"])
    assert blog.routes[0].hosts == ["media.example.org"] and blog.routes[0].pool == "/Tenant_Web/App_Blog/media_pool"
    assert vs(a, "/Tenant_Web/App_Blog/vs_blog_redirect").ports == [80]


# --------------------------------------------------------------------------- Avi
def test_avi():
    p = parse_lb(fixture("avi_export.json"))
    shop = vs(p, "vs-shop")
    assert (shop.vip, shop.ports, shop.snat, shop.default_pool) == ("10.80.0.10", [443, 80], ["10.80.0.250"], "pool-shop")
    assert shop.hostnames == ["shop.example.com", "www.example.com"]
    assert [(r.hosts, r.paths, r.pool) for r in shop.routes] == [
        (["shop.example.com"], ["/api*"], "pool-api"), (["*.app.example.com"], [], "poolgroup:pg-bluegreen")]
    assert [m.ip for m in p.pools["poolgroup:pg-bluegreen"].members] == ["10.80.3.11", "10.80.3.21"]
    parent = vs(p, "vs-sni-parent")
    assert parent.routes[0].hosts == ["hr.example.com"] and parent.routes[0].vserver == "vs-hr"
    assert vs(p, "vs-dns").protocol == "udp" and not vs(p, "vs-dns").enabled
    assert [(d.fqdn, d.ip) for d in p.dns] == [("shop.example.com", "10.80.0.10"), ("www.example.com", "10.80.0.10")]
    fe = {f["name"]: f for f in resolve(p)}
    assert "vs-hr" not in fe  # only reached through the SNI parent
    assert fe["vs-sni-parent"]["entries"][0]["chain"] == ["vs-sni-parent", "vs-hr"]
    assert fe["vs-sni-parent"]["entries"][0]["members"][0]["ip"] == "10.80.4.11"


# --------------------------------------------------------------------------- Azure
def test_azure():
    p = parse_lb(fixture("azure_lb_appgw_frontdoor.json"))
    sql = vs(p, "ilb-sql/lbr-sql-1433")
    assert (sql.vip, sql.ports, sql.snat_mode) == ("10.90.3.10", [1433], "none")
    assert [m.ip for m in p.pools[sql.default_pool].members] == ["10.90.3.11", "10.90.3.12"]  # NIC references
    assert vs(p, "ilb-sql/lbr-ha-ports").ports == []  # HA ports
    nat = vs(p, "ilb-sql/nat/nat-rdp-sql01")
    assert [(m.ip, m.port) for m in p.pools[nat.default_pool].members] == [("10.90.3.11", 3389)]
    www = vs(p, "agw-web/lst-www")
    assert www.vip == "20.50.60.70" and www.hostnames == ["www.contoso.com", "contoso.com"]
    assert www.snat == ["10.90.1.0/24"]  # gateway subnet
    assert [(m.ip, m.port) for m in p.pools[www.default_pool].members] == [("10.90.2.12", 8443), ("10.90.2.11", 8443)]
    assert www.routes[0].paths == ["/api/*"]
    assert [m.fqdn for m in p.pools[www.routes[0].pool].members] == ["api-internal.contoso.local", None]
    intra = vs(p, "agw-web/lst-intranet")
    assert (intra.vip, intra.ports, intra.hostnames) == ("10.90.1.10", [80], ["intranet.contoso.local"])
    afd = vs(p, "afd-global/ep-contoso/route-shop")
    assert afd.vip is None and afd.kind == "frontdoor" and afd.snat == ["AzureFrontDoor.Backend"]
    assert afd.hostnames == ["ep-contoso-abc123.z01.azurefd.net", "shop.contoso.com"]
    assert [(m.ip, m.fqdn, m.port) for m in p.pools[afd.default_pool].members] == [
        ("20.50.60.70", None, 443), (None, "contosostatic.z6.web.core.windows.net", 443)]
    assert ("contoso-web.westeurope.cloudapp.azure.com", "20.50.60.70") in [(d.fqdn, d.ip) for d in p.dns]


# --------------------------------------------------------------------------- DNS map
def test_dns_map_netscaler():
    rows = dns_map(parse_lb(fixture("netscaler_ns.conf")))
    by = {(r["fqdn"], r["vip"], tuple(r["ports"]), tuple(r["paths"])): r for r in rows}
    api = by[("shop.example.com", "172.16.10.10", (443,), ("/api/*",))]
    assert api["chain"] == ["cs_www_https", "lb_api"] and api["members"][0] == "10.10.0.17:443"
    shop = by[("shop.example.com", "172.16.10.10", (443,), ())]
    assert shop["pool"] == "lb_shop" and shop["origin"] == "route" and shop["listed_in_dns"]
    # a DNS record without a host condition on the VIP goes to the content switch's default target
    www = by[("www.example.com", "172.16.10.10", (443,), ())]
    assert www["origin"] == "dns" and www["chain"] == ["cs_www_https", "lb_shop"]
    assert by[("*", "172.16.10.12", (80,), ())]["pool"] == "lb_shop"
    cms = by[("*.cms.example.com", "172.16.10.10", (443,), ())]
    assert cms["members"] == ["legacy-cms.corp.example.com:80"] and not cms["enabled"]


# --------------------------------------------------------------------------- analysis
def _flow(src, dst, port, conns=1, proto="tcp", action="allow"):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto, "action": action,
            "connections": conns, "bytes": conns * 100}


def test_analyze_two_legs():
    p = parse_lb(fixture("f5_bigip.conf"))
    eps = {"10.50.1.11": {"app": "app"}, "10.50.1.12": {"app": "app"}, "10.50.2.21": {"app": "api"},
           "10.50.2.22": {"app": "api"}, "10.50.3.31": {"app": "static"}, "10.50.4.41": {"app": "ldap"},
           "10.1.0.5": {"app": "crm"}, "10.50.0.11": {"app": None}}
    flows = [_flow("10.1.0.5", "10.50.0.10", 443, 10), _flow("10.1.0.6", "10.50.0.10", 443, 5),
             _flow("10.50.0.4", "10.50.1.11", 8443, 7), _flow("10.50.0.5", "10.50.2.21", 8080, 4),
             _flow("10.9.9.9", "10.50.1.11", 8443, 99),  # not from a SNAT address: not the back leg
             _flow("10.1.0.5", "10.50.0.10", 22, 2, action="deny"), _flow("10.1.0.5", "10.50.0.10", 8080, 3),
             _flow("10.1.0.7", "10.50.0.11", 636, 6), _flow("10.50.0.200", "10.50.4.41", 636, 6)]
    r = analyze(p, eps, flows)
    fe = {f["name"]: f for f in r["frontends"]}
    www = fe["/Common/vs_www_https"]
    assert www["front"]["connections"] == 15 and www["client_count"] == 2
    assert www["back"]["connections"] == 11  # app_pool 7 + api_pool 4, the 99 from 10.9.9.9 excluded
    assert www["backend_apps"] == ["api", "app", "static"] and www["status"] == "ok"
    assert fe["/Common/vs_dns"]["status"] == "disabled"
    ldap = fe["/Common/vs_ldaps"]
    assert ldap["back"]["connections"] == 6 and ldap["entries"][0]["back"]["exact"]
    assert r["unmatched"] == [{"vip": "10.50.0.10", "protocol": "tcp", "port": 8080, "action": "allow",
                               "connections": 3, "sources": 1}]  # the deny is filtered by action=allow
    sugg = {s["ip"]: s for s in r["suggestions"] if s["role"] == "vip"}
    assert sugg["10.50.0.11"]["suggested_app"] == "ldap"  # VIP serving one app
    assert sugg["10.50.0.10"]["suggested_app"] is None  # shared VIP
    front = [x for x in r["rules"] if x["leg"] == "front" and "/Common/vs_ldaps" in x["frontends"]][0]
    assert front["sources"] == ["10.1.0.7"] and front["destinations"] == ["10.50.0.11"] and front["ports"] == [636]
    back = [x for x in r["rules"] if x["leg"] == "back" and x["pool"] == "/Common/ldap_pool"][0]
    assert back["sources"] == ["10.50.0.200", "10.50.0.201"] and back["destinations"] == ["10.50.4.41"]
    e2e = [x for x in r["e2e"] if x["frontend"] == "/Common/vs_www_https"]
    assert {x["client"] for x in e2e} == {"crm", "10.1.0.6"} and e2e[0]["backend_apps"] == ["api", "app", "static"]


def test_analyze_client_ip_kept():
    p = parse_lb(fixture("azure_lb_appgw_frontdoor.json"))
    flows = [_flow("10.1.1.1", "10.90.3.10", 1433, 4), _flow("10.1.1.1", "10.90.3.11", 1433, 4),
             _flow("10.7.7.7", "10.90.3.12", 1433, 9)]  # not a client of the VIP
    r = analyze(p, {}, flows)
    fe = {f["name"]: f for f in r["frontends"]}["ilb-sql/lbr-sql-1433"]
    assert fe["front"]["connections"] == 4 and fe["back"]["connections"] == 4
    back = [x for x in r["rules"] if x["leg"] == "back" and "ilb-sql/lbr-sql-1433" in x["frontends"]][0]
    assert back["sources"] == ["10.1.1.1"]  # client address preserved by Azure Load Balancer


# --------------------------------------------------------------------------- API
def test_api_import_analysis_apply(client, session):
    load_sample(session, count=3000, seed=42)
    session.commit()
    r = client.post(f"{API}/import", files={"file": ("ns.conf", fixture("netscaler_ns.conf").encode())})
    assert r.status_code == 201, r.text
    cfg = r.json()
    assert cfg["vendor"] == "netscaler" and cfg["device"] == "adc-dmz-01" and cfg["virtual_server_count"] == 9
    assert client.get(API).json()[0]["id"] == cfg["id"]
    a = client.get(f"{API}/{cfg['id']}/analysis").json()
    fe = {f["name"]: f for f in a["frontends"]}
    assert fe["cs_www_https"]["front"]["connections"] > 0 and fe["cs_www_https"]["back"]["connections"] > 0
    assert set(fe["cs_www_https"]["backend_apps"]) == {"api-gateway", "web-portal", "web-shop"}
    assert any(x["client"] == "external" for x in a["e2e"])
    assert a["summary"]["names"] >= 6
    dns = client.get(f"{API}/{cfg['id']}/dns.csv")
    assert dns.status_code == 200
    rows = list(csv.DictReader(io.StringIO(dns.text)))
    assert any(row["fqdn"] == "shop.example.com" and row["vip"] == "172.16.10.10" for row in rows)
    rules = list(csv.DictReader(io.StringIO(client.get(f"{API}/{cfg['id']}/rules.csv").text)))
    assert {row["leg"] for row in rules} == {"front", "back"}
    assert client.get(f"{API}/dns").json()[0]["config_id"] == cfg["id"]

    res = client.post(f"{API}/{cfg['id']}/apply", json={"assign_vips": True, "overwrite": True}).json()
    assert res["dns_records"] >= 6 and res["endpoints_tagged"] > 0 and res["vips_assigned"] == 1
    names = {(d.fqdn, d.ip, d.origin) for d in session.scalars(select(DnsRecord))}
    assert ("shop.example.com", "172.16.10.10", "loadbalancer") in names
    session.expire_all()
    vip = session.scalar(select(Endpoint).where(Endpoint.ip == "172.16.10.11"))
    assert vip.application.name == "web-portal" and vip.tags["lb"]["role"] == "vip"
    again = client.post(f"{API}/{cfg['id']}/apply", json={}).json()
    assert again["endpoints_tagged"] == 0 and again["vips_assigned"] == 0  # idempotent

    assert client.delete(f"{API}/{cfg['id']}").status_code == 204
    assert client.get(f"{API}/{cfg['id']}").status_code == 404


def test_api_rejects_bad_input(client):
    assert client.post(f"{API}/import", content=b"").status_code == 422
    assert client.post(f"{API}/import", content=b"just text").status_code == 422
    r = client.post(f"{API}/import", params={"vendor": "f5"}, content=b"ltm pool /Common/p { }\n")
    assert r.status_code == 422 and "no virtual servers" in r.text
