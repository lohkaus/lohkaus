"""Internet egress (FQDN) view: import, classification, naming, allowlist, export, API and flag."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from netflowviz import db as dbmod
from netflowviz.analysis import egress_rules
from netflowviz.analysis.egress import Allowlist, RangeMatcher
from netflowviz.main import create_app
from netflowviz.models import FqdnFlow, Flow
from netflowviz.services.fqdn import clean_fqdn, clean_pattern, host_from_url, pattern_matches

T = "2026-12-10T10:00:00Z"


def _imp(client, flows, source="fw"):
    r = client.post("/api/v1/flows/import", json={"source": source, "flows": flows})
    assert r.status_code == 200, r.text
    return r.json()


def _dest(client, **params):
    r = client.get("/api/v1/egress/destinations", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _row(data, destination, **match):
    rows = [r for r in data["items"] if r["destination"] == destination
            and all(r.get(k) == v for k, v in match.items())]
    assert rows, f"{destination} not in {[r['destination'] for r in data['items']]}"
    return rows[0]


# --------------------------------------------------------------------------- helpers
def test_fqdn_helpers():
    assert clean_fqdn("WWW.Example.COM.") == "www.example.com"
    assert clean_fqdn("api.example.com:443") == "api.example.com"
    assert clean_fqdn("https://a.example.com/x?y") == "a.example.com"
    assert clean_fqdn("10.1.2.3") is None and clean_fqdn("localhost") is None and clean_fqdn("bad host.com") is None
    assert host_from_url("files.example.net/a/b") == "files.example.net"
    assert clean_pattern("*.Example.com") == "*.example.com"
    assert clean_pattern("203.0.113.7") == "203.0.113.7/32"
    assert clean_pattern("any") == "*"
    with pytest.raises(ValueError):
        clean_pattern("not a pattern!")
    assert pattern_matches("*.example.com", "a.b.example.com", None)
    assert not pattern_matches("*.example.com", "example.com", None)
    assert pattern_matches("203.0.113.0/24", None, "203.0.113.9")


def test_range_matcher_classification():
    m = RangeMatcher([{"name": "corp-public", "cidr": "85.10.20.0/24", "kind": "internal"},
                      {"name": "partner", "cidr": "145.40.12.0/24", "kind": "managed"},
                      {"name": "partner-sftp", "cidr": "145.40.12.10/32", "kind": "managed"},
                      {"name": "vpn-partner", "cidr": "10.99.0.0/16", "kind": "managed"}])
    assert m.scope("10.1.1.1") is None  # private
    assert m.scope("100.64.0.1") is None  # CGNAT
    assert m.scope("85.10.20.20") is None  # our own public range
    assert m.scope("8.8.8.8") == "internet"
    assert m.scope("145.40.12.9") == "partner"
    assert m.scope("145.40.12.10") == "partner-sftp"  # most specific wins
    assert m.scope("10.99.1.1") == "vpn-partner"  # managed beats private
    assert m.scope(None) == "internet"  # FQDN-only record


def test_allowlist_precedence():
    a = Allowlist([
        {"id": 1, "application": None, "pattern": "*.example.com", "ports": "", "action": "allow", "scope": ""},
        {"id": 2, "application": "shop", "pattern": "bad.example.com", "ports": "", "action": "deny", "scope": ""},
        {"id": 3, "application": None, "pattern": "evil.example.com", "ports": "", "action": "deny", "scope": ""},
        {"id": 4, "application": "shop", "pattern": "evil.example.com", "ports": "443", "action": "allow", "scope": ""},
        {"id": 5, "application": None, "pattern": "sftp.partner.example", "ports": "22", "action": "allow",
         "scope": "partner"},
    ])
    assert a.evaluate("shop", "internet", "api.example.com", None, 443) == ("allowed", 1)
    assert a.evaluate("shop", "internet", "bad.example.com", None, 443) == ("denied", 2)
    assert a.evaluate("crm", "internet", "bad.example.com", None, 443) == ("allowed", 1)
    assert a.evaluate("crm", "internet", "evil.example.com", None, 443) == ("denied", 3)  # deny beats allow
    assert a.evaluate("shop", "internet", "evil.example.com", None, 443) == ("allowed", 4)  # app rule beats global
    assert a.evaluate("shop", "internet", "evil.example.com", None, 80) == ("denied", 3)
    assert a.evaluate("x", "partner", "sftp.partner.example", None, 22) == ("allowed", 5)
    assert a.evaluate("x", "internet", "sftp.partner.example", None, 22) == ("unapproved", None)


# --------------------------------------------------------------------------- import + analysis
def test_fqdn_import_naming_and_no_double_count(client, session):
    _imp(client, [
        # firewall flow with SNI: counted in flows and named
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.112.6", "dst_port": 443, "dst_fqdn": "API.GitHub.com.",
         "connections": 3, "bytes": 300, "timestamp": T, "src_app": "ci"},
        # same flow key without a name: the unnamed remainder
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.112.6", "dst_port": 443, "connections": 2, "bytes": 200,
         "timestamp": T},
        # firewall-only flow to an IP that DNS evidence names
        {"src_ip": "10.0.0.5", "dst_ip": "52.1.1.1", "dst_port": 443, "timestamp": T},
        # an IP shared by two names (CDN)
        {"src_ip": "10.0.0.5", "dst_ip": "151.101.1.1", "dst_port": 443, "timestamp": T},
        # internal traffic is not egress
        {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "dst_port": 5432, "timestamp": T},
    ])
    _imp(client, [
        # proxy log: evidence only, the firewall already counted it
        {"src_ip": "10.0.0.6", "dst_ip": "93.184.216.34", "url": "https://www.example.com/a", "fqdn_only": True,
         "timestamp": T},
        # proxy log without server IP (parent proxy / application rule)
        {"src_ip": "10.0.0.6", "dst_fqdn": "updates.vendor.example", "dst_port": 443, "action": "deny",
         "timestamp": T},
    ], source="proxy")
    r = client.post("/api/v1/egress/dns/import", files={"file": ("dns.csv", b"query,answer\n"
                    b"s3.amazonaws.com,52.1.1.1\ncdn-a.example,151.101.1.1\ncdn-b.example,151.101.1.1\n")})
    assert r.json()["pairs"] == 3

    flows = session.query(Flow).all()
    assert sum(f.connections for f in flows if f.dst_ip == "140.82.112.6") == 5
    assert not any(f.dst_ip in ("93.184.216.34", "") for f in flows)  # fqdn_only / no IP: not in flows
    assert {f.fqdn for f in session.query(FqdnFlow)} == {"api.github.com", "www.example.com",
                                                          "updates.vendor.example"}

    d = _dest(client)
    gh = _row(d, "api.github.com")  # 3 named + the 2 unnamed connections, named by the observed name/IP pair
    assert (gh["connections"], gh["resolved_by"], gh["application"], gh["port"]) == (5, "observed", "ci", 443)
    s3 = _row(d, "s3.amazonaws.com")
    assert s3["resolved_by"] == "dns" and s3["dst_ips"] == ["52.1.1.1"]
    cdn = _row(d, "151.101.1.1")
    assert cdn["fqdn"] is None and cdn["dns_names"] == ["cdn-a.example", "cdn-b.example"]
    assert _row(d, "www.example.com")["port"] == 443  # port from the https URL
    upd = _row(d, "updates.vendor.example")
    assert upd["dst_ip_count"] == 0 and "blocked" in upd["flags"] and upd["scope"] == "internet"
    assert not any(r["destination"] == "10.0.0.9" for r in d["items"])
    assert d["summary"]["by_status"]["unapproved"] == d["summary"]["destinations"] == len(d["items"])

    # filters
    assert {r["destination"] for r in _dest(client, flag="ip_only")["items"]} == {"151.101.1.1"}
    assert [r["destination"] for r in _dest(client, q="vendor")["items"]] == ["updates.vendor.example"]
    assert _dest(client, source="proxy")["summary"]["destinations"] == 2


def test_ranges_rules_and_export(client):
    _imp(client, [
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.112.6", "dst_port": 443, "dst_fqdn": "api.github.com",
         "src_app": "ci", "timestamp": T},
        {"src_ip": "10.0.0.5", "dst_ip": "85.10.20.7", "dst_port": 443, "dst_fqdn": "portal.ourcorp.example",
         "src_app": "ci", "timestamp": T},
        {"src_ip": "10.0.0.7", "dst_ip": "145.40.12.10", "dst_port": 22, "dst_fqdn": "sftp.partner.example",
         "src_app": "billing", "timestamp": T},
        {"src_ip": "10.0.0.7", "dst_ip": "145.40.12.50", "dst_port": 8443, "src_app": "billing", "timestamp": T},
    ])
    assert client.post("/api/v1/egress/ranges", json={"name": "internet", "cidr": "1.0.0.0/8"}).status_code == 422
    assert client.post("/api/v1/egress/ranges", json={"name": "x", "cidr": "nope"}).status_code == 422
    r = client.post("/api/v1/egress/ranges", json={"name": "ourcorp", "cidr": "85.10.20.0/24"})
    assert r.status_code == 201 and r.json()["kind"] == "internal"
    pid = client.post("/api/v1/egress/ranges", json={"name": "partner", "cidr": "145.40.12.0/24",
                                                    "kind": "managed"}).json()["id"]
    d = _dest(client)
    assert {r["destination"]: r["scope"] for r in d["items"]} == {
        "api.github.com": "internet", "sftp.partner.example": "partner", "145.40.12.50": "partner"}
    assert d["summary"]["scopes"] == ["internet", "partner"]

    res = client.post("/api/v1/egress/rules/bulk", json={"rules": [
        {"application": "ci", "pattern": "*.github.com", "ports": "443"},
        {"application": "billing", "pattern": "sftp.partner.example", "ports": [22], "scope": "partner"},
        {"application": "billing", "pattern": "145.40.12.50", "ports": "8443"},
        {"application": "billing", "pattern": "sftp.partner.example", "ports": "22", "scope": "partner"},
        {"pattern": "pastebin.com", "action": "deny"},
    ]}).json()
    assert (res["created"], res["skipped"]) == (4, 1)
    assert client.post("/api/v1/egress/rules", json={"pattern": "bad pattern"}).status_code == 422
    assert client.post("/api/v1/egress/rules", json={"pattern": "a.example", "ports": "99999"}).status_code == 422
    d = _dest(client)
    assert {r["status"] for r in d["items"]} == {"allowed"}

    rid = res["rules"][0]["id"]
    assert client.patch(f"/api/v1/egress/rules/{rid}", json={"action": "deny"}).json()["action"] == "deny"
    assert _row(_dest(client), "api.github.com")["status"] == "denied"
    client.patch(f"/api/v1/egress/rules/{rid}", json={"action": "allow"})

    for fmt in egress_rules.FORMATS:
        r = client.get("/api/v1/egress/export", params={"format": fmt})
        assert r.status_code == 200 and r.text, fmt
        assert "attachment" in r.headers["content-disposition"]
    az = json.loads(client.get("/api/v1/egress/export", params={"format": "azure"}).text)
    rules = [rule for c in az["properties"]["ruleCollections"] for rule in c["rules"]]
    app_rule = next(r for r in rules if r.get("targetFqdns") == ["*.github.com"])
    assert app_rule["protocols"] == [{"protocolType": "Https", "port": 443}]
    assert app_rule["sourceAddresses"] == ["10.0.0.5/32"]
    sftp = next(r for r in rules if r.get("destinationFqdns") == ["sftp.partner.example"])
    assert sftp["ruleType"] == "NetworkRule" and sftp["destinationPorts"] == ["22"]
    assert az["properties"]["ruleCollections"][0]["action"]["type"] == "Deny"  # deny first
    pan = client.get("/api/v1/egress/export", params={"format": "paloalto"}).text
    assert 'list [ "*.github.com" ]' in pan and "set address nfv-dst-sftp.partner.example fqdn sftp.partner.example" in pan
    forti = client.get("/api/v1/egress/export", params={"format": "fortigate"}).text
    assert 'set fqdn "*.github.com"' in forti and "set action deny" in forti
    squid = client.get("/api/v1/egress/export", params={"format": "squid"}).text
    assert "dstdomain .github.com" in squid and squid.rstrip().endswith("http_access deny all")
    assert squid.index("http_access deny nfv_001_dst") < squid.index("http_access allow")
    assert client.get("/api/v1/egress/export", params={"format": "nope"}).status_code == 422

    assert client.delete(f"/api/v1/egress/rules/{rid}").status_code == 204
    assert client.delete(f"/api/v1/egress/ranges/{pid}").status_code == 204
    assert _row(_dest(client), "sftp.partner.example")["scope"] == "internet"


def test_dns_import_formats(client):
    text = b"Dec 19 10:00:00 dns1 dnsmasq[9]: reply mail.example.com is 192.0.2.25\nsoftware.example.org 198.51.100.4\n"
    assert client.post("/api/v1/egress/dns/import", content=text).json()["pairs"] == 2
    nd = b'{"name": "a.example.com", "answer": ["203.0.113.1", "203.0.113.2"], "timestamp": "2026-12-01T00:00:00Z"}\n' \
         b'{"name": "b.example.com", "answer": "alias.example.net"}\n'
    res = client.post("/api/v1/egress/dns/import", content=nd).json()
    assert res["pairs"] == 2  # the CNAME-only answer has no IP
    lst = client.get("/api/v1/egress/dns", params={"fqdn": "a.example"}).json()
    assert lst["total"] == 2 and {r["ip"] for r in lst["items"]} == {"203.0.113.1", "203.0.113.2"}
    assert client.post("/api/v1/egress/dns/import", content=b"  ").status_code == 422
    assert client.delete("/api/v1/egress/dns").status_code == 204
    assert client.get("/api/v1/egress/dns").json()["total"] == 0


def test_fqdn_only_record_validation(client):
    res = _imp(client, [{"src_ip": "10.0.0.1"}, {"src_ip": "10.0.0.1", "dst_fqdn": "not a name"},
                        {"src_ip": "10.0.0.1", "url": "https://ok.example.com"}])
    assert (res["imported"], res["failed"]) == (1, 2)


def test_sample_data_has_egress(session):
    from netflowviz.analysis.egress import analyze
    from netflowviz.sample import load_sample

    out = load_sample(session, count=500)
    assert out["egress"]["failed"] == 0
    d = analyze(session)
    names = {r["destination"] for r in d["items"]}
    assert {"login.microsoftonline.com", "pastebin.com", "sftp.partner-pay.example"} <= names
    assert _row(d, "sftp.partner-pay.example")["scope"] == "payment-partner"
    assert "new" in _row(d, "pastebin.com")["flags"]
    assert "new" not in _row(d, "login.microsoftonline.com")["flags"]


# --------------------------------------------------------------------------- roles + feature flag
def test_ranges_need_admin_rules_need_analyst(client, monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_API_KEY", "secret")  # anonymous = viewer
    assert client.get("/api/v1/egress/ranges").status_code == 200
    assert client.post("/api/v1/egress/rules", json={"pattern": "a.example.com"}).status_code == 401
    assert client.post("/api/v1/egress/ranges", json={"name": "x", "cidr": "1.2.3.0/24"},
                       headers={"X-API-Key": "secret"}).status_code == 201

    from netflowviz.auth import required_role
    assert required_role("POST", "/api/v1/egress/ranges") == "admin"
    assert required_role("PATCH", "/api/v1/egress/ranges/1") == "admin"
    assert required_role("POST", "/api/v1/egress/rules") == "analyst"
    assert required_role("POST", "/api/v1/egress/dns/import") == "analyst"
    assert required_role("GET", "/api/v1/egress/destinations") == "viewer"


def test_feature_flag_off_hides_api(tmp_path, monkeypatch):
    monkeypatch.delenv("NETFLOWVIZ_API_KEY", raising=False)
    monkeypatch.setenv("NETFLOWVIZ_EGRESS_ENABLED", "0")
    app = create_app(f"sqlite:///{tmp_path / 'off.db'}")
    try:
        with TestClient(app) as c:
            assert c.get("/api/v1/egress/destinations").status_code == 404
            assert c.get("/api/v1/auth/me").json()["features"] == {"egress": False}
    finally:
        dbmod._engine.dispose()


def test_feature_flag_on_by_default(client):
    assert client.get("/api/v1/auth/me").json()["features"] == {"egress": True}


# --------------------------------------------------------------------------- categories
def test_categorizer_builtin_custom_and_specificity():
    from netflowviz.analysis.egress_categories import Categorizer, clean_category_pattern, clean_name, expand

    c = Categorizer([{"name": "partners", "pattern": "github.com"}, {"name": "vpn", "pattern": "145.40.0.0/16"},
                     {"name": "sub-only", "pattern": "*.corp.example"}])
    assert c.categorize("outlook.office365.com") == ("microsoft-365", "builtin")
    assert c.categorize("api.github.com") == ("partners", "custom")  # custom beats built-in
    assert c.categorize("time.cloudflare.com")[0] == "time-sync"  # more specific than cloudflare.com (cdn)
    assert c.categorize("cloudflare.com")[0] == "cdn"
    assert c.categorize("corp.example") == ("uncategorized", None)  # *. = subdomains only
    assert c.categorize("a.corp.example")[0] == "sub-only"
    assert c.categorize(None, "145.40.1.1") == ("vpn", "custom")
    assert c.categorize("notgithub.com")[0] == "uncategorized"
    assert clean_name("Business Partners") == "business-partners"
    with pytest.raises(ValueError):
        clean_name("uncategorized")
    with pytest.raises(ValueError):
        clean_category_pattern("not valid!")
    assert expand("paste-sites", [])[:2] == ["pastebin.com", "*.pastebin.com"]
    assert expand("mine", [{"name": "mine", "pattern": "a.example"}]) == ["a.example", "*.a.example"]


def test_category_filter_rules_and_export(client):
    _imp(client, [
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.112.6", "dst_port": 443, "dst_fqdn": "api.github.com",
         "src_app": "ci", "timestamp": T},
        {"src_ip": "10.0.0.5", "dst_ip": "52.1.1.9", "dst_port": 443, "dst_fqdn": "www.dropbox.com",
         "src_app": "ci", "timestamp": T},
        {"src_ip": "10.0.0.5", "dst_ip": "52.1.1.10", "dst_port": 443, "dst_fqdn": "api.logistics.example",
         "src_app": "ci", "timestamp": T},
    ])
    d = _dest(client)
    assert {r["destination"]: r["category"] for r in d["items"]} == {
        "api.github.com": "code-repository", "www.dropbox.com": "file-sharing",
        "api.logistics.example": "uncategorized"}
    assert "file-sharing" in d["summary"]["categories"]

    r = client.post("/api/v1/egress/categories", json={"name": "Partners", "pattern": "logistics.example"})
    assert r.status_code == 201 and r.json()["name"] == "partners"
    assert client.post("/api/v1/egress/categories", json={"name": "partners", "pattern": "logistics.example"}).status_code == 409
    assert client.post("/api/v1/egress/categories", json={"name": "x", "pattern": "bad pattern"}).status_code == 422
    bulk = client.post("/api/v1/egress/categories/bulk", json={"categories": [
        {"name": "partners", "pattern": "logistics.example"}, {"name": "partners", "pattern": "*.freight.example"}]})
    assert bulk.json() == {"created": 1, "skipped": 1}
    cats = client.get("/api/v1/egress/categories").json()
    assert "partners" in cats["names"] and "microsoft-365" in cats["builtin"] and len(cats["custom"]) == 2

    d = _dest(client, category="partners")
    assert [r["destination"] for r in d["items"]] == ["api.logistics.example"]
    assert _row(d, "api.logistics.example")["category_source"] == "custom"
    assert [c["category"] for c in d["summary"]["by_category"]] == sorted(
        ["partners", "file-sharing", "code-repository"])  # equal connections -> by name
    assert [r["destination"] for r in _dest(client, q="file-shar")["items"]] == ["www.dropbox.com"]

    client.post("/api/v1/egress/rules/bulk", json={"rules": [
        {"pattern": "category:file-sharing", "action": "deny"},
        {"application": "ci", "pattern": "Category:Partners", "ports": "443"},
    ]})
    assert client.post("/api/v1/egress/rules", json={"pattern": "category:bad name!"}).status_code == 422
    d = _dest(client)
    assert _row(d, "www.dropbox.com")["status"] == "denied"
    assert _row(d, "api.logistics.example")["status"] == "allowed"
    assert _row(d, "api.github.com")["status"] == "unapproved"

    squid = client.get("/api/v1/egress/export", params={"format": "squid"}).text
    assert ".dropbox.com" in squid and ".logistics.example" in squid and ".freight.example" in squid
    az = json.loads(client.get("/api/v1/egress/export", params={"format": "azure"}).text)
    fqdns = [f for c in az["properties"]["ruleCollections"] for r in c["rules"] for f in r.get("targetFqdns", [])]
    assert "*.dropbox.com" in fqdns and "logistics.example" in fqdns

    cid = cats["custom"][0]["id"]
    assert client.patch(f"/api/v1/egress/categories/{cid}", json={"description": "x"}).json()["description"] == "x"
    assert client.delete(f"/api/v1/egress/categories/{cid}").status_code == 204
