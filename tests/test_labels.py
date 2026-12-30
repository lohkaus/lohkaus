"""Key/value labels: model, suggestions, CMDB import, API and label-based rule output."""

from __future__ import annotations

import json

from lohkaus.analysis import firewall
from lohkaus.analysis import labels as core
from lohkaus.analysis.optimizer import recommend

API = "/api/v1"


def test_effective_labels_merge_builtin_and_tags():
    ep = {"app": "shop", "environment": "prod", "zone": "dmz", "server_type": "web",
          "tags": {"role": "frontend", "pci": True, "description": "x", "env": "ignored",
                   "lb": {"role": "vip", "names": ["a"]}, "pools": ["p1"]}}
    assert core.effective(ep, {"tier": "1", "role": "app"}) == {
        "app": "shop", "env": "prod", "pci": "true", "role": "frontend", "tier": "1", "type": "web", "zone": "dmz"}


def test_selector_matching():
    labels = {"env": "prod", "role": "db"}
    assert core.matches(labels, {"env": "prod"})
    assert core.matches(labels, {"environment": ["test", "prod"], "role": "*"})
    assert core.matches(labels, {"env": "!test"})
    assert not core.matches(labels, {"env": "prod", "zone": "*"})
    assert not core.matches(labels, {})


def test_suggestions_from_names_pattern_and_traffic():
    eps = {
        "10.0.0.1": {"hostname": "hel-prd-web01", "app": None, "external": False, "labels": {}},
        "10.0.0.2": {"hostname": "sqlsrv-tst-02.corp", "app": None, "external": False, "labels": {}},
        "10.0.0.3": {"hostname": None, "app": None, "external": False, "labels": {}},
        "10.0.0.9": {"hostname": "shop-01", "app": "shop", "external": False, "labels": {"app": "shop"}},
    }
    got = {s["ip"]: s for s in core.suggest(eps, [("10.0.0.3", "10.0.0.9", 50), ("10.0.0.3", "10.0.0.1", 2)])}
    assert got["10.0.0.1"]["labels"] == {"env": "prod", "role": "web"}
    assert got["10.0.0.2"]["labels"] == {"env": "test"}
    assert got["10.0.0.3"]["labels"] == {"app": "shop"} and got["10.0.0.3"]["sources"] == {"app": "traffic"}
    pat = r"^(?P<location>[a-z]{3})-(?P<env>[a-z]+)-(?P<role>[a-z]+)\d*"
    got = {s["ip"]: s for s in core.suggest(eps, [], pattern=pat, sources=["naming"])}
    assert got["10.0.0.1"]["labels"] == {"location": "hel", "env": "prd", "role": "web"}
    assert "10.0.0.2" not in got


def test_cmdb_rows_servicenow_columns():
    rows, errors = core.cmdb_rows([
        {"name": "web01", "ip_address": "10.0.0.1", "u_tier": "frontend", "location.display_value": "Helsinki",
         "sys_id": "abc", "used_for": "Production", "support_group": "web-team"},
        {"foo": "bar"},
    ])
    assert rows == [{"row": 1, "ips": ["10.0.0.1"], "hostname": "web01",
                     "labels": {"tier": "frontend", "location": "Helsinki", "env": "Production", "owner": "web-team"}}]
    assert errors == ["row 2: no IP address or host name"]


def test_label_policy_renders_apps_instead_of_addresses():
    def app(name, zone, n=2):
        return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "zone": zone,
                "endpoint_count": n, "ips": [f"10.{len(name)}.0.{i}" for i in range(n)], "labels": {"app": name, "zone": zone}}
    g = {"nodes": [app("web", "dmz"), app("db", "data")],
         "edges": [{"source": "app:web", "target": "app:db", "connections": 10, "bytes": 1, "actions": ["allow"],
                    "services": [{"protocol": "tcp", "port": 5432, "connections": 10}]}]}
    res = recommend(g, [{"name": "z", "kind": "zone_isolation", "params": {"zones": []}}])
    sub = {s["name"]: s for s in res["subnets"]}
    assert all(s["labels"]["app"] in s["applications"] for s in sub.values())
    allow = [r for r in res["firewall_rules"] if r["action"] == "allow"]
    assert allow[0]["src_selector"] == {"apps": ["web"]} and allow[0]["dst_selector"] == {"apps": ["db"]}
    policy = json.loads(firewall.render(res["firewall_rules"], "labels"))
    rule = policy["rules"][0]
    assert rule["consumers"]["labels"] == [{"app": "web"}] and rule["providers"]["labels"] == [{"app": "db"}]
    assert rule["services"] == [{"protocol": "tcp", "port": 5432}]
    assert policy["rules"][-1]["consumers"] == {"scope": "any"}


def _seed(client):
    flows = [{"src_ip": "10.0.0.3", "dst_ip": "10.0.0.9", "dst_port": 443, "connections": 40},
             {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.9", "dst_port": 443, "connections": 5}]
    assert client.post(f"{API}/flows/import", json={"source": "fw", "flows": flows}).status_code == 200
    servers = "name,ip,application,environment\nhel-prd-web01,10.0.0.1,,\nshop-01,10.0.0.9,shop,prod\n"
    r = client.post(f"{API}/servers/import", content=servers, headers={"content-type": "text/csv"})
    assert r.status_code == 200, r.text


def test_labels_api_set_suggest_apply_import_and_filter(client):
    _seed(client)
    keys = {k["key"]: k for k in client.get(f"{API}/labels").json()["keys"]}
    assert keys["app"]["builtin"] and keys["app"]["values"] == [{"value": "shop", "count": 1}]

    r = client.put(f"{API}/labels", json={"ips": ["10.0.0.9", "10.9.9.9"], "set": {"tier": "frontend", "zone": "dmz"}})
    assert r.json() == {"matched": 1, "updated": 1, "missing": ["10.9.9.9"]}
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.0.9"}).json()["items"][0]
    assert ep["labels"]["tier"] == "frontend" and ep["zone"] == "dmz"
    assert client.put(f"{API}/labels", json={"ips": ["10.0.0.9"], "set": {"bad key!": "x"}}).status_code == 422

    sug = {s["ip"]: s for s in client.post(f"{API}/labels/suggest", json={}).json()["items"]}
    assert sug["10.0.0.1"]["labels"] == {"env": "prod", "role": "web", "app": "shop"}
    assert sug["10.0.0.1"]["sources"]["app"] == "traffic"
    assert sug["10.0.0.3"]["labels"] == {"app": "shop"}
    assert client.post(f"{API}/labels/suggest", json={"pattern": "(unnamed)"}).status_code == 422
    r = client.post(f"{API}/labels/apply", json={"items": [{"ip": "10.0.0.3", "labels": {"app": "shop"}},
                                                           {"ip": "10.0.0.1", "labels": {"env": "prod", "role": "web"}}]})
    assert r.json()["updated"] == 2
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.0.3"}).json()["items"][0]
    assert ep["application"] == "shop"

    cmdb = json.dumps({"result": [{"name": "hel-prd-web01.corp", "ip_address": "", "u_location": "hel",
                                   "sys_id": "1"}, {"name": "ghost", "ip_address": "10.7.7.7"}]})
    r = client.post(f"{API}/labels/import", content=cmdb, headers={"content-type": "application/json"}).json()
    assert r["matched"] == 1 and r["unmatched"] == 1 and r["keys"] == {"location": 1}

    hits = client.get(f"{API}/endpoints", params=[("label", "role=web"), ("label", "location=hel")]).json()
    assert [e["ip"] for e in hits["items"]] == ["10.0.0.1"]
    assert client.get(f"{API}/endpoints", params={"label": "nokey"}).status_code == 422
    r = client.put(f"{API}/labels", json={"ips": ["10.0.0.1"], "remove": ["location", "env"]})
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.0.1"}).json()["items"][0]
    assert "location" not in ep["labels"] and ep["environment"] is None


def test_cmdb_import_creates_missing_servers(client):
    _seed(client)
    assert client.post(f"{API}/mappings", json={"cidr": "10.8.0.0/24", "is_subnet": True}).status_code in (200, 201)
    cmdb = ("Name;IP Address;Application;Environment;Location\r\n"
            "shop-01;10.0.0.9;shop;prod;hel\r\n"
            "crm-01;10.8.0.1, 10.8.0.2;crm;test;tku\r\n"
            "crm-02;;crm;prod;tku\r\n"
            "crm-03;10.8.0.300;crm;prod;tku\r\n").encode("utf-8-sig")
    post = {"content": cmdb, "headers": {"content-type": "text/csv"}}

    r = client.post(f"{API}/labels/import", **post).json()
    assert (r["rows"], r["created"], r["matched"], r["unmatched"]) == (4, 0, 1, 3)
    assert client.get(f"{API}/endpoints", params={"q": "10.8.0."}).json()["total"] == 0

    r = client.post(f"{API}/labels/import", params={"create_missing": "true"}, **post).json()
    assert (r["created"], r["matched"], r["updated"], r["unmatched"]) == (2, 1, 0, 2)
    assert r["unmatched_examples"] == ["crm-02", "crm-03"]
    assert r["errors"] == ["crm-03: invalid IP address '10.8.0.300'"]
    items = client.get(f"{API}/endpoints", params={"q": "10.8.0."}).json()["items"]
    assert sorted(e["ip"] for e in items) == ["10.8.0.1", "10.8.0.2"]
    for e in items:
        assert (e["hostname"], e["application"], e["environment"], e["labels"]["location"], e["current_subnet"],
                e["external"]) == ("crm-01", "crm", "test", "tku", "10.8.0.0/24", False)

    r = client.post(f"{API}/labels/import", params={"create_missing": "true"}, **post).json()
    assert (r["created"], r["matched"], r["updated"]) == (0, 3, 0)


def test_cmdb_import_same_short_name_does_not_hide_a_new_server(client):
    _seed(client)
    r = client.post(f"{API}/labels/import", params={"create_missing": "true"}, headers={"content-type": "text/csv"},
                    content="name,ip,location\nshop-01.test.corp,10.8.0.5,tku\n").json()
    assert (r["created"], r["matched"]) == (1, 0)
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.0.9"}).json()["items"][0]
    assert "location" not in ep["labels"]


def test_cmdb_import_preview_skip_and_ignored_addresses(client):
    _seed(client)
    before = client.get(f"{API}/endpoints", params={"limit": 1000}).json()
    cmdb = ("name,ip,location,application,u_description\nshop-01,10.0.0.9,hel,portal,x\nnew-01,10.8.0.5,tku,,\n"
            "off-01,0.0.0.0,tku,,\noff-02,169.254.3.4,tku,,\n")
    post = lambda **params: client.post(f"{API}/labels/import", params={"create_missing": True, **params},  # noqa: E731
                                        headers={"content-type": "text/csv"}, content=cmdb).json()
    r = post(dry_run=True)
    assert (r["created"], r["updated"], r["unmatched"], r["ignored_ips"]) == (1, 1, 2, 2)
    assert r["new_applications"] == ["portal"]
    by_ip = {c["ip"]: c for c in r["changes"]}
    assert by_ip["10.0.0.9"]["action"] == "update"
    assert {"field": "location", "old": None, "new": "hel"} in by_ip["10.0.0.9"]["fields"]
    assert next(f for f in by_ip["10.0.0.9"]["fields"] if f["field"] == "app")["new"] == "portal"
    assert by_ip["10.8.0.5"]["fields"] == [{"field": "name", "old": None, "new": "new-01"},
                                           {"field": "location", "old": None, "new": "tku"}]
    assert client.get(f"{API}/endpoints", params={"limit": 1000}).json() == before
    r = post(skip_existing=True)
    assert (r["created"], r["matched"], r["updated"], r["skipped"]) == (1, 0, 0, 1)
    items = {e["ip"]: e for e in client.get(f"{API}/endpoints", params={"limit": 1000}).json()["items"]}
    assert len(items) == before["total"] + 1 and "location" not in items["10.0.0.9"]["labels"]
    assert post()["updated"] == 1
    assert post(dry_run=True)["changes"] == []


def test_cmdb_import_choose_between_repeated_rows(client):
    _seed(client)
    cmdb = ("name,ip,location\nshop-01,10.0.0.9,hel\nshop-01,,tku\nnew-01,10.8.0.5,hel\nnew-02,10.8.0.5,tku\n"
            "same,10.8.0.6,hel\nsame,10.8.0.6,hel\n")
    post = lambda rows="", **params: client.post(f"{API}/labels/import", params={"create_missing": True, **params},  # noqa: E731
                                                 files={"file": ("c.csv", cmdb.encode())}, data={"rows": rows})
    r = post(dry_run=True).json()
    assert (r["rows"], r["created"], r["updated"], r["repeated_rows"]) == (6, 2, 1, 3)
    rep = {x["ip"]: x for x in r["repeated"]}
    assert {ip: (x["action"], [y["row"] for y in x["rows"]]) for ip, x in rep.items()} == {
        "10.0.0.9": ("update", [1, 2]), "10.8.0.5": ("create", [3, 4])}
    assert rep["10.8.0.5"]["rows"][1] == {"row": 4, "name": "new-02", "fields": [
        {"field": "name", "old": None, "new": "new-02"}, {"field": "location", "old": None, "new": "tku"}]}
    assert post("10.8.0.5=1").status_code == 422
    assert post("10.0.0.9=1 10.8.0.5=4").status_code == 200
    items = {e["ip"]: e for e in client.get(f"{API}/endpoints", params={"limit": 1000}).json()["items"]}
    assert items["10.0.0.9"]["labels"]["location"] == "hel"
    assert (items["10.8.0.5"]["hostname"], items["10.8.0.5"]["labels"]["location"]) == ("new-02", "tku")


def test_domain_from_tag_host_name_or_application(client):
    from lohkaus.analysis.labels import domain_from_name

    assert domain_from_name("WEB01.Corp.Example.com.") == "corp.example.com"
    assert [domain_from_name(x) for x in ("web01", "web01.local", "10.0.0.1", None)] == [None] * 4

    csv = ("name,fqdn,ip,domain\nweb01.corp.example.com,,10.7.0.1,\nweb02,web02.corp.example.com,10.7.0.2,\n"
           "web03.corp.example.com,,10.7.0.3,LAB.example.com\nweb04,,10.7.0.4,\n")
    r = client.post("/api/v1/servers/import?format=csv", content=csv, headers={"Content-Type": "text/csv"})
    assert r.status_code == 200, r.text
    eps = {e["ip"]: e for e in client.get("/api/v1/endpoints").json()["items"]}
    assert [eps[f"10.7.0.{i}"]["domain"] for i in (1, 2, 3, 4)] == [
        "corp.example.com", "corp.example.com", "lab.example.com", None]

    url = f"/api/v1/endpoints/{eps['10.7.0.1']['id']}"
    out = client.patch(url, json={"domain": "Other.example.com"}).json()
    assert out["domain"] == out["tags"]["domain"] == "other.example.com"
    assert client.patch(url, json={"domain": None}).json()["domain"] == "corp.example.com"
    hits = client.get("/api/v1/endpoints", params={"label": "domain=corp.example.com"}).json()
    assert {e["ip"] for e in hits["items"]} == {"10.7.0.1", "10.7.0.2"}

    cmdb = "name,ip_address,os_domain\nweb04,10.7.0.4,corp.example.com\n"
    assert client.post("/api/v1/labels/import?format=csv", content=cmdb,
                       headers={"Content-Type": "text/csv"}).json()["updated"] == 1
    eps = {e["ip"]: e for e in client.get("/api/v1/endpoints").json()["items"]}
    assert eps["10.7.0.4"]["domain"] == "corp.example.com"
