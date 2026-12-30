from __future__ import annotations

import json

import pytest

from lohkaus import __version__
from lohkaus.sample import generate_records, load_sample

API = "/api/v1"

FLOWS = [
    {"src_ip": "172.16.0.10", "dst_ip": "10.0.1.5", "dst_port": 8080, "protocol": "tcp", "action": "allow",
     "bytes": 1000, "packets": 10, "timestamp": "2026-03-01T10:00:00Z", "src_app": "web", "dst_app": "api",
     "src_hostname": "web01", "dst_hostname": "api01", "src_zone": "dmz", "dst_zone": "app",
     "device": "fw1", "rule": "allow-web", "application_hint": "web-browsing"},
    {"src_ip": "10.0.1.5", "dst_ip": "10.0.2.7", "dst_port": 5432, "protocol": 6, "action": "accept",
     "bytes": 500, "timestamp": "2026-03-01T11:00:00Z", "dst_app": "db"},
    {"src_ip": "10.0.1.5", "dst_ip": "10.0.2.7", "dst_port": 5432, "protocol": "TCP", "action": "permit",
     "bytes": 500, "timestamp": "2026-03-02T11:00:00Z"},
    {"src_ip": "8.8.4.4", "dst_ip": "172.16.0.10", "dst_port": 22, "protocol": "tcp", "action": "drop"},
    {"src_ip": "10.0.9.9", "dst_ip": "10.0.2.7", "dst_port": 5432, "protocol": "tcp"},
    {"src_ip": "10.0.1.5", "dst_ip": "10.0.1.6", "dst_port": 8080, "protocol": "tcp", "dst_app": "api"},
]


def do_import(client, flows=FLOWS, source="fw1"):
    r = client.post(f"{API}/flows/import", json={"source": source, "source_kind": "paloalto", "flows": flows})
    assert r.status_code == 200, r.text
    return r.json()


def test_health_and_index(client):
    assert client.get(f"{API}/health").json() == {"status": "ok", "version": __version__}
    r = client.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert client.get("/openapi.json").status_code == 200


def test_import_json_and_list(client):
    res = do_import(client)
    assert res["received"] == 6 and res["imported"] == 6 and res["failed"] == 0 and res["source"] == "fw1"
    body = client.get(f"{API}/flows").json()
    assert body["total"] == 5  # two 5432 records aggregated
    top = body["items"][0]
    assert set(top) >= {"id", "source", "src_ip", "dst_ip", "protocol", "dst_port", "action", "connections",
                        "bytes", "packets", "first_seen", "last_seen", "device", "rule", "src_zone", "dst_zone",
                        "application_hint", "src_app", "dst_app"}
    agg = client.get(f"{API}/flows", params={"src": "10.0.1.5", "port": 5432}).json()["items"][0]
    assert agg["connections"] == 2 and agg["bytes"] == 1000 and agg["dst_app"] == "db" and agg["src_app"] == "api"
    assert agg["first_seen"].startswith("2026-03-01T11:00:00") and agg["first_seen"].endswith("+00:00")
    assert agg["last_seen"].startswith("2026-03-02T11:00:00")

    imports = client.get(f"{API}/imports").json()
    assert imports[0]["source"] == "fw1" and imports[0]["received"] == 6
    sources = client.get(f"{API}/sources").json()
    assert sources[0]["name"] == "fw1" and sources[0]["kind"] == "paloalto" and sources[0]["flow_count"] == 5


def test_flow_filters_and_pagination(client):
    do_import(client)
    get = lambda **p: client.get(f"{API}/flows", params=p).json()  # noqa: E731
    assert get(action="deny")["total"] == 1
    assert get(action="drop")["total"] == 1
    assert get(ip="172.16.0.10")["total"] == 2
    assert get(dst="10.0.2.7")["total"] == 2
    assert get(src="10.0.1.*")["total"] == 2
    assert get(protocol="6")["total"] == 5
    assert get(application="db")["total"] == 2
    assert get(application="web")["total"] == 2
    assert get(source="fw1")["total"] == 5 and get(source="nope")["total"] == 0
    page1, page2 = get(limit=2, offset=0), get(limit=2, offset=2)
    assert page1["total"] == 5 and len(page1["items"]) == 2 and len(page2["items"]) == 2
    assert not {i["id"] for i in page1["items"]} & {i["id"] for i in page2["items"]}
    by_bytes = get(sort="bytes")["items"]
    assert by_bytes[0]["bytes"] >= by_bytes[1]["bytes"]
    assert client.get(f"{API}/flows", params={"sort": "bogus"}).status_code == 422


def test_import_reports_invalid_records(client):
    res = do_import(client, [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
        {"src_ip": "999.1.1.1", "dst_ip": "10.0.0.2"},
        {"dst_ip": "10.0.0.2"},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "bytes": "lots"},
    ])
    assert res["received"] == 4 and res["imported"] == 1 and res["failed"] == 3
    assert len(res["errors"]) == 3 and all(e.startswith("record ") for e in res["errors"])


def test_reimport_aggregates(client):
    do_import(client)
    do_import(client)
    item = client.get(f"{API}/flows", params={"src": "10.0.1.5", "port": 5432}).json()["items"][0]
    assert item["connections"] == 4 and item["bytes"] == 2000
    assert client.get(f"{API}/flows").json()["total"] == 5


def test_import_file_csv_multipart_and_raw(client):
    csv_text = (
        "src_ip,dst_ip,dst_port,protocol,action,bytes,timestamp,extra_column\n"
        "10.0.0.1,10.0.0.2,443,6,accept,100,2026-01-01T00:00:00Z,x\n"
        "10.0.0.1,10.0.0.2,443,tcp,allow,50,2026-01-02T00:00:00Z,y\n"
        "10.0.0.3,bad-ip,443,tcp,allow,50,,\n"
        "10.0.0.3,10.0.0.2,,icmp,,,,\n"
    )
    r = client.post(f"{API}/flows/import/file", params={"source": "csvsrc"},
                    files={"file": ("flows.csv", csv_text, "text/csv")})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["received"] == 4 and res["imported"] == 3 and res["failed"] == 1
    items = client.get(f"{API}/flows", params={"source": "csvsrc"}).json()["items"]
    assert len(items) == 2
    icmp = next(i for i in items if i["protocol"] == "icmp")
    assert icmp["dst_port"] == -1 and icmp["action"] == "allow"

    # raw body, format sniffed
    r = client.post(f"{API}/flows/import/file", params={"source": "raw"}, content=csv_text.encode())
    assert r.status_code == 200 and r.json()["imported"] == 3
    assert client.get(f"{API}/imports").json()[0]["format"] == "csv"


def test_import_file_ndjson_and_json(client):
    nd = "\n".join(json.dumps(f) for f in FLOWS) + "\n{broken\n"
    r = client.post(f"{API}/flows/import/file", params={"source": "nd"},
                    files={"file": ("flows.ndjson", nd, "application/x-ndjson")})
    res = r.json()
    assert res["imported"] == 6 and res["failed"] == 1 and "invalid JSON" in res["errors"][0]

    r = client.post(f"{API}/flows/import/file", params={"source": "js", "format": "json"},
                    content=json.dumps({"flows": FLOWS}))
    assert r.json()["imported"] == 6
    r = client.post(f"{API}/flows/import/file", params={"source": "js2"}, content=json.dumps(FLOWS))
    assert r.json()["imported"] == 6

    r = client.post(f"{API}/flows/import/file", params={"format": "json"}, content=b"{nope")
    assert r.status_code == 422
    r = client.post(f"{API}/flows/import/file", content=b"   ")
    assert r.status_code == 422


@pytest.mark.parametrize("fmt", ["json", "csv", "ndjson"])
def test_export_roundtrip(client, app, fmt):
    do_import(client)
    r = client.get(f"{API}/flows/export", params={"format": fmt})
    assert r.status_code == 200
    exported = r.content
    before = sorted(
        (i["src_ip"], i["dst_ip"], i["protocol"], i["dst_port"], i["action"], i["connections"], i["bytes"],
         i["first_seen"], i["last_seen"], i["src_app"], i["dst_app"])
        for i in client.get(f"{API}/flows").json()["items"]
    )
    assert client.delete(f"{API}/flows", params={"confirm": "true"}).json()["deleted"] == 5
    assert client.get(f"{API}/flows").json()["total"] == 0
    r = client.post(f"{API}/flows/import/file", params={"format": fmt}, content=exported)
    assert r.json()["imported"] == 5 and r.json()["failed"] == 0
    after_items = client.get(f"{API}/flows").json()["items"]
    after = sorted(
        (i["src_ip"], i["dst_ip"], i["protocol"], i["dst_port"], i["action"], i["connections"], i["bytes"],
         i["first_seen"], i["last_seen"], i["src_app"], i["dst_app"])
        for i in after_items
    )
    assert after == before
    assert {i["source"] for i in after_items} == {"fw1"}  # per-record source preserved


def test_export_source_filter_and_delete(client):
    do_import(client, source="a")
    do_import(client, FLOWS[:2], source="b")
    data = client.get(f"{API}/flows/export", params={"format": "json", "source": "b"}).json()
    assert len(data) == 2 and {d["source"] for d in data} == {"b"}
    assert client.delete(f"{API}/flows").status_code == 400
    assert client.delete(f"{API}/flows", params={"confirm": "true", "source": "b"}).json() == {"deleted": 2}
    assert client.get(f"{API}/flows").json()["total"] == 5


def test_sources_crud(client):
    r = client.post(f"{API}/sources", json={"name": "fw-x", "kind": "fortigate", "description": "edge"})
    assert r.status_code == 201 and r.json()["flow_count"] == 0
    assert client.post(f"{API}/sources", json={"name": "fw-x"}).status_code == 409
    do_import(client, source="fw-x")
    src = client.get(f"{API}/sources").json()[0]
    assert src["kind"] == "fortigate" and src["flow_count"] == 5
    assert client.delete(f"{API}/sources/{src['id']}").status_code == 204
    assert client.get(f"{API}/flows").json()["total"] == 0
    assert client.delete(f"{API}/sources/999").status_code == 404


def test_applications_crud(client):
    do_import(client)
    apps = {a["name"]: a for a in client.get(f"{API}/applications").json()}
    assert set(apps) == {"web", "api", "db"}
    assert apps["api"]["endpoint_count"] == 2
    r = client.post(f"{API}/applications", json={"name": "crm", "zone": "app", "environment": "prod",
                                                 "tags": {"team": "sales"}})
    assert r.status_code == 201 and r.json()["tags"] == {"team": "sales"}
    assert client.post(f"{API}/applications", json={"name": "crm"}).status_code == 409
    app_id = r.json()["id"]
    r = client.patch(f"{API}/applications/{app_id}", json={"zone": "pci", "criticality": "high"})
    assert r.json()["zone"] == "pci" and r.json()["environment"] == "prod"
    assert client.get(f"{API}/applications/{app_id}").json()["criticality"] == "high"
    web_id = apps["web"]["id"]
    assert client.delete(f"{API}/applications/{web_id}").status_code == 204
    assert client.get(f"{API}/applications/{web_id}").status_code == 404
    ep = client.get(f"{API}/endpoints", params={"q": "172.16.0.10"}).json()["items"][0]
    assert ep["application_id"] is None


def test_endpoints_list_patch_bulk(client):
    do_import(client)
    body = client.get(f"{API}/endpoints").json()
    assert body["total"] == 6
    ep = body["items"][0]
    assert set(ep) == {"id", "ip", "hostname", "domain", "application_id", "application", "current_subnet", "region", "external",
                       "server_type", "environment", "zone", "effective_environment", "effective_zone",
                       "tags", "first_seen", "last_seen", "labels"}
    unmapped = client.get(f"{API}/endpoints", params={"unmapped": "true"}).json()
    assert {e["ip"] for e in unmapped["items"]} == {"8.8.4.4", "10.0.9.9"}
    assert next(e for e in unmapped["items"] if e["ip"] == "8.8.4.4")["external"] is True
    assert client.get(f"{API}/endpoints", params={"application": "api"}).json()["total"] == 2
    assert client.get(f"{API}/endpoints", params={"q": "web01"}).json()["items"][0]["ip"] == "172.16.0.10"
    assert client.get(f"{API}/endpoints", params={"q": "10.0.1"}).json()["total"] > 1
    assert client.get(f"{API}/endpoints", params={"ip": "10.0.1"}).json()["total"] == 0  # exact address, not a search
    assert [e["ip"] for e in client.get(f"{API}/endpoints", params={"ip": "10.0.1.5"}).json()["items"]] == ["10.0.1.5"]
    web = client.get(f"{API}/flows", params={"src": "172.16.0.10"}).json()["items"][0]
    assert web["src_hostname"] == "web01" and web["dst_hostname"] == "api01"
    page = client.get(f"{API}/endpoints", params={"limit": 3, "offset": 3}).json()
    assert page["total"] == 6 and len(page["items"]) == 3

    legacy = next(e for e in unmapped["items"] if e["ip"] == "10.0.9.9")
    r = client.patch(f"{API}/endpoints/{legacy['id']}",
                     json={"hostname": "legacy01", "current_subnet": "10.0.9.1/24", "tags": {"os": "aix"}})
    assert r.status_code == 200
    assert r.json()["current_subnet"] == "10.0.9.0/24" and r.json()["hostname"] == "legacy01"
    assert client.patch(f"{API}/endpoints/{legacy['id']}", json={"application_id": 999}).status_code == 404

    r = client.post(f"{API}/endpoints/bulk-assign", json={"cidr": "10.0.2.0/24", "application": "newdb"})
    assert r.json() == {"updated": 1}
    assert client.get(f"{API}/endpoints", params={"application": "newdb"}).json()["items"][0]["ip"] == "10.0.2.7"
    api_id = next(a["id"] for a in client.get(f"{API}/applications").json() if a["name"] == "api")
    r = client.post(f"{API}/endpoints/bulk-assign", json={"ips": ["10.0.9.9", "10.0.2.7"], "application_id": api_id})
    assert r.json() == {"updated": 2}
    assert client.post(f"{API}/endpoints/bulk-assign", json={"application": "x"}).status_code == 422


def test_mappings_crud_and_apply(client):
    do_import(client)
    r = client.post(f"{API}/mappings", json={"cidr": "10.0.9.0/24", "application": "legacy", "priority": 1})
    assert r.status_code == 201
    m = r.json()
    assert m["application"] == "legacy" and m["cidr"] == "10.0.9.0/24"
    sub = client.post(f"{API}/mappings", json={"cidr": "10.0.0.0/16", "is_subnet": True}).json()
    assert client.post(f"{API}/mappings", json={"cidr": "nope"}).status_code == 422
    assert client.post(f"{API}/mappings", json={"cidr": "10.0.0.0/8", "application_id": 999}).status_code == 404
    assert len(client.get(f"{API}/mappings").json()) == 2
    r = client.post(f"{API}/mappings/apply")
    assert r.json()["updated"] == 4  # 10.0.x endpoints get current_subnet (+ 10.0.9.9 its app)
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.9.9"}).json()["items"][0]
    assert ep["application"] == "legacy" and ep["current_subnet"] == "10.0.0.0/16"
    assert client.post(f"{API}/mappings/apply").json()["updated"] == 0
    # New imports are mapped automatically
    do_import(client, [{"src_ip": "10.0.9.50", "dst_ip": "10.0.2.7", "dst_port": 5432}])
    ep = client.get(f"{API}/endpoints", params={"q": "10.0.9.50"}).json()["items"][0]
    assert ep["application"] == "legacy"
    assert client.delete(f"{API}/mappings/{sub['id']}").status_code == 204
    assert client.delete(f"{API}/mappings/{sub['id']}").status_code == 404


def test_mapping_ip_count(client):
    servers = "ip,name\n" + "".join(f"10.{i // 256}.{i % 256}.5,h{i}\n" for i in range(600)) + "2001:db8::5,v6\n"
    client.post(f"{API}/servers/import", content=servers, headers={"Content-Type": "text/csv"})
    created = {c: client.post(f"{API}/mappings", json={"cidr": c, "is_subnet": True}).json()["ip_count"]
               for c in ("10.0.0.0/8", "10.1.0.0/16", "10.1.7.0/24", "192.168.0.0/24", "2001:db8::/64")}
    # an address counts in every range that contains it; the same CIDR twice counts for both
    assert created == {"10.0.0.0/8": 600, "10.1.0.0/16": 256, "10.1.7.0/24": 1, "192.168.0.0/24": 0, "2001:db8::/64": 1}
    client.post(f"{API}/mappings", json={"cidr": "10.1.7.0/24", "priority": 2})
    rows = client.get(f"{API}/mappings").json()
    assert [m["ip_count"] for m in rows] == [600, 256, 1, 0, 1, 1]
    assert client.patch(f"{API}/mappings/{rows[3]['id']}", json={"cidr": "10.2.0.0/16"}).json()["ip_count"] == 88


def test_graph_application_level(client):
    do_import(client)
    g = client.get(f"{API}/graph").json()
    assert g["level"] == "application"
    nodes = {n["id"]: n for n in g["nodes"]}
    assert set(nodes) == {"app:web", "app:api", "app:db", "ip:10.0.9.9"}  # deny + external excluded
    for n in nodes.values():
        assert set(n) >= {"id", "label", "type", "application", "zone", "subnet", "endpoint_count", "ip",
                          "connections", "bytes", "ips"}
    assert nodes["ip:10.0.9.9"]["type"] == "unmapped"
    assert nodes["app:api"]["endpoint_count"] == 2 and sorted(nodes["app:api"]["ips"]) == ["10.0.1.5", "10.0.1.6"]
    edges = {e["id"]: e for e in g["edges"]}
    e = edges["app:api->app:db"]
    assert e["connections"] == 2 and e["flow_count"] == 1 and e["bytes"] == 1000 and e["actions"] == ["allow"]
    assert e["services"] == [{"protocol": "tcp", "port": 5432, "connections": 2}]
    assert "app:api->app:api" in edges  # self loop for intra-app traffic

    g = client.get(f"{API}/graph", params={"action": "all"}).json()
    ext = next(n for n in g["nodes"] if n["id"] == "ip:8.8.4.4")
    assert ext["type"] == "external"
    assert edges.keys() < {e["id"] for e in g["edges"]}
    g = client.get(f"{API}/graph", params={"action": "all", "include_external": "false"}).json()
    assert "ip:8.8.4.4" not in {n["id"] for n in g["nodes"]}
    g = client.get(f"{API}/graph", params={"min_connections": 2}).json()
    assert [e["id"] for e in g["edges"]] == ["app:api->app:db"]
    assert client.get(f"{API}/graph", params={"level": "bogus"}).status_code == 422


def test_graph_endpoint_level(client):
    do_import(client)
    g = client.get(f"{API}/graph", params={"level": "endpoint", "action": "all"}).json()
    nodes = {n["id"]: n for n in g["nodes"]}
    assert nodes["ip:10.0.1.5"]["type"] == "endpoint" and nodes["ip:10.0.1.5"]["application"] == "api"
    assert nodes["ip:10.0.1.5"]["ip"] == "10.0.1.5" and nodes["ip:10.0.1.5"]["endpoint_count"] == 1
    assert nodes["ip:172.16.0.10"]["label"] == "web01"
    assert nodes["ip:8.8.4.4"]["type"] == "external"
    assert "ip:10.0.1.5->ip:10.0.2.7" in {e["id"] for e in g["edges"]}


def test_graph_service_breakdown_limit(client):
    flows = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": p, "connections": p, "src_app": "a",
              "dst_app": "b"} for p in range(1000, 1030)]
    do_import(client, flows)
    e = client.get(f"{API}/graph").json()["edges"][0]
    assert len(e["services"]) == 20 and e["services"][0]["port"] == 1029 and e["flow_count"] == 30


VALID_POLICIES = [
    ("zone_isolation", {"zones": ["pci"]}),
    ("zone_isolation", {"zones": []}),
    ("separate", {"applications": ["a", "b"]}),
    ("together", {"applications": ["a", "b", "c"]}),
    ("max_hosts", {"max_hosts": 250}),
    ("deny_flow", {"src_zone": "dmz", "dst_zone": "data"}),
    ("isolate_application", {"application": "x"}),
]
INVALID_POLICIES = [
    ("nonsense", {}),
    ("zone_isolation", {}),
    ("zone_isolation", {"zones": "pci"}),
    ("separate", {"applications": ["a"]}),
    ("together", {}),
    ("max_hosts", {"max_hosts": 0}),
    ("max_hosts", {"max_hosts": "250"}),
    ("deny_flow", {"src_zone": "dmz"}),
    ("isolate_application", {}),
]


@pytest.mark.parametrize("kind,params", VALID_POLICIES)
def test_policy_valid(client, kind, params):
    r = client.post(f"{API}/policies", json={"name": f"p-{kind}", "kind": kind, "params": params})
    assert r.status_code == 201, r.text
    assert r.json()["kind"] == kind and r.json()["enabled"] is True


@pytest.mark.parametrize("kind,params", INVALID_POLICIES)
def test_policy_invalid(client, kind, params):
    r = client.post(f"{API}/policies", json={"name": "bad", "kind": kind, "params": params})
    assert r.status_code == 422


def test_policy_crud(client):
    p = client.post(f"{API}/policies", json={"name": "pci", "kind": "zone_isolation",
                                             "params": {"zones": ["pci"]}, "description": "PCI"}).json()
    assert client.get(f"{API}/policies/{p['id']}").json()["description"] == "PCI"
    r = client.patch(f"{API}/policies/{p['id']}", json={"enabled": False, "params": {"zones": ["pci", "dmz"]}})
    assert r.json()["enabled"] is False and r.json()["params"] == {"zones": ["pci", "dmz"]}
    assert client.patch(f"{API}/policies/{p['id']}", json={"kind": "max_hosts"}).status_code == 422
    r = client.patch(f"{API}/policies/{p['id']}", json={"kind": "max_hosts", "params": {"max_hosts": 10}})
    assert r.status_code == 200 and r.json()["kind"] == "max_hosts"
    assert len(client.get(f"{API}/policies").json()) == 1
    assert client.delete(f"{API}/policies/{p['id']}").status_code == 204
    assert client.get(f"{API}/policies/{p['id']}").status_code == 404


def test_stats(client):
    s = client.get(f"{API}/stats").json()
    assert s == {"flows": 0, "endpoints": 0, "applications": 0, "sources": 0, "policies": 0, "recommendations": 0,
                 "total_connections": 0, "total_bytes": 0, "unmapped_endpoints": 0,
                 "zone_crossing_connections": 0, "environment_crossing_connections": 0,
                 "zone_crossing_pairs": 0, "environment_crossing_pairs": 0}
    do_import(client)
    s = client.get(f"{API}/stats").json()
    assert s["flows"] == 5 and s["endpoints"] == 6 and s["applications"] == 3 and s["sources"] == 1
    assert s["total_connections"] == 6 and s["total_bytes"] == 2000
    assert s["unmapped_endpoints"] == 1  # 10.0.9.9 (8.8.4.4 is external)


def test_api_key_enforced(client, monkeypatch):
    monkeypatch.setenv("LOHKAUS_API_KEY", "s3cret")
    assert client.get(f"{API}/flows").status_code == 200  # GET is open
    r = client.post(f"{API}/flows/import", json={"flows": FLOWS})
    assert r.status_code == 401
    r = client.post(f"{API}/flows/import", json={"flows": FLOWS}, headers={"X-API-Key": "wrong"})
    assert r.status_code == 401
    r = client.post(f"{API}/flows/import", json={"flows": FLOWS}, headers={"X-API-Key": "s3cret"})
    assert r.status_code == 200
    assert client.delete(f"{API}/flows", params={"confirm": "true"}).status_code == 401
    monkeypatch.delenv("LOHKAUS_API_KEY")
    assert client.post(f"{API}/policies", json={"name": "m", "kind": "max_hosts",
                                                "params": {"max_hosts": 5}}).status_code == 201


def test_sample_loaded_through_api(client, session):
    load_sample(session, count=1500, seed=5)
    s = client.get(f"{API}/stats").json()
    assert s["applications"] >= 20 and s["policies"] == 6 and s["total_connections"] == 1500
    apps = {a["name"]: a for a in client.get(f"{API}/applications").json()}
    assert apps["card-vault"]["zone"] == "pci" and apps["monitoring"]["endpoint_count"] == 2
    kinds = {p["kind"] for p in client.get(f"{API}/policies").json()}
    assert {"zone_isolation", "deny_flow", "max_hosts", "separate", "environment_isolation"} <= kinds
    g = client.get(f"{API}/graph").json()
    assert len(g["nodes"]) > 20 and len(g["edges"]) > 40


def test_large_import_via_api(client):
    recs = generate_records(count=5000, seed=11)
    res = do_import(client, recs, source="big")
    assert res["imported"] == 5000
    assert client.get(f"{API}/stats").json()["total_connections"] == 5000


def test_mapping_edit_server_type_and_region(client):
    do_import(client)
    client.post(f"{API}/regions", json={"name": "hel", "ranges": [{"cidr": "10.0.0.0/16"}]})
    m = client.post(f"{API}/mappings", json={"cidr": "10.0.2.0/24", "application": "db", "server_type": " SQL ",
                                             "environment": "prod", "priority": 3}).json()
    assert (m["server_type"], m["region"], m["priority"]) == ("SQL", "hel", 3)
    assert "SQL" in client.get(f"{API}/endpoints/names").json()["server_types"]
    client.post(f"{API}/mappings/apply")
    ep = lambda: client.get(f"{API}/endpoints", params={"ip": "10.0.2.7"}).json()["items"][0]  # noqa: E731
    assert (ep()["server_type"], ep()["environment"]) == ("SQL", "prod")
    # only what is sent changes; null clears
    url = f"{API}/mappings/{m['id']}"
    p = client.patch(url, json={"server_type": "Postgres", "environment": None}).json()
    assert (p["cidr"], p["application"], p["server_type"], p["environment"], p["priority"]) == (
        "10.0.2.0/24", "db", "Postgres", None, 3)
    assert client.post(f"{API}/mappings/apply").json()["updated"] == 0 and ep()["server_type"] == "SQL"
    client.post(f"{API}/mappings/apply", params={"overwrite": True})
    assert ep()["server_type"] == "Postgres"
    p = client.patch(url, json={"cidr": "192.168.1.9/24", "application_id": None}).json()
    assert (p["cidr"], p["application"], p["region"]) == ("192.168.1.0/24", None, None)
    assert client.get(f"{API}/mappings").json() == [p]
    assert client.patch(url, json={"cidr": "nope"}).status_code == 422
    assert client.patch(url, json={"application_id": 999}).status_code == 404
    assert client.patch(f"{API}/mappings/999", json={}).status_code == 404
