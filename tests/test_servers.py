"""Server inventory import, effective zone/environment, border crossings, environment isolation, migration."""
from __future__ import annotations

import csv
import io
import json

import pytest
from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    inspect,
    select,
    text,
)

from lohkaus import db as dbmod
from lohkaus.analysis.optimizer import Problem, recommend
from lohkaus.api.policies import validate_policy
from lohkaus.models import Endpoint
from lohkaus.services.graph import border_flags
from lohkaus.services.names import Names

API = "/api/v1"


def upload(client, content: str | bytes, filename: str = "servers.csv", **params):
    data = content.encode() if isinstance(content, str) else content
    return client.post(f"{API}/servers/import", params=params, files={"file": (filename, data)})


def counts(r) -> dict:
    return {k: r.json()[k] for k in ("received", "created", "updated", "unchanged", "skipped", "failed")}


def eps(client, **params):
    return {e["ip"]: e for e in client.get(f"{API}/endpoints", params={"limit": 1000, **params}).json()["items"]}


# --------------------------------------------------------------------------- import


def test_csv_aliases_multi_ip_and_app_creation(client):
    body = (
        "Hostname,IP Address,Role,Env,Security_Zone,App,Owner,Description,Tags\n"
        "web01,10.0.0.1;10.0.0.2 | 10.0.0.3,web,prod,dmz,shop,team-a,frontend,pci;tier=1\n"
        "db01,10.0.1.1,db,prod,data,shop-db,,,\n"
        "db01,10.0.1.2,db,prod,data,shop-db,,,\n"  # repeated row = second IP of the same server
        "  ,10.0.2.1,vm,,,,,,\n"
    )
    r = upload(client, body)
    assert r.status_code == 200, r.text
    assert counts(r) == {"received": 4, "created": 6, "updated": 0, "unchanged": 0, "skipped": 0, "failed": 0}
    e = eps(client)
    assert set(e) == {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.1.1", "10.0.1.2", "10.0.2.1"}
    w = e["10.0.0.3"]
    assert (w["hostname"], w["server_type"], w["environment"], w["zone"], w["application"]) == (
        "web01", "web", "prod", "dmz", "shop")
    assert w["tags"] == {"pci": True, "tier": "1", "owner": "team-a", "description": "frontend"}
    assert w["effective_zone"] == "dmz" and w["effective_environment"] == "prod"
    assert e["10.0.1.2"]["hostname"] == "db01" and e["10.0.1.2"]["application"] == "shop-db"
    assert e["10.0.2.1"]["hostname"] is None and e["10.0.2.1"]["server_type"] == "vm"
    apps = {a["name"]: a for a in client.get(f"{API}/applications").json()}
    assert apps["shop"]["endpoint_count"] == 3 and apps["shop"]["owner"] == "team-a"


def test_other_header_aliases(client):
    r = upload(client, "server_name,address,type,environment,segment\nx1,10.9.0.1,lb,test,edge\n")
    assert r.json()["created"] == 1
    e = eps(client)["10.9.0.1"]
    assert (e["hostname"], e["server_type"], e["environment"], e["zone"]) == ("x1", "lb", "test", "edge")


def test_json_and_ndjson_and_raw_body(client):
    js = json.dumps([
        {"name": "a", "ip": "10.1.0.1", "server_type": "app", "environment": "dev", "zone": "app",
         "tags": {"os": "linux"}},
        {"hostname": "b", "ips": ["10.1.0.2", "10.1.0.3"], "env": "dev"},
    ])
    r = upload(client, js, "s.json")
    assert r.json()["created"] == 3 and r.json()["failed"] == 0
    assert eps(client)["10.1.0.1"]["tags"] == {"os": "linux"}
    assert eps(client)["10.1.0.3"]["hostname"] == "b"
    nd = '{"name": "c", "ip": "10.1.0.4", "zone": "data"}\nnot json\n{"name": "d"}\n'
    r = upload(client, nd, "s.ndjson").json()
    assert r["received"] == 3 and r["created"] == 1 and r["failed"] == 2
    assert any("invalid JSON" in x for x in r["errors"]) and any("ip is required" in x for x in r["errors"])
    # raw body, format sniffed, {"servers": [...]} wrapper accepted
    r = client.post(f"{API}/servers/import", content=json.dumps({"servers": [{"name": "e", "ip": "10.1.0.5"}]}))
    assert r.status_code == 200 and r.json()["created"] == 1
    r = client.post(f"{API}/servers/import", params={"format": "csv"}, content="name,ip\nf,10.1.0.6\n")
    assert r.json()["created"] == 1


def test_upsert_keeps_unspecified_fields_and_errors(client):
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "src_hostname": "old", "src_app": "web",
         "timestamp": "2026-03-01T10:00:00Z"}]})
    r = upload(client, "name,ip,zone\nnew-name,10.0.0.1,dmz\n").json()
    assert r["created"] == 0 and r["updated"] == 1
    e = eps(client)["10.0.0.1"]
    assert e["hostname"] == "new-name" and e["zone"] == "dmz" and e["application"] == "web"  # app kept
    assert e["first_seen"] is not None  # flow metadata kept
    r = upload(client, "name,ip,environment\nz,10.0.0.1,prod\n").json()
    assert eps(client)["10.0.0.1"]["zone"] == "dmz"  # not cleared by a file without the column
    r = upload(client, "name,ip,current_subnet\nbad,not-an-ip,\nbad2,,\nok,10.0.0.9,10.0.0.0/24\nbad3,10.0.0.8,999/1\n").json()
    assert r["received"] == 4 and r["created"] == 1 and r["failed"] == 3
    assert r["errors"][0].startswith("record 1: invalid ip")
    assert eps(client)["10.0.0.9"]["current_subnet"] == "10.0.0.0/24"
    assert client.post(f"{API}/servers/import", content=b"  ").status_code == 422
    assert upload(client, "[not json", "x.json").status_code == 422


def test_export_round_trip(client):
    upload(client, "name,ip,server_type,environment,zone,application,owner,tags\n"
                   "web01,10.0.0.1,web,prod,dmz,shop,team-a,pci;tier=1\n")
    r = client.get(f"{API}/servers/export", params={"format": "csv"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert rows[0]["name"] == "web01" and rows[0]["owner"] == "team-a" and rows[0]["tags"] == "pci;tier=1"
    assert rows[0]["effective_zone"] == "dmz"
    js = client.get(f"{API}/servers/export", params={"format": "json"}).json()
    assert js[0]["tags"] == {"pci": True, "tier": "1"} and js[0]["application"] == "shop"
    # re-import of the export changes nothing and adds no duplicate
    assert counts(upload(client, r.text)) == {"received": 1, "created": 0, "updated": 0, "unchanged": 1, "skipped": 0,
                                              "failed": 0}
    assert eps(client)["10.0.0.1"]["tags"] == {"pci": True, "tier": "1", "owner": "team-a"}


def test_import_ignores_unusable_addresses(client):
    upload(client, "name,ip\nweb01,10.0.0.1\n")
    r = upload(client, "name,ip,zone\nweb01,0.0.0.0,dmz\nweb02,169.254.10.20,dmz\nweb03,169.254.1.1;10.0.0.3,dmz\n").json()
    assert (r["received"], r["created"], r["updated"], r["failed"], r["ignored_ips"]) == (3, 1, 0, 0, 3)
    assert r["ignored_examples"] == ["web01: 0.0.0.0", "web02: 169.254.10.20", "web03: 169.254.1.1"]
    assert set(eps(client)) == {"10.0.0.1", "10.0.0.3"} and eps(client)["10.0.0.1"]["zone"] is None


def test_admin_defined_ignored_ranges(client):
    url = f"{API}/settings/ignored-ranges"
    assert [(r["cidr"], r["builtin"]) for r in client.get(url).json()] == [("0.0.0.0/32", True), ("169.254.0.0/16", True)]
    added = client.post(url, json={"cidr": "192.168.122.7/24", "description": "libvirt"})
    assert added.status_code == 201 and added.json()["cidr"] == "192.168.122.0/24"
    assert client.post(url, json={"cidr": "fe80::/10"}).status_code == 201
    assert client.post(url, json={"cidr": "192.168.122.0/24"}).status_code == 409
    assert client.post(url, json={"cidr": "169.254.0.0/16"}).status_code == 409
    assert client.post(url, json={"cidr": "0.0.0.0/0"}).status_code == 422
    assert client.post(url, json={"cidr": "nope"}).status_code == 422
    body = "name,ip\nvm1,192.168.122.5 fe80::1 10.0.0.1\n"
    assert upload(client, body).json()["ignored_ips"] == 2
    assert set(eps(client)) == {"10.0.0.1"}
    assert client.delete(f"{url}/{added.json()['id']}").status_code == 204
    assert client.delete(f"{url}/{added.json()['id']}").status_code == 404
    assert upload(client, body).json()["created"] == 1
    assert set(eps(client)) == {"10.0.0.1", "192.168.122.5"}


def test_dry_run_shows_the_diff_and_writes_nothing(client):
    upload(client, "name,ip,environment,application,tags\nweb01,10.0.0.1,prod,shop,tier=1\ndb01,10.0.0.2,prod,shop,\n")
    before = client.get(f"{API}/endpoints").json()
    body = ("name,ip,environment,application,owner,tags\nweb01,10.0.0.1,Prod,portal,team-a,tier=1\n"
            "db01,10.0.0.2,prod,shop,,\nnew,10.0.0.3,test,shop,,\n")
    r = upload(client, body, dry_run=True).json()
    assert (r["dry_run"], r["created"], r["updated"], r["unchanged"]) == (True, 1, 1, 1)
    assert r["new_applications"] == ["portal"]
    assert r["changes"] == [
        {"ip": "10.0.0.1", "name": "web01", "action": "update", "fields": [
            {"field": "environment", "old": "prod", "new": "Prod"}, {"field": "application", "old": "shop", "new": "portal"},
            {"field": "owner", "old": None, "new": "team-a"}]},
        {"ip": "10.0.0.3", "name": "new", "action": "create", "fields": [
            {"field": "name", "old": None, "new": "new"}, {"field": "environment", "old": None, "new": "test"},
            {"field": "application", "old": None, "new": "shop"}]},
    ]
    assert client.get(f"{API}/endpoints").json() == before
    assert [a["name"] for a in client.get(f"{API}/applications").json()] == ["shop"]
    assert client.get(f"{API}/endpoints/names").json()["environments"] == ["prod"]
    assert [a["action"] for a in client.get(f"{API}/audit").json()["items"]].count("servers.import") == 1
    # the import does what the preview said, and then nothing is left to change
    r = upload(client, body).json()
    assert (r["created"], r["updated"], r["unchanged"]) == (1, 1, 1)
    assert upload(client, body, dry_run=True).json()["changes"] == []


def test_skip_existing_and_single_servers(client):
    upload(client, "name,ip\nweb01,10.0.0.1\n")
    body = "name,ip,zone,application\nrenamed,10.0.0.1;10.0.0.2,dmz,old-app\nb,10.0.0.3,dmz,\n"
    r = upload(client, body, skip_existing=True).json()
    assert (r["created"], r["updated"], r["skipped"]) == (2, 0, 1)
    e = eps(client)
    assert e["10.0.0.1"]["hostname"] == "web01" and e["10.0.0.1"]["zone"] is None and e["10.0.0.2"]["hostname"] == "renamed"
    changed = body.replace("dmz", "data").encode()
    post = lambda skip: client.post(f"{API}/servers/import", files={"file": ("s.csv", changed)}, data={"skip": skip})  # noqa: E731
    r = post("10.0.0.1 10.0.0.3").json()
    assert (r["updated"], r["skipped"]) == (1, 2)
    assert {ip: x["zone"] for ip, x in eps(client).items()} == {"10.0.0.1": None, "10.0.0.2": "data", "10.0.0.3": "dmz"}
    assert post("bogus").status_code == 422
    # an application that only skipped rows name is not created
    upload(client, "ip,application\n10.0.0.1,ghost\n", skip_existing=True)
    assert "ghost" not in {a["name"] for a in client.get(f"{API}/applications").json()}


def test_choose_between_repeated_rows(client):
    upload(client, "name,ip,zone\nold,10.0.0.1,dmz\n")
    body = ("name,ip,zone,application,tags\nweb01,10.0.0.1,dmz,shop,a\nold,10.0.0.1,dmz,,\ndb01,10.0.0.2,data,crm,\n"
            "db02,10.0.0.2 10.0.0.3,,erp,\nsame,10.0.0.4,,,\nsame,10.0.0.4,,,\n")
    r = upload(client, body, dry_run=True).json()
    assert (r["received"], r["created"], r["updated"], r["repeated_rows"]) == (6, 3, 1, 3)
    assert [(x["ip"], x["action"], [y["row"] for y in x["rows"]]) for x in r["repeated"]] == [
        ("10.0.0.1", "update", [1, 2]), ("10.0.0.2", "create", [3, 4])]
    assert r["repeated"][0]["rows"][1] == {"row": 2, "name": "old", "fields": []}
    assert {"field": "zone", "old": None, "new": "data"} in r["repeated"][1]["rows"][0]["fields"]
    post = lambda rows: client.post(f"{API}/servers/import", files={"file": ("s.csv", body.encode())}, data={"rows": rows})  # noqa: E731
    for bad in ("10.0.0.1", "10.0.0.1=x", "nope=1", "10.0.0.1=3", "10.9.9.9=1"):
        assert post(bad).status_code == 422
    r = post("10.0.0.1=2 10.0.0.2=3").json()
    assert (r["created"], r["updated"], r["unchanged"], r["repeated_rows"]) == (3, 0, 1, 3)
    e = eps(client)
    assert (e["10.0.0.1"]["hostname"], e["10.0.0.2"]["hostname"], e["10.0.0.2"]["zone"], e["10.0.0.3"]["hostname"]) == ("old", "db01", "data", "db02")
    assert {a["name"] for a in client.get(f"{API}/applications").json()} == {"crm", "erp"}
    # without a choice the rows are combined and the last one wins
    upload(client, body)
    e = eps(client)
    assert (e["10.0.0.2"]["hostname"], e["10.0.0.2"]["zone"], e["10.0.0.1"]["hostname"]) == ("db02", "data", "old")


def test_every_row_of_the_file_is_accounted_for(client):
    body = "name,ip\na,10.0.0.1\nb,10.0.0.1\nc,\nd,nope\ne,169.254.1.1\nf,10.0.0.2\n"
    for dry_run in (True, False):
        r = upload(client, body, dry_run=dry_run).json()
        assert (r["received"], r["created"], r["repeated_rows"], r["failed"], r["ignored_rows"]) == (6, 2, 1, 2, 1)


def test_application_name_in_another_case(client):
    """SQL Server treats "Shop" and "shop" as one application, the other databases as two; neither may fail."""
    upload(client, "ip,application\n10.0.0.1,shop\n")
    one = dbmod.get_engine().dialect.name == "mssql"
    body = "ip,application\n10.0.0.1,Shop\n10.0.0.2,Shop\n"
    r = upload(client, body, dry_run=True).json()
    assert (r["updated"], r["new_applications"]) == ((0, []) if one else (1, ["Shop"]))
    assert upload(client, body).status_code == 200
    r = client.post(f"{API}/labels/import", content="ip,application\n10.0.0.2,SHOP\n", headers={"content-type": "text/csv"})
    assert r.status_code == 200 and r.json()["updated"] == (0 if one else 1)
    assert len(client.get(f"{API}/applications").json()) == (1 if one else 3)


def test_cli_import_servers(tmp_path, capsys):
    from lohkaus.cli import main

    f = tmp_path / "servers.csv"
    f.write_text("hostname,ip,env\nh1,10.5.0.1,prod\n")
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    assert main(["import-servers", str(f), "--db", url]) == 0
    assert json.loads(capsys.readouterr().out)["created"] == 1
    with dbmod.SessionLocal() as s:
        assert s.query(Endpoint).one().environment == "prod"
    dbmod._engine.dispose()


# --------------------------------------------------------------------------- effective values, PATCH, filters


def test_effective_values_patch_and_filters(client):
    app = client.post(f"{API}/applications", json={"name": "shop", "zone": "app", "environment": "prod"}).json()
    upload(client, "name,ip,application,zone\na,10.0.0.1,shop,\nb,10.0.0.2,shop,dmz\nc,10.0.0.3,,\n")
    e = eps(client)
    assert e["10.0.0.1"]["zone"] is None and e["10.0.0.1"]["effective_zone"] == "app"
    assert e["10.0.0.2"]["effective_zone"] == "dmz" and e["10.0.0.2"]["effective_environment"] == "prod"
    assert e["10.0.0.3"]["effective_zone"] is None
    r = client.patch(f"{API}/endpoints/{e['10.0.0.1']['id']}",
                     json={"server_type": "web", "environment": "test", "zone": " "})
    assert r.status_code == 200
    out = r.json()
    assert out["server_type"] == "web" and out["environment"] == "test" and out["zone"] is None
    assert out["effective_environment"] == "test" and out["effective_zone"] == "app"
    assert set(eps(client, zone="app")) == {"10.0.0.1"}
    assert set(eps(client, zone="dmz")) == {"10.0.0.2"}
    assert set(eps(client, environment="prod")) == {"10.0.0.2"}
    assert set(eps(client, environment="test", server_type="web")) == {"10.0.0.1"}
    assert app["id"]


# --------------------------------------------------------------------------- graph crossings

FLOWS = [
    {"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 8080, "connections": 10},  # web(dmz) -> app(app)
    {"src_ip": "10.0.1.1", "dst_ip": "10.0.2.1", "dst_port": 5432, "connections": 5},  # app -> db (same zone)
    {"src_ip": "10.0.3.1", "dst_ip": "10.0.2.1", "dst_port": 5432, "connections": 3},  # test -> prod db
    {"src_ip": "10.0.9.9", "dst_ip": "10.0.1.1", "dst_port": 8080, "connections": 2},  # unknown -> app
    {"src_ip": "10.0.1.1", "dst_ip": "10.0.1.2", "dst_port": 8080, "connections": 4},  # intra app
]
SERVERS = (
    "name,ip,server_type,environment,zone,application\n"
    "web1,10.0.0.1,web,prod,dmz,web\n"
    "app1,10.0.1.1,app,prod,app,api\n"
    "app2,10.0.1.2,app,prod,app,api\n"
    "db1,10.0.2.1,db,prod,app,db\n"
    "t1,10.0.3.1,app,test,app,api-test\n"
)


@pytest.fixture()
def crossing_env(client):
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": FLOWS})
    assert upload(client, SERVERS).json()["failed"] == 0
    return client


def test_border_flags_unknown_is_not_crossing():
    f = border_flags("dmz", None, "prod", "prod")
    assert f["crosses_zone"] is False and f["crosses_environment"] is False and f["border_unknown"] is True
    f = border_flags("dmz", "app", "prod", "test")
    assert f["crosses_zone"] and f["crosses_environment"] and not f["border_unknown"]


def test_graph_crossing_flags_and_filter(crossing_env):
    client = crossing_env
    g = client.get(f"{API}/graph").json()
    nodes = {n["id"]: n for n in g["nodes"]}
    assert nodes["app:web"]["zone"] == "dmz" and nodes["app:web"]["environment"] == "prod"
    assert nodes["app:web"]["server_type"] == "web"
    assert nodes["app:api-test"]["environment"] == "test"
    assert nodes["ip:10.0.9.9"]["zone"] is None
    edges = {e["id"]: e for e in g["edges"]}
    e = edges["app:web->app:api"]
    assert e["crosses_zone"] and not e["crosses_environment"] and not e["border_unknown"]
    assert (e["src_zone"], e["dst_zone"], e["src_environment"], e["dst_environment"]) == ("dmz", "app", "prod", "prod")
    e = edges["app:api-test->app:db"]
    assert e["crosses_environment"] and not e["crosses_zone"]
    e = edges["ip:10.0.9.9->app:api"]
    assert not e["crosses_zone"] and not e["crosses_environment"] and e["border_unknown"]
    loop = edges["app:api->app:api"]
    assert not loop["crosses_zone"] and not loop["border_unknown"]

    ids = lambda **p: {x["id"] for x in client.get(f"{API}/graph", params=p).json()["edges"]}  # noqa: E731
    assert ids(crossing="zone") == {"app:web->app:api"}
    assert ids(crossing="environment") == {"app:api-test->app:db"}
    assert ids(crossing="any") == {"app:web->app:api", "app:api-test->app:db"}
    zg = client.get(f"{API}/graph", params={"crossing": "zone"}).json()
    assert {n["id"] for n in zg["nodes"]} == {"app:web", "app:api"}
    assert client.get(f"{API}/graph", params={"crossing": "bogus"}).status_code == 422
    # endpoint level uses the endpoints' effective values
    eg = client.get(f"{API}/graph", params={"level": "endpoint", "crossing": "environment"}).json()
    assert {x["id"] for x in eg["edges"]} == {"ip:10.0.3.1->ip:10.0.2.1"}


def test_app_node_with_mixed_member_values(client):
    client.post(f"{API}/applications", json={"name": "api"})  # app without zone/env
    client.post(f"{API}/flows/import", json={"source": "fw", "flows": [
        {"src_ip": "10.0.1.1", "dst_ip": "10.0.1.2"}, {"src_ip": "10.0.1.3", "dst_ip": "10.0.1.2"}]})
    upload(client, "name,ip,application,zone,environment\n"
                   "a,10.0.1.1,api,app,prod\nb,10.0.1.2,api,app,prod\nc,10.0.1.3,api,dmz,test\n")
    n = client.get(f"{API}/graph").json()["nodes"][0]
    assert n["zone"] == "app" and n["zones"] == ["app", "dmz"]
    assert n["environment"] == "prod" and n["environments"] == ["prod", "test"]
    # app-level values win over member majority
    app_id = client.get(f"{API}/applications").json()[0]["id"]
    client.patch(f"{API}/applications/{app_id}", json={"zone": "core"})
    assert client.get(f"{API}/graph").json()["nodes"][0]["zone"] == "core"


def test_crossings_endpoint_and_stats(crossing_env):
    client = crossing_env
    c = client.get(f"{API}/crossings", params={"type": "zone"}).json()
    assert c["type"] == "zone" and c["total_connections"] == 24
    assert c["crossing_connections"] == {"zone": 10} and c["unknown_connections"] == {"zone": 2}
    (row,) = c["rows"]
    assert (row["kind"], row["src"], row["dst"], row["connections"], row["flow_count"]) == ("zone", "dmz", "app", 10, 1)
    assert row["services"] == [{"protocol": "tcp", "port": 8080, "connections": 10}]
    assert row["applications"] == ["web->api"]
    a = client.get(f"{API}/crossings").json()
    assert {(r["kind"], r["src"], r["dst"]) for r in a["rows"]} == {("zone", "dmz", "app"), ("environment", "test", "prod")}
    assert client.get(f"{API}/crossings", params={"type": "x"}).status_code == 422
    s = client.get(f"{API}/stats").json()
    assert s["zone_crossing_connections"] == 10 and s["environment_crossing_connections"] == 3
    assert s["zone_crossing_pairs"] == 1 and s["environment_crossing_pairs"] == 1


# --------------------------------------------------------------------------- environment isolation


def test_environment_isolation_policy_validation(client):
    assert validate_policy("environment_isolation", {"environments": [" prod ", "test"]}) == {
        "environments": ["prod", "test"]}
    assert validate_policy("environment_isolation", {"environments": []}) == {"environments": []}
    with pytest.raises(ValueError):
        validate_policy("environment_isolation", {})
    with pytest.raises(ValueError):
        validate_policy("environment_isolation", {"environments": ["", "x"]})
    r = client.post(f"{API}/policies", json={"name": "env", "kind": "environment_isolation",
                                             "params": {"environments": ["prod"]}})
    assert r.status_code == 201 and r.json()["params"] == {"environments": ["prod"]}
    assert client.post(f"{API}/policies", json={"name": "bad", "kind": "environment_isolation",
                                                "params": {"environments": "prod"}}).status_code == 422


def _graph():
    def node(name, zone, env, n=2):
        return {"id": f"app:{name}", "label": name, "type": "application", "application": name, "zone": zone,
                "environment": env, "endpoint_count": n, "ips": [f"10.{i}.0.{len(name)}" for i in range(n)]}

    nodes = [node("shop", "web", "prod"), node("shop-test", "web", "test"), node("db", "data", "prod"),
             node("db-test", "data", "test"), node("tool", "web", None)]
    edges = [
        {"source": "app:shop", "target": "app:shop-test", "connections": 1000, "actions": ["allow"],
         "services": [{"protocol": "tcp", "port": 80, "connections": 1000}]},
        {"source": "app:shop", "target": "app:db", "connections": 500, "actions": ["allow"],
         "services": [{"protocol": "tcp", "port": 5432, "connections": 500}]},
        {"source": "app:shop-test", "target": "app:db-test", "connections": 400, "actions": ["allow"],
         "services": [{"protocol": "tcp", "port": 5432, "connections": 400}]},
        {"source": "app:tool", "target": "app:shop", "connections": 900, "actions": ["allow"],
         "services": [{"protocol": "tcp", "port": 22, "connections": 900}]},
    ]
    return {"level": "application", "nodes": nodes, "edges": edges}


def _subnet_of(result):
    return {a: s["name"] for s in result["subnets"] for a in s["applications"]}


def test_optimizer_environment_isolation():
    res = recommend(_graph(), [{"name": "env", "kind": "environment_isolation", "params": {"environments": []}}],
                    {"base_cidr": "10.0.0.0/22"})
    sub = _subnet_of(res)
    env_of = {"shop": "prod", "db": "prod", "shop-test": "test", "db-test": "test"}
    for s in res["subnets"]:
        envs = {env_of.get(a) for a in s["applications"]}
        assert len(envs) == 1, s  # never mixed (tool = unknown env stays apart from prod/test)
    assert sub["shop"] != sub["shop-test"] and sub["tool"] != sub["shop"]
    assert sub["shop"].startswith("prod-") and sub["shop-test"].startswith("test-")
    shop_subnet = next(s for s in res["subnets"] if "shop" in s["applications"])
    assert shop_subnet["environment"] == "prod"
    assert not sub["tool"].startswith(("prod-", "test-"))
    # firewall rules now needed between prod and test
    assert any(r["src_subnet"] == sub["shop"] and r["dst_subnet"] == sub["shop-test"] for r in res["firewall_rules"])


def test_optimizer_environment_isolation_listed_only():
    p = Problem(_graph(), [{"name": "env", "kind": "environment_isolation", "params": {"environments": ["test"]}}],
                {"base_cidr": "10.0.0.0/22"})
    parts = {u.label: u.partition for u in p.units.values()}
    assert parts["shop-test"] != parts["shop"] and parts["shop"] == parts["tool"] == parts["db"]
    res = p.finalize(p.solve())
    sub = _subnet_of(res)
    assert sub["shop-test"].startswith("test-") and not sub["shop"].startswith("prod-")


def test_optimizer_env_and_zone_isolation_combined():
    res = recommend(_graph(), [
        {"name": "env", "kind": "environment_isolation", "params": {"environments": ["prod", "test"]}},
        {"name": "zones", "kind": "zone_isolation", "params": {"zones": []}},
    ], {"base_cidr": "10.0.0.0/22"})
    sub = _subnet_of(res)
    assert len({sub["shop"], sub["db"], sub["shop-test"], sub["db-test"]}) == 4
    assert sub["db"].startswith("prod-data") and sub["db-test"].startswith("test-data")


# --------------------------------------------------------------------------- migration


def test_migration_adds_columns_to_old_db(tmp_path):
    path = tmp_path / "old.db"
    eng = create_engine(f"sqlite:///{path}")
    with eng.begin() as c:
        c.execute(text(
            "CREATE TABLE endpoints (id INTEGER PRIMARY KEY, ip VARCHAR(64) UNIQUE, hostname VARCHAR(255), "
            "application_id INTEGER, current_subnet VARCHAR(64), external BOOLEAN, tags JSON, "
            "first_seen DATETIME, last_seen DATETIME)"))
        c.execute(text("INSERT INTO endpoints (ip, hostname, external, tags) VALUES ('10.0.0.1', 'h', 0, '{}')"))
    eng.dispose()
    engine = dbmod.init_engine(f"sqlite:///{path}")
    cols = {c["name"] for c in inspect(engine).get_columns("endpoints")}
    assert {"server_type_id", "environment_id", "zone_id", "subnet_id"} <= cols
    assert dbmod.migrate(engine) == []  # idempotent
    with dbmod.SessionLocal() as s:
        ep = s.query(Endpoint).one()
        assert ep.hostname == "h" and ep.zone is None
        Names(s).set(ep, "zone", "dmz")
        s.commit()
        assert ep.zone == "dmz"
    engine.dispose()


# --------------------------------------------------------------------------- names in their own tables


def test_upgrade_moves_names_to_their_tables(app, client):
    """A database of 0.9.14 (names as text on endpoints) keeps every value; runs on every supported database."""
    engine = dbmod.get_engine()
    Endpoint.__table__.drop(engine)
    rows = [
        ("10.0.0.1", "Acceptance", "dmz", "10.0.0.0/24", "web"), ("10.0.0.2", "Prod", None, "10.0.0.0/24", "db"),
        ("10.0.0.3", "prod", " dmz ", None, ""), ("10.0.0.4", None, None, None, None),
    ]
    old = MetaData()
    table = Table("endpoints", old, Column("id", Integer, primary_key=True), Column("ip", String(64), unique=True),
                  Column("hostname", String(255)), Column("application_id", Integer), Column("external", Boolean),
                  Column("tags", JSON), Column("first_seen", DateTime(timezone=True)),
                  Column("last_seen", DateTime(timezone=True)),
                  *(Column(c, String(64)) for c in ("environment", "zone", "current_subnet", "server_type")))
    old.create_all(engine)
    with engine.begin() as c:
        c.execute(table.insert(), [dict(zip(("ip", "environment", "zone", "current_subnet", "server_type"), r), external=False, tags={})
                                   for r in rows])
    assert "endpoints.environment_id" in dbmod.migrate(engine)
    assert dbmod.migrate(engine) == []
    got = {ip: (e["environment"], e["zone"], e["current_subnet"], e["server_type"]) for ip, e in eps(client).items()}
    assert got == {
        "10.0.0.1": ("Acceptance", "dmz", "10.0.0.0/24", "web"), "10.0.0.2": ("Prod", None, "10.0.0.0/24", "db"),
        "10.0.0.3": ("prod", "dmz", None, None), "10.0.0.4": (None, None, None, None),
    }
    assert set(eps(client, environment="prod")) == {"10.0.0.3"}
    with engine.connect() as c:  # the previous version still finds its columns after a rollback
        assert c.execute(select(table.c.environment).where(table.c.ip == "10.0.0.1")).scalar() == "Acceptance"


def test_names_cover_every_endpoint(client):
    """The filter lists used to look at the first 2,000 endpoints only."""
    lines = [f"10.1.{i // 250}.{i % 250 + 1},Production,web,app,10.1.0.0/16" for i in range(2010)]
    assert upload(client, "ip,environment,server_type,zone,subnet\n" + "\n".join(lines) + "\n192.168.5.1,Acceptance,db,data,192.168.5.0/24\n").status_code == 200
    client.post(f"{API}/applications", json={"name": "a", "environment": "Test", "zone": "pci"})
    assert client.get(f"{API}/endpoints/names").json() == {
        "environments": ["Acceptance", "Production", "Test"], "zones": ["app", "data", "pci"],
        "subnets": ["10.1.0.0/16", "192.168.5.0/24"], "server_types": ["db", "web"]}
    ep = eps(client, environment="Acceptance")["192.168.5.1"]
    r = client.patch(f"{API}/endpoints/{ep['id']}", json={"environment": " Test ", "server_type": ""}).json()
    assert (r["environment"], r["server_type"], r["zone"]) == ("Test", None, "data")
    names = client.get(f"{API}/endpoints/names").json()
    assert names["environments"] == ["Production", "Test"] and names["server_types"] == ["web"]
