"""Akvorado integration: ClickHouse import, inventory feed, CLI, and the Aerleon export on recommendations."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from netflowviz.services import akvorado

ROWS = [
    {"src_ip": "10.0.0.5", "dst_ip": "10.0.1.10", "protocol": 6, "dst_port": 443, "action": "allow", "device": "r1",
     "src_net": "web", "dst_net": "api", "connections": "3", "bytes": "6000000", "packets": "18000",
     "first_seen": "2026-12-20T08:00:00Z", "last_seen": "2026-12-20T08:10:00Z"},
    {"src_ip": "fd00::1", "dst_ip": "fd00::2", "protocol": 58, "dst_port": -1, "action": "deny", "device": "r2",
     "src_net": "", "dst_net": "", "connections": 1, "bytes": 51200, "packets": 512,
     "first_seen": "2026-12-20T08:02:00Z", "last_seen": "2026-12-20T08:02:00Z"},
]


class FakeClickHouse:
    def __init__(self, rows=ROWS, status=200):
        self.rows, self.status, self.calls = rows, status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.status != 200:
            return httpx.Response(self.status, text="Code: 516. DB::Exception: Authentication failed")
        return httpx.Response(200, text="\n".join(json.dumps(r) for r in self.rows) + "\n")

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


CFG = akvorado.ClickHouseConfig(url="http://ch:8123", user="ro", password="pw", database="default")


def test_query_shape_and_identifiers():
    q = akvorado.build_query("default", "flows", 1000)
    assert "FROM default.flows" in q and "Bytes * SamplingRate" in q and "LIMIT 1000" in q
    assert "{since:DateTime}" in q and "SrcPort < DstPort" in q
    with pytest.raises(akvorado.AkvoradoError):
        akvorado.build_query("default; DROP TABLE x", "flows")


def test_rows_to_records_netname_modes():
    recs = list(akvorado.rows_to_records(ROWS, "app"))
    assert recs[0]["src_app"] == "web" and recs[0]["dst_app"] == "api" and recs[0]["bytes"] == 6_000_000
    assert "src_app" not in recs[1]
    recs = list(akvorado.rows_to_records(ROWS, "zone"))
    assert recs[0]["src_zone"] == "web"
    assert "src_zone" not in list(akvorado.rows_to_records(ROWS))[0]
    with pytest.raises(akvorado.AkvoradoError):
        list(akvorado.rows_to_records(ROWS, "bogus"))


def test_import_and_incremental_window(session):
    fake = FakeClickHouse()
    until = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
    res, win = akvorado.import_from_akvorado(session, CFG, "akv", until=until, client=fake.client())
    assert res.imported == 2 and res.failed == 0 and win["rows"] == 2 and win["sampled"]
    assert win["since"] == (until - timedelta(hours=24)).isoformat()
    req = fake.calls[0]
    assert req.headers["X-ClickHouse-User"] == "ro" and req.headers["X-ClickHouse-Key"] == "pw"
    assert req.url.params["param_until"] == "2026-12-20 09:00:00" and req.url.params["readonly"] == "1"
    # next run continues at the newest stored last_seen
    akvorado.import_from_akvorado(session, CFG, "akv", until=until + timedelta(hours=1), client=fake.client())
    assert fake.calls[1].url.params["param_since"] == "2026-12-20 08:10:00"

    from netflowviz.models import Flow, Source
    src = session.query(Source).filter_by(name="akv").one()
    assert src.kind == "akvorado"
    f = session.query(Flow).filter_by(src_ip="10.0.0.5").one()
    assert f.protocol == "tcp" and f.dst_port == 443 and f.device == "r1" and f.bytes == 12_000_000
    assert session.query(Flow).filter_by(src_ip="fd00::1").one().action == "deny"


def test_clickhouse_errors(session):
    with pytest.raises(akvorado.AkvoradoError, match="HTTP 401"):
        akvorado.import_from_akvorado(session, CFG, "akv", client=FakeClickHouse(status=401).client())
    now = datetime.now(timezone.utc)
    with pytest.raises(akvorado.AkvoradoError, match="nothing to import"):
        akvorado.resolve_window(session, "akv", now, now - timedelta(hours=1))


def test_api_status_and_import(client, monkeypatch):
    assert client.get("/api/v1/akvorado/status").json() == {"configured": False}
    assert client.post("/api/v1/akvorado/import", json={}).status_code == 409

    monkeypatch.setenv("NETFLOWVIZ_AKVORADO_CLICKHOUSE_URL", "http://ch.example:8123/")
    st = client.get("/api/v1/akvorado/status").json()
    assert st == {"configured": True, "host": "ch.example", "database": "default", "table": "flows"}

    fake = FakeClickHouse()
    real_fetch = akvorado.fetch_rows
    monkeypatch.setattr(akvorado, "fetch_rows", lambda cfg, s, u, m=akvorado.MAX_ROWS, c=None: real_fetch(cfg, s, u, m, fake.client()))
    r = client.post("/api/v1/akvorado/import", json={"source": "edge", "netname_as": "app", "lookback_hours": 2})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["imported"] == 2 and body["source"] == "edge" and body["window"]["rows"] == 2
    assert str(fake.calls[0].url).startswith("http://ch.example:8123/")
    apps = {a["name"] for a in client.get("/api/v1/applications").json()}
    assert {"web", "api"} <= apps
    assert client.post("/api/v1/akvorado/import", json={"netname_as": "x"}).status_code == 422


def test_networks_feed(client):
    client.post("/api/v1/servers/import", files={"file": ("s.csv", b"name,ip,environment,zone,application\n"
                                                                      b"web1,10.0.0.5,prod,dmz,shop\n"
                                                                      b"db1,10.0.2.7,prod,data,\n")})
    assert client.post("/api/v1/mappings", json={"cidr": "10.9.0.0/24", "application": "billing"}).status_code in (200, 201)
    assert client.post("/api/v1/mappings", json={"cidr": "0.0.0.0/0", "application": "internet", "external": True}).status_code in (200, 201)
    nets = client.get("/api/v1/akvorado/networks").json()["networks"]
    by = {n["prefix"]: n for n in nets}
    assert by["10.0.0.5/32"] == {"prefix": "10.0.0.5/32", "name": "shop", "role": "dmz", "tenant": "prod"}
    assert by["10.0.2.7/32"]["name"] == "db1" and by["10.0.2.7/32"]["role"] == "data"
    assert by["10.9.0.0/24"] == {"prefix": "10.9.0.0/24", "name": "billing"}
    assert "0.0.0.0/0" not in by


def test_cli_requires_url(monkeypatch, capsys, tmp_path):
    from netflowviz.cli import _parse_when, main

    monkeypatch.delenv("NETFLOWVIZ_AKVORADO_CLICKHOUSE_URL", raising=False)
    assert main(["import-akvorado", "--db", f"sqlite:///{tmp_path / 'x.db'}"]) == 2
    assert "clickhouse-url" in capsys.readouterr().err
    assert _parse_when("2026-12-20T08:00:00Z") == datetime(2026, 12, 20, 8, tzinfo=timezone.utc)
    assert datetime.now(timezone.utc) - _parse_when("2h") > timedelta(minutes=119)


def test_recommendation_aerleon_export(client):
    from netflowviz.sample import load_sample
    from netflowviz import db as dbmod

    with dbmod.SessionLocal() as s:
        load_sample(s, count=800, seed=1)
    rec = client.post("/api/v1/recommendations", json={"use_ai": False}).json()
    r = client.get(f"/api/v1/recommendations/{rec['id']}/firewall-rules", params={"format": "aerleon"})
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert "aerleon.zip" in r.headers["content-disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.content))
    policy = next(n for n in z.namelist() if n.startswith("policies/"))
    text = z.read(policy).decode()
    assert "cisco:" in text and "juniper:" in text and "arista:" in text


def test_clickhouse_sql_runs_on_real_engine():
    """Runs the generated SQL on embedded ClickHouse (chdb) when installed."""
    chdb_session = pytest.importorskip("chdb.session")
    s = chdb_session.Session()
    s.query("CREATE DATABASE IF NOT EXISTS akv")
    s.query("""CREATE TABLE akv.flows (TimeReceived DateTime, SrcAddr IPv6, DstAddr IPv6, SrcPort UInt16, DstPort UInt16,
        Proto UInt32, Bytes UInt64, Packets UInt64, SamplingRate UInt64, ForwardingStatus UInt32,
        ExporterName LowCardinality(String), SrcNetName LowCardinality(String), DstNetName LowCardinality(String))
        ENGINE = MergeTree ORDER BY TimeReceived""")
    s.query("""INSERT INTO akv.flows VALUES
        ('2026-12-20 08:00:00', toIPv6('::ffff:10.0.0.5'), toIPv6('::ffff:10.0.1.10'), 51000, 443, 6, 1000, 10, 1000, 64, 'r1', 'web', 'api'),
        ('2026-12-20 08:00:05', toIPv6('::ffff:10.0.1.10'), toIPv6('::ffff:10.0.0.5'), 443, 51000, 6, 5000, 8, 1000, 64, 'r1', 'api', 'web'),
        ('2026-12-20 08:02:00', toIPv6('fd00::1'), toIPv6('fd00::2'), 0, 0, 58, 100, 1, 512, 130, 'r2', '', ''),
        ('2026-12-20 10:00:00', toIPv6('::ffff:10.0.0.5'), toIPv6('::ffff:10.0.1.10'), 51000, 443, 6, 1, 1, 1, 64, 'r1', '', '')""")
    q = (akvorado.build_query("akv", "flows")
         .replace("{since:DateTime}", "toDateTime('2026-12-20 07:00:00', 'UTC')")
         .replace("{until:DateTime}", "toDateTime('2026-12-20 09:00:00', 'UTC')")
         .replace("FORMAT JSONEachRow", ""))
    rows = [json.loads(line) for line in str(s.query(q, "JSONEachRow")).splitlines() if line.strip()]
    assert len(rows) == 2
    web = next(r for r in rows if r["dst_port"] == 443)
    assert (web["src_ip"], web["dst_ip"], int(web["bytes"]), int(web["connections"])) == ("10.0.0.5", "10.0.1.10", 6_000_000, 1)
    icmp = next(r for r in rows if r["protocol"] == 58)
    assert icmp["action"] == "deny" and icmp["dst_port"] == -1
