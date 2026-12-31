"""Raw NSX firewall logs (Aria Operations for Logs exports) are parsed by the server."""

from __future__ import annotations

import gzip
import io
import json

import pytest

from lohkaus.services import nsxlogs
from lohkaus.services.flowfiles import FlowFiles
from lohkaus.services.nsxlogs import NsxLog

URL = "/api/v1/flows/import/file?source=nsx-dfw&source_kind=nsx"
T0 = 1797724800000  # 2026-12-20T00:00:00Z


def event(text: str, ms: int = T0, host: str = "esx1") -> str:
    # PowerShell 5.1 writes ">" as \u003e
    return json.dumps({"text": text, "timestamp": ms, "fields": [{"name": "hostname", "content": host}]}).replace(">", "\\u003e")


def pack(*events: str) -> bytes:
    return gzip.compress("".join(e + "\n" for e in events).encode())


def post(client, *files: tuple[str, bytes], query: str = ""):
    return client.post(URL + query, files=[("file", f) for f in files])


@pytest.mark.parametrize(("line", "expected"), [
    ("2c8e1a4f INET match PASS 3001 IN 60 TCP 10.10.0.11/52000->10.20.0.5/8080 S",
     ("10.10.0.11", "10.20.0.5", "8080", "TCP", "allow", "3001")),
    ("<181>1 2026-12-20T00:00:00Z esx1 FIREWALL_PKTLOG: b6507827 INET match PASS mainrs/1024 IN 52 TCP "
     "192.168.4.3/49627->192.168.4.4/49153 SEW", ("192.168.4.3", "192.168.4.4", "49153", "TCP", "allow", "1024")),
    ("028cd586 INET match DROP mainrs/1027 IN 36 PROTO 2 0.0.0.0->224.0.0.1",
     ("0.0.0.0", "224.0.0.1", None, "2", "deny", "1027")),
    ("2c8e1a4f INET TERM 3001 IN TCP FIN 10.10.0.11/52000->10.20.0.5/8080 12/10 1500/9000",
     ("10.10.0.11", "10.20.0.5", "8080", "TCP", "allow", "3001")),
    ("<1 55f1af2f:b0e05913> INET reason-match PASS 1005 OUT 60 TCP 1.1.1.10/45120->91.189.92.38/443 S",
     ("1.1.1.10", "91.189.92.38", "443", "TCP", "allow", "1005")),
    ("<1 55f1af2f:b0e05913> INET TERM PASS 1005 IN UDP 40.40.40.10/60613->1.1.1.10/42917",
     ("40.40.40.10", "1.1.1.10", "42917", "UDP", "allow", "1005")),
    ("5a INET6 match REJECT 7 OUT 80 TCP fd00::1/5000->fd00::2/443 S", ("fd00::1", "fd00::2", "443", "TCP", "deny", "7")),
    ("5a INET match DROP 7 OUT 84 ICMP 10.0.0.1->10.0.0.2", ("10.0.0.1", "10.0.0.2", None, "ICMP", "deny", "7")),
])
def test_log_formats(line, expected):
    log = NsxLog()
    (rec,) = [*log.add([event(line).encode()]), *log.flush()]
    assert tuple(rec[k] for k in ("src_ip", "dst_ip", "dst_port", "protocol", "action", "rule")) == expected
    assert rec["device"] == "esx1" and rec["first_seen"].isoformat() == "2026-12-20T00:00:00+00:00"
    assert log.skipped == 0


def test_lines_that_are_not_traffic():
    log = NsxLog()
    lines = [event("5a INET match NAT 7 OUT 60 TCP 10.0.0.1/1->10.0.0.2/2 S"), event("vpxd: user logged in"),
             "not json", '{"timestamp": 1}', '["x"]', " "]
    assert [*log.add([s.encode() for s in lines]), *log.flush()] == []
    assert (log.lines, log.skipped) == (5, 4)  # NAT is a firewall line without a decision
    assert log.examples == ["vpxd: user logged in", "not json", '{"timestamp": 1}']


def test_bad_timestamps_are_unknown():
    log = NsxLog()
    line = "a INET match PASS 1 IN 60 TCP 10.0.0.1/1->10.0.0.2/443 S"
    (rec,) = [*log.add([event(line, 0).encode(), event(line, 10**18).encode()]), *log.flush()]
    assert rec["first_seen"] is None and rec["last_seen"] is None
    (rec,) = [*log.add([event(line, 0).encode(), event(line, T0).encode()]), *log.flush()]
    assert rec["last_seen"].year == 2026


def test_many_flows_are_handed_on_in_parts(monkeypatch):
    monkeypatch.setattr(nsxlogs, "MAX_FLOWS", 2)
    log = NsxLog()
    lines = [event(f"a INET match PASS 1 IN 60 TCP 10.0.0.1/1->10.0.0.2/{p} S").encode() for p in range(1, 6)]
    parts = list(log.add(lines))
    assert len(parts) == 4 and len(list(log.flush())) == 1


def test_import_many_files(client):
    line = "a INET match PASS {} IN 60 TCP 10.0.0.1/{}->10.0.0.2/443 S"
    r = post(client,
             ("2026-12-20/000000.jsonl.gz", pack()),  # quiet minute
             ("2026-12-20/000100.jsonl.gz", pack(event(line.format(1, 5000), T0 + 60_000), event("other log"))),
             ("2026-12-20/000200.jsonl.gz", pack(event(line.format(2, 5001), T0 + 120_000, "esx2"))),
             ("2026-12-20/000300.jsonl", (event("a INET match DROP 9 IN 60 UDP 10.0.0.3/1->10.0.0.2/53", T0) + "\n").encode()))
    assert r.status_code == 200, r.text
    assert r.json() == {"batch_id": 1, "source": "nsx-dfw", "received": 2, "imported": 2, "failed": 0, "errors": [],
                        "files": 4, "log_lines": 4, "skipped_lines": 1, "skipped_examples": ["other log"]}
    flows = {f["dst_port"]: f for f in client.get("/api/v1/flows").json()["items"]}
    web = flows[443]
    assert (web["action"], web["rule"], web["device"]) == ("allow", "2", "esx2")
    assert web["first_seen"].startswith("2026-12-20T00:01:00") and web["last_seen"].startswith("2026-12-20T00:02:00")
    assert (flows[53]["action"], flows[53]["protocol"]) == ("deny", "udp")
    assert client.get("/api/v1/imports").json()[0]["format"] == "nsx"


def test_concatenated_gzip_as_request_body(client):
    body = b"".join(pack(event(f"a INET match PASS 1 IN 60 TCP 10.0.0.{i}/1->10.0.1.1/443 S")) for i in (1, 2, 3))
    assert client.post(URL, content=body).json()["imported"] == 3


def test_damaged_file_is_reported_and_the_rest_imported(client):
    ok = pack(event("a INET match PASS 1 IN 60 TCP 10.0.0.1/1->10.0.1.1/443 S"))
    r = post(client, ("cut.jsonl.gz", ok[:-12]), ("fake.jsonl.gz", b"\x1f\x8bnonsense-nonsense"), ("ok.jsonl.gz", ok)).json()
    assert r["failed"] == 2 and r["imported"] == 1
    assert "cut.jsonl.gz: cannot unpack" in r["errors"][0] and "fake.jsonl.gz: cannot unpack" in r["errors"][1]


def test_only_quiet_minutes(client):
    r = post(client, ("a.jsonl.gz", pack()), ("b.jsonl.gz", pack()))
    assert r.status_code == 200 and r.json()["received"] == 0 and r.json()["files"] == 2


def test_canonical_files_many_and_gzip(client):
    csv = b"src_ip,dst_ip,dst_port\n10.0.0.1,10.0.0.2,80\n"
    r = post(client, ("a.csv.gz", gzip.compress(csv)), ("b.csv", csv.replace(b"80", b"81")))
    assert r.json()["imported"] == 2 and "log_lines" not in r.json()
    record = b'{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 82, "text": "x"}\n'
    r = post(client, ("a.jsonl", record))  # canonical NDJSON is still that
    assert r.json()["imported"] == 1 and "log_lines" not in r.json()


def test_empty_and_bad_uploads(client):
    assert post(client, ("a.csv", b"")).status_code == 422
    assert post(client, ("a.csv", b""), query="&format=nsx").status_code == 422
    assert post(client, ("a.csv", b" \n")).status_code == 422
    r = post(client, ("a.csv.gz", b"\x1f\x8bnonsense-nonsense"), query="&format=csv")
    assert r.status_code == 422 and "cannot unpack" in r.json()["detail"]


def test_unpacked_size_limit(monkeypatch):
    monkeypatch.setattr("lohkaus.services.flowfiles.MAX_UNPACKED", 10)
    with pytest.raises(ValueError, match="split the file"):
        FlowFiles([("a.csv.gz", io.BytesIO(gzip.compress(b"src_ip,dst_ip\n")))])


def test_cli_import(tmp_path, capsys):
    from lohkaus.cli import main

    f = tmp_path / "x.jsonl.gz"
    f.write_bytes(pack(event("a INET match PASS 1 IN 60 TCP 10.0.0.1/1->10.0.1.1/443 S")))
    assert main(["import", str(f), "--db", f"sqlite:///{tmp_path}/t.db"]) == 0
    assert json.loads(capsys.readouterr().out)["log_lines"] == 1
