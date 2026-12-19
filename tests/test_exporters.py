"""Tests for the standalone syslog exporter (exporters/syslog_exporter).

The exporter is standard-library only and is imported by putting exporters/ on
sys.path. Sample logs under tests/fixtures/syslog/ are SYNTHETIC (written from
vendor format documentation), not captured traffic.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import shutil
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "exporters"))

from syslog_exporter import CANONICAL_FIELDS  # noqa: E402
from syslog_exporter.cli import main as cli_main  # noqa: E402
from syslog_exporter.envelope import parse_envelope  # noqa: E402
from syslog_exporter.output import ApiOutput, OutputError  # noqa: E402
from syslog_exporter.parsers import REGISTRY, load_plugin  # noqa: E402
from syslog_exporter.parsers.base import Context, build_parsers  # noqa: E402
from syslog_exporter.parsers.generic import load_mapping  # noqa: E402
from syslog_exporter.pipeline import Filters, Pipeline  # noqa: E402
from syslog_exporter.reader import FileReader, StateStore  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "syslog"
REF = datetime(2026, 12, 20, 0, 0, 0)  # reference "now" for year inference of BSD timestamps


def run_lines(lines, aggregate=False, formats=None, filters=None, mapping=None, **ctx_kw):
    ctx = Context(mapping=mapping or {}, **ctx_kw)
    p = Pipeline(build_parsers(ctx, formats), filters=filters, aggregate=aggregate, reference=REF,
                 forced=bool(formats))
    p.feed_many(lines)
    return p.drain(), p


def run_fixture(name, **kw):
    with open(FIX / name, encoding="utf-8") as fh:
        return run_lines(fh, **kw)


def find(records, **match):
    out = [r for r in records if all(r.get(k) == v for k, v in match.items())]
    assert out, "no record matching %r in %r" % (match, records)
    return out[0]


# ----------------------------------------------------------------------------- envelope

@pytest.mark.parametrize("line,ts,host,app,msg_start", [
    ("<14>Dec 19 10:00:01 fw01 kernel: hello", datetime(2026, 12, 19, 10, 0, 1), "fw01", "kernel", "hello"),
    ("Dec  9 10:00:01 fw01 sshd[123]: msg", datetime(2026, 12, 9, 10, 0, 1), "fw01", "sshd", "msg"),
    ("Dec 19 10:00:01 PA-VM 1,2026/12/19 10:00:01,x,TRAFFIC", datetime(2026, 12, 19, 10, 0, 1), "PA-VM", None,
     "1,2026"),
    ("<166>Dec 19 2026 10:02:01 ASA-DC1 : %ASA-6-302013: Built", datetime(2026, 12, 19, 10, 2, 1), "ASA-DC1", None,
     "%ASA-6-302013"),
    ("<166>Dec 19 2026 10:02:01: %ASA-6-302013: Built", datetime(2026, 12, 19, 10, 2, 1), None, None,
     "%ASA-6-302013"),
    ("<166>%ASA-6-302013: Built", None, None, None, "%ASA-6-302013"),
    ("2026-12-19T10:00:01.5+01:00 router01 kernel: x",
     datetime(2026, 12, 19, 10, 0, 1, 500000, tzinfo=timezone(__import__("datetime").timedelta(hours=1))),
     "router01", "kernel", "x"),
    ("<189>date=2026-12-19 time=10:01:01 devname=\"FGT\"", None, None, None, "date=2026-12-19"),
    ("2026-12-19T10:00:01Z 10.0.0.1 <14>Dec 19 10:00:01 PA-VM 1,2026",
     datetime(2026, 12, 19, 10, 0, 1, tzinfo=timezone.utc), "PA-VM", None, "1,2026"),
    ("Dec 19 10:05:01 10.0.0.9 Dec 19 10:05:01 pfsense filterlog[54321]: 5,,,", datetime(2026, 12, 19, 10, 5, 1),
     "pfsense", "filterlog", "5,,,"),
    ("raw text only", None, None, None, "raw text only"),
])
def test_envelope_variants(line, ts, host, app, msg_start):
    env = parse_envelope(line, REF)
    assert env.timestamp == ts
    assert env.host == host
    assert env.app == app
    assert env.message.startswith(msg_start)


def test_envelope_rfc5424_structured_data():
    line = ('<14>1 2026-12-19T10:06:01.000Z SRX RT_FLOW - RT_FLOW_SESSION_CLOSE '
            '[junos@2636.1.1.1.2.40 a="1" b="x\\"y"][meta x="2"] tail msg')
    env = parse_envelope(line, REF)
    assert env.timestamp == datetime(2026, 12, 19, 10, 6, 1, tzinfo=timezone.utc)
    assert (env.host, env.app, env.msgid, env.pri) == ("SRX", "RT_FLOW", "RT_FLOW_SESSION_CLOSE", 14)
    assert env.sd == {"junos@2636.1.1.1.2.40": {"a": "1", "b": 'x"y'}, "meta": {"x": "2"}}
    assert env.message == "tail msg"
    # Check Point's pseudo-SD ([key:"value"; ...]) is not valid SD and stays in the message
    env = parse_envelope('<134>1 2026-12-19T10:03:01Z CP CheckPoint 2112 - [action:"Accept"; src:"1"]', REF)
    assert env.sd == {} and env.message.startswith('[action:"Accept"')


def test_bsd_year_rollover():
    env = parse_envelope("Dec 31 23:59:59 fw x: y", datetime(2027, 1, 1, 0, 0, 5))
    assert env.timestamp.year == 2026


# ----------------------------------------------------------------------------- parsers

def test_registry_contains_all_vendors():
    names = set(REGISTRY) if REGISTRY else set()
    build_parsers(Context())
    names = set(REGISTRY)
    assert {"paloalto", "fortinet", "cisco", "checkpoint", "juniper", "nsx", "pfsense", "iptables", "azure", "cef",
            "leef", "kv"} <= names


def test_paloalto_csv():
    recs, p = run_fixture("paloalto.log")
    assert len(recs) == 5  # start skipped, THREAT/SYSTEM ignored
    r = find(recs, src_ip="10.10.1.15", dst_ip="10.20.5.40")
    assert r["dst_port"] == 1433 and r["src_port"] == 51234 and r["protocol"] == "tcp"
    assert r["action"] == "allow" and r["bytes"] == 15320 and r["packets"] == 42
    assert (r["src_zone"], r["dst_zone"], r["rule"], r["application_hint"], r["device"]) == \
        ("web", "db", "web-to-db", "mssql-db", "PA-3220-DC1")
    assert r["timestamp"].startswith("2026-12-19T10:00:01")
    assert find(recs, src_ip="198.51.100.23")["action"] == "deny"
    assert find(recs, src_ip="10.10.1.20")["action"] == "deny"  # reset-both
    assert find(recs, dst_ip="8.8.8.8")["connections"] == 3  # repeat count
    assert p.stats["paloalto"].skipped == 2  # session start + a truncated THREAT url line
    recs, _ = run_fixture("paloalto.log", count_session_start=True)
    assert len(recs) == 6


def test_fortinet_kv():
    recs, _ = run_fixture("fortinet.log")
    assert len(recs) == 4  # start + event skipped
    r = find(recs, src_ip="10.10.1.15")
    assert r["dst_port"] == 443 and r["protocol"] == "tcp" and r["action"] == "allow"
    assert r["bytes"] == 22200 and r["packets"] == 45
    assert (r["src_zone"], r["dst_zone"], r["rule"], r["device"]) == ("port2", "port3", "web-to-api", "FGT-EDGE-01")
    assert r["application_hint"] == "HTTPS.BROWSER"
    assert r["timestamp"].startswith("2026-12-19T10:01:01")  # from eventtime (ns)
    assert find(recs, src_ip="203.0.113.77")["action"] == "deny"
    dns = find(recs, src_ip="10.10.1.17")
    assert dns["protocol"] == "udp" and dns["action"] == "allow" and dns["src_hostname"] == "ws-017"
    # file prefix in front of a FortiGate line without its own header
    assert find(recs, src_ip="10.10.1.16")["device"] == "FGT-EDGE-01"


def test_cisco_asa_ftd():
    recs, p = run_fixture("cisco_asa.log")
    inbound = find(recs, src_ip="198.51.100.10")
    assert inbound["dst_ip"] == "10.20.5.40" and inbound["dst_port"] == 443 and inbound["bytes"] == 12345
    assert (inbound["src_zone"], inbound["dst_zone"], inbound["device"]) == ("outside", "dmz", "ASA-DC1")
    # outbound: built tells us the inside host is the initiator
    out = find(recs, src_ip="10.10.1.15", dst_ip="93.184.216.34", action="allow")
    assert out["dst_port"] == 443 and out["bytes"] == 54321
    # teardown without built: responder guessed by lower port
    guess = find(recs, src_ip="10.10.1.20")
    assert guess["dst_ip"] == "10.20.5.41" and guess["dst_port"] == 8443
    udp = find(recs, dst_ip="8.8.8.8")
    assert udp["protocol"] == "udp" and udp["dst_port"] == 53 and udp["bytes"] == 220
    icmp = find(recs, dst_ip="8.8.4.4")
    assert icmp["protocol"] == "icmp" and icmp["src_ip"] == "10.10.1.15" and icmp.get("dst_port") is None
    d = find(recs, src_ip="198.51.100.66", protocol="tcp")
    assert d["action"] == "deny" and d["dst_port"] == 22 and d["rule"] == "outside_access_in"
    assert find(recs, src_ip="198.51.100.66", protocol="icmp")["action"] == "deny"
    acl = find(recs, src_ip="10.10.1.30")
    assert acl["action"] == "deny" and acl["connections"] == 4 and acl["rule"] == "inside_access_in"
    assert find(recs, src_ip="198.51.100.70")["dst_port"] == 23  # 106001
    assert find(recs, src_ip="198.51.100.71")["protocol"] == "udp"  # 106006
    assert find(recs, src_ip="198.51.100.72")["action"] == "deny"  # 710003
    assert find(recs, src_ip="10.10.9.5")["dst_port"] == 22  # 710002 named port
    ftd = find(recs, src_ip="10.10.1.40")
    assert ftd["dst_port"] == 5432 and ftd["bytes"] == 6000 and ftd["packets"] == 19
    assert (ftd["src_zone"], ftd["dst_zone"], ftd["rule"]) == ("INSIDE_ZONE", "DMZ_ZONE", "app-to-pg")
    assert ftd["connections"] == 1  # 430002 (start) not counted
    assert find(recs, src_ip="10.10.1.41")["action"] == "deny"
    # 106100 permitted is skipped by default (the session is counted by its teardown)
    assert not [r for r in recs if r["src_ip"] == "10.10.1.15" and r.get("dst_port") == 443
                and r["dst_ip"] == "10.20.5.40"]
    assert len(recs) == 15
    assert p.stats["cisco"].matched == 22


def test_asa_no_double_count():
    lines = [
        "Dec 19 10:00:00 asa : %ASA-6-302013: Built inbound TCP connection 1 for outside:1.1.1.1/40000 "
        "(1.1.1.1/40000) to inside:10.0.0.5/443 (2.2.2.5/443)",
        "Dec 19 10:00:05 asa : %ASA-6-302014: Teardown TCP connection 1 for outside:1.1.1.1/40000 to "
        "inside:10.0.0.5/443 duration 0:00:05 bytes 100 TCP FINs",
        "Dec 19 10:00:06 asa : %ASA-6-302013: Built inbound TCP connection 2 for outside:1.1.1.1/40001 "
        "(1.1.1.1/40001) to inside:10.0.0.5/443 (2.2.2.5/443)",
        "Dec 19 10:00:09 asa : %ASA-6-302014: Teardown TCP connection 2 for outside:1.1.1.1/40001 to "
        "inside:10.0.0.5/443 duration 0:00:03 bytes 50 TCP FINs",
        "Dec 19 10:00:10 asa : %ASA-4-106023: Deny tcp src outside:1.1.1.1/40002 dst inside:10.0.0.5/22 "
        "by access-group \"out\" [0x0, 0x0]",
    ]
    recs, _ = run_lines(lines, aggregate=True)
    allow = find(recs, action="allow")
    assert allow["connections"] == 2 and allow["bytes"] == 150
    assert allow["first_seen"].startswith("2026-12-19T10:00:05") and allow["last_seen"].startswith(
        "2026-12-19T10:00:09")
    assert find(recs, action="deny")["connections"] == 1
    recs, _ = run_lines(lines, aggregate=True, count_session_start=True)
    assert find(recs, action="allow")["connections"] == 2  # counted on built instead, still not doubled
    assert find(recs, action="allow")["bytes"] == 0


def test_asa_count_acl_permit_option():
    line = ("Dec 19 10:00:00 asa : %ASA-6-106100: access-list in permitted tcp inside/10.0.0.1(5000) -> "
            "dmz/10.0.1.1(443) hit-cnt 7 first hit [0x1, 0x0]")
    assert run_lines([line])[0] == []
    recs, _ = run_lines([line], asa_count_acl_permit=True)
    assert recs[0]["action"] == "allow" and recs[0]["connections"] == 7


def test_checkpoint():
    recs, _ = run_fixture("checkpoint.log")
    assert len(recs) == 4  # "Key Install" skipped
    a = find(recs, src_ip="10.10.1.15")
    assert a["action"] == "allow" and a["dst_port"] == 8443 and a["src_port"] == 53122
    assert (a["src_zone"], a["dst_zone"], a["rule"], a["device"]) == ("Internal", "DMZ", "web-to-app", "10.0.0.254")
    assert a["bytes"] == 10100 and a["packets"] == 22
    assert a["timestamp"].startswith("2026-12-19T10:03:01")
    assert find(recs, src_ip="198.51.100.90")["action"] == "deny"  # Drop
    rej = find(recs, src_ip="10.10.1.50")  # key=value form
    assert rej["action"] == "deny" and rej["protocol"] == "udp" and rej["dst_port"] == 161
    cef = find(recs, src_ip="10.10.1.60")  # Check Point CEF
    assert cef["action"] == "allow" and cef["rule"] == "web-to-app" and cef["src_zone"] == "Internal"


def test_iptables_and_custom_action():
    recs, _ = run_fixture("iptables.log")
    blk = find(recs, src_ip="198.51.100.7")
    assert blk["action"] == "deny" and blk["dst_port"] == 22 and blk["bytes"] == 60 and blk["packets"] == 1
    assert blk["src_zone"] == "eth0" and blk["rule"] == "UFW BLOCK" and blk["device"] == "web01"
    assert find(recs, src_ip="10.10.9.5")["action"] == "allow"
    icmp = find(recs, dst_ip="203.0.113.50")
    assert icmp["protocol"] == "icmp" and icmp["action"] == "deny" and icmp["dst_zone"] == "eth0"
    assert find(recs, dst_ip="10.20.5.53")["action"] == "allow"
    assert find(recs, dst_ip="10.20.5.54")["action"] == "deny"  # REJECT matched by default regex
    line = ("Dec 19 10:04:05 r kernel: FWLOG-77 IN=eth1 OUT=eth0 SRC=10.0.0.1 DST=10.0.0.2 LEN=60 PROTO=TCP "
            "SPT=1 DPT=2")
    assert run_lines([line])[0][0]["action"] == "unknown"
    assert run_lines([line], iptables_actions=[("FWLOG-77", "allow")])[0][0]["action"] == "allow"
    assert run_lines([line], iptables_default_action="deny")[0][0]["action"] == "deny"


def test_pfsense_filterlog():
    recs, _ = run_fixture("pfsense.log")
    assert len(recs) == 4
    b = find(recs, src_ip="198.51.100.7")
    assert b["action"] == "deny" and b["dst_port"] == 22 and b["src_zone"] == "igb1" and b["rule"] == "1000000103"
    assert find(recs, dst_ip="10.20.5.53")["protocol"] == "udp"
    v6 = find(recs, src_ip="2001:db8:10::15")
    assert v6["dst_ip"] == "2001:db8:20::40" and v6["dst_port"] == 443 and v6["action"] == "allow"
    assert v6["device"] == "opnsense.local"
    assert find(recs, src_ip="198.51.100.8")["protocol"] == "icmp"


def test_juniper_rt_flow():
    recs, p = run_fixture("juniper.log")
    assert len(recs) == 4  # 2 CREATE skipped
    sd = find(recs, src_ip="10.10.1.15")
    assert sd["bytes"] == 10500 and sd["packets"] == 22 and sd["rule"] == "web-to-app"
    assert (sd["src_zone"], sd["dst_zone"], sd["application_hint"], sd["device"]) == ("trust", "dmz", "SSL", "SRX-DC1")
    brief = find(recs, src_ip="10.10.1.16")
    assert brief["bytes"] == 4800 and brief["packets"] == 14 and brief["dst_port"] == 443
    assert brief["protocol"] == "tcp" and brief["src_zone"] == "trust"
    deny = find(recs, src_ip="198.51.100.9")
    assert deny["action"] == "deny" and deny["rule"] == "default-deny" and deny["dst_zone"] == "dmz"
    bsd_sd = find(recs, src_ip="10.10.1.18")  # structured block inside a BSD line
    assert bsd_sd["protocol"] == "udp" and bsd_sd["bytes"] == 200
    recs, _ = run_fixture("juniper.log", count_session_start=True)
    assert len(recs) == 6


def test_nsx_dfw_packet_logs():
    recs, p = run_fixture("nsx.log")
    assert len(recs) == 4  # match PASS and NAT skipped; TERM counts the session
    term = find(recs, src_ip="10.10.0.11")
    assert (term["action"], term["rule"], term["device"], term["dst_port"]) == ("allow", "3001", "esx-dc1-01", 8080)
    assert term["bytes"] == 10500 and term["packets"] == 22 and term["timestamp"].startswith("2026-12-19T10:07:05")
    drop = find(recs, src_ip="172.16.10.10")
    assert drop["action"] == "deny" and drop["rule"] == "3006" and drop["dst_port"] == 5432
    icmp = find(recs, src_ip="198.51.100.7")
    assert icmp["protocol"] == "icmp" and icmp["action"] == "deny" and icmp["rule"] == "2" and icmp.get("dst_port") is None
    dns = find(recs, src_ip="10.10.4.5")
    assert dns["protocol"] == "udp" and dns["rule"] == "2001" and dns["bytes"] == 200
    recs, _ = run_fixture("nsx.log", count_session_start=True)
    assert len(recs) == 5


def test_azure_firewall_logs():
    recs, p = run_fixture("azure_firewall.log")
    assert len(recs) == 8
    app = find(recs, src_ip="10.10.0.12", dst_fqdn="security.ubuntu.com")  # application rule: FQDN-only
    assert app.get("dst_ip") is None and app["dst_port"] == 443 and app["protocol"] == "tcp"
    recs = [r for r in recs if r.get("dst_ip")]
    assert {r["device"] for r in recs} == {"azfw-hub"}
    legacy = find(recs, src_ip="10.10.0.12")
    assert (legacy["action"], legacy["rule"], legacy["dst_port"]) == ("allow", "allow-app-to-db", 5432)
    assert legacy["timestamp"].startswith("2026-12-19T10:08:00")
    assert find(recs, src_ip="111.35.136.173")["action"] == "deny"
    dnat = find(recs, src_ip="203.0.113.9")
    assert dnat["dst_ip"] == "172.16.10.10" and dnat["action"] == "allow"  # translated destination
    assert find(recs, src_ip="10.30.0.17")["protocol"] == "icmp"
    rs = find(recs, src_ip="10.10.4.6")  # resource-specific record inside an Event Hub batch
    assert (rs["protocol"], rs["dst_port"], rs["rule"]) == ("udp", 53, "allow-dns")
    assert find(recs, src_ip="203.0.113.10")["dst_ip"] == "172.16.10.10"
    la = find(recs, src_ip="172.16.10.11")  # flat Log Analytics row
    assert la["action"] == "deny" and la["rule"] == "deny-dmz-to-db"


def test_squid_access_log_gives_fqdn_only_records():
    recs, p = run_fixture("squid.log", aggregate=True)
    login = [r for r in recs if r.get("dst_fqdn") == "login.microsoftonline.com"]
    assert {r.get("dst_ip") for r in login} == {"20.190.151.7", "10.30.0.50"}  # direct, and via a parent proxy
    assert all(r["fqdn_only"] and r["dst_port"] == 443 for r in login)
    wu = find(recs, dst_fqdn="download.windowsupdate.com")
    assert (wu["dst_port"], wu["action"], wu["src_ip"]) == (80, "allow", "10.200.0.15")
    denied = find(recs, dst_fqdn="torrent-tracker.example.org")
    assert denied.get("dst_ip") is None and denied["action"] == "deny" and denied["dst_port"] == 6969


def test_fqdn_fields_from_vendor_logs():
    lines = [
        # FortiGate traffic log with the TLS SNI / HTTP host in "hostname"
        'date=2026-12-19 time=10:09:00 devname="fgt-edge" eventtime=1797674940 type="traffic" subtype="forward" '
        'srcip=10.200.0.21 srcport=50123 srcintf="lan" dstip=140.82.112.6 dstport=443 dstintf="wan1" policyid=7 '
        'proto=6 action="close" service="HTTPS" hostname="api.github.com" sentbyte=1200 rcvdbyte=34000',
        # PAN-OS URL filtering log (THREAT, subtype url): FQDN evidence only
        '<14>Dec 19 10:00:05 PA-3220-DC1 1,2026/12/19 10:00:05,013201001234,THREAT,url,2561,2026/12/19 10:00:05,'
        '10.10.1.15,151.101.1.69,0.0.0.0,0.0.0.0,internet-out,,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/3,'
        'default,,34567,1,51234,443,0,0,0x400000,tcp,alert,"pypi.org/simple/requests/",(9999),computer-and-internet-info,'
        'informational,client-to-server',
        # Azure Firewall resource-specific application rule log
        '{"category": "AZFWApplicationRule", "time": "2026-12-19T10:08:08Z", "properties": {"Protocol": "HTTPS", '
        '"SourceIp": "10.10.0.13", "SourcePort": 51000, "DestinationPort": 443, "Fqdn": "api.github.com", '
        '"Action": "Deny", "Rule": "default-deny"}}',
        # generic key=value with an SNI field
        'proxy: src=10.1.1.1 dst=93.184.216.34 dport=443 proto=tcp action=allow sni=www.example.com',
        # CEF from a web gateway: dhost + request URL, no destination IP
        'CEF:0|Vendor|SWG|1.0|100|web|3|src=10.1.1.2 dhost=files.example.net request=https://files.example.net/a act=blocked',
    ]
    recs, _ = run_lines(lines)
    forti = find(recs, src_ip="10.200.0.21")
    assert forti["dst_fqdn"] == "api.github.com" and forti["dst_ip"] == "140.82.112.6" and "fqdn_only" not in forti
    pan = find(recs, src_ip="10.10.1.15")
    assert (pan["dst_fqdn"], pan["fqdn_only"], pan["action"], pan["dst_port"]) == ("pypi.org", True, "allow", 443)
    az = find(recs, src_ip="10.10.0.13")
    assert az.get("dst_ip") is None and az["dst_fqdn"] == "api.github.com" and az["action"] == "deny"
    assert find(recs, src_ip="10.1.1.1")["dst_fqdn"] == "www.example.com"
    cef = find(recs, src_ip="10.1.1.2")
    assert cef.get("dst_ip") is None and cef["dst_fqdn"] == "files.example.net" and cef["action"] == "deny"


def test_cef_and_leef():
    recs, _ = run_fixture("cef.log")
    assert len(recs) == 5  # PAN THREAT skipped
    pan = find(recs, src_ip="10.10.1.15")
    assert (pan["rule"], pan["src_zone"], pan["dst_zone"], pan["application_hint"]) == \
        ("web-to-db", "web", "db", "mssql-db")
    assert pan["bytes"] == 15320 and pan["packets"] == 42 and pan["action"] == "allow" and pan["dst_port"] == 1433
    assert pan["timestamp"].startswith("2026-12-19T10:07:01")
    leef = find(recs, src_ip="10.10.1.16")
    assert (leef["rule"], leef["src_zone"], leef["dst_zone"], leef["bytes"], leef["packets"]) == \
        ("web-to-db", "web", "db", 900, 8)
    assert leef["device"] == "PA-VM" and leef["src_port"] == 51300
    fgt = find(recs, src_ip="10.10.1.17")
    assert fgt["bytes"] == 6600 and fgt["packets"] == 17 and fgt["rule"] == "web-to-api" and fgt["action"] == "allow"
    gen = find(recs, src_ip="10.10.1.18")
    assert gen["action"] == "deny" and gen["dst_port"] == 445 and gen["timestamp"].startswith("2026-12-19T10:07:05")
    leef2 = find(recs, src_ip="10.10.1.19")  # LEEF 2.0 with custom delimiter
    assert leef2["action"] == "deny" and leef2["dst_port"] == 3389


def test_generic_kv_with_mapping_json_and_ini():
    recs, _ = run_fixture("generic_kv.log", mapping=load_mapping(str(FIX / "mapping.json")))
    assert len(recs) == 3
    ok = find(recs, src_ip="10.10.1.15")
    assert ok["action"] == "allow" and ok["rule"] == "web-api" and ok["bytes"] == 1000 and ok["dst_port"] == 443
    assert find(recs, src_ip="10.10.1.16")["action"] == "deny"
    assert find(recs, src_ip="10.10.1.17")["rule"] == "json-rule"  # JSON payload
    ini = load_mapping(str(FIX / "mapping.ini"))
    assert ini["fields"]["src_ip"] == ["source"] and ini["actions"]["nok"] == "deny"
    recs2, _ = run_fixture("generic_kv.log", mapping=ini)
    assert {r["action"] for r in recs2} == {"allow", "deny"}


def test_forced_format_only_uses_that_parser():
    recs, p = run_fixture("cisco_asa.log", formats=["paloalto"])
    assert recs == [] and p.unmatched == 22


def test_plugin_parser(tmp_path):
    plugin = tmp_path / "acme.py"
    plugin.write_text(
        "from syslog_exporter.parsers import Parser, register, make_record\n"
        "@register\n"
        "class Acme(Parser):\n"
        "    name = 'acme'\n"
        "    priority = 1\n"
        "    def detect(self, env):\n"
        "        return env.message.startswith('ACME ')\n"
        "    def parse(self, env):\n"
        "        _, s, d, port, act = env.message.split()\n"
        "        return [make_record(env, s, d, None, port, 'tcp', act)]\n")
    load_plugin(str(plugin))
    try:
        recs, _ = run_lines(["Dec 19 10:00:00 box ACME 10.0.0.1 10.0.0.2 8443 permit"])
        assert recs[0]["dst_port"] == 8443 and recs[0]["action"] == "allow" and recs[0]["device"] == "box"
    finally:
        REGISTRY.pop("acme", None)


# ----------------------------------------------------------------------------- aggregation / filters

def test_aggregation_groups_and_sums():
    recs, p = run_fixture("fortinet.log", aggregate=True)
    flow = find(recs, src_ip="10.10.1.15")
    assert "timestamp" not in flow and flow.get("src_port") is None
    lines = [
        'date=2026-12-19 time=10:00:0%d type="traffic" srcip=10.0.0.1 srcport=%d dstip=10.0.0.2 dstport=443 '
        'proto=6 action="close" sentbyte=10 rcvdbyte=5 sentpkt=1 rcvdpkt=1 devname="fw%d"' % (i, 40000 + i, i)
        for i in range(1, 4)
    ]
    recs, p = run_lines(lines, aggregate=True)
    assert len(recs) == 1
    r = recs[0]
    assert (r["connections"], r["bytes"], r["packets"]) == (3, 45, 6)
    assert r["first_seen"].startswith("2026-12-19T10:00:01") and r["last_seen"].startswith("2026-12-19T10:00:03")
    assert r["device"] == "fw3"
    assert p.summary()["unique_flows"] == 1
    ctx = Context()
    p2 = Pipeline(build_parsers(ctx), aggregate=True, ignore_src_port=False, reference=REF)
    p2.feed_many(lines)
    assert len(p2.drain()) == 3


def test_cidr_and_time_filters():
    lines = open(FIX / "paloalto.log", encoding="utf-8").read().splitlines()
    recs, p = run_lines(lines, filters=Filters(exclude_cidrs=["8.8.8.0/24"]))
    assert not [r for r in recs if r["dst_ip"] == "8.8.8.8"] and p.filtered == 1
    recs, _ = run_lines(lines, filters=Filters(include_cidrs=["198.51.100.0/24", "2001:db8::/32"]))
    assert [r["src_ip"] for r in recs] == ["198.51.100.23"]
    since = datetime(2026, 12, 19, 10, 0, 4, tzinfo=timezone.utc)
    until = datetime(2026, 12, 19, 10, 0, 5, tzinfo=timezone.utc)
    recs, _ = run_lines(lines, filters=Filters(since=since, until=until))
    assert sorted(r["src_ip"] for r in recs) == ["10.30.2.8", "198.51.100.23"]


def test_sample_limit():
    ctx = Context()
    p = Pipeline(build_parsers(ctx), aggregate=False, sample_limit=2, reference=REF)
    p.feed_many(open(FIX / "paloalto.log", encoding="utf-8"))
    assert len(p.drain()) == 2


# ----------------------------------------------------------------------------- reader / state

def _read(paths, state_path):
    st = StateStore(str(state_path))
    lines = list(FileReader(st).read_all([str(p) for p in paths]))
    st.save()
    return lines


def test_state_resume_after_append(tmp_path):
    log = tmp_path / "fw.log"
    state = tmp_path / "state.json"
    log.write_text("line1\nline2\n")
    assert _read([log], state) == ["line1", "line2"]
    assert _read([log], state) == []
    with open(log, "a") as fh:
        fh.write("line3\npartial")
    assert _read([log], state) == ["line3"]  # incomplete last line left for later
    with open(log, "a") as fh:
        fh.write(" done\n")
    assert _read([log], state) == ["partial done"]


def test_state_rotation_and_truncation(tmp_path):
    log = tmp_path / "fw.log"
    state = tmp_path / "state.json"
    log.write_text("a1 first line of file A\na2\n")
    assert _read([log], state) == ["a1 first line of file A", "a2"]
    with open(log, "a") as fh:
        fh.write("a3 written before rotation\n")
    os.rename(log, tmp_path / "fw.log.1")  # logrotate (rename)
    log.write_text("b1 first line of file B\n")
    # the unread tail of the rotated file is read first, then the new file
    assert _read([log], state) == ["a3 written before rotation", "b1 first line of file B"]
    # compressing the rotated file later must not re-read it, even when globbed
    with open(tmp_path / "fw.log.1", "rb") as src, gzip.open(tmp_path / "fw.log.2.gz", "wb") as dst:
        shutil.copyfileobj(src, dst)
    os.unlink(tmp_path / "fw.log.1")
    assert _read([tmp_path / "fw.log.2.gz", log], state) == []
    # truncation (copytruncate)
    log.write_text("b1 first line of file B\n")  # same size -> nothing new
    assert _read([log], state) == []
    log.write_text("c1\n")
    assert _read([log], state) == ["c1"]


def test_gz_input_and_cli(tmp_path, capsys):
    gz = tmp_path / "pan.log.1.gz"
    with gzip.open(gz, "wt") as fh:
        fh.write((FIX / "paloalto.log").read_text())
    out = tmp_path / "out.ndjson"
    rc = cli_main([str(tmp_path / "*.gz"), "-o", str(out), "-q"])
    assert rc == 0
    recs = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(recs) == 5 and all(set(r) <= set(CANONICAL_FIELDS) for r in recs)


# ----------------------------------------------------------------------------- outputs

def test_canonical_fields_match_server_schema():
    schemas = pytest.importorskip("netflowviz.schemas")
    assert CANONICAL_FIELDS == schemas.CANONICAL_FIELDS


def test_csv_and_ndjson_outputs(tmp_path):
    csv_path = tmp_path / "flows.csv"
    nd_path = tmp_path / "flows.ndjson"
    js_path = tmp_path / "flows.json"
    for path in (csv_path, nd_path, js_path):
        assert cli_main([str(FIX / "cisco_asa.log"), "-o", str(path), "-q", "--source", "asa1"]) == 0
    with open(csv_path, newline="") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
        assert reader.fieldnames == CANONICAL_FIELDS
    nd = [json.loads(line) for line in nd_path.read_text().splitlines()]
    assert len(rows) == len(nd) > 0
    for row, rec in zip(rows, nd):
        for k in CANONICAL_FIELDS:
            assert row[k] == ("" if rec.get(k) is None else str(rec[k]))
    body = json.loads(js_path.read_text())
    assert body["source"] == "asa1" and len(body["flows"]) == len(nd)


def test_dry_run_and_exit_codes(tmp_path, capsys):
    assert cli_main([str(FIX / "*.log"), "--dry-run", "--mapping", str(FIX / "mapping.json")]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["records"] > 40
    for name in ("paloalto", "fortinet", "cisco", "checkpoint", "juniper", "nsx", "pfsense", "iptables", "azure",
                 "squid", "cef", "leef", "kv"):
        assert stats["parsers"][name]["matched"] > 0, name
    assert cli_main([str(tmp_path / "missing*.log"), "-q"]) == 4
    assert cli_main([str(FIX / "paloalto.log"), "--format", "nope", "-q"]) == 2


class _StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        srv = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        srv.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                             "body": body})
        if srv.fail_first and len(srv.requests) == 1:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b"busy")
            return
        if srv.status != 200:
            self.send_response(srv.status)
            self.end_headers()
            self.wfile.write(b'{"detail":"bad key"}')
            return
        n = len(body["flows"])
        resp = json.dumps({"batch_id": len(srv.requests), "source": body["source"], "received": n,
                           "imported": n, "failed": 0, "errors": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


@pytest.fixture()
def stub_api():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    srv.requests, srv.fail_first, srv.status = [], False, 200
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_api_push_batching_key_and_retry(stub_api, capsys):
    stub_api.fail_first = True
    url = "http://127.0.0.1:%d" % stub_api.server_address[1]
    rc = cli_main([str(FIX / "cisco_asa.log"), "--api-url", url, "--source", "fw-dc1", "--source-kind", "cisco-asa",
                   "--api-key", "s3cret", "--batch-size", "4", "--backoff", "0.01", "-q"])
    assert rc == 0
    reqs = stub_api.requests
    assert reqs[0]["path"] == "/api/v1/flows/import"
    assert all(r["headers"].get("x-api-key") == "s3cret" for r in reqs)
    ok = reqs[1:]  # first one got 503 and was retried
    assert reqs[0]["body"] == reqs[1]["body"]
    assert [len(r["body"]["flows"]) for r in ok] == [4, 4, 4, 3]
    assert ok[0]["body"]["source"] == "fw-dc1" and ok[0]["body"]["source_kind"] == "cisco-asa"
    report = json.loads(capsys.readouterr().out)
    assert report["output"]["imported"] == 15 and report["output"]["batches"] == 4
    assert report["output"]["failed"] == 0


def test_api_push_fatal_error(stub_api, tmp_path):
    stub_api.status = 401
    url = "http://127.0.0.1:%d" % stub_api.server_address[1]
    out = ApiOutput(url, "x", retries=1, backoff=0.01)
    with pytest.raises(OutputError):
        out.write([{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}])
    assert len(stub_api.requests) == 1  # 401 is not retried
    state = tmp_path / "st.json"
    rc = cli_main([str(FIX / "paloalto.log"), "--api-url", url, "--state", str(state), "-q", "--retries", "0"])
    assert rc == 3
    assert not state.exists()  # position not committed when the push failed


# ----------------------------------------------------------------------------- follow / listener

def test_follow_mode_picks_up_appends(tmp_path):
    log = tmp_path / "fw.log"
    log.write_text(open(FIX / "pfsense.log").read())
    out = tmp_path / "out.ndjson"
    state = tmp_path / "state.json"
    result = {}

    def run():
        result["rc"] = cli_main([str(log), "--follow", "--poll-interval", "0.05", "--flush-interval", "0.3",
                                 "--max-runtime", "1.5", "--state", str(state), "-o", str(out), "-q",
                                 "--no-aggregate"])

    t = threading.Thread(target=run)
    t.start()
    time.sleep(0.5)
    with open(log, "a") as fh:
        fh.write("Dec 19 10:09:00 pfsense filterlog[1]: 5,,,1000000103,igb1,match,block,in,4,0x0,,64,0,0,DF,6,tcp,"
                 "60,198.51.100.99,10.10.1.15,4444,25,0,S,1,,64240,,mss\n")
    t.join(10)
    assert result["rc"] == 0
    recs = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(recs) == 5 and recs[-1]["src_ip"] == "198.51.100.99"
    assert json.loads(state.read_text())["files"][0]["offset"] == log.stat().st_size


def test_listener_udp_and_tcp():
    from syslog_exporter.listener import SyslogListener

    lst = SyslogListener("127.0.0.1", 0, 0)
    lst.start()
    try:
        addrs = dict(lst.addresses)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<14>Dec 19 10:00:01 fw udp-line", ("127.0.0.1", addrs["udp"][1]))
        u.close()
        t = socket.create_connection(("127.0.0.1", addrs["tcp"][1]))
        msg = b"<14>Dec 19 10:00:02 fw octet-line"
        t.sendall(b"<14>Dec 19 10:00:02 fw tcp-line\n" + str(len(msg)).encode() + b" " + msg)
        t.close()
        got = []
        deadline = time.time() + 5
        while len(got) < 3 and time.time() < deadline:
            got += lst.get_lines(0.2)
    finally:
        lst.stop()
    assert len(got) == 3
    assert all(" 127.0.0.1 <14>Dec 19" in g for g in got)  # receive time + sender IP prefixed
    payloads = sorted(g.split(" 127.0.0.1 ", 1)[1] for g in got)
    assert payloads == sorted(["<14>Dec 19 10:00:01 fw udp-line", "<14>Dec 19 10:00:02 fw tcp-line", msg.decode()])
    env = parse_envelope(got[0], REF)
    assert env.host == "fw"


def test_listener_device_falls_back_to_sender_ip():
    recs, _ = run_lines(["2026-12-19T10:00:00.000+00:00 192.0.2.1 <166>%ASA-4-106023: Deny tcp src "
                         "outside:1.1.1.1/40002 dst inside:10.0.0.5/22 by access-group \"out\" [0x0, 0x0]"])
    assert recs[0]["device"] == "192.0.2.1" and recs[0]["timestamp"].startswith("2026-12-19T10:00:00")


# ----------------------------------------------------------------------------- integration with the real API

def test_integration_import_into_netflowviz(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    try:
        from fastapi.testclient import TestClient

        from netflowviz.main import create_app
    except Exception as exc:  # pragma: no cover - netflowviz not installed
        pytest.skip("netflowviz not importable: %s" % exc)
    out = tmp_path / "all.ndjson"
    rc = cli_main([str(FIX / "*.log"), "-o", str(out), "-q", "--mapping", str(FIX / "mapping.json")])
    assert rc == 0
    n = len(out.read_text().splitlines())
    assert n > 30
    monkeypatch.delenv("NETFLOWVIZ_API_KEY", raising=False)
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "0")
    app = create_app("sqlite:///%s" % (tmp_path / "it.db"))
    try:
        with TestClient(app) as client:
            with open(out, "rb") as fh:
                resp = client.post("/api/v1/flows/import/file", params={"source": "syslog-it", "format": "ndjson"},
                                   files={"file": ("all.ndjson", fh, "application/x-ndjson")})
            assert resp.status_code == 200, resp.text
            result = resp.json()
            assert result["failed"] == 0, result["errors"]
            assert result["received"] == n and result["imported"] == n
            flows = client.get("/api/v1/flows", params={"limit": 1000}).json()
            assert flows["total"] > 0
            assert {f["action"] for f in flows["items"]} >= {"allow", "deny"}
    finally:
        from netflowviz import db as dbmod

        if getattr(dbmod, "_engine", None) is not None:
            dbmod._engine.dispose()
