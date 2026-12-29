"""Existing firewall ruleset import + analysis against observed flows (issue #6)."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from lohkaus.analysis.rule_analysis import analyze, broad_reasons, find_shadowed, findings_rows
from lohkaus.analysis.rulesets import RulesetError, detect_vendor, parse_ruleset
from lohkaus.analysis.rulesets.model import Rule, Service
from lohkaus.sample import load_sample

FIX = Path(__file__).parent / "fixtures" / "rulesets"
API = "/api/v1/rulesets"


def fixture(name: str) -> str:
    return (FIX / name).read_text()


def by_name(parsed, name):
    return next(r for r in parsed.rules if r.name == name)


def labels(rule):
    return [s.label() for s in rule.services]


# --------------------------------------------------------------------------- detection
@pytest.mark.parametrize("name,vendor", [
    ("paloalto_set.txt", "paloalto"), ("paloalto.xml", "paloalto"), ("fortigate.conf", "fortigate"),
    ("cisco_asa.txt", "asa"), ("iptables.rules", "iptables"), ("nftables.nft", "nftables"),
    ("mellanox_onyx.txt", "mellanox"), ("cumulus_nvue.txt", "mellanox"), ("cumulus_acltool.rules", "mellanox"),
    ("nsx_policy.json", "nsx"), ("azure_firewall_policy.json", "azure"),
])
def test_detect_vendor(name, vendor):
    assert detect_vendor(fixture(name)) == vendor
    assert parse_ruleset(fixture(name)).vendor == vendor


def test_unknown_format_and_vendor():
    with pytest.raises(RulesetError):
        parse_ruleset("hello world\n")
    with pytest.raises(RulesetError):
        parse_ruleset("x", vendor="juniper")
    with pytest.raises(RulesetError):  # broken XML is reported, not raised as a traceback
        parse_ruleset("<config><devices>", vendor="paloalto")
    with pytest.raises(RulesetError):
        parse_ruleset('<!DOCTYPE x [<!ENTITY a "b">]><config/>', vendor="paloalto")


# --------------------------------------------------------------------------- PAN-OS
def test_paloalto_set():
    p = parse_ruleset(fixture("paloalto_set.txt"))
    assert p.device == "pa-dc1-01" and len(p.rules) == 25
    assert [r.position for r in p.rules] == list(range(1, 26))
    r = by_name(p, "allow-untrust-to-dmz")
    assert r.src == ["any"] and r.dst == ["172.16.10.10/32", "172.16.10.11/32", "172.16.10.12/32"]
    assert r.src_zones == ["untrust"] and r.dst_zones == ["dmz"]
    assert labels(r) == ["tcp/443", "tcp/80", "tcp/8080"]  # predefined service-https / service-http
    assert r.line == 52 and "destination EDGE-LB" in r.raw
    # nested groups + ip-range, several attribute pairs on one line
    web = by_name(p, "allow-dmz-to-web")
    assert "10.10.0.14/31" in web.dst and "10.10.0.16/32" in web.dst and "172.16.10.15/32" in web.dst
    assert web.src_names == ["EDGE-LB"] and labels(web) == ["tcp/8080"]
    assert labels(by_name(p, "allow-app-to-data")) == ["tcp/5432", "tcp/1433", "tcp/3306"]
    assert labels(by_name(p, "allow-outbound-internet")) == ["tcp/443", "tcp/1024-65535"]
    assert by_name(p, "temp-vendor-access").enabled is False
    assert by_name(p, "deny-all-cleanup").action == "deny"
    icmp = by_name(p, "allow-mgmt-icmp")
    assert icmp.application_default and icmp.applications == ["icmp", "ping"]
    sftp = by_name(p, "allow-partner-sftp")
    assert sftp.src_unresolved == ["partner-sftp"]
    assert any("partner-sftp" in w for w in p.warnings)
    assert p.meta["objects"]["address_groups"] == 5


def test_paloalto_xml():
    p = parse_ruleset(fixture("paloalto.xml"))
    assert [r.name for r in p.rules][:3] == ["allow-web-to-pci", "allow-pci-to-pci", "allow-pci-db-direct"]
    pci = by_name(p, "allow-pci-to-pci")
    assert "10.10.0.42/31" in pci.dst and "10.10.4.22/32" in pci.dst  # nested group + ip-range
    assert labels(pci) == ["tcp/443", "tcp/5432"]
    assert labels(by_name(p, "allow-pci-to-mgmt")) == ["udp/53", "udp/123", "udp/514", "udp/162", "tcp/636"]
    assert by_name(p, "allow-pci-to-mgmt").dst == ["10.30.0.0/24"]  # shared object
    assert by_name(p, "old-pci-backup").enabled is False
    assert by_name(p, "allow-web-to-pci").application_default
    assert by_name(p, "allow-pci-to-partner").dst_unresolved == ["psp-api"]
    assert by_name(p, "allow-web-to-pci").line == 37


def test_paloalto_set_warnings_never_crash():
    p = parse_ruleset("set rulebase security rules r1 from a to b source any destination any service any action allow\n"
                      "garbage line\nset address bad ip-netmask 999.1.1.1\n", vendor="paloalto")
    assert len(p.rules) == 1 and len(p.warnings) == 2


# --------------------------------------------------------------------------- FortiGate
def test_fortigate():
    p = parse_ruleset(fixture("fortigate.conf"))
    assert p.device == "fg-core-01" and len(p.rules) == 9
    r = by_name(p, "allow-app-to-data")
    assert r.rule_id == "10" and r.src == ["any"] and r.src_zones == ["app"] and r.dst_zones == ["data"]
    assert r.dst == ["10.10.0.33/32", "10.10.4.13/32", "10.10.4.16/32", "10.10.4.17/32", "10.10.4.18/32",
                     "10.20.0.24/32"]
    assert labels(r) == ["tcp/5432", "tcp/3306", "tcp/1433-1434"]  # custom + predefined MYSQL / MS-SQL
    assert labels(by_name(p, "allow-servers-high-ports")) == ["tcp/1024-65535", "udp/1024-65535"]
    assert "icmp" in labels(by_name(p, "allow-mgmt-access")) and "tcp/22" in labels(by_name(p, "allow-mgmt-access"))
    assert by_name(p, "allow-db-replication").enabled is False
    assert by_name(p, "block-direct-db-admin").action == "deny"
    assert by_name(p, "allow-vendor-updates").dst_unresolved == ["update-server"]
    assert by_name(p, "allow-to-infra").line == 116
    assert "tcp/53" in labels(by_name(p, "allow-to-infra"))  # DNS = tcp+udp 53


# --------------------------------------------------------------------------- ASA
def test_asa():
    p = parse_ruleset(fixture("cisco_asa.txt"))
    assert p.device == "asa-edge-01"
    r1 = by_name(p, "OUTSIDE_IN#1")
    assert r1.src_zones == ["untrust"] and r1.comment == "Published web services"
    assert r1.dst == ["172.16.10.10/31", "172.16.10.12/32", "172.16.10.15/32", "172.16.10.16/32"]
    assert labels(r1) == ["tcp/80", "tcp/443"]
    r3 = by_name(p, "OUTSIDE_IN#3")
    assert r3.enabled is False and labels(r3) == ["tcp/22", "tcp/3389-3390", "tcp/8443"]
    assert labels(by_name(p, "OUTSIDE_IN#4")) == ["tcp"]  # range 1 65535 = all ports
    assert by_name(p, "OUTSIDE_IN#6").action == "deny" and by_name(p, "OUTSIDE_IN#6").service_any
    assert by_name(p, "INSIDE_OUT#1").src_zones == ["dmz"] and labels(by_name(p, "INSIDE_OUT#1")) == ["udp/53", "udp/123"]
    assert by_name(p, "INSIDE_OUT#2").src == ["10.10.0.0/16"]
    assert by_name(p, "INSIDE_OUT#4").dst_unresolved == ["ntp-pool"]
    assert by_name(p, "OUTSIDE_IN#1").line == 43
    assert any("BROKEN" in w for w in p.warnings)


def test_asa_ordering_and_line_keyword():
    text = ("access-list A extended permit tcp any host 10.0.0.1 eq 22\n"
            "access-list A line 2 extended deny udp 10.1.0.0 255.255.0.0 any range 1000 2000\n"
            "access-list A extended permit icmp any any\n")
    p = parse_ruleset(text, vendor="asa")
    assert [r.name for r in p.rules] == ["A#1", "A#2", "A#3"]
    assert labels(p.rules[1]) == ["udp/1000-2000"] and p.rules[1].src == ["10.1.0.0/16"]
    assert labels(p.rules[2]) == ["icmp"]


# --------------------------------------------------------------------------- iptables / nftables
def test_iptables():
    p = parse_ruleset(fixture("iptables.rules"))
    assert p.meta["policies"] == {"INPUT": "deny", "FORWARD": "deny", "OUTPUT": "allow"}
    assert p.rules[0].group == "FORWARD"  # FORWARD chain evaluated first
    assert by_name(p, "FORWARD#1").action == "other"  # conntrack ESTABLISHED
    ldap = by_name(p, "office-ldap")
    assert ldap.src == ["10.200.0.0/22"] and ldap.dst == ["10.30.0.64/31"] and labels(ldap) == ["tcp/389", "tcp/636"]
    assert by_name(p, "block-office-db").action == "deny"
    assert labels(by_name(p, "office-dev-ports")) == ["tcp/8000-8999"]
    assert by_name(p, "office-printing").dst_unresolved == ["PRINTERS"]
    assert by_name(p, "FORWARD#10").src_negate and by_name(p, "FORWARD#10").action == "deny"
    assert by_name(p, "INPUT#1").action == "other"  # loopback
    assert by_name(p, "office-dns").line == 16
    assert any("garbage" in w for w in p.warnings) and any("PRINTERS" in w for w in p.warnings)
    assert not any(r.raw.startswith("-A PREROUTING") for r in p.rules)  # nat table ignored


def test_iptables_script_format():
    p = parse_ruleset("iptables -A FORWARD -s 10.0.0.0/8 -p udp --dport 53 -j ACCEPT\n"
                      "iptables -P FORWARD DROP\n", vendor="iptables")
    assert len(p.rules) == 1 and labels(p.rules[0]) == ["udp/53"] and p.meta["policies"]["FORWARD"] == "deny"


def test_nftables():
    p = parse_ruleset(fixture("nftables.nft"))
    syslog = by_name(p, "syslog-snmp-in")
    assert syslog.dst == ["10.30.0.18/32", "10.30.0.19/32", "10.30.0.26/31"] and labels(syslog) == ["udp/514", "udp/162"]
    assert labels(by_name(p, "mgmt-access")) == ["tcp/22", "tcp/3389"]
    assert by_name(p, "legacy-any-tcp").src == ["10.10.0.0/16", "10.20.0.0/16"]
    assert labels(by_name(p, "legacy-any-tcp")) == ["tcp"]
    assert by_name(p, "no-telnet").action == "deny"
    assert by_name(p, "input#1").action == "other" and by_name(p, "input#2").action == "other"
    assert by_name(p, "input#9").src_unresolved == ["unknown_set"]
    assert p.meta["policies"]["inet filter/input"] == "deny"
    assert by_name(p, "snmp-poll").group == "inet filter/output"


# --------------------------------------------------------------------------- engine (synthetic)
def R(name, pos, action="allow", src=("any",), dst=("any",), svc=((None, None, None),), sz=(), dz=(), **kw):
    services = [Service(p or "any", a, b) for p, a, b in svc]
    return Rule(name=name, position=pos, action=action, src=list(src), dst=list(dst), services=services,
                src_zones=list(sz), dst_zones=list(dz), **kw)


def F(src, dst, port, proto="tcp", action="allow", conns=10, rule=None, **kw):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto, "action": action,
            "connections": conns, "rule": rule, "first_seen": "2026-12-01T00:00:00Z",
            "last_seen": "2026-12-02T00:00:00Z", **kw}


def test_first_match_and_logged_rule_attribution():
    rules = [R("web", 1, dst=["10.0.0.0/24"], svc=[("tcp", 443, 443)]),
             R("all-tcp", 2, svc=[("tcp", None, None)]),
             R("cleanup", 3, "deny")]
    flows = [F("1.1.1.1", "10.0.0.5", 443), F("1.1.1.1", "10.0.0.5", 22, conns=3),
             F("1.1.1.1", "10.0.1.5", 53, proto="udp", action="deny", conns=2),
             F("1.1.1.1", "10.0.0.6", 443, conns=5, rule="all-tcp")]
    res = analyze(rules, flows)
    hits = {r["name"]: r["hits"] for r in res["rules"]}
    assert hits["web"]["connections"] == 10
    assert hits["all-tcp"]["connections"] == 8 and hits["all-tcp"]["by_logged_name"] == 5
    assert hits["cleanup"]["connections"] == 2 and hits["cleanup"]["denied_connections"] == 2
    assert res["mismatches"] == [{**res["mismatches"][0], "logged_rule": "all-tcp", "evaluated_rule": "web",
                                  "connections": 5, "flows": 1}]
    assert res["summary"]["coverage"] == 1.0 and res["summary"]["used"] == 3


def test_zones_only_when_both_sides_have_them():
    rules = [R("dmz-only", 1, sz=["dmz"], svc=[("tcp", 80, 80)]), R("cleanup", 2, "deny")]
    flows = [F("10.0.0.1", "10.0.0.2", 80, src_zone="dmz"), F("10.0.0.1", "10.0.0.3", 80, src_zone="inside"),
             F("10.0.0.1", "10.0.0.4", 80)]
    hits = {r["name"]: r["hits"]["flows"] for r in analyze(rules, flows)["rules"]}
    assert hits == {"dmz-only": 2, "cleanup": 1}
    # interface names that never occur in flow data are ignored
    res = analyze([R("eth", 1, sz=["eth1"], svc=[("tcp", 80, 80)])], flows)
    assert res["zones_ignored"] == ["eth"] and res["rules"][0]["hits"]["flows"] == 3


def test_unused_with_historic_last_seen_and_window():
    rules = [R("old", 1, dst=["10.9.9.9/32"]), R("new", 2)]
    flows = [{**F("10.0.0.1", "10.9.9.9", 22), "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-02T00:00:00Z"},
             F("10.0.0.1", "10.0.0.2", 22)]
    res = analyze(rules, flows, since="2026-11-01T00:00:00Z")
    assert [u["name"] for u in res["unused"]] == ["old"]
    assert res["unused"][0]["last_seen"].startswith("2026-01-02")
    assert res["summary"]["flows"] == 1
    assert [u["name"] for u in analyze(rules, flows)["unused"]] == []


def test_broad_rules_and_suggestion():
    r = R("wide", 1, src=["any"], dst=["10.0.0.0/8"], svc=[("tcp", 1024, 65535)])
    assert broad_reasons(r) == ["any source", "large port range tcp/1024-65535", "wide destination 10.0.0.0/8"]
    assert broad_reasons(R("ok", 1, src=["10.1.0.0/24"], dst=["10.2.0.5/32"], svc=[("tcp", 8000, 8090)])) == []
    assert broad_reasons(R("deny", 1, "deny")) == []
    flows = [F("10.1.0.5", "10.2.0.5", 8080), F("10.1.0.6", "10.2.0.6", 8443, conns=4),
             F("10.1.1.7", "10.2.0.5", 8080, conns=1)]
    res = analyze([r], flows)
    b = res["broad"][0]
    assert b["severity"] == "high" and b["hits"]["connections"] == 15
    assert [s["value"] for s in b["observed"]["services"]] == ["tcp/8080", "tcp/8443"]
    sug = b["suggestion"]
    assert sug["src"] == ["10.1.0.0/23"]  # 10.1.0.0/24 + 10.1.1.0/24 aggregated
    assert sug["dst"] == ["10.2.0.5/32", "10.2.0.6/32"] and sug["services"] == ["tcp/8080", "tcp/8443"]
    sug_hosts = analyze([r], flows, aggregate_prefix=None)["broad"][0]["suggestion"]
    assert sug_hosts["src"] == ["10.1.0.5/32", "10.1.0.6/32", "10.1.1.7/32"]


def test_shadowed_redundant_conflicting_and_overlap():
    rules = [R("any-web", 1, svc=[("tcp", 80, 80), ("tcp", 443, 443)]),
             R("web-host", 2, dst=["10.0.0.5/32"], svc=[("tcp", 443, 443)]),
             R("deny-web", 3, "deny", src=["10.1.0.0/16"], svc=[("tcp", 80, 80)]),
             R("deny-range", 4, "deny", svc=[("tcp", 1, 1024)]),
             R("zoned", 5, sz=["dmz"], svc=[("tcp", 80, 80)]),
             R("unzoned-after-zoned", 6, svc=[("tcp", 8080, 8080)]),
             R("ports-union", 7, svc=[("tcp", 79, 81)]),
             R("other-group", 1, group="B", svc=[("tcp", 80, 80)])]
    shadowed, overlaps = find_shadowed(rules)
    kinds = {s["name"]: (s["kind"], s["shadowed_by"]["name"]) for s in shadowed}
    assert kinds["web-host"] == ("redundant", "any-web")
    assert kinds["deny-web"] == ("conflicting", "any-web")
    assert kinds["zoned"] == ("redundant", "any-web")
    assert kinds["ports-union"] == ("conflicting", "deny-range")
    assert "unzoned-after-zoned" not in kinds and "other-group" not in kinds and "deny-range" not in kinds
    assert {o["name"] for o in overlaps} >= {"deny-range"}


def test_deny_flows_and_allowed_not_permitted():
    rules = [R("web", 1, dst=["10.0.0.5/32"], svc=[("tcp", 443, 443)]),
             R("block-ssh", 2, "deny", svc=[("tcp", 22, 22)])]
    flows = [F("10.1.0.1", "10.0.0.5", 5432, action="deny", src_app="shop", dst_app="db"),  # implicit
             F("10.1.0.1", "10.0.0.5", 22, action="deny", src_app="shop", dst_app="db"),  # explicit
             F("8.8.8.8", "10.0.0.5", 23, action="deny", src_external=True, dst_app="db"),
             F("10.1.0.1", "10.0.0.5", 443, action="deny", src_app="shop", dst_app="db"),  # rule would allow
             F("10.1.0.1", "10.0.0.9", 8080, action="allow", src_app="shop")]  # no rule permits
    res = analyze(rules, flows)
    d = {(x["service"], x["category"]): x for x in res["deny_flows"]}
    assert d[("tcp/5432", "implicit_deny")]["likelihood"] == "high" and d[("tcp/5432", "implicit_deny")]["rule"] is None
    assert d[("tcp/22", "explicit_deny")]["rule"] == "block-ssh" and d[("tcp/22", "explicit_deny")]["likelihood"] == "medium"
    assert d[("tcp/23", "implicit_deny")]["likelihood"] == "low" and d[("tcp/23", "implicit_deny")]["dst"] == "db"
    assert d[("tcp/443", "permitted_by_rule")]["rule"] == "web"
    anp = res["allowed_not_permitted"]
    assert len(anp) == 1 and anp[0]["category"] == "no_matching_rule" and anp[0]["src"] == "shop"
    assert res["summary"]["coverage"] == 0.0 and res["summary"]["possible_breakage"] == 1
    assert {r["type"] for r in findings_rows(res)} >= {"deny-implicit_deny", "allowed-no_matching_rule", "deny-permitted_by_rule"}


def test_negation_and_unresolved():
    rules = [R("not-office", 1, "deny", src=["10.200.0.0/22"], src_negate=True, svc=[("tcp", 22, 22)]),
             R("ipset", 2, src_unresolved=["SET"], src=["any"], svc=[("tcp", 9100, 9100)])]
    flows = [F("10.200.0.5", "10.0.0.1", 22), F("10.1.0.5", "10.0.0.1", 22), F("10.1.0.5", "10.0.0.1", 9100)]
    hits = {r["name"]: r["hits"]["flows"] for r in analyze(rules, flows)["rules"]}
    assert hits == {"not-office": 1, "ipset": 1}
    assert "unresolved" in analyze(rules, flows)["rules"][1]["flags"]


# --------------------------------------------------------------------------- engine on the sample environment
@pytest.fixture()
def sample_flows(session):
    from lohkaus.analysis.rule_analysis import load_flows

    load_sample(session, count=3000, seed=42)
    return load_flows(session)


def test_paloalto_fixture_on_sample_shows_every_finding(sample_flows):
    p = parse_ruleset(fixture("paloalto_set.txt"))
    res = analyze(p.rules, sample_flows)
    s = res["summary"]
    unused = {u["name"] for u in res["unused"]}
    assert {"allow-legacy-ftp", "allow-partner-sftp", "allow-web-to-app-8080"} <= unused
    assert "temp-vendor-access" not in unused  # disabled rules are reported as disabled
    assert "block-office-to-db" not in unused  # first-match hits count even when logs name another rule
    broad = {b["name"]: b for b in res["broad"]}
    assert broad["allow-web-to-app"]["severity"] == "high"
    assert set(broad["allow-web-to-app"]["suggestion"]["services"]) == {"tcp/6379", "tcp/8080"}
    assert broad["allow-untrust-to-dmz"]["suggestion"]["src"] == ["any"]  # internet clients
    assert any(r.startswith("wide destination") for r in broad["allow-users-to-web"]["reasons"])
    assert any(r.startswith("large port range") for r in broad["allow-outbound-internet"]["reasons"])
    shadow = {x["name"]: x["kind"] for x in res["shadowed"]}
    assert shadow == {"allow-web-to-app-8080": "redundant", "deny-web-to-app-telnet": "conflicting"}
    cats = {(d["src"], d["dst"], d["category"]) for d in res["deny_flows"]}
    assert ("web-shop", "customer-db", "explicit_deny") in cats
    assert any(d["likelihood"] == "high" for d in res["deny_flows"])
    assert any(d["likelihood"] == "low" for d in res["deny_flows"])
    assert any(a["src"] == "orders-db" for a in res["allowed_not_permitted"])  # no data-to-data rule
    assert any(m["logged_rule"] == "deny-all-cleanup" and m["evaluated_rule"] == "block-office-to-db"
               for m in res["mismatches"])
    assert {u["name"] for u in res["unknown_logged_rules"]} >= {"allow-app-to-mgmt"}
    assert 0.95 < s["coverage"] < 1.0 and s["used"] >= 15 and s["disabled"] == 1


@pytest.mark.parametrize("name", ["paloalto.xml", "fortigate.conf", "cisco_asa.txt", "iptables.rules", "nftables.nft",
                                  "mellanox_onyx.txt", "cumulus_nvue.txt", "nsx_policy.json",
                                  "azure_firewall_policy.json"])
def test_every_fixture_analyses_sample(sample_flows, name):
    p = parse_ruleset(fixture(name))
    res = analyze(p.rules, sample_flows)
    assert res["summary"]["rules"] == len(p.rules)
    assert res["summary"]["used"] >= 1 and res["summary"]["unused"] >= 1
    assert res["broad"] or res["shadowed"]


def test_fortigate_fixture_findings(sample_flows):
    res = analyze(parse_ruleset(fixture("fortigate.conf")).rules, sample_flows)
    broad = {b["name"] for b in res["broad"]}
    assert "allow-servers-high-ports" in broad
    assert "allow-db-replication" not in {u["name"] for u in res["unused"]}  # disabled
    assert any(s["name"] == "block-direct-db-admin" and s["kind"] == "conflicting" for s in res["shadowed"])


# --------------------------------------------------------------------------- NVIDIA / Mellanox
def test_mellanox_onyx():
    p = parse_ruleset(fixture("mellanox_onyx.txt"))
    assert p.vendor == "mellanox" and p.device == "sw-db-tor-01" and p.meta["platform"] == "onyx"
    assert [r.name for r in p.rules][:3] == ["DB-IN#10", "DB-IN#20", "DB-IN#30"] and len(p.rules) == 11
    r = by_name(p, "DB-IN#10")
    assert r.src == ["10.10.0.0/23"] and r.dst == ["10.10.4.0/24"] and labels(r) == ["tcp/5432"]
    assert r.src_zones == ["vlan 40"] and r.rule_id == "10" and r.line == 15
    assert labels(by_name(p, "DB-IN#30")) == ["tcp/1024-65535"]
    assert by_name(p, "DB-IN#50").dst == ["10.30.0.0/24"] and labels(by_name(p, "DB-IN#50")) == ["udp/53"]
    assert by_name(p, "DB-IN#60").action == "deny" and labels(by_name(p, "DB-IN#60")) == ["tcp"]
    assert labels(by_name(p, "DB-IN#80")) == ["icmp"] and by_name(p, "DB-IN#80").src == ["10.30.0.16/29"]
    assert by_name(p, "DB-IN#90").service_any and by_name(p, "MGMT-OOB#20").src_zones == []
    assert any("telnetz" in w for w in p.warnings) and any("L2-FILTER" in w for w in p.warnings)
    assert any("MGMT-OOB" in w and "not bound" in w for w in p.warnings)


def test_mellanox_onyx_context_mode():
    text = ("hostname sw1\nipv4 access-list WEB\n   seq-number 20 deny ip any any\n   seq-number 10 permit tcp-udp "
            "10.0.0.0/24 any dest-port 53\n   permit tcp any 10.0.1.5 mask 255.255.255.255 eq-destination 443\nexit\n"
            "interface ethernet 1/3\n   ipv4 port access-group WEB\nexit\n")
    p = parse_ruleset(text, vendor="onyx")
    assert [r.name for r in p.rules] == ["WEB#10", "WEB#20", "WEB#30"]
    assert labels(p.rules[0]) == ["tcp/53", "udp/53"] and p.rules[0].src_zones == ["ethernet 1/3"]
    assert p.rules[2].dst == ["10.0.1.5/32"] and labels(p.rules[2]) == ["tcp/443"]


def test_cumulus_nvue_commands_and_json():
    p = parse_ruleset(fixture("cumulus_nvue.txt"))
    assert p.device == "leaf-app-01" and p.meta["platform"] == "cumulus-nvue"
    r = by_name(p, "APP-IN#10")
    assert r.src == ["10.10.0.0/23"] and r.dst == ["10.20.0.0/24"] and labels(r) == ["tcp/8080", "tcp/9092"]
    assert r.src_zones == ["swp1", "swp2"]
    assert by_name(p, "APP-IN#20").action == "deny" and labels(by_name(p, "APP-IN#30")) == ["udp/53"]
    assert by_name(p, "APP-IN#40").service_any
    doc = {"set": {"system": {"hostname": "leaf-2"},
                   "acl": {"A": {"type": "ipv4", "rule": {"5": {"match": {"ip": {
                       "source-ip": "10.1.0.0/16", "protocol": "tcp", "tcp": {"dest-port": {"22": {}, "443": {}}}}},
                       "action": {"deny": {}}}}}},
                   "interface": {"swp9": {"acl": {"A": {"inbound": {}}}}}}}
    j = parse_ruleset(json.dumps([{"header": {}}, doc]))
    assert j.vendor == "mellanox" and j.device == "leaf-2"
    assert j.rules[0].action == "deny" and labels(j.rules[0]) == ["tcp/22", "tcp/443"]
    assert j.rules[0].src_zones == ["swp9"]


def test_cumulus_acltool():
    p = parse_ruleset(fixture("cumulus_acltool.rules"))
    assert p.vendor == "mellanox" and p.meta["platform"] == "cumulus-acltool"
    r = by_name(p, "FORWARD#1")
    assert r.src_zones == ["swp1:swp4"] and labels(r) == ["tcp/5432"] and r.line == 5
    assert by_name(p, "FORWARD#2").action == "deny"
    assert any("ebtables" in w for w in p.warnings)


# --------------------------------------------------------------------------- VMware NSX
def test_nsx_policy_api():
    p = parse_ruleset(fixture("nsx_policy.json"))
    assert p.vendor == "nsx" and len(p.rules) == 11
    # category order: Emergency before Infrastructure before Application; default rule last
    assert [r.name for r in p.rules][:3] == ["quarantine", "allow-dns-ntp", "allow-monitoring"]
    assert p.rules[-1].name == "Default Layer3 Rule" and p.rules[-1].action == "deny"
    assert {r.group for r in p.rules} == {"DFW"}
    dns = by_name(p, "allow-dns-ntp")
    assert dns.rule_id == "2001" and dns.dst == ["10.30.0.8/29", "10.30.0.16/29"]  # nested group
    assert labels(dns) == ["udp/53", "udp/123"]  # predefined services by path
    shop = by_name(p, "allow-shop-to-app")
    assert shop.src == ["10.10.0.10/31", "10.10.0.12/30"] and shop.src_names == ["web-shop"]
    assert labels(shop) == ["tcp/8080", "tcp/8443", "tcp/443"] and "applied to App tier" in shop.comment
    assert labels(by_name(p, "allow-app-to-db")) == ["tcp/5432", "tcp/1433", "tcp/3306"]  # nested service
    kafka = by_name(p, "allow-app-to-kafka")
    assert kafka.dst_unresolved == ["Kafka brokers"]  # tag-based membership
    assert labels(by_name(p, "allow-app-high-ports")) == ["tcp/1024-65535"]  # inline service entry
    assert by_name(p, "old-backup").enabled is False
    assert by_name(p, "allow-web-not-db").dst_negate
    assert by_name(p, "quarantine").src == ["203.0.113.0/24"]  # IP literal in source_groups
    assert by_name(p, "allow-dns-ntp").aliases() == {"allow-dns-ntp", "2001"}


def test_nsx_concatenated_documents_and_gateway():
    groups = {"results": [{"resource_type": "Group", "id": "g1", "path": "/infra/domains/default/groups/g1",
                           "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["10.0.0.0/24"]}]}]}
    gw = {"resource_type": "GatewayPolicy", "id": "gw", "category": "LocalGatewayRules", "rules": [
        {"resource_type": "Rule", "id": "r1", "rule_id": 5001, "source_groups": ["/infra/domains/default/groups/g1"],
         "destination_groups": ["ANY"], "services": ["/infra/services/SSH"], "action": "REJECT"}]}
    dfw = {"resource_type": "SecurityPolicy", "id": "p", "rules": [
        {"resource_type": "Rule", "id": "r2", "rule_id": 4001, "source_groups": ["ANY"], "destination_groups": ["ANY"],
         "services": ["/infra/services/custom-missing"], "action": "JUMP_TO_APPLICATION"},
        {"resource_type": "Rule", "id": "r3", "source_groups": ["/infra/domains/default/groups/missing"],
         "destination_groups": ["ANY"], "action": "DROP", "sequence_number": 9}]}
    p = parse_ruleset(json.dumps(groups) + "\n" + json.dumps(gw) + "\n" + json.dumps(dfw))
    assert p.vendor == "nsx" and [r.name for r in p.rules] == ["r2", "r3", "r1"]
    assert p.rules[1].src_unresolved == ["missing"]  # group not in the export
    assert p.rules[0].group == "DFW" and p.rules[0].action == "other"
    assert p.rules[0].service_unresolved == ["custom-missing"]
    assert p.rules[2].group == "Gateway" and p.rules[2].action == "deny" and p.rules[2].src == ["10.0.0.0/24"]
    assert labels(p.rules[2]) == ["tcp/22"]


NSX_POLICIES = "/infra/domains/default/security-policies"


def _nsx_policy(pid, seq, **extra):
    return {"resource_type": "SecurityPolicy", "id": pid, "display_name": pid.upper(), "path": f"{NSX_POLICIES}/{pid}",
            "parent_path": "/infra/domains/default", "category": "Application", "sequence_number": seq, **extra}


def _nsx_rule(pid, rid, seq, **extra):
    return {"resource_type": "Rule", "id": rid, "path": f"{NSX_POLICIES}/{pid}/rules/{rid}",
            "parent_path": f"{NSX_POLICIES}/{pid}", "sequence_number": seq, "source_groups": ["10.0.0.0/24"],
            "destination_groups": ["ANY"], "services": ["ANY"], "action": "ALLOW", **extra}


def _nsx_list(*items):
    return json.dumps({"results": list(items), "result_count": len(items), "sort_by": "display_name"})


def test_nsx_security_policies_list_with_policy_details():
    listing = _nsx_list(_nsx_policy("b", 20), _nsx_policy("a", 10), _nsx_policy("empty", 30, rule_count=0))
    a = json.dumps(_nsx_policy("a", 10, rules=[_nsx_rule("a", "a2", 20), _nsx_rule("a", "a1", 10)]))
    b_rules = _nsx_list(_nsx_rule("b", "b1", 5))  # .../security-policies/b/rules
    p = parse_ruleset(listing + "\n" + a + "\n" + b_rules)
    assert p.vendor == "nsx" and [r.name for r in p.rules] == ["a1", "a2", "b1"]
    assert [r.comment for r in p.rules] == ["policy A", "policy A", "policy B"]
    assert p.meta["objects"]["policies"] == 3 and p.warnings == []
    # the order of the documents does not matter and repeated rules count once
    again = parse_ruleset(b_rules + a + listing + a)
    assert [(r.name, r.comment) for r in again.rules] == [(r.name, r.comment) for r in p.rules]


def test_nsx_security_policies_list_with_embedded_rules():
    p = parse_ruleset(_nsx_list(_nsx_policy("a", 0, rules=[_nsx_rule("a", "x", 1), _nsx_rule("a", "y", 3)]),
                                _nsx_policy("b", 0, rules=[_nsx_rule("b", "x", 2)])))
    # same rule id in two policies is fine; policies with equal sequence numbers are not interleaved
    assert [(r.name, r.comment) for r in p.rules] == [("x", "policy A"), ("y", "policy A"), ("x", "policy B")]


def test_nsx_rules_list_only_and_missing_groups():
    rule = _nsx_rule("a", "a1", 1, source_groups=["/infra/domains/default/groups/g1"])
    p = parse_ruleset(_nsx_list(rule))
    assert p.rules[0].comment == "policy a" and p.rules[0].src_unresolved == ["g1"]
    assert "/domains/default/groups" in p.warnings[0]


def test_nsx_security_policies_list_without_rules(client):
    listing = _nsx_list(_nsx_policy("a", 10), _nsx_policy("b", 20))
    r = client.post(f"{API}/import", content=listing)
    assert r.status_code == 422
    assert "2 policies have no rules in the input (A, B)" in r.json()["detail"]["warnings"][0]


def _upload(client, *files, status=201, **params):
    r = client.post(f"{API}/import", params=params, files=[("file", (n, t.encode())) for n, t in files])
    assert r.status_code == status, r.text
    return r.json()


def _nsx_group(gid, *ips, members=()):
    path = "/infra/domains/default/groups/"
    return {"resource_type": "Group", "id": gid, "path": path + gid, "expression": [
        {"resource_type": "IPAddressExpression", "ip_addresses": list(ips)},
        {"resource_type": "PathExpression", "paths": [path + m for m in members]}]}


def test_nsx_policy_files_as_separate_rulesets(client):
    g = "/infra/domains/default/groups/"
    prod = _nsx_policy("prod", 20, rules=[_nsx_rule("prod", "p1", 1, source_groups=[g + "outer"])])
    dev = _nsx_policy("dev", 10, rules=[_nsx_rule("dev", "d1", 1), _nsx_rule("dev", "d2", 2, source_groups=[g + "gone"])])
    files = [("prod.json", json.dumps(prod)), ("dev.json", "\ufeff" + json.dumps(dev)),
             ("empty.json", json.dumps(_nsx_policy("empty", 30, rules=[]))), ("services.json", _nsx_list()),
             ("groups.json", _nsx_list(_nsx_group("outer", members=["inner"]), _nsx_group("inner", "10.7.0.0/24"),
                                       _nsx_group("unused", "bad address")))]
    out = _upload(client, *files, split_policies=True, device="nsx1")["rulesets"]
    assert [(r["name"], r["rule_count"], r["device"]) for r in out] == [("PROD", 1, "nsx1"), ("DEV", 2, "nsx1")]
    full = [client.get(f"{API}/{r['id']}").json() for r in out]
    assert full[0]["rules"][0]["src"] == ["10.7.0.0/24"] and full[0]["rules"][0]["position"] == 1
    assert full[0]["warnings"] == [] and full[0]["meta"]["objects"]["groups"] == 2  # only what the policy uses
    assert any("'gone'" in w for w in full[1]["warnings"])
    # a policy with its groups works alone too, and one combined file can be split
    one = _upload(client, files[0], files[4], split_policies=True, name="NSX")["rulesets"]
    assert [r["name"] for r in one] == ["NSX / PROD"]
    combined = "[" + ",".join(t.lstrip("\ufeff") for _, t in files) + "]"
    assert len(_upload(client, ("all.json", combined), split_policies=True)["rulesets"]) == 2


def test_nsx_several_files_as_one_ruleset(client):
    files = [(f"{p}.json", json.dumps(_nsx_policy(p, s, rules=[_nsx_rule(p, f"{p}1", 1)]))) for p, s in (("a", 2), ("b", 1))]
    rs = _upload(client, *files, name="prod")
    assert rs["name"] == "prod" and [r["name"] for r in rs["rules"]] == ["b1", "a1"]


def test_several_files_errors(client):
    policy = ("a.json", json.dumps(_nsx_policy("a", 1, rules=[_nsx_rule("a", "a1", 1)])))
    assert "x.json: not valid JSON" in _upload(client, policy, ("x.json", "{"), status=422)["detail"]
    assert "x.json: no NSX" in _upload(client, policy, ("x.json", "{}"), status=422)["detail"]
    _upload(client, policy, policy, vendor="asa", status=422)
    pa = ("pa.txt", fixture("paloalto_set.txt"))
    assert "only NSX" in _upload(client, pa, split_policies=True, status=422)["detail"]
    no_rules = _upload(client, ("a.json", _nsx_list(_nsx_policy("a", 1))), split_policies=True, status=422)
    assert "no rules in the input" in no_rules["detail"]["warnings"][0]
    assert client.get(API).json() == []


# --------------------------------------------------------------------------- Azure Firewall
def test_azure_firewall_policy_arm():
    p = parse_ruleset(fixture("azure_firewall_policy.json"))
    assert p.vendor == "azure" and p.device == "fwpol-hub" and {r.group for r in p.rules} == {"fwpol-hub"}
    # DNAT first, then network rules (parent policy first, then RCG / RC priority), application rules last
    assert [r.name for r in p.rules] == ["dnat-https-to-lb", "allow-dns", "allow-ntp-out", "deny-dmz-to-db",
                                         "allow-app-to-db", "allow-app-high-ports", "allow-backup-to-storage",
                                         "allow-updates"]
    dnat = by_name(p, "dnat-https-to-lb")
    assert dnat.dst == ["172.16.10.10/32"] and labels(dnat) == ["tcp/443"] and dnat.action == "allow"
    assert by_name(p, "allow-dns").comment == "inherited from fwpol-base"
    db = by_name(p, "allow-app-to-db")
    assert db.src == ["10.10.0.0/23", "10.20.0.0/24"] and db.dst == ["10.10.4.0/24"]  # IP groups resolved
    assert db.src_names == ["ipgroup:ipg-app-tier"] and db.rule_id == "AppRules/app-to-data/allow-app-to-db"
    assert labels(db) == ["tcp/5432", "tcp/1433", "tcp/3306"]
    assert by_name(p, "deny-dmz-to-db").action == "deny" and by_name(p, "deny-dmz-to-db").service_any
    assert labels(by_name(p, "allow-app-high-ports")) == ["tcp/1024-65535", "udp/1024-65535"]
    assert by_name(p, "allow-backup-to-storage").dst_unresolved == ["Storage.WestEurope"]
    upd = by_name(p, "allow-updates")
    assert upd.dst_unresolved == ["fqdn:*.ubuntu.com", "fqdntag:WindowsUpdate"] and labels(upd) == ["tcp/443"]
    assert p.meta["policies"] == {"fwpol-hub": "deny"}


def test_azure_cli_and_classic():
    rcgs = [{"id": "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/pol1/"
                   "ruleCollectionGroups/DefaultNetworkRuleCollectionGroup",
             "name": "DefaultNetworkRuleCollectionGroup", "priority": 200, "ruleCollections": [
                 {"ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": "rc", "priority": 100,
                  "action": {"type": "Allow"}, "rules": [
                      {"ruleType": "NetworkRule", "name": "r1", "ipProtocols": ["TCP"], "sourceAddresses": ["10.0.0.0/24"],
                       "destinationIpGroups": ["/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/ipGroups/ipg1"],
                       "destinationPorts": ["22"]}]}]}]
    ipg = [{"id": "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/ipGroups/ipg1", "name": "ipg1",
            "ipAddresses": ["10.9.0.1", "10.9.0.2"]}]
    p = parse_ruleset(json.dumps(rcgs) + json.dumps(ipg))
    assert p.vendor == "azure" and p.device == "pol1"
    assert p.rules[0].dst == ["10.9.0.1/32", "10.9.0.2/32"] and labels(p.rules[0]) == ["tcp/22"]

    classic = {"name": "azfw-classic", "type": "Microsoft.Network/azureFirewalls", "properties": {
        "networkRuleCollections": [{"name": "net", "properties": {"priority": 100, "action": {"type": "Deny"}, "rules": [
            {"name": "deny-telnet", "protocols": ["TCP"], "sourceAddresses": ["*"], "destinationAddresses": ["*"],
             "destinationPorts": ["23"]}]}}],
        "applicationRuleCollections": [{"name": "app", "properties": {"priority": 100, "action": {"type": "Allow"},
                                        "rules": [{"name": "web", "protocols": [{"protocolType": "Http", "port": 80}],
                                                   "sourceAddresses": ["10.0.0.0/8"], "targetFqdns": ["example.org"]}]}}],
        "natRuleCollections": []}}
    c = parse_ruleset(json.dumps(classic), vendor="azure-firewall")
    assert [r.name for r in c.rules] == ["deny-telnet", "web"] and c.rules[0].action == "deny"
    assert labels(c.rules[1]) == ["tcp/80"] and c.rules[1].dst_unresolved == ["fqdn:example.org"]


def test_json_vendor_errors():
    with pytest.raises(RulesetError):
        parse_ruleset("not json", vendor="nsx")
    with pytest.raises(RulesetError):
        parse_ruleset('{"hello": 1}')
    assert parse_ruleset('{"hello": 1}', vendor="azure").rules == []


# --------------------------------------------------------------------------- API
def _import(client, name="paloalto_set.txt", **params):
    r = client.post(f"{API}/import", params=params, files={"file": (name, fixture(name).encode())})
    assert r.status_code == 201, r.text
    return r.json()


def test_api_import_analyze_csv_delete(client, session):
    load_sample(session, count=2000, seed=42)
    rs = _import(client)
    assert rs["vendor"] == "paloalto" and rs["rule_count"] == 25 and rs["device"] == "pa-dc1-01"
    assert rs["name"] == "paloalto_set.txt" and rs["warning_count"] == 1 and len(rs["rules"]) == 25
    assert rs["rules"][0]["service_labels"] == ["tcp/443", "tcp/80", "tcp/8080"]
    listed = client.get(API).json()
    assert listed[0]["id"] == rs["id"] and listed[0]["latest_analysis"] is None and "rules" not in listed[0]
    assert client.get(f"{API}/{rs['id']}/analysis").status_code == 404

    res = client.post(f"{API}/{rs['id']}/analyze", params={"broad_port_threshold": 100}).json()
    assert res["summary"]["rules"] == 25 and res["summary"]["flows"] > 0
    assert res["params"]["device"] is None  # sample flows carry fw-edge-01 / fw-core-01, not pa-dc1-01
    assert res["ruleset"]["name"] == "paloalto_set.txt"
    latest = client.get(f"{API}/{rs['id']}/analysis").json()
    assert latest["id"] == res["id"] and latest["summary"] == res["summary"]
    assert client.get(API).json()[0]["latest_analysis"]["id"] == res["id"]

    win = client.post(f"{API}/{rs['id']}/analyze", params={"window_days": 1}).json()
    assert 0 < win["summary"]["flows"] <= res["summary"]["flows"] and win["window"]["since"]
    dev = client.post(f"{API}/{rs['id']}/analyze", params={"device": "fw-edge-01"}).json()
    assert dev["params"]["device"] == "fw-edge-01" and dev["summary"]["flows"] < res["summary"]["flows"]
    assert client.post(f"{API}/{rs['id']}/analyze", params={"since": "nope"}).status_code == 422

    r = client.get(f"{API}/{rs['id']}/analysis.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert {"unused", "broad", "shadowed-conflicting"} <= {row["type"] for row in rows}

    assert client.delete(f"{API}/{rs['id']}").status_code == 204
    assert client.get(f"{API}/{rs['id']}").status_code == 404
    assert client.get(f"{API}/{rs['id']}/analysis").status_code == 404


def test_api_raw_body_vendor_and_errors(client):
    body = fixture("iptables.rules")
    r = client.post(f"{API}/import", params={"vendor": "iptables", "name": "router", "device": "rtr-1"},
                    content=body, headers={"content-type": "text/plain"})
    assert r.status_code == 201 and r.json()["name"] == "router" and r.json()["device"] == "rtr-1"
    assert r.json()["meta"]["policies"]["FORWARD"] == "deny"
    # analysing with no flows works and reports everything unused
    res = client.post(f"{API}/{r.json()['id']}/analyze").json()
    assert res["summary"]["flows"] == 0 and res["summary"]["coverage"] is None
    assert client.post(f"{API}/import", content=b"   ").status_code == 422
    assert client.post(f"{API}/import", content=b"just text").status_code == 422
    assert client.post(f"{API}/import", params={"vendor": "nope"}, content=body).status_code == 422
    assert client.post(f"{API}/import", params={"vendor": "fortigate"}, content=b"config system global\nend\n").status_code == 422
    assert client.post(f"{API}/999/analyze").status_code == 404
    assert client.delete(f"{API}/999").status_code == 404


def test_api_multipart_form_fields(client):
    r = client.post(f"{API}/import", data={"vendor": "asa", "name": "edge", "source": "sample-fw"},
                    files={"file": ("asa.txt", fixture("cisco_asa.txt").encode())})
    assert r.status_code == 201
    j = r.json()
    assert j["vendor"] == "asa" and j["name"] == "edge" and j["source"] == "sample-fw"


def test_api_size_limit(client, monkeypatch):
    from lohkaus.api import rule_analysis as mod

    monkeypatch.setattr(mod, "MAX_RULESET_BYTES", 1000)
    r = client.post(f"{API}/import", content=b"#" * 2000 + b"\n" + fixture("iptables.rules").encode())
    assert r.status_code == 413
    r = client.post(f"{API}/import", files={"file": ("big.txt", b"#" * 2000)})
    assert r.status_code == 413


def test_csv_formula_injection_neutralised(client):
    text = "set rulebase security rules =HYPERLINK(1) from a to b source any destination any service any action allow\n"
    rs = client.post(f"{API}/import", content=text.encode()).json()
    client.post(f"{API}/{rs['id']}/analyze")
    body = client.get(f"{API}/{rs['id']}/analysis.csv").text
    assert "'=HYPERLINK(1)" in body


@pytest.mark.parametrize("name,vendor,count", [("nsx_policy.json", "nsx", 11), ("azure_firewall_policy.json", "azure", 8),
                                               ("mellanox_onyx.txt", "mellanox", 11)])
def test_api_import_new_vendors(client, name, vendor, count):
    rs = _import(client, name)
    assert rs["vendor"] == vendor and rs["rule_count"] == count
    res = client.post(f"{API}/{rs['id']}/analyze").json()
    assert res["summary"]["rules"] == count


def test_nsx_logged_rule_id_counts_hits():
    """dfwpktlogs carry the numeric rule id: it must count as a hit of the named NSX rule."""
    from datetime import datetime, timezone

    p = parse_ruleset(fixture("nsx_policy.json"))
    flow = {"src_ip": "10.10.0.11", "dst_ip": "10.20.0.5", "protocol": "tcp", "dst_port": 8080, "action": "allow",
            "connections": 3, "rule": "3001", "last_seen": datetime(2026, 12, 19, tzinfo=timezone.utc)}
    res = analyze(p.rules, [flow])
    hits = {r["name"]: r["hits"]["connections"] for r in res["rules"] if r["hits"]["connections"]}
    assert hits == {"allow-shop-to-app": 3}
