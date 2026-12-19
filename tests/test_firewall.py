"""Firewall rule aggregation and vendor renderers."""

from __future__ import annotations

import csv
import io
import json

import pytest

from netflowviz.analysis import firewall
from netflowviz.analysis.firewall import build_rules, render

CIDRS = {"dmz-web": "10.0.0.0/26", "app-api": "10.0.1.0/27", "db-sql": "10.0.2.0/28", "v6-net": "fd00::/64"}


def flow(src, dst, services, apps=("a->b",), ext=()):
    return {"src_subnet": src, "dst_subnet": dst, "services": services,
            "applications": list(apps), "external_addresses": list(ext)}


@pytest.fixture()
def rules():
    flows = [
        flow("dmz-web", "app-api", [{"protocol": "tcp", "port": 8443, "connections": 100}], ["web->api"]),
        flow("dmz-web", "app-api", [{"protocol": "tcp", "port": 8443, "connections": 50}], ["web2->api"]),
        flow("app-api", "db-sql", [{"protocol": "tcp", "port": p, "connections": 10} for p in (5432, 5433, 5434)]),
        flow("app-api", "db-sql", [{"protocol": "tcp", "port": 6000, "connections": 1}]),
        flow("app-api", "db-sql", [{"protocol": "icmp", "port": None, "connections": 2}]),
        flow("dmz-web", "external", [{"protocol": "udp", "port": 53, "connections": 7}], ext=["8.8.8.8"]),
        flow("external", "dmz-web", [{"protocol": "tcp", "port": 443, "connections": 900}], ext=["1.2.3.4"]),
        flow("v6-net", "db-sql", [{"protocol": "any", "port": None, "connections": 3}]),
        flow("db-sql", "db-sql", [{"protocol": "tcp", "port": 1, "connections": 999}]),  # intra: no rule
    ]
    return build_rules(flows, CIDRS)


def test_aggregation_and_sorting(rules):
    allow = [r for r in rules if r["action"] == "allow"]
    assert [r["id"] for r in rules] == list(range(1, len(rules) + 1))
    assert allow[0]["connections"] == 900 and allow[0]["src_subnet"] == "external" and allow[0]["src_cidr"] == "any"
    web_api = [r for r in allow if r["src_subnet"] == "dmz-web" and r["dst_subnet"] == "app-api"]
    assert len(web_api) == 1 and web_api[0]["connections"] == 150
    assert web_api[0]["applications"] == ["web->api", "web2->api"]
    assert web_api[0]["name"] == "dmz-web_to_app-api_tcp_8443"
    conns = [r["connections"] for r in allow]
    assert conns == sorted(conns, reverse=True)
    assert not any(r["src_subnet"] == r["dst_subnet"] for r in allow)


def test_contiguous_ports_collapsed_only(rules):
    db = [r for r in rules if r["dst_subnet"] == "db-sql" and r["protocol"] == "tcp"]
    rng = [r for r in db if r["port_end"]]
    assert len(rng) == 1 and (rng[0]["port"], rng[0]["port_end"], rng[0]["connections"]) == (5432, 5434, 30)
    assert any(r["port"] == 6000 and r["port_end"] is None for r in db)


def test_no_collapse_option():
    flows = [flow("a", "b", [{"protocol": "tcp", "port": p, "connections": 1} for p in (80, 81)])]
    assert len(build_rules(flows, {"a": "10.0.0.0/28", "b": "10.0.0.16/28"}, collapse_ports=False)) == 3


def test_default_deny_last(rules):
    assert rules[-1]["action"] == "deny" and rules[-1]["name"] == "default-deny"
    assert sum(r["action"] == "deny" for r in rules) == 1


def test_json_and_csv(rules):
    assert json.loads(render(rules, "json")) == rules
    rows = list(csv.DictReader(io.StringIO(render(rules, "csv"))))
    assert len(rows) == len(rules) and rows[0]["name"] == rules[0]["name"]


def test_iptables(rules):
    out = render(rules, "iptables")
    assert "-s 10.0.0.0/26 -d 10.0.1.0/27 -p tcp --dport 8443" in out
    assert "--dport 5432:5434" in out
    assert "-p icmp" in out and "ip6tables" in out
    assert out.strip().splitlines()[-2].endswith("-j DROP")


def test_nftables(rules):
    out = render(rules, "nftables")
    assert "table inet netflowviz" in out and "policy drop" in out
    assert "set dmz_web" in out and "elements = { 10.0.0.0/26 }" in out
    assert "tcp dport 5432-5434 accept" in out
    assert "ip6 saddr @v6_net" in out
    assert out.count("{") == out.count("}")


def test_paloalto(rules):
    out = render(rules, "paloalto")
    assert "set address dmz-web ip-netmask 10.0.0.0/26" in out
    assert "set service tcp-5432-5434 protocol tcp port 5432-5434" in out
    assert "source dmz-web destination app-api application any service tcp-8443 action allow" in out
    assert "default-deny from any to any source any destination any" in out and "action deny" in out


def test_fortigate(rules):
    out = render(rules, "fortigate")
    assert 'edit "dmz-web"' in out and "set subnet 10.0.0.0 255.255.255.192" in out
    assert "config firewall address6" in out and "set ip6 fd00::/64" in out
    assert "set tcp-portrange 5432-5434" in out
    assert 'set service "ALL_ICMP"' in out and "set action deny" in out
    assert out.count("config ") == out.count("\nend")


def test_cisco_asa(rules):
    out = render(rules, "cisco-asa")
    assert "object-group network db-sql\n network-object 10.0.2.0 255.255.255.240" in out
    assert "permit tcp object-group app-api object-group db-sql range 5432 5434" in out
    assert "permit tcp any object-group dmz-web eq 443" in out
    assert out.strip().endswith("deny ip any any log")


@pytest.mark.parametrize("fmt", firewall.FORMATS)
def test_every_format_renders(rules, fmt):
    out = render(rules, fmt)
    assert out.strip()
    assert render([], fmt) is not None


def test_unknown_format():
    with pytest.raises(ValueError):
        render([], "junos")
