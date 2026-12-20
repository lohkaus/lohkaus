"""Aerleon policy export of firewall rules."""

from __future__ import annotations

import io
import zipfile

import pytest

from netflowviz.analysis import aerleon_export as ae
from netflowviz.analysis.firewall import build_rules

yaml = pytest.importorskip("yaml")

CIDRS = {"dmz-web": "10.0.0.0/26", "app-api": "10.0.1.0/27", "db-sql": "10.0.2.0/28", "v6-net": "fd00::/64"}


def flow(src, dst, services, apps=("a->b",)):
    return {"src_subnet": src, "dst_subnet": dst, "services": services, "applications": list(apps), "external_addresses": []}


@pytest.fixture()
def rules():
    return build_rules([
        flow("dmz-web", "app-api", [{"protocol": "tcp", "port": 8443, "connections": 100}], ["web->api"]),
        flow("app-api", "db-sql", [{"protocol": "tcp", "port": p, "connections": 10} for p in (5432, 5433, 5434)]),
        flow("app-api", "db-sql", [{"protocol": "icmp", "port": None, "connections": 2}]),
        flow("dmz-web", "external", [{"protocol": "udp", "port": 53, "connections": 7}]),
        flow("v6-net", "db-sql", [{"protocol": "any", "port": None, "connections": 3}]),
    ], CIDRS)


def test_policy_structure(rules):
    d = ae.build_policy(rules, "My plan", ["cisco", "juniper"])
    nets = d["networks"]["networks"]
    assert nets["DMZ_WEB"]["values"][0]["address"] == "10.0.0.0/26"
    assert nets["V6_NET"]["values"][0]["address"] == "fd00::/64"
    svcs = d["services"]["services"]
    assert svcs["TCP_5432_5434"] == [{"port": "5432-5434", "protocol": "tcp"}]
    flt = d["policy"]["filters"][0]
    assert flt["header"]["targets"] == {"cisco": "My-plan mixed", "juniper": "My-plan mixed"}
    terms = {t["name"]: t for t in flt["terms"]}
    web = next(t for t in flt["terms"] if t.get("destination-port") == "TCP_8443")
    assert web["source-address"] == "DMZ_WEB" and web["destination-address"] == "APP_API" and web["action"] == "accept"
    assert "web->api" in web["comment"]
    ext = next(t for t in flt["terms"] if t.get("destination-port") == "UDP_53")
    assert "destination-address" not in ext  # external = any
    icmp = next(t for t in flt["terms"] if t.get("protocol") == "icmp")
    assert "destination-port" not in icmp
    last = flt["terms"][-1]
    assert last["action"] == "deny" and set(last) <= {"name", "comment", "action"}
    assert len(terms) == len(flt["terms"])  # unique names


def test_yaml_round_trips(rules):
    d = ae.build_policy(rules)
    for part in ("networks", "services", "policy"):
        assert yaml.safe_load(ae.to_yaml(d[part])) == d[part]


def test_zip_layout(rules):
    z = zipfile.ZipFile(io.BytesIO(ae.render_zip(rules, "rec 1", ["arista"])))
    assert sorted(z.namelist()) == ["README.txt", "def/networks.yaml", "def/services.yaml", "policies/rec-1.yaml"]
    assert "aclgen" in z.read("README.txt").decode()
    assert "arista" in z.read("policies/rec-1.yaml").decode()


def test_targets():
    assert ae.parse_targets(None) == list(ae.DEFAULT_TARGETS)
    assert ae.parse_targets(" Cisco, juniper,cisco ") == ["cisco", "juniper"]
    with pytest.raises(ae.AerleonExportError):
        ae.parse_targets("cisco,bogus")


def test_token_collisions():
    rules = [
        {"name": "a", "src_subnet": "app-1", "src_cidr": "10.0.0.0/24", "dst_subnet": "app_1", "dst_cidr": "10.0.1.0/24",
         "protocol": "tcp", "port": 22, "port_end": None, "action": "allow", "comment": ""},
        {"name": "a", "src_subnet": "1st", "src_cidr": "10.0.2.0/24", "dst_subnet": "app-1", "dst_cidr": "10.0.0.0/24",
         "protocol": "gre", "port": None, "port_end": None, "action": "allow", "comment": ""},
    ]
    d = ae.build_policy(rules)
    assert set(d["networks"]["networks"]) == {"APP_1", "APP_1_2", "NET_1ST"}
    names = [t["name"] for t in d["policy"]["filters"][0]["terms"]]
    assert names == ["a", "a-2"]


@pytest.mark.parametrize("target", sorted(ae.TARGET_HEADERS))
def test_aclgen_generates_every_target(rules, target):
    """The export is valid input for Aerleon itself (skipped when aerleon is not installed)."""
    api = pytest.importorskip("aerleon.api")
    from aerleon.lib import naming

    d = ae.build_policy(rules, "netflowviz", [target])
    defs = naming.Naming()
    defs.ParseDefinitionsObject(yaml.safe_load(ae.to_yaml(d["networks"])), "networks")
    defs.ParseDefinitionsObject(yaml.safe_load(ae.to_yaml(d["services"])), "services")
    policy = yaml.safe_load(ae.to_yaml(d["policy"]))
    policy["filename"] = "netflowviz"
    out = api.Generate([policy], defs)
    assert out and all(text.strip() for text in out.values())
