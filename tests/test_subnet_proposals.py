"""Subnets proposed for the endpoints that have none."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from lohkaus.auth import required_role
from lohkaus.models import CidrMapping, Endpoint
from lohkaus.services.ingest import ingest_records

API = "/api/v1"
PATH = f"{API}/regions/subnets/proposals"


@pytest.fixture()
def endpoints(client, session):
    client.post(f"{API}/servers/import", json={"servers": [
        {"name": "a", "ip": "10.5.0.1", "application": "crm", "environment": "prod"}, {"name": "b", "ip": "10.5.0.200", "environment": "test"},
        {"name": "c", "ip": "10.5.1.7"}, {"name": "d", "ip": "10.6.0.9"}]})
    ingest_records(session, [{"src_ip": "10.5.0.3", "dst_ip": d, "dst_port": 443} for d in ("8.8.8.8", "224.0.0.5", "fd00:1::5", "169.254.1.1")], source="fw")
    client.post(f"{API}/mappings", json={"cidr": "10.6.0.0/16", "is_subnet": True})
    client.post(f"{API}/mappings", json={"cidr": "10.5.1.128/25", "is_subnet": True})


def subnets(session):
    session.expire_all()
    return {ip: sn for ip, sn in session.execute(select(Endpoint.ip, Endpoint.current_subnet))}


def test_proposals(client, session, endpoints):
    r = client.get(PATH).json()
    assert [(s["cidr"], s["endpoints"], s["overlaps"]) for s in r["subnets"]] == [
        ("10.5.0.0/24", 3, []), ("10.5.1.0/24", 1, ["10.5.1.128/25"]), ("fd00:1::/64", 1, [])]
    first = r["subnets"][0]
    assert first["applications"] == ["crm"] and first["environments"] == [
        {"environment": "prod", "endpoints": 1}, {"environment": "test", "endpoints": 1}]
    assert (r["without_subnet"], r["covered"], r["skipped"]) == (8, 1, 2)
    assert not any(subnets(session).values())  # nothing is saved
    assert [s["cidr"] for s in client.get(PATH, params={"prefix": 25}).json()["subnets"]][:2] == ["10.5.0.0/25", "10.5.0.128/25"]
    assert client.get(PATH, params={"prefix": 31}).status_code == 422


def test_accepting_some(client, session, endpoints):
    r = client.post(PATH, json={"cidrs": ["10.5.0.0/24"]})
    assert r.status_code == 200 and (r.json()["created"], r.json()["servers_updated"]) == (1, 4)
    got = subnets(session)
    assert {ip for ip, sn in got.items() if sn == "10.5.0.0/24"} == {"10.5.0.1", "10.5.0.3", "10.5.0.200"}
    assert got["10.6.0.9"] == "10.6.0.0/16" and got["10.5.1.7"] is None and got["8.8.8.8"] is None
    assert session.scalar(select(CidrMapping.is_subnet).where(CidrMapping.cidr == "10.5.0.0/24"))
    assert [s["cidr"] for s in client.get(PATH).json()["subnets"]] == ["10.5.1.0/24", "fd00:1::/64"]
    assert client.post(PATH, json={"cidrs": ["nonsense"]}).status_code == 422
    assert required_role("POST", PATH) == "admin" and required_role("GET", PATH) == "viewer"
