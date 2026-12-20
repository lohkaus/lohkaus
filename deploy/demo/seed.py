"""Fill a fresh database with the demo environment used by the public read-only demo.

    LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db python deploy/demo/seed.py [--fixtures tests/fixtures]

Everything goes through the public REST API (in-process), except the synthetic flows, servers and egress
data from ``lohkaus.sample``. The result: ~5000 flows between ~25 applications, segmentation policies, a
subnet recommendation with a migration plan, a re-subnet plan, analysed firewall rulesets, load balancer
configurations and internet exposure data.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

RULESETS = [("paloalto.xml", "fw-dc1 (PAN-OS)", "fw-dc1"), ("fortigate.conf", "fw-branch (FortiGate)", ""),
            ("cisco_asa.txt", "asa-edge (Cisco ASA)", "")]
LOADBALANCERS = [("netscaler_ns.conf", "adc-dmz (NetScaler)"), ("f5_bigip.conf", "bigip-int (F5 BIG-IP)")]
EXPOSURE = [("internetdb.json", "internetdb", "Shodan InternetDB"), ("scan.ndjson", "scan", "HTTP scan without host name"),
            ("dnsdumpster_example.com.json", "dns", "DNSDumpster example.com")]


def check(resp, what: str):
    if resp.status_code >= 300:
        sys.exit(f"{what}: HTTP {resp.status_code} {resp.text[:500]}")
    return resp.json() if resp.content and resp.headers.get("content-type", "").startswith("application/json") else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fixtures", default=str(Path(__file__).resolve().parents[2] / "tests" / "fixtures"))
    ap.add_argument("--count", type=int, default=5000)
    args = ap.parse_args()
    fx = Path(args.fixtures)
    os.environ.setdefault("LOHKAUS_AI_ENABLED", "0")
    os.environ.pop("LOHKAUS_READ_ONLY", None)

    from lohkaus import db as dbmod
    from lohkaus.main import create_app
    from lohkaus.sample import load_sample

    app = create_app()
    with TestClient(app) as c:
        with dbmod.SessionLocal() as session:
            print("sample:", load_sample(session, count=args.count, seed=42))

        rec = check(c.post("/api/v1/recommendations", json={
            "name": "Proposal A: application subnets", "base_cidr": "10.100.0.0/16", "level": "application",
            "max_hosts_per_subnet": 250, "min_prefix": 28, "headroom": 0.5, "use_ai": False}), "recommendation")
        print("recommendation:", rec["id"], rec["status"])
        check(c.post(f"/api/v1/recommendations/{rec['id']}/migration-plan", json={"max_apps_per_wave": 5}),
              "migration plan")
        check(c.post("/api/v1/plans", json={"name": "My plan (from proposal A)", "seed": "recommendation",
                                            "recommendation_id": rec["id"]}), "plan")

        for fname, name, device in RULESETS:
            rs = check(c.post("/api/v1/rulesets/import", params={"name": name, "vendor": "auto", "device": device},
                              content=(fx / "rulesets" / fname).read_bytes()), f"ruleset {fname}")
            check(c.post(f"/api/v1/rulesets/{rs['id']}/analyze", params={"device": "*"}), f"analyze {fname}")
            print("ruleset:", name)

        for fname, name in LOADBALANCERS:
            lb = check(c.post("/api/v1/loadbalancers/import", params={"name": name, "vendor": "auto"},
                              content=(fx / "loadbalancers" / fname).read_bytes()), f"load balancer {fname}")
            check(c.post(f"/api/v1/loadbalancers/{lb['id']}/apply", json={"dns_records": True, "tag_endpoints": True}),
                  f"apply {fname}")
            print("load balancer:", name)

        for fname, kind, name in EXPOSURE:
            check(c.post("/api/v1/exposure/import", params={"kind": kind, "name": name},
                         content=(fx / "exposure" / fname).read_bytes()), f"exposure {fname}")
        check(c.post("/api/v1/exposure/nat/import", content=(fx / "exposure" / "nat.csv").read_bytes(),
                     headers={"Content-Type": "text/csv"}), "NAT")
        print("exposure: imported")
        print("stats:", check(c.get("/api/v1/stats"), "stats"))


if __name__ == "__main__":
    main()
