"""Fill a fresh database with the demo environment used by the public read-only demo.

    LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db python deploy/demo/seed.py [--fixtures tests/fixtures]

Everything goes through the public REST API (in-process), except the synthetic flows, servers and egress
data from ``lohkaus.sample``. The result: ~5000 flows between ~25 applications in deliberately messy subnets,
segmentation policies, an optimizer recommendation and one reviewed by Claude (claude_review.json), both with
migration plans, three re-subnet plans (one copied from a recommendation, one designed by hand, one from a
region migration to Azure), data centre and cloud regions, seven analysed
firewall rulesets, four load balancer configurations, internet exposure data, internet egress data with
an allowlist, labels from host names and a ServiceNow CMDB export, a deny-first boundary between environments and
a (synthetic) Tenable vulnerability scan for risk scoring.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

RULESETS = [("paloalto.xml", "fw-dc1 (PAN-OS)", "fw-dc1"), ("fortigate.conf", "fw-branch (FortiGate)", ""),
            ("cisco_asa.txt", "asa-edge (Cisco ASA)", ""), ("nsx_policy.json", "nsx-dfw (VMware NSX)", ""),
            ("azure_firewall_policy.json", "azfw-hub (Azure Firewall)", ""),
            ("iptables.rules", "db01 host firewall (iptables)", ""), ("mellanox_onyx.txt", "leaf-01 ACL (NVIDIA Onyx)", "")]
LOADBALANCERS = [("netscaler_ns.conf", "adc-dmz (NetScaler)"), ("f5_bigip.conf", "bigip-int (F5 BIG-IP)"),
                 ("avi_export.json", "avi-prod (NSX Advanced LB)"),
                 ("azure_lb_appgw_frontdoor.json", "azure-edge (App Gateway, Front Door, LB)")]

# A user-driven re-subnet plan: today's subnets plus two "quick win" subnets.
QUICK_WIN_SUBNETS = [
    {"name": "pci", "cidr": "10.40.0.0/26", "zone": "pci", "environment": "prod",
     "description": "card data environment, moved out of the flat network"},
    {"name": "test", "cidr": "10.50.0.0/26", "zone": "app", "environment": "test",
     "description": "test systems, away from production"},
]
QUICK_WIN_ASSIGNMENTS = {"app:payment-service": "pci", "app:card-vault": "pci", "app:payment-db": "pci",
                         "app:web-shop-test": "test", "app:orders-db-test": "test"}

# Internet egress allowlist: the approved destinations. The rest stays "not approved" (pastebin.com, file
# sharing, grafana updates, ...), which is what the egress view is for.
EGRESS_RULES = [
    {"application": "office-clients", "pattern": "login.microsoftonline.com", "ports": "443", "action": "allow"},
    {"application": "office-clients", "pattern": "outlook.office365.com", "ports": "443", "action": "allow"},
    {"application": "office-clients", "pattern": "*.microsoft.com", "ports": "443", "action": "allow"},
    {"application": "office-clients", "pattern": "download.windowsupdate.com", "ports": "80", "action": "allow"},
    {"application": "office-clients", "pattern": "www.google.com", "ports": "443", "action": "allow"},
    {"application": None, "pattern": "category:p2p", "ports": "", "action": "deny",
     "description": "no peer-to-peer from anywhere"},
    {"application": None, "pattern": "category:file-sharing", "ports": "", "action": "deny",
     "description": "use the corporate file service"},
    {"application": "payment-service", "pattern": "api.payment-processor.example", "ports": "443", "action": "allow"},
    {"application": "payment-service", "pattern": "sftp.partner-pay.example", "ports": "22", "action": "allow",
     "scope": "payment-partner"},
    {"application": "payment-service", "pattern": "ocsp.digicert.com", "ports": "80", "action": "allow"},
    {"application": "web-shop", "pattern": "api.stripe.com", "ports": "443", "action": "allow"},
    {"application": "web-shop", "pattern": "cdn.jsdelivr.net", "ports": "443", "action": "allow"},
    {"application": "order-service", "pattern": "api.shipping-partner.example", "ports": "443", "action": "allow"},
    {"application": "infra-dns-ntp", "pattern": "time.cloudflare.com", "ports": "123", "action": "allow"},
    {"application": "jumphost", "pattern": "github.com", "ports": "443", "action": "allow"},
]
REGION_MIGRATION = {"name": "Migrate web tier to Azure", "target_region": "azure-swedencentral",
                    "source_region": "helsinki-dc", "strategy": "zone",
                    "applications": ["edge-lb", "web-portal", "web-shop", "api-gateway", "order-service", "redis-cache"]}
REC_PARAMS = {"base_cidr": "10.100.0.0/16", "level": "application", "max_hosts_per_subnet": 250, "min_prefix": 28,
              "headroom": 0.5}
BOUNDARY = {"name": "No RDP / SMB / WinRM / SSH between environments", "kind": "boundary",
            "params": {"across": "env", "services": ["tcp/445", "tcp/139", "tcp/135", "tcp/3389", "tcp/5985-5986",
                                                     "tcp/22", "tcp/23"], "bidirectional": True},
            "description": "Ransomware moves laterally on these ports; production and test never share them."}
EXPOSURE = [("internetdb.json", "internetdb", "Shodan InternetDB"), ("scan.ndjson", "scan", "HTTP scan without host name"),
            ("dnsdumpster_example.com.json", "dns", "DNSDumpster example.com")]


def check(resp, what: str):
    if resp.status_code >= 300:
        sys.exit(f"{what}: HTTP {resp.status_code} {resp.text[:500]}")
    return resp.json() if resp.content and resp.headers.get("content-type", "").startswith("application/json") else None


REVIEW_FILE = Path(__file__).resolve().parent / "claude_review.json"


def claude_recommendation(c: TestClient) -> dict | None:
    """A second recommendation with Claude's review (``claude_review.json``, written by Claude for this data).

    The demo has no API key, so the recorded review stands in for the live call: ``call_claude`` is replaced
    by one that returns the recorded proposal, and everything after it (constraint checks, the crossing
    tolerance, renames, rationales, the stored ``ai`` block) runs exactly as for a live review."""
    if not REVIEW_FILE.exists():
        print("recommendation with Claude: skipped (no claude_review.json)")
        return None
    from lohkaus.analysis import ai

    recorded = ai.Proposal.model_validate({k: v for k, v in json.loads(REVIEW_FILE.read_text()).items()
                                           if not k.startswith("_")})
    live_call, live_client = ai.call_claude, ai._make_client
    ai.call_claude = lambda client, model, summary: recorded
    ai._make_client = lambda *a, **k: object()
    os.environ["LOHKAUS_AI_ENABLED"] = "1"
    try:
        rec = check(c.post("/api/v1/recommendations", json={
            "name": "Proposal B: reviewed by Claude", **REC_PARAMS, "use_ai": True,
            "ai_model": "claude-opus-5-6"}), "AI recommendation")
    finally:
        ai.call_claude, ai._make_client = live_call, live_client
        os.environ["LOHKAUS_AI_ENABLED"] = "0"
    block = (rec.get("result") or {}).get("ai") or {}
    if not block.get("used"):
        sys.exit(f"recommendation with Claude failed: {block.get('error')}")
    check(c.post(f"/api/v1/recommendations/{rec['id']}/migration-plan", json={"max_apps_per_wave": 5}),
          "AI migration plan")
    print("recommendation with Claude:", rec["id"], "|", "; ".join(block.get("changes") or []))
    return rec


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fixtures", default=str(Path(__file__).resolve().parents[2] / "tests" / "fixtures"))
    ap.add_argument("--count", type=int, default=5000)
    args = ap.parse_args()
    fx = Path(args.fixtures)
    os.environ["LOHKAUS_AI_ENABLED"] = "0"
    os.environ["LOHKAUS_SUMMARY_AUTO"] = "0"  # calculated at the end, for every target
    os.environ.pop("LOHKAUS_READ_ONLY", None)

    from lohkaus import db as dbmod
    from lohkaus.main import create_app
    from lohkaus.sample import load_sample

    app = create_app()
    with TestClient(app) as c:
        with dbmod.SessionLocal() as session:
            print("sample:", load_sample(session, count=args.count, seed=42))

        # Labels: role from host names, owner / criticality / location from a ServiceNow CMDB export.
        sugg = check(c.post("/api/v1/labels/suggest", json={"sources": ["naming"]}), "label suggestions")
        if sugg["items"]:
            check(c.post("/api/v1/labels/apply", json={"items": [{"ip": i["ip"], "labels": i["labels"]}
                                                                 for i in sugg["items"]]}), "apply labels")
        r = check(c.post("/api/v1/labels/import", content=(fx / "labels" / "servicenow_cmdb.csv").read_bytes(),
                         headers={"Content-Type": "text/csv"}), "CMDB labels")
        print("labels:", len(sugg["items"]), "suggested,", r["matched"], "from CMDB")
        check(c.post("/api/v1/policies", json=BOUNDARY), "boundary policy")
        r = check(c.post("/api/v1/risk/vulns/import", params={"name": "Nessus weekly scan (synthetic)"},
                         content=(fx / "vulns" / "tenable.csv").read_bytes(), headers={"Content-Type": "text/csv"}),
                  "vulnerability scan")
        print("vulnerabilities:", r["finding_count"], "findings on", r["host_count"], "hosts")

        rec = check(c.post("/api/v1/recommendations", json={
            "name": "Proposal A: optimizer only", **REC_PARAMS, "use_ai": False}), "recommendation")
        print("recommendation:", rec["id"], rec["status"])
        check(c.post(f"/api/v1/recommendations/{rec['id']}/migration-plan", json={"max_apps_per_wave": 5}),
              "migration plan")
        ai_rec = claude_recommendation(c)

        # Re-subnet: one plan copied from the best recommendation, one designed by hand.
        best = ai_rec or rec
        target = check(c.post("/api/v1/plans", json={"name": f"From {best['name'].split(':')[0]}", "seed": "recommendation",
                                                     "recommendation_id": best["id"]}), "plan from recommendation")
        plan = check(c.post("/api/v1/plans", json={"name": "Quick wins: isolate PCI and test", "seed": "current",
                                                   "recommendation_id": best["id"]}), "quick-win plan")
        check(c.put(f"/api/v1/plans/{plan['id']}", json={
            "description": "Keep today's addressing, but move the card data environment and the test systems "
                           "out of the flat network first.",
            "subnets": plan["subnets"] + QUICK_WIN_SUBNETS, "assignments": QUICK_WIN_ASSIGNMENTS}), "quick-win plan")
        # Region migration: the web tier and the order flow from the data centre to Azure, re-subnetted by
        # environment + zone on the way, saved as a third re-subnet plan.
        check(c.post("/api/v1/regions/migration/plan", json=REGION_MIGRATION), "region migration plan")
        # The plan from the recommendation is the target design: saved last, so the Summary page picks it by default.
        check(c.put(f"/api/v1/plans/{target['id']}", json={
            "description": "Target design agreed with the network team, based on the reviewed recommendation."}),
            "target plan")
        print("plans: 3")

        r = check(c.post("/api/v1/egress/rules/bulk", json={"rules": EGRESS_RULES}), "egress allowlist")
        print("egress rules:", r["created"])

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

    from lohkaus.cli import main as cli

    cli(["summary", "--all"])


if __name__ == "__main__":
    main()
