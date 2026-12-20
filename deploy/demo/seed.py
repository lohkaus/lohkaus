"""Fill a fresh database with the demo environment used by the public read-only demo.

    LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db python deploy/demo/seed.py [--fixtures tests/fixtures]

Everything goes through the public REST API (in-process), except the synthetic flows, servers and egress
data from ``lohkaus.sample``. The result: ~5000 flows between ~25 applications in deliberately messy subnets,
segmentation policies, an optimizer recommendation and (with an API key) one reviewed by Claude, both with
migration plans, two re-subnet plans (one copied from a recommendation, one designed by hand), seven analysed
firewall rulesets, four load balancer configurations, internet exposure data and internet egress data with
an allowlist.
"""

from __future__ import annotations

import argparse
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
REC_PARAMS = {"base_cidr": "10.100.0.0/16", "level": "application", "max_hosts_per_subnet": 250, "min_prefix": 28,
              "headroom": 0.5}
EXPOSURE = [("internetdb.json", "internetdb", "Shodan InternetDB"), ("scan.ndjson", "scan", "HTTP scan without host name"),
            ("dnsdumpster_example.com.json", "dns", "DNSDumpster example.com")]


def check(resp, what: str):
    if resp.status_code >= 300:
        sys.exit(f"{what}: HTTP {resp.status_code} {resp.text[:500]}")
    return resp.json() if resp.content and resp.headers.get("content-type", "").startswith("application/json") else None


def claude_recommendation(c: TestClient) -> dict | None:
    """A second recommendation reviewed by Claude, when an API key is available at build time
    (``LOHKAUS_AI_API_KEY`` or ``ANTHROPIC_API_KEY``). Without a key, or if the AI call fails, the demo
    has only the optimizer's recommendation."""
    if not (os.environ.get("LOHKAUS_AI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")):
        print("recommendation with Claude: skipped (no API key)")
        return None
    rec = check(c.post("/api/v1/recommendations", json={
        "name": "Proposal B: reviewed by Claude", **REC_PARAMS, "use_ai": True}), "AI recommendation")
    ai = (rec.get("result") or {}).get("ai") or {}
    if not ai.get("used"):
        print("recommendation with Claude: failed, removed:", ai.get("error"))
        c.delete(f"/api/v1/recommendations/{rec['id']}")
        return None
    check(c.post(f"/api/v1/recommendations/{rec['id']}/migration-plan", json={"max_apps_per_wave": 5}),
          "AI migration plan")
    print("recommendation with Claude:", rec["id"], ai.get("model"))
    return rec


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fixtures", default=str(Path(__file__).resolve().parents[2] / "tests" / "fixtures"))
    ap.add_argument("--count", type=int, default=5000)
    args = ap.parse_args()
    fx = Path(args.fixtures)
    if os.environ.get("ANTHROPIC_API_KEY") and not os.environ.get("LOHKAUS_AI_API_KEY"):
        os.environ["LOHKAUS_AI_API_KEY"] = os.environ["ANTHROPIC_API_KEY"]
    os.environ["LOHKAUS_AI_ENABLED"] = "1" if os.environ.get("LOHKAUS_AI_API_KEY") else "0"
    os.environ.pop("LOHKAUS_READ_ONLY", None)

    from lohkaus import db as dbmod
    from lohkaus.main import create_app
    from lohkaus.sample import load_sample

    app = create_app()
    with TestClient(app) as c:
        with dbmod.SessionLocal() as session:
            print("sample:", load_sample(session, count=args.count, seed=42))

        rec = check(c.post("/api/v1/recommendations", json={
            "name": "Proposal A: optimizer only", **REC_PARAMS, "use_ai": False}), "recommendation")
        print("recommendation:", rec["id"], rec["status"])
        check(c.post(f"/api/v1/recommendations/{rec['id']}/migration-plan", json={"max_apps_per_wave": 5}),
              "migration plan")
        ai_rec = claude_recommendation(c)

        # Re-subnet: one plan copied from the best recommendation, one designed by hand.
        best = ai_rec or rec
        check(c.post("/api/v1/plans", json={"name": f"From {best['name'].split(':')[0]}", "seed": "recommendation",
                                            "recommendation_id": best["id"]}), "plan from recommendation")
        plan = check(c.post("/api/v1/plans", json={"name": "Quick wins: isolate PCI and test", "seed": "current",
                                                   "recommendation_id": best["id"]}), "quick-win plan")
        check(c.put(f"/api/v1/plans/{plan['id']}", json={
            "description": "Keep today's addressing, but move the card data environment and the test systems "
                           "out of the flat network first.",
            "subnets": plan["subnets"] + QUICK_WIN_SUBNETS, "assignments": QUICK_WIN_ASSIGNMENTS}), "quick-win plan")
        print("plans: 2")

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


if __name__ == "__main__":
    main()
