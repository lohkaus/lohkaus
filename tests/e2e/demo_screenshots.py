"""Capture the documentation screenshots that need the real backend with the demo data.

    LOHKAUS_DATABASE_URL=sqlite:////tmp/demo.db python deploy/demo/seed.py
    LOHKAUS_DATABASE_URL=sqlite:////tmp/demo.db lohkaus serve --port 8000 &
    python tests/e2e/demo_screenshots.py --base http://127.0.0.1:8000 [--out docs/screenshots] [--scale 2]

screenshots.py takes the same views from the mock server (for UI development).
"""
from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--out", default="docs/screenshots")
    ap.add_argument("--scale", type=float, default=2)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=a.scale).new_page()
        pg.on("console", lambda m: print("console:", m.type, m.text) if m.type == "error" else None)

        def shot(name: str) -> None:
            pg.evaluate("() => document.querySelectorAll('.toast').forEach((t) => t.remove())")
            pg.mouse.move(1430, 890)  # no hover highlight left from an earlier click
            pg.wait_for_timeout(400)
            pg.screenshot(path=str(out / f"{name}.png"))
            print("saved", name)

        def want(name: str) -> bool:
            return not a.only or a.only in name

        if want("summary"):
            pg.goto(f"{a.base}/#/summary?target=auto")
            pg.wait_for_selector(".sm-reqs table")
            shot("summary")
            pg.evaluate("() => { document.querySelector('#main').scrollTop = document.querySelector('.sm-reqs').offsetTop - 16; }")
            shot("summary-requirements")
        cy_ready = "() => { const e = document.querySelector('#cy'); return e && e._cy && e._cy.nodes().length > 5; }"
        if want("flow-map"):
            pg.goto(f"{a.base}/#/map")
            pg.wait_for_function(cy_ready)
            pg.click("[data-seg=borders] button[data-v=both]")
            pg.wait_for_timeout(1500)
            shot("flow-map")
        if want("flow-map-grouped"):
            pg.goto(f"{a.base}/#/map")
            pg.wait_for_function(cy_ready)
            pg.click("[data-seg=borders] button[data-v=zone]")
            pg.click("[data-seg=groupBy] button[data-v=zone]")
            pg.wait_for_timeout(2000)
            pg.click("#fit")
            shot("flow-map-grouped")
            pg.click("[data-seg=groupBy] button[data-v=none]")
        if want("border-crossings"):
            pg.goto(f"{a.base}/#/map")
            pg.wait_for_function(cy_ready)
            pg.click("[data-seg=borders] button[data-v=both]")
            pg.wait_for_timeout(1200)
            pg.click("#crossings-btn")
            pg.wait_for_selector("#panel table.crossings tbody tr")
            pg.locator("#panel table.crossings[data-kind=environment] tbody tr").first.click()
            pg.wait_for_timeout(1200)
            shot("border-crossings")
        if want("recommendation"):
            recs = pg.request.get(f"{a.base}/api/v1/recommendations").json()
            rec = max(recs, key=lambda r: r["id"])
            pg.goto(f"{a.base}/#/recommendations/{rec['id']}")
            pg.wait_for_function("() => { const e = document.querySelector('#topo-cy'); return e && e._cy && e._cy.nodes().length > 5; }")
            pg.wait_for_timeout(1500)
            shot("recommendation")
            pg.evaluate("() => document.querySelector('.topo').closest('.card').scrollIntoView({block: 'start'})")
            shot("recommendation-topology")
        if want("resubnet"):
            plans = pg.request.get(f"{a.base}/api/v1/plans").json()
            plan = next((p for p in plans if p["name"].startswith("Quick wins")), plans[0])
            pg.goto(f"{a.base}/#/plans/{plan['id']}")
            pg.wait_for_function("() => ['current', 'recommendation', 'plan'].every((k) => { const e = document.querySelector('#plan-cy-' + k); return e && e._cy && e._cy.nodes().length > 3; })")
            pg.wait_for_timeout(1500)
            pg.evaluate("() => document.querySelector('#plan-compare').scrollIntoView({block: 'start'})")
            shot("resubnet")
            pg.evaluate("() => document.querySelector('#plan-editor-card').scrollIntoView({block: 'start'})")
            shot("resubnet-editor")
            pg.evaluate("() => document.querySelector('#fl-table').closest('.card').scrollIntoView({block: 'start'})")
            shot("resubnet-flows")
        if want("regions"):
            pg.goto(f"{a.base}/#/regions")
            pg.wait_for_selector("#rg-cards .rg-card")
            shot("regions")
        if want("region-migration"):
            pg.goto(f"{a.base}/#/regions/migration")
            pg.wait_for_selector("#mig-form")
            pg.select_option("#mig-form select[name=target_region]", "azure-swedencentral")
            pg.select_option("#mig-form select[name=source_region]", "helsinki-dc")
            pg.select_option("#mig-form select[name=applications]",
                             ["edge-lb", "web-portal", "web-shop", "api-gateway", "order-service", "redis-cache"])
            pg.check("#mig-form input[name=strategy][value=zone]")
            pg.click("#mig-run")
            pg.wait_for_selector("#mig-subnets tbody tr")
            shot("region-migration")
            pg.evaluate("() => document.querySelector('#mig-left').closest('.grid').scrollIntoView({block: 'start'})")
            shot("region-migration-dependencies")
        if want("load-balancers"):
            pg.goto(f"{a.base}/#/loadbalancers")
            pg.wait_for_selector("#lb-select option", state="attached")
            pg.select_option("#lb-select", label=pg.locator("#lb-select option", has_text="NetScaler").first.inner_text())
            pg.wait_for_selector("#lb-frontends [data-expand]")
            pg.locator("#lb-frontends [data-expand]").first.click()
            shot("load-balancers")
        if want("internet-exposure"):
            pg.goto(f"{a.base}/#/exposure")
            pg.wait_for_selector("#ex-tab")
            pg.click(".ra-tabs [data-tab=services]")
            pg.wait_for_selector("#ex-services [data-expand]")
            rows = pg.locator("#ex-services [data-expand]")
            rows.nth(min(2, rows.count() - 1)).click()
            shot("internet-exposure")
        if want("egress"):
            pg.goto(f"{a.base}/#/egress")
            pg.wait_for_selector("#eg-table tbody tr")
            shot("egress")
        if want("rule-analysis"):
            pg.goto(f"{a.base}/#/rules")
            pg.wait_for_selector("#ra-select option", state="attached")
            # the 25-rule PAN-OS set-command fixture when imported, otherwise the demo's PAN-OS ruleset
            opts = pg.locator("#ra-select option", has_text="SYNTHETIC")
            if not opts.count():
                opts = pg.locator("#ra-select option", has_text="PAN-OS")
            pg.select_option("#ra-select", label=opts.first.inner_text())
            pg.wait_for_selector("#ra-broad [data-expand]")
            pg.locator("#ra-broad [data-expand]").first.click()
            shot("rule-analysis")
        if want("labels"):
            pg.goto(f"{a.base}/#/inventory/labels")
            pg.wait_for_selector("#lbl-table tbody tr")
            pg.click("#lbl-suggest button[type=submit]")
            pg.wait_for_selector("#lbl-sugg-table tbody tr")
            shot("labels")
        if want("core-services"):
            pg.goto(f"{a.base}/#/inventory/core")
            pg.wait_for_selector("#core-table tbody tr")
            shot("core-services")
        if want("boundary-policy"):
            pg.goto(f"{a.base}/#/policies")
            pg.wait_for_selector("#pol-table tbody tr")
            pg.locator("#pol-table tbody tr", has_text="between environments").locator("[data-edit]").click()
            pg.wait_for_selector("dialog[open] input[name=b_services]")
            shot("boundary-policy")
            pg.keyboard.press("Escape")
        if want("risk"):
            pg.goto(f"{a.base}/#/risk")
            pg.wait_for_selector("#rk-cross tbody tr")
            shot("risk")
            pg.click("#rk-tabs [data-tab=hosts]")
            pg.wait_for_selector("#rk-hosts tbody tr")
            shot("risk-hosts")
        if want("blast-radius"):
            recs = pg.request.get(f"{a.base}/api/v1/recommendations").json()
            rec = max(recs, key=lambda r: r["id"])
            pg.goto(f"{a.base}/#/risk/blast?ip=10.10.0.46&recommendation_id={rec['id']}")  # legacy-srv01, MS17-010
            pg.wait_for_selector("#rk-blast-result")
            shot("blast-radius")
        b.close()


if __name__ == "__main__":
    main()
