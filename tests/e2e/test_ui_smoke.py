"""Playwright smoke test of the single-page UI against the mock API (tests/e2e/mock_server.py).

Skipped when Python Playwright (or its Chromium) is not available.
"""
from __future__ import annotations

import pytest

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # browser binary missing
            pytest.skip(f"Chromium not available: {e}")
        yield b
        b.close()


@pytest.fixture()
def page(browser, mock_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
    pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    pg.errors = errors  # type: ignore[attr-defined]
    pg.base = mock_url  # type: ignore[attr-defined]
    yield pg
    ctx.close()


def goto(page, hash_):
    page.goto(f"{page.base}/#/{hash_}")


def no_errors(page):
    page.wait_for_timeout(300)
    assert page.errors == [], page.errors
    assert page.locator(".toast.error").count() == 0, page.locator(".toast.error").all_inner_texts()


def cy_counts(page, selector="#cy"):
    return page.evaluate(
        """(sel) => { const el = document.querySelector(sel); const cy = el && el._cy;
        return cy ? {nodes: cy.nodes().filter(n => !n.isParent()).length, parents: cy.nodes().filter(n => n.isParent()).length, edges: cy.edges().length} : null; }""",
        selector,
    )


def test_overview(page):
    goto(page, "overview")
    page.wait_for_selector("#ov-tiles .tile")
    assert page.locator("#ov-tiles .tile").count() >= 6
    page.wait_for_selector("#ov-sources table")
    assert "fw-dc1-paloalto" in page.inner_text("#ov-sources")
    page.wait_for_selector("#ov-imports table")
    no_errors(page)


def test_flow_map(page):
    goto(page, "map")
    page.wait_for_function("() => { const c = document.querySelector('#cy')._cy; return c && c.nodes().length > 5; }")
    counts = cy_counts(page)
    assert counts["nodes"] >= 20 and counts["edges"] >= 20, counts
    assert page.is_visible("#legend")
    # group by subnet -> compound parents
    page.click("[data-seg=groupBy] button[data-v=subnet]")
    page.wait_for_timeout(600)
    assert cy_counts(page)["parents"] >= 3
    # click a node -> details panel with flows
    page.evaluate("() => document.querySelector('#cy')._cy.getElementById('app:orders').emit('tap')")
    page.wait_for_selector("#panel:not(.hidden) #node-flows table")
    assert "orders" in page.inner_text("#panel h2")
    # click an edge -> services
    page.evaluate("() => document.querySelector('#cy')._cy.edges().first().emit('tap')")
    page.wait_for_selector("#panel:not(.hidden) >> text=Services")
    # endpoint level
    page.click("[data-seg=level] button[data-v=endpoint]")
    page.wait_for_function("() => document.querySelector('#cy')._cy.nodes().length > 40")
    page.click("[data-seg=level] button[data-v=application]")  # restore persisted state
    page.wait_for_timeout(300)
    page.click("[data-seg=groupBy] button[data-v=none]")
    no_errors(page)


def test_flows_table(page):
    goto(page, "flows")
    page.wait_for_selector("#flows-table tbody tr")
    assert page.locator("#flows-table tbody tr").count() == 50
    page.fill("input[name=application]", "payments")
    page.click("#flt button[type=submit]")
    page.wait_for_function("() => document.querySelectorAll('#flows-table tbody tr').length < 50")
    assert "payments" in page.inner_text("#flows-table")
    no_errors(page)


def test_import(page, tmp_path):
    goto(page, "import")
    page.wait_for_selector("#drop")
    with page.expect_download() as dl:
        page.click("#tpl")
    tpl = tmp_path / "t.csv"
    dl.value.save_as(tpl)
    assert tpl.read_text().startswith("src_ip,dst_ip")
    page.set_input_files("#file", str(tpl))
    page.fill("input[name=source]", "e2e-upload")
    page.click("#imp-btn")
    page.wait_for_selector("#imp-result .tile")
    assert "e2e-upload" in page.inner_text("#imp-result")
    no_errors(page)


def test_inventory(page):
    goto(page, "inventory/applications")
    page.wait_for_selector("#apps-table tbody tr")
    page.click("#app-new")
    page.fill("dialog input[name=name]", "e2e-app")
    page.fill("dialog input[name=zone]", "app")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#apps-table >> text=e2e-app")
    page.click("#inv-tabs button[data-tab=endpoints]")
    page.wait_for_selector("#ep-tbl tbody tr")
    page.click("#inv-tabs button[data-tab=mappings]")
    page.wait_for_selector("#map-form")
    page.fill("#map-form input[name=cidr]", "10.50.0.0/24")
    page.click("#map-form button[type=submit]")
    page.wait_for_selector("text=10.50.0.0/24")
    no_errors(page)


def test_policies(page):
    goto(page, "policies")
    page.wait_for_selector("#pol-table tbody tr")
    # stored HTML must be rendered as text, not markup
    assert page.locator("#pol-table b:text-is('not')").count() == 0
    assert "<b>not</b> html" in page.inner_text("#pol-table")
    page.click("#pol-new")
    page.fill("dialog input[name=name]", "keep cache with orders")
    page.select_option("dialog select[name=kind]", "together")
    page.check("dialog input[name=applications][value=orders]")
    page.check("dialog input[name=applications][value=redis-cache]")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#pol-table >> text=keep cache with orders")
    no_errors(page)


def test_recommendations(page):
    goto(page, "recommendations")
    page.wait_for_selector("#subnets-table tbody tr")
    assert page.locator("#subnets-table tbody tr").count() == 7
    assert page.locator("#rules-table tbody tr").count() > 5
    page.wait_for_function("() => document.querySelector('#fw-text').value.includes('iptables') || document.querySelector('#fw-text').value.length > 20")
    page.select_option("#fw-format", "cisco-asa")
    page.wait_for_function("() => document.querySelector('#fw-text').value.startsWith('access-list')")
    page.wait_for_function("() => { const c = document.querySelector('#topo-cy')._cy; return c && c.nodes().length > 5; }")
    counts = cy_counts(page, "#topo-cy")
    assert counts["parents"] == 7, counts
    assert page.locator(".ai-card >> text=Changes applied").count() == 1
    # run a new recommendation from the form
    page.fill("#rec-form input[name=name]", "e2e run")
    page.uncheck("#rec-form input[name=use_ai]")
    page.click("#rec-run")
    page.wait_for_selector("#rec-detail >> text=e2e run")
    page.wait_for_selector("#rec-detail >> .ai-card.off")
    no_errors(page)
