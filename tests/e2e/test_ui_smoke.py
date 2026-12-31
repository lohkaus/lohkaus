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
        return cy ? {nodes: cy.nodes().filter(n => !n.isParent()).length, parents: cy.nodes().filter(n => n.isParent()).length,
                     groups: cy.nodes().filter(n => n.data('type') === 'group').length, edges: cy.edges().length} : null; }""",
        selector,
    )


def test_summary_front_page(page):
    goto(page, "")
    page.wait_for_selector(".sm-reqs table")
    assert page.locator("#nav a.active").get_attribute("data-view") == "summary"
    assert "Current network" in page.inner_text("#sm-body")
    assert page.input_value("#sm-env") == "prod" and "endpoints in prod" in page.inner_text("#sm-body")  # by default
    page.select_option("#sm-env", "all")
    page.wait_for_selector("text=All environments · observed traffic")
    page.evaluate("() => localStorage.setItem('lohkaus.summary.environment', 'gone')")
    page.reload()
    page.wait_for_selector("text=endpoints in prod")
    page.wait_for_timeout(200)
    assert [e for e in page.errors if "404" in e] == page.errors and len(page.errors) == 1  # asked once for the one that is gone
    page.errors.clear()
    assert page.locator(".sm-reqs tbody tr").count() >= 1
    page.select_option("#sm-target", "none")
    page.wait_for_selector("text=No planned target")
    no_errors(page)


def test_summary_recalculate(page):
    goto(page, "")
    page.wait_for_selector(".sm-reqs table")
    assert "7 flows added since" in page.inner_text("#sm-job")
    page.click("#sm-recalc")
    page.wait_for_selector("#sm-job:has-text('Calculating since')")
    assert page.is_disabled("#sm-recalc")
    assert page.locator(".sm-reqs table").count() == 1  # the last result stays visible
    page.wait_for_selector("#sm-recalc:enabled")  # polled
    assert "Calculating" not in page.inner_text("#sm-job")
    no_errors(page)


def test_version_in_sidebar(page):
    goto(page, "")
    page.wait_for_selector("#app-version:not([hidden])")
    assert page.inner_text("#app-version") == "v0.1.0-mock"
    no_errors(page)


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
    # group by subnet -> one node per group, edges between groups only
    page.click("[data-seg=groupBy] button[data-v=subnet]")
    page.wait_for_function("() => document.querySelector('#cy')._cy.nodes().filter(n => n.data('type') === 'group').length >= 3")
    assert page.evaluate("() => document.querySelector('#cy')._cy.getElementById('app:orders').length") == 0
    page.click("[data-seg=groupBy] button[data-v=none]")
    page.wait_for_function("() => document.querySelector('#cy')._cy.getElementById('app:orders').length === 1")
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


def test_import_folder_of_nsx_logs(page, tmp_path):
    day = tmp_path / "aria-export" / "2026-12-20"
    day.mkdir(parents=True)
    for i in range(1001):  # sent as 20, 80, 320, 581
        (day / f"{i:06}.jsonl.gz").write_bytes(b"x")
    (day / "notes.log").write_text("not a flow file")
    goto(page, "import")
    page.wait_for_selector("#drop")
    page.set_input_files("#folder", str(tmp_path / "aria-export"))
    page.wait_for_selector("#fname >> text=1,001 files")
    page.fill("input[name=source]", "nsx-dfw")
    page.click("#imp-btn")
    page.wait_for_selector("#imp-result .tile")
    text = page.inner_text("#imp-result")
    assert "10,010 log lines from 1,001 files" in text and "sent in 4 parts" in text
    assert "4 lines are not NSX" in text and "not a <firewall> line" in text
    no_errors(page)


def test_inventory(page):
    goto(page, "inventory/applications")
    page.wait_for_selector("#apps-table tbody tr")
    page.click("#app-new")
    page.fill("dialog input[name=name]", "e2e-app")
    page.fill("dialog input[name=zone]", "app")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#apps-table >> text=e2e-app")
    app_row = "#apps-table tr:has-text('e2e-app')"
    page.click(f"{app_row} >> [data-edit]")
    page.check("dialog input[name=dedicated_zone]")
    page.click("dialog button[type=submit]")
    page.wait_for_selector(f"{app_row} >> text=dedicated")
    page.click(f"{app_row} >> [data-edit]")
    assert page.is_checked("dialog input[name=dedicated_zone]")
    page.keyboard.press("Escape")
    goto(page, "policies")
    page.wait_for_selector("#pol-dedicated >> text=e2e-app")
    goto(page, "inventory/applications")
    page.wait_for_selector("#apps-table tbody tr")
    page.click("#inv-tabs button[data-tab=endpoints]")
    page.wait_for_selector("#ep-tbl tbody tr")
    page.click("#inv-tabs button[data-tab=mappings]")
    page.wait_for_selector("#map-form")
    page.fill("#map-form input[name=cidr]", "10.50.0.0/24")
    page.click("#map-form button[type=submit]")
    row = "#map-table tr:has-text('10.50.0.0/24')"
    # no known IP is in it: hidden until empty subnets are shown
    page.wait_for_selector("#toasts >> text=no known IP address")
    page.wait_for_selector("#map-count >> text=empty hidden")
    assert page.locator("#map-table tbody tr").count() > 0 and page.locator(row).count() == 0
    assert all(int(n) > 0 for n in page.locator("#map-table tbody td:nth-child(2)").all_inner_texts())
    page.check("#map-empty")
    page.wait_for_selector(row)
    assert page.inner_text(f"{row} >> td:nth-child(2)") == "0"
    page.click(f"{row} >> [data-edit]")
    page.fill("dialog input[name=server_type]", "SQL")
    page.fill("dialog input[name=environment]", "lab")
    page.click("dialog button[type=submit]")
    page.wait_for_selector(f"{row} >> text=SQL")
    page.select_option("[data-filter=server_type]", "SQL")
    page.wait_for_function("() => document.querySelectorAll('#map-table tbody tr').length === 1")
    assert " of " in page.inner_text("#map-count")
    page.select_option("[data-filter=environment]", label="(none)")
    page.wait_for_selector("#map-table >> text=No mappings match")
    no_errors(page)


def test_policy_server_type_access(page):
    goto(page, "policies")
    page.wait_for_selector("#pol-table tbody tr")
    page.click("#pol-new")
    page.fill("dialog input[name=name]", "Web to SQL")
    page.select_option("dialog select[name=kind]", "server_type_access")
    page.fill("dialog input[name=from_extra]", "WEB")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#toasts >> text=both sides")
    page.fill("dialog input[name=to_extra]", "SQL")
    page.click("dialog button[type=submit]")
    row = "#pol-table tr:has-text('Web to SQL')"
    page.wait_for_selector(f"{row} >> text=WEB → SQL allowed, never the other way")
    page.click(f"{row} >> [data-edit]")
    assert page.is_checked("dialog input[name=from][value=WEB]") and page.is_checked("dialog input[name=to][value=SQL]")
    page.click("dialog .form-actions [data-close]")
    page.locator(".toast.error button").evaluate_all("(bs) => bs.forEach((b) => b.click())")  # the expected error above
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
    assert page.locator("#subnets-table tbody tr").count() == 8
    assert page.locator("#rules-table tbody tr").count() > 5
    page.wait_for_function("() => document.querySelector('#fw-text').value.includes('iptables') || document.querySelector('#fw-text').value.length > 20")
    page.select_option("#fw-format", "cisco-asa")
    page.wait_for_function("() => document.querySelector('#fw-text').value.startsWith('access-list')")
    page.wait_for_function("() => { const c = document.querySelector('#topo-cy')._cy; return c && c.nodes().length > 5; }")
    counts = cy_counts(page, "#topo-cy")
    assert counts["groups"] == 8, counts
    page.check("#topo-detail")
    page.wait_for_function("() => document.querySelector('#topo-cy')._cy.nodes(':parent').length === 8")
    assert page.locator(".ai-card >> text=Changes applied").count() == 1
    # run a new recommendation from the form
    page.fill("#rec-form input[name=name]", "e2e run")
    page.uncheck("#rec-form input[name=use_ai]")
    page.click("#rec-run")
    page.wait_for_selector("#rec-detail >> text=e2e run")
    page.wait_for_selector("#rec-detail >> .ai-card.off")
    no_errors(page)


def test_server_import(page, tmp_path):
    goto(page, "import")
    page.wait_for_selector("#srv-card #srv-drop")
    with page.expect_download() as dl:
        page.click("#srv-tpl")
    tpl = tmp_path / "servers.csv"
    dl.value.save_as(tpl)
    assert tpl.read_text().splitlines()[0] == "name,ip,server_type,environment,zone,application,owner,description"
    # alias headers + a bad row
    f = tmp_path / "cmdb.csv"
    f.write_text("Hostname,IP Address,Role,Env,Security_Zone\nnew-srv,10.77.0.1;10.77.0.2,vm,dev,lab\nbroken,not-an-ip,vm,dev,lab\n")
    page.set_input_files("#srv-file", str(f))
    assert "cmdb.csv" in page.inner_text("#srv-fname")
    page.click("#srv-btn")
    page.wait_for_selector("dialog #pv-table >> text=new-srv")
    assert "Nothing has been saved yet" in page.inner_text("#pv-summary")
    assert page.inner_text("dialog button[type=submit]") == "Import 2 servers"
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#srv-result .tile")
    txt = page.inner_text("#srv-result")
    assert "Created" in txt and "Failed" in txt and "record 2" in txt
    # update one of the two servers: the diff shows old and new value, an unticked server stays as it is
    f.write_text("name,ip,zone\nnew-srv,10.77.0.1,lab2\nnew-srv,10.77.0.2,lab2\noff,169.254.1.1,lab2\n")
    page.set_input_files("#srv-file", str(f))
    page.click("#srv-btn")
    page.wait_for_selector("dialog #pv-table .diff-line del >> text=lab")
    assert "169.254.1.1" in page.inner_text("dialog [data-ignored]")
    assert "lab2" in page.locator("dialog .diff-line ins").first.inner_text()
    page.fill("#pv-search", "10.77.0.2")
    page.wait_for_function("() => document.querySelectorAll('#pv-table tbody tr').length === 1")
    page.uncheck("dialog [data-ip='10.77.0.2']")
    page.fill("#pv-search", "")
    assert not page.is_checked("#pv-all")
    page.uncheck("dialog [data-ip='10.77.0.1']")
    assert page.is_disabled("dialog button[type=submit]")
    page.check("dialog [data-ip='10.77.0.1']")
    page.click("dialog button[type=submit]")
    page.wait_for_function("() => /Updated\\s*1/i.test(document.querySelector('#srv-result').innerText)")
    zones = page.evaluate("async () => (await (await fetch('/api/v1/endpoints?q=10.77.0.&limit=10')).json()).items.map((e) => e.zone)")
    assert sorted(zones) == ["lab", "lab2"]
    # a server on several rows: choose the row to import
    f.write_text("name,ip,zone\nfirst,10.77.0.1,lab3\nsecond,10.77.0.1,lab4\nnew-srv,10.77.0.2,lab5\n")
    page.set_input_files("#srv-file", str(f))
    page.click("#srv-btn")
    page.click("dialog #pv-repeated button")
    page.wait_for_selector("dialog #pv-table input[type=radio]")
    assert page.locator("#pv-table tbody tr").count() == 1
    page.select_option("#pv-pick-all", "last")
    assert page.is_checked("dialog [data-pick='10.77.0.1'][value='2']")
    page.check("dialog [data-pick='10.77.0.1'][value='1']")
    page.select_option("#pv-action", "update")
    assert "lab3" in page.inner_text("#pv-table") and "lab4" not in page.inner_text("#pv-table")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#srv-result [data-rows]")
    zones = page.evaluate("async () => (await (await fetch('/api/v1/endpoints?q=10.77.0.&limit=10')).json()).items.map((e) => e.zone)")
    assert sorted(zones) == ["lab3", "lab5"]
    # skip everything that exists
    page.set_input_files("#srv-file", str(f))
    page.check("#srv-form input[name=skip_existing]")
    page.click("#srv-btn")
    page.wait_for_selector("dialog >> text=There is nothing to import")
    assert page.locator("dialog button[type=submit]").count() == 0
    page.click("dialog .form-actions [data-close]")
    goto(page, "inventory/endpoints")
    page.wait_for_selector("#ep-tbl tbody tr")
    page.select_option("#ep-env", "dev")
    page.wait_for_function("() => document.querySelectorAll('#ep-tbl tbody tr').length === 2")
    assert "new-srv" in page.inner_text("#ep-tbl") and "lab" in page.inner_text("#ep-tbl")
    page.errors[:] = [e for e in page.errors if "status of 422" not in e]
    no_errors(page)


def test_inventory_endpoint_attributes(page):
    goto(page, "inventory/endpoints")
    page.wait_for_selector("#ep-tbl tbody tr")
    head = page.inner_text("#ep-tbl thead")
    assert "Type" in head and "Environment" in head and "Zone" in head
    assert "Region" in head and "helsinki-dc" in page.locator("#ep-tbl tbody td.ep-region").all_inner_texts()
    page.select_option("#ep-env", "test")
    page.wait_for_function("() => (document.querySelector('#ep-tbl')?.innerText || '').includes('orders-test')")
    assert all("test" in t for t in page.locator("#ep-tbl tbody td.ep-env").all_inner_texts())
    page.select_option("#ep-env", "")
    page.select_option("#ep-zone", "pci")
    page.wait_for_function("() => document.querySelectorAll('#ep-tbl tbody tr').length === 5")
    page.click("#ep-tbl [data-ep-edit]")
    page.fill("dialog input[name=domain]", "corp.example.com")
    page.fill("dialog input[name=environment]", "staging")
    page.fill("dialog input[name=server_type]", "hsm")
    page.click("dialog button[type=submit]")
    page.wait_for_function("() => (document.querySelector('#ep-tbl')?.innerText || '').includes('staging')")
    assert "hsm" in page.inner_text("#ep-tbl")
    page.select_option("#ep-zone", "")
    no_errors(page)


def test_inventory_endpoint_core_service(page):
    goto(page, "inventory/endpoints")
    page.wait_for_selector("#ep-tbl tbody tr")
    page.fill("#ep-q", "catalog-db")
    page.wait_for_function("() => { const r = [...document.querySelectorAll('#ep-tbl tbody tr')]; return r.length && r.every((x) => x.innerText.includes('catalog-db')); }")
    sel = page.locator("#ep-tbl select[data-ep-core]").first
    ip = sel.get_attribute("data-ep-core")
    mark = f"select[data-ep-core='{ip}']"
    assert sel.input_value() == ""
    for role in ("infra", ""):
        with page.expect_response("**/core-services") as res:
            page.select_option(mark, role)
        assert res.value.request.method == "PUT" and res.value.json()["updated"] == 1
        page.reload()
        page.wait_for_selector(mark)
        assert page.input_value(mark) == role
    no_errors(page)


def test_flow_map_loads_all_edges_on_request(page):
    page.route("**/api/v1/graph?*", lambda r: r.continue_(url=r.request.url.replace("max_edges=80", "max_edges=5")))
    goto(page, "map")
    page.wait_for_selector("#show-all")
    assert cy_counts(page)["edges"] <= 5
    hidden = int(page.inner_text("#show-all").split()[0])
    assert hidden > 0
    with page.expect_request(lambda r: "/graph?" in r.url and "max_edges=2000" in r.url):
        page.click("#show-all")
    page.wait_for_function("() => document.querySelector('#cy')._cy.edges().length > 5")
    page.wait_for_selector("#show-all", state="detached")
    page.unroute("**/api/v1/graph?*")
    no_errors(page)


def test_flow_map_borders(page):
    goto(page, "map")
    ready = "() => { const c = document.querySelector('#cy')._cy; return c && c.nodes().length > 5; }"
    page.wait_for_function(ready)
    cls = """(c) => document.querySelector('#cy')._cy.edges('.' + c).length"""
    assert page.evaluate(cls, "x-zone") == 0
    page.click("[data-seg=borders] button[data-v=zone]")
    page.wait_for_timeout(200)
    assert page.evaluate(cls, "x-zone") > 5 and page.evaluate(cls, "x-dim") > 0 and page.evaluate(cls, "x-env") == 0
    assert page.is_visible("#legend-borders") and "crosses zone" in page.inner_text("#legend-borders")
    page.click("[data-seg=borders] button[data-v=environment]")
    page.wait_for_timeout(200)
    assert page.evaluate(cls, "x-env") >= 3 and page.evaluate(cls, "x-zone") == 0
    page.click("[data-seg=borders] button[data-v=both]")
    page.wait_for_timeout(200)
    assert page.evaluate(cls, "x-both") >= 1  # orders-test (app/test) -> orders-db (data/prod)
    assert "crosses both" in page.inner_text("#legend")
    total = cy_counts(page)["edges"]
    # edge panel shows border info
    page.evaluate("() => document.querySelector('#cy')._cy.getElementById('app:orders-test->app:orders-db').emit('tap')")
    page.wait_for_selector("#panel #badge-x-env")
    assert page.is_visible("#panel #badge-x-zone")
    panel = page.inner_text("#panel")
    assert "Source env." in panel and "test" in panel and "prod" in panel
    # only crossing connections
    page.check("#only-crossing")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.edges().length < {total}")
    assert page.evaluate("() => document.querySelector('#cy')._cy.edges().every(e => e.hasClass('x-zone') || e.hasClass('x-env') || e.hasClass('x-both'))")
    page.uncheck("#only-crossing")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.edges().length === {total}")
    # colour / group by environment
    page.click("[data-seg=colorBy] button[data-v=environment]")
    page.wait_for_timeout(300)
    assert "environment" in page.inner_text("#legend").lower()
    page.click("[data-seg=groupBy] button[data-v=environment]")
    page.wait_for_function("() => document.querySelector('#cy')._cy.nodes().filter(n => n.data('type') === 'group').length === 2")
    # expand a group -> drill down with environment filter, then back
    page.evaluate("() => document.querySelector('#cy')._cy.getElementById('grp:environment:test').emit('tap')")
    page.click("#panel #expand")
    page.wait_for_selector("#f-envs .chip.active[data-value=test]")
    page.wait_for_function("() => document.querySelector('#cy')._cy.nodes().filter(n => n.data('type') === 'group').length === 0")
    page.click("#drill-back")
    page.wait_for_function("() => document.querySelector('#cy')._cy.nodes().filter(n => n.data('type') === 'group').length === 2")
    page.click("[data-seg=groupBy] button[data-v=none]")
    page.click("[data-seg=colorBy] button[data-v=zone]")
    # border crossings table
    page.click("#crossings-btn")
    page.wait_for_selector("#panel table.crossings[data-kind=zone] tbody tr")
    assert page.locator("#panel table.crossings[data-kind=environment] tbody tr").count() >= 2
    page.click("#panel table.crossings[data-kind=environment] tbody tr[data-src=test][data-dst=prod]")
    page.wait_for_timeout(200)
    n = page.evaluate("() => document.querySelector('#cy')._cy.edges('.xsel').length")
    assert n >= 2, n
    page.click("#crossings-btn")  # toggles closed and clears highlight
    page.wait_for_timeout(200)
    assert page.evaluate("() => document.querySelector('#cy')._cy.edges('.xsel').length") == 0
    page.click("[data-seg=borders] button[data-v=none]")  # restore persisted state
    no_errors(page)


def test_environment_isolation_policy(page):
    goto(page, "policies")
    page.wait_for_selector("#pol-table tbody tr")
    assert "environments: prod, test" in page.inner_text("#pol-table")
    page.click("#pol-new")
    page.fill("dialog input[name=name]", "isolate all envs")
    page.select_option("dialog select[name=kind]", "environment_isolation")
    page.wait_for_selector("dialog #env-checks input[value=test]")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#pol-table >> text=isolate all envs")
    assert "all environments" in page.inner_text("#pol-table")
    goto(page, "recommendations")
    page.wait_for_selector("#subnets-table tbody tr")
    assert "Environment" in page.inner_text("#subnets-table thead")
    assert "test" in page.inner_text("#subnets-table")
    no_errors(page)


def test_flow_map_filters(page):
    goto(page, "map")
    page.wait_for_function("() => { const c = document.querySelector('#cy')._cy; return c && c.nodes().length > 5; }")
    total = page.evaluate("() => document.querySelector('#cy')._cy.nodes().length")
    page.click("#f-envs .chip[data-value=test]")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length < {total}")
    page.click("#f-envs .chip[data-value=test]")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length === {total}")
    page.click("#app-dd-btn")
    page.fill("#app-input", "orders")
    page.check("#app-list input[value=orders]")
    page.click("#app-dd-apply")
    page.wait_for_selector("#f-apps .chip[data-value=orders]")
    assert "1 application" in page.inner_text("#app-dd-btn")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length < {total}")
    assert page.evaluate("() => document.querySelector('#cy')._cy.getElementById('app:orders').length") == 1
    page.click("#f-clear")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length === {total}")
    no_errors(page)


def test_flow_map_infra_servers(page):
    has = lambda name, n: page.wait_for_function(
        f"() => {{ const c = document.querySelector('#cy')?._cy; return c && c.nodes().length > 5 && c.getElementById('app:{name}').length === {n}; }}")
    tap = lambda name: page.evaluate(f"() => document.querySelector('#cy')._cy.getElementById('app:{name}').emit('tap')")
    goto(page, "map")
    has("ldap", 0)  # hidden by default
    page.click("#gstats [data-infra-show]")
    has("ldap", 1)
    assert "active" in page.get_attribute("[data-seg=infra] button[data-v=show]", "class")
    page.click("[data-seg=infra] button[data-v=hide]")
    has("ldap", 0)
    # mark an application from its panel, then undo it
    has("orders", 1)
    tap("orders")
    page.click("#infra-mark")
    has("orders", 0)
    page.click("[data-seg=infra] button[data-v=show]")
    has("orders", 1)
    tap("orders")
    page.click("#infra-mark:has-text('Not an infra server')")
    page.wait_for_selector("#panel.hidden", state="attached")
    page.click("[data-seg=infra] button[data-v=hide]")
    has("orders", 1)
    no_errors(page)


def test_flow_map_zone_dropdown(page):
    goto(page, "map")
    page.wait_for_function("() => { const c = document.querySelector('#cy')._cy; return c && c.nodes().length > 5; }")
    total = page.evaluate("() => document.querySelector('#cy')._cy.nodes().length")
    assert "All zones" in page.inner_text("#zone-dd-btn")
    page.click("#zone-dd-btn")
    page.fill("#zone-input", "pc")
    assert page.locator("#zone-list label:visible").count() == 1
    page.check("#zone-list input[value=pci]")
    # going straight to the other dropdown applies the zones; the reload keeps ticks made there meanwhile
    page.route("**/api/v1/graph?*", lambda r: (page.wait_for_timeout(500), r.continue_()))
    page.click("#app-dd-btn")
    page.check("#app-list input[value=orders]")
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length < {total}")
    page.unroute("**/api/v1/graph?*")
    assert "1 zone " in page.inner_text("#zone-dd-btn")
    assert page.is_checked("#app-list input[value=orders]")
    page.keyboard.press("Escape")
    page.click("#f-zones .chip[data-value=pci]")  # the chip removes the zone
    page.wait_for_function(f"() => document.querySelector('#cy')._cy.nodes().length === {total}")
    assert "All zones" in page.inner_text("#zone-dd-btn")
    no_errors(page)


def test_admin_ignored_ranges(page):
    goto(page, "admin")
    page.wait_for_selector("#ign-table >> text=169.254.0.0/16")
    assert page.locator("#ign-table [data-ign]").count() == 0  # built-in ranges stay
    page.click("#ign-new")
    page.fill("dialog input[name=cidr]", "192.168.122.0/24")
    page.fill("dialog input[name=description]", "libvirt")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#ign-table tr:has-text('libvirt') [data-ign]")
    page.click("#ign-table [data-ign]")
    page.click("dialog [data-yes]")
    page.wait_for_function("() => !document.querySelector('#ign-table').innerText.includes('192.168.122')")
    no_errors(page)


def test_admin_sql_ports(page):
    goto(page, "admin")
    page.wait_for_selector("#sql-table >> text=tcp/1433")
    assert page.locator("#sql-table [data-sql]").count() == 0  # default ports stay
    page.click("#sql-new")
    page.fill("dialog input[name=port]", "14330")
    page.fill("dialog input[name=description]", "FINANCE")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#sql-table tr:has-text('FINANCE') >> text=tcp/14330")
    page.click("#sql-table [data-sql]")
    page.click("dialog [data-yes]")
    page.wait_for_function("() => !document.querySelector('#sql-table').innerText.includes('14330')")
    no_errors(page)


def test_admin_rpc_ranges(page):
    goto(page, "admin")
    page.wait_for_selector("#rpc-table >> text=tcp/49152-65535")
    page.click("#rpc-new")
    page.select_option("dialog select[name=environment]", "test")
    page.fill("dialog input[name=port_from]", "50000")
    page.fill("dialog input[name=port_to]", "50500")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#rpc-table tr:has-text('test') >> text=tcp/50000-50500")
    page.click("#rpc-table [data-rpc]")
    page.click("dialog [data-yes]")
    page.wait_for_function("() => !document.querySelector('#rpc-table').innerText.includes('50500')")
    no_errors(page)


def test_admin_tokens_and_audit(page):
    goto(page, "admin")
    page.wait_for_selector("#tok-table tbody tr")
    assert page.locator('#nav a[data-view="admin"]').is_visible()
    assert "Authentication is off" in page.inner_text("#auth-off-note")
    assert "fw-dc1 exporter" in page.inner_text("#tok-table")
    page.wait_for_selector("#audit-table tbody tr")
    assert "flows.import" in page.inner_text("#audit-table")
    assert "Auth off" in page.inner_text("#userbox")
    # create a scoped token: value shown once
    page.click("#tok-new")
    page.fill("dialog input[name=name]", "fw-dc2 exporter")
    page.fill("dialog input[name=source_scope]", "fw-dc2")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#token-value")
    assert page.inner_text("#token-value").startswith("nfv_")
    page.click("dialog [data-close]")
    page.wait_for_selector("#tok-table >> text=fw-dc2 exporter")
    page.wait_for_selector("#audit-table >> text=token.create")
    # filter the audit log
    page.fill("#audit-flt input[name=action]", "flows")
    page.click("#audit-flt button[type=submit]")
    page.wait_for_function("() => !document.querySelector('#audit-table').innerText.includes('token.create')")
    # revoke
    page.click("#tok-table tr:has-text('fw-dc2 exporter') [data-revoke]")
    page.click("dialog [data-yes]")
    page.wait_for_function("() => !document.querySelector('#tok-table').innerText.includes('fw-dc2 exporter')")
    no_errors(page)


def test_review_in_claude_chat(page):
    goto(page, "recommendations")
    page.wait_for_selector("#rec-chat")
    page.click("#rec-chat")
    page.select_option("#cr-ttl", "240")
    page.click("#cr-link")
    page.wait_for_selector("#cr-link-out code")
    out = page.inner_text("#cr-link-out")
    assert "/mcp/t/lhc_mock" in out and "claude mcp add --transport http lohkaus" in out
    assert "[mcp_servers.lohkaus]" in out and '"type": "remote"' in out
    page.fill("#cr-answer", '{"moves": [], "subnet_names": [], "rationales": [], "summary": "ok"}')
    page.click("#cr-submit")
    page.wait_for_selector("#rec-detail >> text=reviewed in AI chat")
    goto(page, "admin")
    page.wait_for_selector("#chat-link-table tbody tr")
    page.click("#chat-link-table [data-revoke-link]")
    page.click("dialog [data-yes]")
    page.wait_for_selector("#chat-links >> text=No active chat links")
    no_errors(page)


def test_recommendation_approve(page):
    goto(page, "recommendations")
    page.wait_for_selector("#rec-approve")
    page.click("#rec-approve")
    page.wait_for_selector("#rec-approved")
    assert "approved by" in page.inner_text("#rec-approved")
    no_errors(page)


def test_migration_plan(page, tmp_path):
    goto(page, "recommendations")
    page.wait_for_selector("#migration-plan >> text=No migration plan yet")
    page.fill("#mig-form input[name=max_apps_per_wave]", "4")
    page.check("#mig-form input[name=use_ai]")
    page.click("#mig-run")
    page.wait_for_selector("#migration-plan .mig-step")
    assert "all observed flows permitted" in page.inner_text("#mig-badge")
    steps = page.locator(".mig-step")
    assert steps.count() >= 4
    assert "Prepare" in steps.first.inner_text() and "Cleanup" in steps.last.inner_text()
    # wave 1 is selected after generation: moves + temporary rules + rollback
    page.wait_for_selector("#mig-moves tbody tr")
    assert "Rollback" in page.inner_text(".mig-wave") or "ROLLBACK" in page.inner_text(".mig-wave")
    assert "kept deterministic plan" in page.inner_text(".mig-ai")
    page.click(".mig-step[data-wave='0']")
    page.wait_for_selector(".mig-wave >> text=Subnets to create")
    steps.last.click()
    page.wait_for_selector(".mig-wave >> text=Old subnets to decommission")
    with page.expect_download() as dl:
        page.click("#mig-md")
    md = tmp_path / "plan.md"
    dl.value.save_as(md)
    assert md.read_text().startswith("# Migration plan")
    with page.expect_download() as dl:
        page.click("#mig-csv")
    assert dl.value.suggested_filename.endswith(".csv")
    no_errors(page)


def test_rule_analysis(page):
    from pathlib import Path

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "rulesets" / "paloalto_set.txt"
    goto(page, "rules")
    page.wait_for_selector("#ra-detail #ra-drop")  # empty state with inline import (or a ruleset already listed)
    page.click("#ra-new")
    page.set_input_files("dialog #ra-file", str(fixture))
    page.fill("dialog input[name=name]", "<b>pa</b> synthetic")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#ra-broad tbody tr[data-expand]")
    assert "<b>pa</b> synthetic" in page.inner_text("#ra-detail .card-head h2")  # escaped, shown as text
    assert page.locator(".ra-tiles .tile").count() == 6
    assert "allow-web-to-app" in page.inner_text("#ra-broad")
    page.click("#ra-broad tbody tr[data-expand]")
    page.wait_for_selector(".ra-expand .ra-code code")
    assert page.inner_text(".ra-expand .ra-code code").startswith("allow")
    page.click("[data-tab=shadowed]")
    page.wait_for_selector("#ra-shadowed")
    assert "conflicting" in page.inner_text("#ra-shadowed")
    page.click("[data-tab=unused]")
    page.wait_for_selector("#ra-unused")
    assert "allow-legacy-ftp" in page.inner_text("#ra-unused")
    page.click("[data-tab=deny]")
    page.wait_for_selector("#ra-tab")
    page.click("[data-tab=rules]")
    page.wait_for_selector("#ra-rules tbody tr")
    assert page.locator("#ra-rules tbody tr").count() == 25
    page.fill("#ra-filter", "legacy-ftp")
    page.wait_for_function("() => document.querySelectorAll('#ra-rules tbody tr').length === 1")
    page.fill("#ra-filter", "")
    page.select_option("#ra-an-form select[name=window_days]", "7")
    page.click("#ra-run")
    page.wait_for_selector(".toast.success >> text=Analysis complete")
    assert page.locator("#ra-select option").count() >= 1
    no_errors(page)


def test_resubnet_plan(page):
    # start a plan from the recommendation page
    goto(page, "recommendations/1")
    page.wait_for_selector("#rec-plan")
    page.click("#rec-plan")
    page.wait_for_selector("dialog[open] input[name=name]")
    page.fill("dialog input[name=name]", "e2e plan")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#plan-cmp-table tbody tr")
    page.wait_for_function("() => ['current', 'recommendation', 'plan'].every((k) => { const c = document.querySelector('#plan-cy-' + k)._cy; return c && c.nodes().length > 5; })")
    assert page.locator("#plan-pick option").filter(has_text="e2e plan").count() == 1
    rows = page.locator("#plan-cmp-table tbody tr")
    assert rows.count() == 8
    crossing = rows.nth(0).locator("td")
    # seeded from the recommendation: the plan matches it
    assert crossing.nth(2).inner_text() == crossing.nth(3).inner_text().split()[0]
    before = crossing.nth(3).inner_text().split()[0]
    # move two applications into a new subnet
    page.check('input[data-sel="app:redis-cache"]')
    page.check('input[data-sel="app:orders"]')
    page.click("#ed-new-subnet")
    page.fill("dialog[open] input[name=name]", "prod-orders-cache")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_function(f"() => document.querySelector('#plan-cmp-table tbody tr td:nth-child(4)').innerText.split(' ')[0] !== '{before}'")
    assert page.locator("#plan-dirty:not(.hidden)").count() == 1
    assert page.locator('select[data-assign="app:orders"]').input_value() == "prod-orders-cache"
    assert page.locator('#sn-table input[data-field=cidr][placeholder^="auto: 10.0.0."]').count() == 1
    # the flows table shows where traffic changes between the layouts
    page.check("#fl-changed")
    assert page.locator("#fl-table tbody tr").count() > 0
    assert page.locator("#fl-table tbody tr").filter(has_text="orders").filter(has_text="redis-cache").count() >= 1
    # move one server of an application on its own
    page.click('button[data-expand="app:catalog"]')
    server = page.locator("#ed-table tr.server-row").first
    key = server.get_attribute("data-key")
    assert key.startswith("ip:")
    page.select_option(f'select[data-assign="{key}"]', "prod-orders-cache")
    page.wait_for_selector('#ed-table tr[data-key="app:catalog"] >> text=1 server moved separately')
    page.wait_for_function(f"""() => {{ const r = document.querySelector('#ed-table tr[data-key="{key}"]'); return r && r.classList.contains('moved'); }}""")
    # single application back to its current subnet via the row select
    page.select_option('select[data-assign="app:catalog"]', "")
    page.click("#plan-save")
    page.wait_for_selector("#plan-dirty.hidden", state="attached")
    no_errors(page)


def test_propose_subnets(page):
    goto(page, "regions")
    page.click("#rg-propose")
    page.wait_for_selector("#rg-prop-table")
    assert "2 of 3 subnets chosen, for 17 of 27" in page.inner_text("#rg-prop-count")  # not the one around a known subnet
    page.select_option("dialog select[name=prefix]", "26")
    page.wait_for_selector("#rg-prop-table >> text=10.77.0.0/26")
    page.check("#rg-prop-all")
    page.uncheck('[data-cidr="10.77.1.0/26"]')
    with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/regions/subnets/proposals")) as req:
        page.click("dialog button[type=submit]")
    assert sorted(req.value.post_data_json["cidrs"]) == ["10.77.0.0/26", "10.77.2.0/26"]
    page.wait_for_selector("text=2 subnets added, 19 endpoints updated")
    no_errors(page)


def test_resubnet_plan_with_a_slow_comparison(page):
    # "running" for longer than the page calls slow, then the mock's own answer
    page.add_init_script("""const send = window.fetch; let first = 0;
      window.fetch = async (url, o) => {
        if (!String(url).includes('/plans/compare')) return send(url, o);
        first = first || Date.now();
        if (Date.now() - first > 5500) return send(url, o);
        await new Promise((r) => setTimeout(r, 1000));
        return new Response('{"status": "running", "seconds": 7}', { status: 202, headers: { 'Content-Type': 'application/json' } });
      };""")
    goto(page, "plans")
    page.click("#plan-new")
    page.fill("dialog input[name=name]", "slow plan")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#plan-running >> text=7 seconds so far")
    page.wait_for_selector("#plan-cmp-table tbody tr")
    # changes are only compared on request
    subnet = page.locator('select[data-assign="app:orders"] option').nth(1).get_attribute("value")
    page.select_option('select[data-assign="app:orders"]', subnet)
    page.wait_for_selector("#plan-stale")
    page.wait_for_timeout(600)
    assert page.locator("#plan-stale").count() == 1 and page.locator("#plan-cmp-table").count() == 1
    page.click("#plan-recompare")
    page.wait_for_selector("#plan-stale", state="detached")
    page.wait_for_selector("#plan-cmp-table tbody tr")
    no_errors(page)


def test_load_balancers(page):
    from pathlib import Path

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "loadbalancers" / "netscaler_ns.conf"
    goto(page, "loadbalancers")
    page.wait_for_selector("#lb-detail #lb-drop")  # empty state with inline import
    page.click("#lb-new")
    page.set_input_files("dialog #lb-file", str(fixture))
    page.fill("dialog input[name=name]", "<b>adc</b> dmz")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#lb-frontends tbody tr[data-expand]")
    assert "<b>adc</b> dmz" in page.inner_text("#lb-detail .card-head h2")  # escaped, shown as text
    assert page.locator(".ra-tiles .tile").count() == 6
    assert page.locator("#lb-frontends tbody tr[data-expand]").count() == 5
    page.click("#lb-frontends tbody tr[data-expand='cs_www_https']")
    page.wait_for_selector(".lb-entries")
    assert "cspol_api" in page.inner_text(".lb-entries") and "10.10.0.17:443" in page.inner_text(".lb-entries")
    page.click("[data-tab=dns]")
    page.wait_for_selector("#lb-dns tbody tr")
    assert "shop.example.com" in page.inner_text("#lb-dns")
    page.fill("#lb-filter", "b2b")
    page.wait_for_function("() => document.querySelectorAll('#lb-dns tbody tr').length === 1")
    page.fill("#lb-filter", "")
    for tab, sel in (("e2e", "#lb-tab"), ("rules", "#lb-rules tbody tr"), ("unmatched", "#lb-tab")):
        page.click(f"[data-tab={tab}]")
        page.wait_for_selector(sel)
    page.click("[data-tab=mapping]")
    page.click("#lb-apply button[type=submit]")
    page.wait_for_selector(".toast.success >> text=DNS names")
    no_errors(page)


def test_internet_exposure(page):
    from pathlib import Path

    fix = Path(__file__).resolve().parents[1] / "fixtures"
    goto(page, "loadbalancers")
    page.wait_for_selector("#lb-detail #lb-drop, #lb-frontends")
    if page.locator("#lb-detail #lb-drop").count():  # the load balancer test may have imported it already
        page.set_input_files("#lb-detail #lb-file", str(fix / "loadbalancers" / "netscaler_ns.conf"))
        page.click("#lb-inline-import")
        page.wait_for_selector("#lb-frontends tbody tr[data-expand]")
    goto(page, "exposure")
    page.wait_for_selector("#ex-detail #ex-drop")  # empty state with inline import
    page.set_input_files("#ex-detail #ex-file", str(fix / "exposure" / "internetdb.json"))
    page.click("#ex-inline-import")
    page.wait_for_selector("#ex-findings")
    for name in ("scan.ndjson", "dnsdumpster_example.com.json"):
        page.click("#ex-new")
        page.set_input_files("dialog #ex-file", str(fix / "exposure" / name))
        page.click("dialog button[type=submit]")
        page.wait_for_selector(f".toast.success >> text={'scan' if 'scan' in name else 'DNS'}")
    page.wait_for_function("() => document.querySelector('[data-tab=imports] .ra-count').textContent === '3'")
    assert page.locator(".ra-tiles .tile").count() == 6
    assert "serves content without a host name" in page.inner_text("#ex-findings")
    assert page.locator("#ex-findings a[href='https://nvd.nist.gov/vuln/detail/CVE-2023-4966']").count() == 1
    page.click("[data-tab=vulns]")
    page.wait_for_selector("#ex-vulns")
    page.click("#ex-vulns [data-vuln=solved][data-cve='CVE-2023-4966']")
    page.fill("dialog[open] textarea[name=note]", "patched")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_selector("#ex-vulns tr[data-vuln-row='94.237.10.10 CVE-2023-4966'] >> text=admin@example.com")
    page.click("#ex-vulns [data-vuln=risk_accepted][data-cve='CVE-2023-3519']")
    page.fill("dialog[open] textarea[name=note]", "only reachable through the WAF")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_selector("#ex-vulns tr[data-vuln-row='94.237.10.10 CVE-2023-3519'] >> text=risk accepted")
    page.select_option("#ex-vuln-status", "open")
    page.wait_for_selector("#ex-vulns", state="detached")
    page.select_option("#ex-vuln-status", "")
    page.click("#ex-vulns [data-vuln=open][data-cve='CVE-2023-3519']")
    page.wait_for_selector("#ex-vulns tr[data-vuln-row='94.237.10.10 CVE-2023-3519'] >> text=open")
    page.click("[data-tab=services]")
    page.click("#ex-services tr[data-expand='94.237.10.10:443']")
    page.wait_for_selector("#ex-probes")
    assert "cs_www_https" in page.inner_text("#ex-services") and "lb_shop" in page.inner_text("#ex-services")
    page.click("[data-tab=nat]")
    page.wait_for_selector("#ex-nat")
    page.click("#ex-nat-add")
    page.fill("dialog input[name=public_ip]", "94.237.10.12")
    page.fill("dialog input[name=private_ip]", "172.16.10.12")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#ex-nat [data-del-nat]")
    page.click("[data-accept-nat='*']")
    page.wait_for_function("() => document.querySelectorAll('#ex-nat [data-del-nat]').length === 3")
    page.click("[data-tab=names]")
    page.wait_for_selector("#ex-names")
    page.fill("#ex-filter", "status.example")
    page.wait_for_function("() => document.querySelectorAll('#ex-names tbody tr').length === 1")
    assert "default pool" in page.inner_text("#ex-names")
    page.fill("#ex-filter", "")
    page.click("#ex-apply button[type=submit]")
    page.wait_for_selector(".toast.success >> text=public DNS names")
    page.click("[data-tab=lbnames]")
    page.wait_for_selector("#ex-lbnames tbody tr")
    page.click("[data-tab=imports]")
    page.wait_for_selector("#ex-imports tbody tr")
    no_errors(page)


def test_regions_and_migration(page, tmp_path):
    goto(page, "regions")
    page.wait_for_selector("#rg-cards .rg-card")
    assert page.locator("#rg-cards .rg-card").count() == 5  # 4 regions + addresses outside every range
    assert page.locator('.rg-card[data-region="helsinki-dc"] .num').first.inner_text() != "0"
    assert page.locator("#rg-matrix tbody tr").count() > 0
    # admin adds a region with private ranges
    page.click("#rg-new")
    page.fill("dialog[open] input[name=name]", "gcp-europe-north1")
    page.select_option("dialog[open] select[name=kind]", "public-cloud")
    page.fill("dialog[open] textarea[name=ranges]", "10.120.0.0/16 shared VPC\n10.121.0.0/20 GKE pods")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_selector('.rg-card[data-region="gcp-europe-north1"] >> text=10.121.0.0/20')
    # plan a migration of the data centre into Azure, re-subnetting by zone
    page.click('.rg-card[data-region="azure-swedencentral"] [data-migrate]')
    page.wait_for_selector("#mig-form")
    page.select_option("#mig-form select[name=source_region]", "helsinki-dc")
    page.check('#mig-form input[name=strategy][value=zone]')
    page.click("#mig-run")
    page.wait_for_selector("#mig-subnets tbody tr")
    cidrs = page.locator("#mig-subnets tbody tr td:nth-child(2)").all_inner_texts()
    assert cidrs and all(c.startswith("10.120.") for c in cidrs)
    assert page.locator("#mig-moves tbody tr").count() > 10
    assert page.locator("#mig-moves tbody tr td:nth-child(7)").first.inner_text().startswith("10.120.")
    # a suggested dependency is added to the selection
    if page.locator("#mig-sugg [data-add]").count():
        before = page.locator("#mig-moves tbody tr").count()
        page.locator("#mig-sugg [data-add]").first.click()
        page.wait_for_function(f"() => document.querySelectorAll('#mig-moves tbody tr').length > {before}")
    with page.expect_download() as dl:
        page.click("#mig-csv")
    path = tmp_path / "m.csv"
    dl.value.save_as(path)
    assert path.read_text().startswith("ip,label,application")
    # save as a re-subnet plan and open it
    page.click("#mig-save")
    page.fill("dialog[open] input[name=name]", "to azure")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_url("**/#/plans/*")
    page.wait_for_selector("#plan-cmp-table tbody tr")
    assert page.locator("#plan-pick option").filter(has_text="to azure").count() == 1
    no_errors(page)


def test_core_services(page):
    goto(page, "inventory/core")
    page.wait_for_selector("#core-table tbody tr")
    assert "jumphost-01" in page.inner_text("#core-table")
    row = page.locator("#core-table tbody tr", has_text="jumphost-01")
    row.locator("[data-core-confirm]").click()
    page.wait_for_selector("#core-table tr:has-text('jumphost-01') >> text=confirmed")
    row = page.locator("#core-table tbody tr", has_text="monitoring-02")
    row.locator("[data-core-reject]").click()
    page.wait_for_selector("#core-table tr:has-text('monitoring-02') >> text=rejected")
    page.fill("#core-mark textarea[name=ips]", "10.9.0.20")
    page.select_option("#core-mark select[name=role]", "ntp")
    page.click("#core-mark button[type=submit]")
    page.wait_for_timeout(300)
    goto(page, "recommendations")
    page.wait_for_selector("#rec-form select[name=core_services]")
    no_errors(page)


def test_labels(page, tmp_path):
    goto(page, "inventory/labels")
    page.wait_for_selector("#lbl-table tbody tr")
    assert "zone" in page.inner_text("#lbl-table")
    page.fill("#lbl-set textarea[name=ips]", "10.1.0.11")
    page.fill("#lbl-set input[name=key]", "location")
    page.fill("#lbl-set input[name=value]", "hel")
    page.click("#lbl-set button[type=submit]")
    page.wait_for_selector("#lbl-table >> text=location")
    cmdb = tmp_path / "cmdb.csv"
    cmdb.write_text("name,ip_address,u_tier\nweb-portal-01,10.1.0.11,frontend\n")
    page.set_input_files("#lbl-import input[type=file]", str(cmdb))
    page.click("#lbl-import button[type=submit]")
    page.wait_for_selector("dialog .diff-line >> text=frontend")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#lbl-import-result >> text=1 updated")  # the tab re-renders after an import
    assert "tier" in page.inner_text("#lbl-table")
    cmdb.write_text("name;ip_address\nnew-01;10.99.0.1\n")
    page.set_input_files("#lbl-import input[type=file]", str(cmdb))
    page.click("#lbl-import button[type=submit]")
    page.wait_for_selector("dialog [data-unmatched] >> text=tick “Create missing servers”")
    assert "new-01" in page.inner_text("dialog [data-unmatched]")
    page.click("dialog .form-actions [data-close]")
    page.set_input_files("#lbl-import input[type=file]", str(cmdb))
    page.check("#lbl-import input[name=create_missing]")
    page.click("#lbl-import button[type=submit]")
    page.wait_for_selector("dialog #pv-table >> text=new-01")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#lbl-import-result >> text=1 created")
    page.click("#lbl-suggest button[type=submit]")
    page.wait_for_selector("#lbl-sugg-table tbody tr")
    page.click("#lbl-apply")
    page.wait_for_timeout(300)
    page.click("#lbl-table a[data-lbl-filter='location=hel']")
    page.wait_for_selector("#ep-tbl tbody tr")
    assert page.locator("#ep-tbl tbody tr").count() == 1
    assert "location=hel" in page.inner_text("#ep-tbl")
    no_errors(page)


def test_boundary_policy(page):
    goto(page, "policies")
    page.wait_for_selector("#pol-table tbody tr")
    page.click("#pol-new")
    page.select_option("dialog select[name=kind]", "boundary")
    page.click("#bnd-presets [data-preset='0']")
    assert page.input_value("dialog input[name=b_across]") == "env"
    assert "tcp/3389" in page.input_value("dialog input[name=b_services]")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#pol-table >> text=across different env")
    page.click("#pol-new")
    page.fill("dialog input[name=name]", "prod never test")
    page.select_option("dialog select[name=kind]", "boundary")
    page.fill("dialog input[name=b_src]", "env=prod")
    page.fill("dialog input[name=b_dst]", "env=test|dev")
    page.click("dialog button[type=submit]")
    page.wait_for_selector("#pol-table >> text=env=prod ✕↔ env=test|dev")
    no_errors(page)


def test_risk(page, tmp_path):
    goto(page, "risk")
    page.wait_for_selector("#rk-cross tbody tr")
    assert "SSH" in page.inner_text("#rk-cross")
    assert page.locator("#rk-tiles .tile").count() == 5
    # infra servers are shown until they are filtered out
    rows = page.locator("#rk-cross tbody tr").count()
    assert "jumphost" in page.inner_text("#rk-cross")
    page.check("#rk-infra")
    page.wait_for_selector("#rk-infra-hidden")
    assert page.locator("#rk-cross tbody tr").count() < rows and "jumphost" not in page.inner_text("#rk-body")
    page.uncheck("#rk-infra")
    page.wait_for_selector("#rk-infra-hidden", state="detached")
    page.wait_for_selector("#rk-cross >> text=jumphost")
    # by what they cross: subnet borders inside one zone are off by default, the choice survives a reload
    chip = "#rk-crosses [data-cross={}][aria-pressed={}]"
    assert page.locator("#rk-crosses [aria-pressed=true]").count() == 4 and page.locator(chip.format("subnet", "false")).count() == 1
    page.click(chip.format("zone", "true"))
    page.wait_for_selector("#rk-cross-hidden")
    assert page.locator("#rk-cross tbody tr").count() < rows
    page.reload()
    page.wait_for_selector(chip.format("zone", "false"))
    page.click(chip.format("zone", "false"))
    page.wait_for_selector(chip.format("zone", "true"))  # reloaded
    assert page.locator("#rk-cross-hidden").count() == 0
    assert page.locator("#rk-cross tbody tr").count() == rows
    page.click(chip.format("subnet", "false"))
    page.wait_for_selector(chip.format("subnet", "true"))
    page.click("#rk-tabs [data-tab=hosts]")
    page.wait_for_selector("#rk-hosts tbody tr")
    page.click("#rk-tabs [data-tab=vulns]")
    page.wait_for_selector("#rk-vhosts tbody tr")
    scan = tmp_path / "nessus.csv"
    scan.write_text("Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name\n"
                    "1,CVE-2019-0708,9.8,Critical,10.2.0.11,tcp,3389,BlueKeep\n")
    page.set_input_files("#rk-import input[type=file]", str(scan))
    page.click("#rk-import button[type=submit]")
    page.wait_for_selector("#rk-scans >> text=nessus.csv")
    assert "10.2.0.11" in page.inner_text("#rk-vhosts")
    page.click("#rk-tabs [data-tab=blast]")
    page.wait_for_selector("#rk-blast-result")
    assert "Lateral movement" in page.inner_text("#rk-blast-result")
    goto(page, "risk/blast?ip=10.2.0.11")
    page.wait_for_selector("#rk-blast-result")
    no_errors(page)


def test_server_names_link_to_endpoint(page):
    def follow(link):
        name = link.inner_text()
        link.click()
        page.wait_for_function("() => document.querySelectorAll('#ep-tbl tbody tr').length === 1")
        assert name in page.inner_text("#ep-tbl tbody")

    link = "a[href^='#/inventory/endpoints?ip=']"
    goto(page, "risk")
    follow(page.locator(f"#rk-cross {link}").first)
    # searching again leaves the single endpoint
    page.fill("#ep-q", "orders")
    page.wait_for_function("() => document.querySelectorAll('#ep-tbl tbody tr').length > 1")
    goto(page, "risk/hosts")
    follow(page.locator(f"#rk-hosts {link}").first)
    goto(page, "flows")
    follow(page.locator(f"#flows-table {link}").first)
    # flow map at endpoint level: node title, peers, flows and both ends of an edge
    goto(page, "map")
    page.click("[data-seg=level] button[data-v=endpoint]")
    page.wait_for_function("() => { const c = document.querySelector('#cy')?._cy; return c && c.nodes('[type = \"endpoint\"]').length > 5; }")
    page.evaluate("() => document.querySelector('#cy')._cy.edges().filter((e) => e.source().data('type') === 'endpoint' && e.target().data('type') === 'endpoint')[0].emit('tap')")
    assert page.locator(f"#panel h2 {link}").count() == 2
    page.evaluate("() => document.querySelector('#cy')._cy.nodes('[type = \"endpoint\"]')[0].emit('tap')")
    page.wait_for_selector(f"#node-flows {link}")
    assert page.locator(f"#panel section {link}").count() > 1
    follow(page.locator(f"#panel h2 {link}"))
    no_errors(page)
