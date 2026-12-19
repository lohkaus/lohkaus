"""Capture UI screenshots against the mock server.

    python tests/e2e/screenshots.py [--out docs/screenshots] [--scale 2] [--dark]
"""
from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).parent))
from mock_server import create_app  # noqa: E402

SHOTS = [
    ("flow-map", "map", "() => { const c = document.querySelector('#cy')._cy; return c && c.nodes().length > 5; }"),
    ("flow-map-grouped", "map", None),
    ("border-crossings", "map", None),
    ("recommendation", "recommendations", "() => { const c = document.querySelector('#topo-cy') && document.querySelector('#topo-cy')._cy; return c && c.nodes().length > 5; }"),
    ("resubnet", "recommendations/1", "() => ['current', 'recommendation', 'plan'].every((k) => { const e = document.querySelector('#plan-cy-' + k); return e && e._cy && e._cy.nodes().length > 5; })"),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="docs/screenshots")
    ap.add_argument("--scale", type=float, default=2)
    ap.add_argument("--dark", action="store_true")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=a.scale, color_scheme="dark" if a.dark else "light")
        pg = ctx.new_page()
        pg.on("console", lambda m: print("console:", m.type, m.text) if m.type in ("error", "warning") else None)
        suffix = "-dark" if a.dark else ""
        for name, route, ready in SHOTS:
            if a.only and a.only not in name:
                continue
            pg.goto(f"{base}/#/{route}")
            if name == "flow-map":
                pg.wait_for_function(ready)
                pg.click("[data-seg=borders] button[data-v=both]")
            elif name == "border-crossings":
                pg.wait_for_function(SHOTS[0][2])
                pg.click("[data-seg=borders] button[data-v=both]")
                pg.wait_for_timeout(1200)
                pg.click("#crossings-btn")
                pg.wait_for_selector("#panel table.crossings[data-kind=environment] tbody tr")
                pg.click("#panel table.crossings[data-kind=environment] tbody tr[data-src=test][data-dst=prod]")
            elif name == "flow-map-grouped":
                pg.wait_for_function(SHOTS[0][2])
                pg.click("[data-seg=borders] button[data-v=none]")
                pg.click("[data-seg=groupBy] button[data-v=zone]")
                pg.wait_for_timeout(1500)
                pg.evaluate("() => document.querySelector('#cy')._cy.getElementById('app:orders').emit('tap')")
                pg.wait_for_selector("#node-flows table")
                pg.click("#fit")
            elif name == "resubnet":
                pg.click("#rec-plan")
                pg.fill("dialog[open] input[name=name]", "my layout")
                pg.click("dialog[open] button[type=submit]")
                pg.wait_for_selector("#plan-cmp-table tbody tr")
                pg.check('input[data-sel="app:redis-cache"]')
                pg.check('input[data-sel="app:orders"]')
                pg.click("#ed-new-subnet")
                pg.fill("dialog[open] input[name=name]", "prod-orders-cache")
                pg.click("dialog[open] button[type=submit]")
                pg.wait_for_timeout(800)
                pg.wait_for_function(ready)
            else:
                pg.wait_for_function(ready)
            pg.wait_for_timeout(1500)
            if name == "resubnet":
                pg.evaluate("() => document.querySelectorAll('.toast').forEach((t) => t.remove())")
                pg.evaluate("() => document.querySelector('#plan-compare').scrollIntoView({block: 'start'})")
                pg.wait_for_timeout(300)
                pg.screenshot(path=str(out / f"{name}{suffix}.png"))
                pg.click('button[data-expand="app:catalog"]')
                pg.select_option('#ed-table tr.server-row select', "prod-orders-cache")
                pg.wait_for_timeout(1200)
                pg.evaluate("() => document.querySelector('#plan-editor-card').scrollIntoView({block: 'start'})")
                pg.wait_for_timeout(300)
                pg.screenshot(path=str(out / f"{name}-editor{suffix}.png"))
                pg.evaluate("() => document.querySelector('#fl-table').closest('.card').scrollIntoView({block: 'start'})")
                pg.wait_for_timeout(300)
                pg.screenshot(path=str(out / f"{name}-flows{suffix}.png"))
            elif name == "recommendation":
                pg.screenshot(path=str(out / f"{name}{suffix}.png"), full_page=False)
                pg.evaluate("() => document.querySelector('.topo').closest('.card').scrollIntoView({block: 'start'})")
                pg.wait_for_timeout(300)
                pg.screenshot(path=str(out / f"{name}-topology{suffix}.png"))
            else:
                pg.screenshot(path=str(out / f"{name}{suffix}.png"))
            if name == "flow-map-grouped":
                pg.click("[data-seg=groupBy] button[data-v=none]")
        b.close()
    server.should_exit = True


if __name__ == "__main__":
    main()
