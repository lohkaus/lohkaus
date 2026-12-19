"""Static checks of the web UI: every asset is local (air-gapped friendly) and exists."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "netflowviz" / "static"


class _Assets(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "img") and a.get("src"):
            self.refs.append(a["src"])
        if tag == "link" and a.get("href"):
            self.refs.append(a["href"])


def _resolve(ref: str) -> Path:
    assert ref.startswith("/static/"), f"asset must be served from /static/: {ref}"
    return STATIC / ref[len("/static/"):]


def test_index_references_only_existing_local_assets():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    p = _Assets()
    p.feed(html)
    assert any(r.endswith("app.js") for r in p.refs)
    for ref in p.refs:
        assert not re.match(r"^(https?:)?//", ref), f"external asset (CDN) not allowed: {ref}"
        assert _resolve(ref).is_file(), f"missing asset {ref}"


def test_js_modules_import_existing_local_files():
    js_root = STATIC / "js"
    files = list(js_root.rglob("*.js"))
    assert files
    for f in files:
        src = f.read_text(encoding="utf-8")
        for spec in re.findall(r"""(?:import|export)\s[^'"]*?from\s+['"]([^'"]+)['"]""", src):
            assert spec.startswith("."), f"{f.name}: non-local import {spec}"
            assert (f.parent / spec).resolve().is_file(), f"{f.name}: missing module {spec}"
        assert not re.search(r"""['"`]https?://""", src), f"{f.name}: hard-coded external URL"


def test_vendored_libraries_have_licenses():
    vendor = STATIC / "vendor"
    for js in vendor.glob("*.js"):
        name = js.name.replace(".min.js", "").replace(".js", "")
        assert (vendor / f"LICENSE.{name}").is_file(), f"missing LICENSE for {js.name}"
