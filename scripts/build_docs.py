"""Assemble the documentation site sources from the repository's Markdown files.

    python scripts/build_docs.py [--out build/docs-src] && mkdocs build

README.md becomes the home page, powershell/README.md and exporters/README.md become pages of their own,
and docs/*.md and docs/screenshots are copied as they are. Links between these files are rewritten for the
site; links to other repository files point at GitHub.
"""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/lohkaus/lohkaus/blob/main/"
DOMAIN = "lohkaus.eu"

PAGES = {  # source -> page in the site
    "README.md": "index.md",
    "powershell/README.md": "powershell.md",
    "exporters/README.md": "exporters.md",
}


def rewrite(text: str, src: str) -> str:
    base = Path(src).parent

    def fix(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if re.match(r"^[a-z]+:|^#", target):
            return m.group(0)
        path, _, anchor = target.partition("#")
        resolved = (base / path).as_posix()
        resolved = str(Path(resolved)).replace("\\", "/")
        while resolved.startswith("../"):
            resolved = resolved[3:]
        if resolved in PAGES:
            new = PAGES[resolved]
        elif resolved.startswith("docs/"):
            new = resolved[len("docs/"):]
        else:
            new = REPO + resolved
        return f"[{label}]({new}{'#' + anchor if anchor else ''})"

    return re.sub(r"\[([^\]]*)\]\(([^)\s]+)\)", fix, text)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "build" / "docs-src"))
    out = Path(ap.parse_args().out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for md in (ROOT / "docs").glob("*.md"):
        shutil.copy(md, out / md.name)
    shutil.copytree(ROOT / "docs" / "screenshots", out / "screenshots")
    for src, page in PAGES.items():
        (out / page).write_text(rewrite((ROOT / src).read_text(encoding="utf-8"), src), encoding="utf-8")
    (out / "assets").mkdir()
    shutil.copy(ROOT / "lohkaus" / "static" / "favicon.svg", out / "assets" / "favicon.svg")
    (out / "CNAME").write_text(DOMAIN + "\n")
    print(f"docs sources in {out}")


if __name__ == "__main__":
    main()
