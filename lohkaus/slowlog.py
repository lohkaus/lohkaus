"""Log what the server is doing while a request takes long, to see from the log why a page is slow."""

from __future__ import annotations

import asyncio
import logging
import sys
import threading
import time
import traceback

from starlette.types import ASGIApp, Receive, Scope, Send

log = logging.getLogger("lohkaus.slow")

FIRST, REPEAT = 10.0, 60.0  # seconds


def busy_threads() -> list[str]:
    """Where each thread that runs Lohkaus code is, innermost call last: ``graph.py:120 build_graph``."""
    out = []
    names = {t.ident: t.name for t in threading.enumerate()}
    for ident, frame in sys._current_frames().items():
        if ident == threading.get_ident() or names.get(ident) == "summary":
            continue
        calls = [f"{f.filename.rsplit('/', 1)[-1]}:{f.lineno} {f.name}" for f in traceback.extract_stack(frame, limit=60)
                 if "lohkaus" in f.filename and "slowlog" not in f.filename]
        if calls:
            out.append(" > ".join(calls[-4:]))
    return out


def watch(what: str) -> None:
    """The same for a calculation in a process of its own: until it ends, a thread logs where it is."""
    start = time.monotonic()

    def report() -> None:
        while True:
            time.sleep(REPEAT)
            log.warning("%s has been running for %.0f s. Working on: %s", what, time.monotonic() - start,
                        "; ".join(busy_threads()) or "waiting (no Lohkaus code running)")

    threading.Thread(target=report, name="slowlog", daemon=True).start()


class SlowRequestMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.monotonic()
        loop = asyncio.get_running_loop()
        # no query string: it can hold addresses, and /mcp/t/<token> a secret
        what = "/mcp" if scope["path"].startswith("/mcp") else scope["path"]

        def report() -> None:
            nonlocal timer
            log.warning("%s %s has been running for %.0f s. Working on: %s", scope["method"], what,
                        time.monotonic() - start, "; ".join(busy_threads()) or "waiting (no Lohkaus code running)")
            timer = loop.call_later(REPEAT, report)

        timer = loop.call_later(FIRST, report)
        try:
            await self.app(scope, receive, send)
        finally:
            timer.cancel()
