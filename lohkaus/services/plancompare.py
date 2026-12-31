"""Compare a subnet plan with today's network, outside the web server when there are many flows.

The comparison needs every flow at the endpoint level: with millions of them that is a minute of one CPU core and
gigabytes of memory. ``submit`` then runs it in its own process (``lohkaus compare``), one at a time, so that the web
server stays fast and gets the memory back. The page asks again with the same request until the result is there.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import db as dbmod
from ..analysis.plans import PlanError, compare
from ..analysis.service import load_policies
from ..models import Flow, Recommendation
from .graph import build_graph

log = logging.getLogger(__name__)

MANY_FLOWS = 200_000  # from here on in a process of its own
MAX_LINKS = 300  # per layout: the page draws them
TIMEOUT = 1800.0
KEEP = 600.0  # seconds that a result waits for its page
FAILED = "The comparison failed, see the server log. The server may be short of memory."


def calculate(db: Session, request: dict[str, Any]) -> Any:
    """``request``: ``plan``, ``recommendation_id``, ``page`` (only what the page shows) or ``rules`` (only the plan's
    firewall rules)."""
    rec = db.get(Recommendation, request["recommendation_id"]) if request.get("recommendation_id") else None
    if rec is not None and rec.status != "completed":
        rec = None
    graph = build_graph(db, level="endpoint", action="allow", facets=False)
    out = compare(graph, load_policies(db), request["plan"], rec.result if rec else None, max_links=MAX_LINKS if request.get("page") else 0)
    if request.get("rules"):
        return out["layouts"]["plan"]["firewall_rules"]
    out["recommendation"] = {"id": rec.id, "name": rec.name} if rec else None
    # full rule lists only for the plan (the others are summarised by their metrics)
    for label in ("current", "recommendation"):
        if out["layouts"].get(label):
            out["layouts"][label].pop("firewall_rules", None)
    return out


class Job:
    def __init__(self, request: dict[str, Any]) -> None:
        self.request, self.started = request, time.monotonic()
        self.finished: float | None = None
        self.done = threading.Event()
        self.result: bytes | None = None
        self.error: Exception | None = None


_jobs: dict[str, Job] = {}
_lock = threading.Lock()
_one = threading.Lock()  # each needs gigabytes
_running: set[subprocess.Popen] = set()


@atexit.register
def _stop() -> None:
    for proc in list(_running):
        proc.kill()


def _in_process(request: dict[str, Any]) -> bytes:
    env = {k: v for k, v in os.environ.items() if k != "LOHKAUS_DATABASE_URL_FILE"}
    env["LOHKAUS_DATABASE_URL"] = dbmod.get_engine().url.render_as_string(hide_password=False)
    proc = subprocess.Popen([sys.executable, "-m", "lohkaus.cli", "compare"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    _running.add(proc)
    try:
        out, _ = proc.communicate(json.dumps(request).encode(), timeout=TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(FAILED) from exc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        _running.discard(proc)
    if proc.returncode == 3:
        raise PlanError(out.decode())
    if proc.returncode:
        log.error("plan comparison: exit code %s", proc.returncode)
        raise RuntimeError(FAILED)
    return out


def _work(job: Job) -> None:
    try:
        with _one:
            job.result = _in_process(job.request)
    except Exception as exc:  # noqa: BLE001 - raised again in the request that takes the result
        job.error = exc
    job.finished = time.monotonic()
    job.done.set()


def submit(db: Session, request: dict[str, Any], wait: float | None = None) -> bytes | float:
    """The result as JSON; with ``wait``, the seconds since the start when it takes longer than that. The same
    ``request`` then waits for the same calculation, and gets its result once."""
    if (db.scalar(select(func.count()).select_from(Flow)) or 0) < MANY_FLOWS:
        return json.dumps(calculate(db, request)).encode()
    db.rollback()  # don't keep a connection while waiting
    key = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    with _lock:
        for old in [k for k, j in _jobs.items() if j.finished and time.monotonic() - j.finished > KEEP]:
            del _jobs[old]
        job = _jobs.get(key)
        if job is None:
            job = _jobs[key] = Job(request)
            threading.Thread(target=_work, args=(job,), name="plan comparison", daemon=True).start()
    if not job.done.wait(wait):
        return time.monotonic() - job.started
    with _lock:
        if _jobs.get(key) is job:
            del _jobs[key]
    if job.error:
        raise job.error
    return job.result or b""


def main(read: Callable[[], str], write: Callable[[str], Any]) -> int:
    """``lohkaus compare``: the request on stdin, the result on stdout."""
    request = json.loads(read())
    with dbmod.SessionLocal() as db:
        try:
            result = calculate(db, request)
        except PlanError as exc:
            write(str(exc))
            return 3
    write(json.dumps(result))
    return 0
