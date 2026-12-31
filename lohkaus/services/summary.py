"""The management summary as a background job.

Calculating the summary reads every flow and takes minutes on a large network, so no request does it: the page shows
the result stored in ``summary_results``. ``Worker`` is a thread in the web server that decides when a calculation is
due (``is_due``) and runs it in a separate process (``lohkaus summary``), one at a time, so the web server's own CPU
core stays free. Rows are claimed in the database, so several replicas or workers don't calculate the same thing.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import db as dbmod
from .. import __version__
from ..analysis import risk
from ..analysis.plans import PlanError
from ..analysis.service import dedicated_zone_policies
from ..analysis.summary import summarize
from ..config import get_settings
from ..models import (
    Application,
    CidrMapping,
    Endpoint,
    ExposureImport,
    Flow,
    ImportBatch,
    Recommendation,
    RpcRange,
    RulesetAnalysis,
    SegmentationPolicy,
    SqlPort,
    SubnetPlan,
    SummaryResult,
    VulnScan,
    utcnow,
)
from .formats import iso
from .graph import build_graph
from .names import names_in_use

log = logging.getLogger(__name__)

QUIET = timedelta(minutes=2)  # no flow import for this long = the import has finished
MAX_WAIT = timedelta(hours=1)  # with imports all the time (syslog exporter), calculate at most this often
STALE = timedelta(minutes=2)  # a running job without a heartbeat: its server is gone
MAX_ATTEMPTS = 2
TIMEOUT = 2 * 3600.0
POLL, CHECK, BEAT = 5.0, 60.0, 15.0  # seconds: look for queued jobs, check for changed data, heartbeat


def list_targets(db: Session) -> list[dict[str, Any]]:
    plans = db.scalars(select(SubnetPlan).order_by(SubnetPlan.updated_at.desc(), SubnetPlan.id.desc())).all()  # SQL Server allows one open result
    recs = db.scalars(select(Recommendation).where(Recommendation.status == "completed").order_by(Recommendation.id.desc()))
    return ([{"type": "plan", "id": p.id, "name": p.name, "updated_at": iso(p.updated_at or p.created_at)} for p in plans]
            + [{"type": "recommendation", "id": r.id, "name": r.name, "approved": bool(r.approved_at),
                "updated_at": iso(r.approved_at or r.created_at)} for r in recs])


def default_target(targets: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The newest re-subnet plan; without plans, the approved (else newest) recommendation."""
    plans = [t for t in targets if t["type"] == "plan"]
    if plans:
        return plans[0]
    recs = [t for t in targets if t["type"] == "recommendation"]
    return next((t for t in recs if t.get("approved")), recs[0] if recs else None)


def _hygiene(db: Session, graph: dict[str, Any]) -> dict[str, Any]:
    """Production numbers from the other views; each block is None when its data is missing or fails."""
    out: dict[str, Any] = {}
    internal = db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.external == False)) or 0  # noqa: E712
    unmapped = db.scalar(select(func.count()).select_from(Endpoint).where(
        Endpoint.application_id.is_(None), Endpoint.external == False)) or 0  # noqa: E712
    out["inventory"] = {"endpoints": int(internal), "unmapped": int(unmapped),
                        "mapped_ratio": round(1 - unmapped / internal, 4) if internal else None}
    try:
        from ..api.risk import _findings

        vulns = risk.vuln_summary(_findings(db))
        hosts = risk.host_scores(graph, vulns, risk.risky_crossings(graph, vulns))
        out["risk"] = {"hosts_scored": len(hosts), "hosts_high_risk": sum(1 for h in hosts if h["score"] >= 60),
                       "vulnerable_hosts": len(vulns)}
    except Exception:  # noqa: BLE001 - informational
        log.exception("summary: risk")
        out["risk"] = None
    try:
        from ..api.exposure import _analysis

        ex = _analysis(db)["summary"]
        out["exposure"] = None if not (ex["public_ips"] or ex["services"]) else {
            "public_ips": ex["public_ips"], "services": ex["services"], "open_vulns": ex["vulns"],
            "findings_high": ex["high"], "findings": ex["findings"], "risky_services": ex["risky"]}
    except Exception:  # noqa: BLE001
        log.exception("summary: exposure")
        out["exposure"] = None
    out["egress"] = None
    if get_settings().egress_enabled:
        try:
            from ..analysis import egress

            eg = egress.analyze(db, limit=1)["summary"]
            out["egress"] = None if not eg["destinations"] else {
                "destinations": eg["destinations"], "unapproved": eg["by_status"].get("unapproved", 0),
                "denied": eg["by_status"].get("denied", 0), "allowed": eg["by_status"].get("allowed", 0)}
        except Exception:  # noqa: BLE001
            log.exception("summary: egress")
    try:
        latest = db.execute(select(func.max(RulesetAnalysis.id)).group_by(RulesetAnalysis.ruleset_id)).scalars().all()
        rows = [db.get(RulesetAnalysis, i).summary or {} for i in latest]
        out["rules"] = None if not rows else {
            "rulesets": len(rows), "rules": sum(int(s.get("rules") or 0) for s in rows),
            "unused": sum(int(s.get("unused") or 0) for s in rows),
            "broad_high": sum(int(s.get("broad_high") or 0) for s in rows),
            "shadowed": sum(int(s.get("shadowed") or 0) for s in rows)}
    except Exception:  # noqa: BLE001
        log.exception("summary: rules")
        out["rules"] = None
    return out


def list_environments(db: Session) -> list[str]:
    """Environments of the inventory. Names that differ only in upper and lower case are one."""
    return sorted({name.casefold(): name for name in reversed(names_in_use(db)["environments"])}.values(), key=str.casefold)


def default_environment(names: list[str]) -> str | None:
    """The production environment by its name; None = all environments."""
    for pattern in (r"(prod|production)$", r"(prd|live|tuotanto)$", r"(prod|production|prd|live|tuotanto)(?![a-z])"):
        for name in names:
            if re.match(pattern, name.casefold()):
                return name
    return None


def target_key(chosen: dict[str, Any] | None, environment: str | None = None) -> str:
    """The key of a stored result: ``plan:<id>``, ``recommendation:<id>`` or ``none``, and ``@<hash>`` of the environment
    (names can be too long for the column, and databases differ in how they compare them)."""
    key = f"{chosen['type']}:{chosen['id']}" if chosen else "none"
    return key if environment is None else f"{key}@{_env_hash(environment)}"


def _env_hash(environment: str) -> str:
    return hashlib.sha256(environment.casefold().encode()).hexdigest()[:16]


def _environment(db: Session, key: str) -> str | None:
    """The environment of ``key``, None = all."""
    wanted = key.partition("@")[2]
    if not wanted:
        return None
    name = next((n for n in list_environments(db) if _env_hash(n) == wanted), None)
    if name is None:
        raise PlanError("The environment no longer exists.")
    return name


def calculate(db: Session, key: str) -> dict[str, Any]:
    """The summary of today's network vs the target ``key`` (see ``target_key``)."""
    kind, _, target_id = key.partition("@")[0].partition(":")
    environment = _environment(db, key)
    plan = rec = None
    if kind != "none":
        row = db.get(SubnetPlan if kind == "plan" else Recommendation, int(target_id))
        if row is None:
            raise PlanError(f"{kind} {target_id} no longer exists")
        if kind == "plan":
            plan = {"name": row.name, "base_cidr": row.base_cidr or "10.0.0.0/16", "subnets": list(row.subnets or []),
                    "assignments": dict(row.assignments or {})}
        else:
            rec = row.result or {}
    graph = build_graph(db, level="endpoint", action="allow", include_external=True, facets=False)
    policies = [{"name": p.name, "kind": p.kind, "params": p.params or {}, "enabled": p.enabled,
                 "description": p.description}
                for p in db.scalars(select(SegmentationPolicy).order_by(SegmentationPolicy.id))] + dedicated_zone_policies(db)
    out = summarize(graph, policies, plan=plan, recommendation=rec, environment=environment)
    out["disabled_requirements"] = sum(1 for p in policies if not p["enabled"])
    out["hygiene"] = _hygiene(db, graph)
    return out


# --------------------------------------------------------------------------- when to calculate
def data_state(db: Session) -> dict[str, Any]:
    """The size of the data the summary is made of. Compared with ``changed``."""
    endpoints, mapped = db.execute(select(func.count(), func.count(Endpoint.application_id)).select_from(Endpoint)).one()
    return {"flows": db.scalar(select(func.count()).select_from(Flow)) or 0, "endpoints": endpoints, "mapped": mapped,
            "scans": [db.scalar(select(func.max(m.id))) or 0 for m in (RulesetAnalysis, VulnScan, ExposureImport)]}


def config_state(db: Session, key: str) -> str:
    """Hash of what people decide: requirements, the target, subnets, zones and ports. Any change counts."""
    def rows(*cols, where=None):
        q = select(*cols).order_by(cols[0])
        return [list(r) for r in db.execute(q if where is None else q.where(where))]

    P, A, M = SegmentationPolicy, Application, CidrMapping
    kind, _, target_id = key.partition("@")[0].partition(":")
    state: list[Any] = [__version__, rows(P.id, P.name, P.kind, P.params, P.enabled, P.description),
                        rows(A.id, A.name, A.zone, A.environment, A.dedicated_zone,
                             where=or_(A.zone.is_not(None), A.environment.is_not(None), A.dedicated_zone.is_not(None))),
                        rows(*M.__table__.c), rows(SqlPort.id, SqlPort.port),
                        rows(RpcRange.id, RpcRange.environment, RpcRange.port_from, RpcRange.port_to)]
    if kind == "plan":
        T = SubnetPlan
        state.append(rows(T.id, T.base_cidr, T.subnets, T.assignments, where=T.id == int(target_id)))
    return hashlib.sha256(json.dumps(state, default=str, sort_keys=True).encode()).hexdigest()


def changed(old: dict[str, Any] | None, new: dict[str, Any]) -> bool:
    """Enough new data for a new calculation: LOHKAUS_SUMMARY_MIN_CHANGE percent, or a new scan or ruleset."""
    if not old:
        return new["flows"] > 0
    share = get_settings().summary_min_change / 100
    return old.get("scans") != new["scans"] or any(
        abs(new[k] - old.get(k, 0)) >= max(1, share * old.get(k, 0)) for k in ("flows", "endpoints", "mapped"))


def _aware(t: datetime | None) -> datetime | None:
    return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t


def get_row(db: Session, key: str) -> SummaryResult | None:
    return db.scalar(select(SummaryResult).where(SummaryResult.target == key).execution_options(populate_existing=True))


def is_due(db: Session, key: str) -> bool:
    """Whether ``key`` needs an automatic calculation now."""
    row = get_row(db, key)
    if row is not None and row.status in ("queued", "running"):
        return False
    data = data_state(db)
    if not data["flows"] and row is None:
        return False
    now = utcnow()
    finished = _aware(row.finished_at) if row else None
    if finished and now - finished < QUIET:
        return False
    if not changed(row.data if row else None, data) and row is not None and row.config == config_state(db, key):
        return False
    newest = _aware(db.scalar(select(ImportBatch.created_at).order_by(ImportBatch.id.desc()).limit(1)))
    if newest is None or now - newest >= QUIET:
        return True
    waiting_since = finished or _aware(db.scalar(select(ImportBatch.created_at).order_by(ImportBatch.id).limit(1)))
    return now - waiting_since >= MAX_WAIT


# --------------------------------------------------------------------------- queue
def enqueue(db: Session, key: str) -> None:
    """Ask for a calculation. Does nothing when one is queued or running."""
    row = get_row(db, key)
    if row is None:
        db.add(SummaryResult(target=key, status="queued"))
        try:
            db.commit()
        except IntegrityError:  # another request was first
            db.rollback()
        return
    db.execute(update(SummaryResult).where(SummaryResult.id == row.id, SummaryResult.status.not_in(("queued", "running")))
               .values(status="queued", attempts=0))
    db.commit()


def claim(db: Session) -> tuple[str, str] | None:
    """Take the oldest queued job when nothing else is running: ``(target, token)``."""
    S = SummaryResult
    alive = utcnow() - STALE
    if db.scalar(select(S.id).where(S.status == "running", S.heartbeat_at < alive).limit(1)):
        db.execute(update(S).where(S.status == "running", S.heartbeat_at < alive, S.attempts >= MAX_ATTEMPTS).values(
            status="failed", finished_at=utcnow(), error="The server stopped during the calculation. It may be short of memory."))
        db.execute(update(S).where(S.status == "running", S.heartbeat_at < alive).values(status="queued"))
        db.commit()
    if db.scalar(select(S.id).where(S.status == "running").limit(1)):
        return None
    row = db.scalar(select(S).where(S.status == "queued").order_by(S.id).limit(1))
    if row is None:
        return None
    key, token, now = row.target, uuid.uuid4().hex, utcnow()
    values = {"data": data_state(db), "config": config_state(db, key)}
    n = db.execute(update(S).where(S.id == row.id, S.status == "queued").values(
        status="running", token=token, started_at=now, heartbeat_at=now, attempts=S.attempts + 1, **values)
        .execution_options(synchronize_session=False)).rowcount
    db.commit()
    return (key, token) if n else None


def finish(db: Session, token: str, **values: Any) -> None:
    db.execute(update(SummaryResult).where(SummaryResult.token == token, SummaryResult.status == "running")
               .values(**values).execution_options(synchronize_session=False))
    db.commit()


def run(db: Session, key: str, token: str) -> bool:
    """Calculate a claimed job and store the result."""
    start = time.monotonic()
    log.info("summary %s: calculation started", key)
    try:
        result = calculate(db, key)
    except Exception as exc:  # noqa: BLE001 - shown on the page
        db.rollback()
        log.exception("summary %s: calculation failed", key)
        finish(db, token, status="failed", finished_at=utcnow(),
               error=str(exc)[:500] if isinstance(exc, PlanError) else "The calculation failed, see the server log.")
        return False
    seconds = round(time.monotonic() - start, 1)
    finish(db, token, status="ok", result=result, error=None, finished_at=utcnow(), calculated_at=utcnow(), seconds=seconds)
    log.info("summary %s: calculated in %s s", key, seconds)
    return True


def run_queued(db: Session) -> int:
    """Calculate everything in the queue in this process (CLI, demo data, tests)."""
    n = 0
    while job := claim(db):
        run(db, *job)
        n += 1
    return n


class Worker:
    """Runs due calculations, each in its own process, from a thread of the web server."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="summary", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def wake(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self._thread.join(10)

    def _loop(self) -> None:
        next_check = 0.0
        while not self._stop.is_set():
            try:
                with dbmod.SessionLocal() as db:
                    if get_settings().summary_auto and time.monotonic() >= next_check:
                        next_check = time.monotonic() + CHECK
                        self._check(db)
                    job = claim(db)
                if job:
                    self._run(*job)
                    continue
            except Exception:  # noqa: BLE001 - e.g. database restarting: try again
                log.exception("summary job")
            self._wake.wait(POLL)
            self._wake.clear()

    @staticmethod
    def _check(db: Session) -> None:
        targets = list_targets(db)
        environments = list_environments(db)
        known = {target_key(t, e) for t in (None, *targets) for e in (None, *environments)}
        gone = [k for k in db.scalars(select(SummaryResult.target)).all() if k not in known]
        if gone:
            db.execute(delete(SummaryResult).where(SummaryResult.target.in_(gone), SummaryResult.status != "running"))
        db.commit()
        key = target_key(default_target(targets), default_environment(environments))
        if is_due(db, key):
            enqueue(db, key)

    def _run(self, key: str, token: str) -> None:
        env = {k: v for k, v in os.environ.items() if k != "LOHKAUS_DATABASE_URL_FILE"}
        env["LOHKAUS_DATABASE_URL"] = dbmod.get_engine().url.render_as_string(hide_password=False)
        end, beat = time.monotonic() + TIMEOUT, time.monotonic() + BEAT
        try:
            proc = subprocess.Popen([sys.executable, "-m", "lohkaus.cli", "summary", "--job", key, token], env=env,
                                    stdin=subprocess.DEVNULL)
        except OSError:
            log.exception("summary job")
            return self._finish(token, status="failed", finished_at=utcnow(), error="Could not start the calculation, see the server log.")
        try:
            while proc.poll() is None and not self._stop.wait(0.5) and time.monotonic() < end:
                if time.monotonic() >= beat:
                    beat = time.monotonic() + BEAT
                    self._finish(token, heartbeat_at=utcnow())
                    if not self._exists(key):  # nobody will see the result, and others wait for this one
                        break
        finally:
            code = proc.poll()
            if code is None:
                proc.kill()
                proc.wait()
        if code is None and not self._exists(key):
            self._finish(token, status="failed", finished_at=utcnow(), error="The target was deleted.")  # _check deletes the row
        elif code is None and self._stop.is_set():
            self._finish(token, status="queued", attempts=0)  # the next server start continues
        elif code != 0:  # no effect when the process stored its own error
            self._finish(token, status="failed", finished_at=utcnow(), error="The calculation took too long." if code is None
                         else f"The calculation stopped (exit code {code}). The server may be short of memory.")

    @staticmethod
    def _exists(key: str) -> bool:
        try:
            with dbmod.SessionLocal() as db:
                return key.partition("@")[0] in ("none", *(target_key(t) for t in list_targets(db)))
        except Exception:  # noqa: BLE001 - e.g. database restarting: go on
            log.exception("summary job")
            return True

    @staticmethod
    def _finish(token: str, **values: Any) -> None:
        try:
            with dbmod.SessionLocal() as db:
                finish(db, token, **values)
        except Exception:  # noqa: BLE001 - a missed heartbeat is harmless
            log.exception("summary job")
