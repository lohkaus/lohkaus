"""``lohkaus`` command line.

    lohkaus serve [--host 127.0.0.1] [--port 8000] [--db URL] [--reload]
    lohkaus import FILE [--source NAME] [--kind KIND] [--format csv|ndjson|json|nsx] [--db URL]
    lohkaus import-servers FILE [--format csv|ndjson|json] [--db URL]
    lohkaus sample [--count 5000] [--seed 42] [--db URL]
    lohkaus summary [--all] [--db URL]
    lohkaus import-akvorado [--clickhouse-url URL] [--source akvorado] [--since 24h|ISO] [--until ISO] [--db URL]
"""

from __future__ import annotations

import argparse
import gc
import io
import json
import os
import sys
import time


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.db:
        os.environ["LOHKAUS_DATABASE_URL"] = args.db
        os.environ.pop("LOHKAUS_DATABASE_URL_FILE", None)  # --db wins over a mounted secret
    uvicorn.run("lohkaus.main:create_app", factory=True, host=args.host, port=args.port, reload=args.reload,
                server_header=False, proxy_headers=True)
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    from . import db
    from .services.flowfiles import FlowFiles
    from .services.ingest import ingest_records

    db.init_engine(args.db)
    if args.file == "-":
        data = sys.stdin.buffer.read()
        filename = None
    else:
        with open(args.file, "rb") as fh:
            data = fh.read()
        filename = args.file
    t0 = time.perf_counter()
    upload = FlowFiles([(filename, io.BytesIO(data))], args.format)
    with db.SessionLocal() as session:
        result = upload.report(ingest_records(session, upload.records, source=args.source,
                                              source_kind=args.kind, fmt=upload.format))
    out = result.model_dump(exclude_none=True)
    out["seconds"] = round(time.perf_counter() - t0, 2)
    print(json.dumps(out, indent=2))
    return 0 if result.imported or not result.received else 1


def _cmd_import_servers(args: argparse.Namespace) -> int:
    from . import db
    from .services.formats import detect_format
    from .services.servers import import_servers, parse_server_records

    db.init_engine(args.db)
    if args.file == "-":
        data, filename = sys.stdin.buffer.read(), None
    else:
        with open(args.file, "rb") as fh:
            data = fh.read()
        filename = args.file
    fmt = args.format or detect_format(filename, data)
    with db.SessionLocal() as session:
        result = import_servers(session, parse_server_records(data, fmt))
    print(json.dumps(result, indent=2))
    return 0 if (result["received"] > result["failed"] or not result["received"]) else 1


def _parse_when(value: str | None):
    """``24h`` / ``90m`` / ``7d`` (ago) or an ISO-8601 time; None stays None."""
    from datetime import datetime, timedelta, timezone

    if not value:
        return None
    units = {"m": "minutes", "h": "hours", "d": "days"}
    if value[-1:] in units and value[:-1].replace(".", "", 1).isdigit():
        return datetime.now(timezone.utc) - timedelta(**{units[value[-1]]: float(value[:-1])})
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _cmd_import_akvorado(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from . import db
    from .config import get_settings
    from .services import akvorado

    cfg = akvorado.ClickHouseConfig.from_settings(get_settings())
    if args.clickhouse_url:
        cfg = replace(cfg, url=args.clickhouse_url.rstrip("/")) if cfg else akvorado.ClickHouseConfig(
            url=args.clickhouse_url.rstrip("/"))
    if cfg is None:
        print("error: give --clickhouse-url or set LOHKAUS_AKVORADO_CLICKHOUSE_URL", file=sys.stderr)
        return 2
    if args.user is not None:
        cfg = replace(cfg, user=args.user)
    if args.database:
        cfg = replace(cfg, database=args.database)
    if args.table:
        cfg = replace(cfg, table=args.table)
    db.init_engine(args.db)
    t0 = time.perf_counter()
    try:
        with db.SessionLocal() as session:
            result, window = akvorado.import_from_akvorado(
                session, cfg, source=args.source, since=_parse_when(args.since), until=_parse_when(args.until),
                netname_as=args.netname_as, max_rows=args.max_rows)
    except akvorado.AkvoradoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    out = {**result.model_dump(), "window": window, "seconds": round(time.perf_counter() - t0, 2)}
    print(json.dumps(out, indent=2))
    return 0 if result.imported or not result.received else 1


def _cmd_sample(args: argparse.Namespace) -> int:
    from . import db
    from .sample import load_sample

    db.init_engine(args.db)
    with db.SessionLocal() as session:
        summary = load_sample(session, count=args.count, seed=args.seed, source=args.source)
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    import logging

    from . import db, slowlog
    from .services import summary

    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(message)s")
    db.init_engine(args.db)
    with db.SessionLocal() as session:
        if args.job:  # started by the web server, which has claimed the job
            if hasattr(os, "nice"):
                os.nice(10)
            try:
                with open("/proc/self/oom_score_adj", "w") as f:
                    f.write("1000")  # when memory runs out, stop this process and not the web server
            except OSError:
                pass  # not Linux
            slowlog.watch(f"summary {args.job[0]}")
            gc.disable()  # looking for garbage among millions of flows takes a quarter of the time, and the process ends soon
            return 0 if summary.run(session, *args.job) else 1
        targets = summary.list_targets(session)
        chosen = [None, *targets] if args.all else [summary.default_target(targets)]
        default = summary.default_environment(summary.list_environments(session))
        for t in chosen:
            for env in {default, None} if args.all else {default}:
                summary.enqueue(session, summary.target_key(t, env))
        n = summary.run_queued(session)
    print(f"{n} calculated")
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    import logging

    from . import db, slowlog
    from .services import plancompare

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s:     %(message)s")  # to stderr
    slowlog.watch("plan comparison")

    if hasattr(os, "nice"):
        os.nice(5)
    gc.disable()  # as in the summary job
    db.init_engine(args.db)
    return plancompare.main(sys.stdin.read, sys.stdout.write)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lohkaus", description="Lohkaus")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the web server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--db", help="SQLAlchemy URL (default: $LOHKAUS_DATABASE_URL or sqlite:///./lohkaus.db)")
    s.add_argument("--reload", action="store_true", help="auto-reload on code changes (development)")
    s.set_defaults(func=_cmd_serve)

    i = sub.add_parser("import", help="import a flow file straight into the database")
    i.add_argument("file", help="CSV / NDJSON / JSON file with canonical records or raw NSX logs (.jsonl from "
                                  "Aria), plain or gzip, or - for stdin")
    i.add_argument("--source", default="default", help="source name (firewall / collector)")
    i.add_argument("--kind", default="generic", help="source kind, e.g. paloalto, fortigate, netflow")
    i.add_argument("--format", choices=["csv", "ndjson", "json", "nsx"], help="default: from extension / content")
    i.add_argument("--db", help="SQLAlchemy URL")
    i.set_defaults(func=_cmd_import)

    sv = sub.add_parser("import-servers", aliases=["servers"],
                        help="import a server list (name, ip, server_type, environment, zone, application...)")
    sv.add_argument("file", help="CSV / NDJSON / JSON server list, or - for stdin")
    sv.add_argument("--format", choices=["csv", "ndjson", "json"], help="default: from extension / content")
    sv.add_argument("--db", help="SQLAlchemy URL")
    sv.set_defaults(func=_cmd_import_servers)

    ak = sub.add_parser("import-akvorado", help="import aggregated flows from Akvorado's ClickHouse")
    ak.add_argument("--clickhouse-url", help="ClickHouse HTTP URL, e.g. http://clickhouse:8123 "
                                             "(default: $LOHKAUS_AKVORADO_CLICKHOUSE_URL)")
    ak.add_argument("--user", help="ClickHouse user (default: $LOHKAUS_AKVORADO_CLICKHOUSE_USER); the password "
                                   "comes from $LOHKAUS_AKVORADO_CLICKHOUSE_PASSWORD")
    ak.add_argument("--database", help="ClickHouse database (default: $LOHKAUS_AKVORADO_CLICKHOUSE_DATABASE or default)")
    ak.add_argument("--table", help="flows table (default: flows)")
    ak.add_argument("--source", default="akvorado", help="source name to import into")
    ak.add_argument("--since", help="window start: 24h, 90m, 7d ago or ISO-8601; default: newest flow already "
                                    "imported for the source, or 24h for a new source")
    ak.add_argument("--until", help="window end (ISO-8601 or 10m ago); default: now - 1 minute")
    ak.add_argument("--netname-as", choices=["none", "app", "zone"], default="none",
                    help="use Akvorado's SrcNetName / DstNetName as application or zone names")
    ak.add_argument("--max-rows", type=int, default=500_000, help="cap on aggregated rows per run")
    ak.add_argument("--db", help="SQLAlchemy URL")
    ak.set_defaults(func=_cmd_import_akvorado)

    su = sub.add_parser("summary", help="calculate the management summary now, in this process")
    su.add_argument("--all", action="store_true", help="for every plan and recommendation, not only the default target, and for all environments "
                    "as well as production")
    su.add_argument("--job", nargs=2, help=argparse.SUPPRESS)
    su.add_argument("--db", help="SQLAlchemy URL")
    su.set_defaults(func=_cmd_summary)

    co = sub.add_parser("compare")  # started by the web server: compare a subnet plan, JSON from stdin to stdout
    co.add_argument("--db", help="SQLAlchemy URL")
    co.set_defaults(func=_cmd_compare)

    sm = sub.add_parser("sample", help="load a synthetic sample environment into the database")
    sm.add_argument("--count", type=int, default=5000, help="number of flow records to generate")
    sm.add_argument("--seed", type=int, default=42)
    sm.add_argument("--source", default="sample-fw")
    sm.add_argument("--db", help="SQLAlchemy URL")
    sm.set_defaults(func=_cmd_sample)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
