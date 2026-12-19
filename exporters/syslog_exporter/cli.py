"""Command line interface.

    python -m syslog_exporter [read] FILE|GLOB|- ... [options]     # batch / cron / --follow
    python -m syslog_exporter listen --udp 5514 --tcp 5514 [options]
    python -m syslog_exporter formats                               # list parsers

Exit codes: 0 ok, 1 unexpected error, 2 usage error, 3 output/API failure, 4 no input files.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import signal
import sys
import threading
import time
from typing import Callable, List, Optional

from . import __version__
from .common import parse_time_arg, parse_tz
from .output import ApiOutput, FileOutput, OutputError
from .parsers import REGISTRY, load_all, load_plugin
from .parsers.base import Context, build_parsers
from .parsers.generic import load_mapping
from .pipeline import Filters, Pipeline
from .reader import FileReader, StateStore, expand_inputs

log = logging.getLogger("syslog_exporter")

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_OUTPUT, EXIT_NO_INPUT = 0, 1, 2, 3, 4
SUBCOMMANDS = ("read", "listen", "formats")


def _split_list(values: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _common(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("parsing")
    g.add_argument("--format", "-f", action="append", metavar="NAME",
                   help="force parser(s) instead of auto-detection (comma separated or repeated); see 'formats'")
    g.add_argument("--mapping", metavar="FILE", help="JSON/INI field mapping for the generic kv/CEF/LEEF parsers")
    g.add_argument("--plugin", action="append", metavar="FILE.py", help="load an extra parser module")
    g.add_argument("--count-session-start", "--asa-count-built", dest="count_session_start", action="store_true",
                   help="count sessions on their start/built event instead of the end/teardown event")
    g.add_argument("--asa-count-acl-permit", action="store_true",
                   help="count ASA 106100 'permitted' messages (off: the teardown already counts the session)")
    g.add_argument("--iptables-action", action="append", metavar="REGEX=ACTION",
                   help="map an iptables/nftables log prefix to allow/deny (repeatable, tried first)")
    g.add_argument("--iptables-default-action", default="unknown", choices=["allow", "deny", "unknown"])
    g.add_argument("--assume-tz", default="UTC", metavar="TZ",
                   help="time zone of timestamps without zone (UTC, local, +01:00). Default UTC")

    g = p.add_argument_group("filtering and aggregation")
    g.add_argument("--no-aggregate", dest="aggregate", action="store_false",
                   help="emit one record per log event instead of aggregated flows")
    g.add_argument("--ignore-src-port", dest="ignore_src_port", action="store_true", default=True,
                   help="drop the source port from the aggregation key (default)")
    g.add_argument("--keep-src-port", dest="ignore_src_port", action="store_false",
                   help="keep the source port in the aggregation key")
    g.add_argument("--include-cidr", action="append", metavar="CIDR",
                   help="keep only records whose source or destination is in one of these networks")
    g.add_argument("--exclude-cidr", action="append", metavar="CIDR",
                   help="drop records whose source or destination is in one of these networks")
    g.add_argument("--since", metavar="TIME", help="drop events before TIME (ISO-8601 or relative: 2h, 30m, 1d)")
    g.add_argument("--until", metavar="TIME", help="drop events after TIME")
    g.add_argument("--sample-limit", type=int, metavar="N", help="stop counting after N records (testing)")

    g = p.add_argument_group("output")
    g.add_argument("--output", "-o", metavar="PATH",
                   help="write .csv/.ndjson/.json ('-' = stdout, strftime codes allowed). Default: NDJSON to stdout")
    g.add_argument("--output-format", choices=["csv", "ndjson", "json"], help="override the format from extension")
    g.add_argument("--api-url", metavar="URL", help="push to the Netflow Visualizer API, e.g. http://host:8000")
    g.add_argument("--source", default=None, help="source name for the import (default: syslog-<hostname>)")
    g.add_argument("--source-kind", default=None, help="source kind (default: forced format or 'syslog')")
    g.add_argument("--api-key", default=os.environ.get("NETFLOWVIZ_API_KEY"),
                   help="X-API-Key header (default: $NETFLOWVIZ_API_KEY)")
    g.add_argument("--batch-size", type=int, default=5000)
    g.add_argument("--retries", type=int, default=5)
    g.add_argument("--backoff", type=float, default=1.0, help="first retry delay in seconds (doubles)")
    g.add_argument("--timeout", type=float, default=60.0, help="HTTP timeout in seconds")
    g.add_argument("--dry-run", action="store_true", help="parse only and print statistics per parser")

    g = p.add_argument_group("logging")
    g.add_argument("--verbose", "-v", action="count", default=0, help="-v info, -vv debug")
    g.add_argument("--quiet", "-q", action="store_true", help="errors only")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="syslog-exporter",
                                 description="Export firewall traffic logs from syslog to Netflow Visualizer.")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = ap.add_subparsers(dest="command")

    rd = sub.add_parser("read", help="read files / globs / stdin (default command)")
    rd.add_argument("inputs", nargs="*", metavar="FILE", help="files or globs (plain or .gz); '-' = stdin (default)")
    rd.add_argument("--state", metavar="FILE", help="state file to resume where the last run stopped")
    rd.add_argument("--follow", "-F", action="store_true", help="keep reading new lines (tail -F), flush periodically")
    rd.add_argument("--from-end", action="store_true",
                    help="with --follow and no saved position: start at the end of the files, like tail -F")
    rd.add_argument("--poll-interval", type=float, default=1.0)
    rd.add_argument("--flush-interval", type=float, default=60.0, help="seconds between flushes in follow mode")
    rd.add_argument("--max-runtime", type=float, help="stop following after N seconds")
    _common(rd)

    ls = sub.add_parser("listen", help="receive syslog directly over UDP/TCP")
    ls.add_argument("--udp", type=int, metavar="PORT")
    ls.add_argument("--tcp", type=int, metavar="PORT")
    ls.add_argument("--bind", default="0.0.0.0")
    ls.add_argument("--flush-interval", type=float, default=60.0)
    ls.add_argument("--max-runtime", type=float, help="stop after N seconds")
    ls.add_argument("--raw-log", metavar="FILE", help="also append every received line to FILE")
    _common(ls)

    sub.add_parser("formats", help="list available parsers")
    return ap


def _setup_logging(args) -> None:
    level = logging.WARNING
    if getattr(args, "quiet", False):
        level = logging.ERROR
    elif getattr(args, "verbose", 0) >= 2:
        level = logging.DEBUG
    elif getattr(args, "verbose", 0) == 1:
        level = logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.handlers[:] = [handler]
    log.setLevel(level)
    log.propagate = False


def make_pipeline(args) -> Pipeline:
    for plugin in args.plugin or []:
        load_plugin(plugin)
    mapping = load_mapping(args.mapping) if args.mapping else {}
    ipt = []
    for item in (args.iptables_action or []):
        rx, sep, act = item.rpartition("=")
        if not sep or act not in ("allow", "deny", "unknown"):
            raise ValueError("--iptables-action expects REGEX=allow|deny|unknown, got %r" % item)
        ipt.append((rx, act))
    for rx, act in (mapping.get("iptables_actions") or {}).items():
        ipt.append((rx, act))
    ctx = Context(count_session_start=args.count_session_start, asa_count_acl_permit=args.asa_count_acl_permit,
                  iptables_actions=ipt, iptables_default_action=args.iptables_default_action, mapping=mapping)
    names = _split_list(args.format)
    parsers = build_parsers(ctx, names or None)
    filters = Filters(_split_list(args.include_cidr), _split_list(args.exclude_cidr),
                      parse_time_arg(args.since) if args.since else None,
                      parse_time_arg(args.until) if args.until else None)
    return Pipeline(parsers, filters, aggregate=args.aggregate, ignore_src_port=args.ignore_src_port,
                    assume_tz=parse_tz(args.assume_tz), sample_limit=args.sample_limit, forced=bool(names))


def make_output(args):
    names = _split_list(args.format)
    kind = args.source_kind or (names[0] if len(names) == 1 else "syslog")
    source = args.source or "syslog-%s" % (os.uname().nodename.split(".")[0] if hasattr(os, "uname") else "host")
    if args.api_url:
        return ApiOutput(args.api_url, source, kind, args.api_key, args.batch_size, args.retries, args.backoff,
                         args.timeout)
    return FileOutput(args.output or "-", args.output_format, source, kind)


class Runner:
    """Shared flush logic for batch, follow and listen modes."""

    def __init__(self, args, pipeline: Pipeline, output, state: Optional[StateStore] = None):
        self.args = args
        self.pipeline = pipeline
        self.output = output
        self.state = state
        self.unsent: List[dict] = []
        self.failed = False

    def flush(self, final: bool = False) -> None:
        records = self.unsent + self.pipeline.drain()
        if not records and not (final and isinstance(self.output, FileOutput) and not self.output.written
                                and self.output.path != "-"):
            if self.state is not None and not self.unsent:
                self.state.save()
            return
        try:
            self.output.write(records)
        except (OutputError, OSError) as exc:
            log.error("%s", exc)
            self.failed = True
            self.unsent = records[-1000000:]
            return
        self.unsent = []
        self.failed = False
        if self.state is not None:
            self.state.save()

    def report(self) -> dict:
        out = {"stats": self.pipeline.summary(), "output": self.output.summary() if self.output else None}
        if self.unsent:
            out["unsent"] = len(self.unsent)
        return out


def _stream_loop(runner: Runner, get_lines: Callable[[float], List[str]], flush_interval: float,
                 max_runtime: Optional[float], stop: threading.Event, poll: float = 1.0) -> None:
    started = last_flush = time.monotonic()
    while not stop.is_set():
        lines = get_lines(poll)
        runner.pipeline.feed_many(lines)
        now = time.monotonic()
        if now - last_flush >= flush_interval or runner.pipeline.pending_count() >= 500000:
            runner.flush()
            last_flush = now
        if max_runtime is not None and now - started >= max_runtime:
            break
    runner.flush(final=True)


def _install_signals(stop: threading.Event) -> None:
    def handler(signum, frame):
        log.info("signal %s received, flushing and exiting", signum)
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):  # not in main thread
            pass


def cmd_read(args) -> int:
    patterns = args.inputs or ["-"]
    paths = expand_inputs(patterns)
    if not paths and not args.follow:
        log.error("no input files found for %s", " ".join(patterns))
        return EXIT_NO_INPUT
    pipeline = make_pipeline(args)
    state = StateStore(args.state) if args.state and not args.dry_run else None
    if args.state and args.dry_run:
        state = StateStore(args.state)  # read-only: resume position, never saved
    reader = FileReader(state)

    if args.dry_run:
        pipeline.feed_many(reader.read_all(paths))
        print(json.dumps(pipeline.summary(), indent=2))
        return EXIT_OK

    output = make_output(args)
    runner = Runner(args, pipeline, output, state)

    if not args.follow:
        pipeline.feed_many(reader.read_all(paths))
        runner.flush(final=True)
        _print_report(args, runner)
        return EXIT_OUTPUT if runner.failed else EXIT_OK

    if state is None:
        state = StateStore(None)  # in-memory positions while following
        reader.state = state
    if args.from_end:
        fresh = [p for p in paths if p != "-" and not state.by_path(p)]
        reader.skip_existing(fresh)

    stop = threading.Event()
    _install_signals(stop)
    if paths == ["-"]:
        q: "queue.Queue[Optional[str]]" = queue.Queue(maxsize=100000)

        def pump():
            for line in sys.stdin:
                q.put(line)
            q.put(None)

        threading.Thread(target=pump, daemon=True).start()

        def get_lines(timeout: float) -> List[str]:
            out: List[str] = []
            try:
                item = q.get(timeout=timeout)
                while True:
                    if item is None:
                        stop.set()
                        break
                    out.append(item)
                    item = q.get_nowait()
            except queue.Empty:
                pass
            return out
    else:
        def get_lines(timeout: float) -> List[str]:
            lines = list(reader.read_all(expand_inputs(patterns, quiet=True)))
            if not lines:
                stop.wait(timeout)
            return lines

    _stream_loop(runner, get_lines, args.flush_interval, args.max_runtime, stop, args.poll_interval)
    _print_report(args, runner)
    return EXIT_OUTPUT if runner.failed else EXIT_OK


def cmd_listen(args) -> int:
    from .listener import SyslogListener

    if args.udp is None and args.tcp is None:
        log.error("listen needs --udp PORT and/or --tcp PORT")
        return EXIT_USAGE
    pipeline = make_pipeline(args)
    output = None if args.dry_run else make_output(args)
    runner = Runner(args, pipeline, output)
    listener = SyslogListener(args.bind, args.udp, args.tcp)
    listener.start()
    raw = open(args.raw_log, "a", encoding="utf-8") if args.raw_log else None
    stop = threading.Event()
    _install_signals(stop)

    def get_lines(timeout: float) -> List[str]:
        lines = listener.get_lines(timeout)
        if raw and lines:
            raw.write("".join(line + "\n" for line in lines))
            raw.flush()
        return lines

    try:
        if args.dry_run:
            started = time.monotonic()
            while not stop.is_set() and (args.max_runtime is None or time.monotonic() - started < args.max_runtime):
                pipeline.feed_many(get_lines(0.5))
            print(json.dumps(pipeline.summary(), indent=2))
            return EXIT_OK
        _stream_loop(runner, get_lines, args.flush_interval, args.max_runtime, stop, 0.5)
    finally:
        listener.stop()
        if raw:
            raw.close()
    _print_report(args, runner)
    return EXIT_OUTPUT if runner.failed else EXIT_OK


def cmd_formats() -> int:
    load_all()
    for name, cls in sorted(REGISTRY.items(), key=lambda kv: kv[1].priority):
        print("%-12s %s" % (name, cls.description))
    return EXIT_OK


def _print_report(args, runner: Runner) -> None:
    report = runner.report()
    if isinstance(runner.output, ApiOutput):
        # ImportResult totals on stdout (stdout is free: records went to the API)
        print(json.dumps(report, indent=2))
    elif not args.quiet:
        sys.stderr.write(json.dumps(report) + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "read")
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    _setup_logging(args)
    try:
        if args.command == "formats":
            return cmd_formats()
        if args.command == "listen":
            return cmd_listen(args)
        return cmd_read(args)
    except (ValueError, KeyError) as exc:
        log.error("%s", exc.args[0] if exc.args else exc)
        return EXIT_USAGE
    except OutputError as exc:
        log.error("%s", exc)
        return EXIT_OUTPUT
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # e.g. piped into head
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return EXIT_OK
    except Exception as exc:  # pragma: no cover - last resort
        log.exception("unexpected error: %s", exc)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
