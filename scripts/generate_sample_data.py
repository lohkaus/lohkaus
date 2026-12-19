#!/usr/bin/env python3
"""Generate a synthetic environment as canonical flow records.

Examples:
    python scripts/generate_sample_data.py --count 5000 --format csv -o sample.csv
    python scripts/generate_sample_data.py --count 100000 --format ndjson -o big.ndjson --no-apps
    python scripts/generate_sample_data.py --load --db sqlite:///./netflowviz.db
    python scripts/generate_sample_data.py --servers servers.csv     # sample server list (CMDB export)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netflowviz.sample import SERVER_FIELDS, generate_records, generate_server_list, load_sample  # noqa: E402
from netflowviz.services.formats import serialise_records  # noqa: E402
from netflowviz.schemas import CANONICAL_FIELDS  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--count", type=int, default=5000, help="number of flow records (sessions)")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--days", type=int, default=7, help="time window covered by the records")
    p.add_argument("--format", choices=["csv", "ndjson", "json"], default="csv")
    p.add_argument("-o", "--output", help="output file (default: stdout)")
    p.add_argument("--no-apps", action="store_true", help="omit src_app/dst_app (raw firewall-like logs)")
    p.add_argument("--load", action="store_true", help="load straight into the database instead of writing a file")
    p.add_argument("--db", help="SQLAlchemy URL for --load")
    p.add_argument("--source", default="sample-fw", help="source name for --load")
    p.add_argument("--servers", metavar="FILE",
                   help="write the sample server list (name,ip,server_type,environment,zone,...) to FILE "
                        "(.csv / .json / .ndjson by extension) and exit")
    args = p.parse_args(argv)

    if args.servers:
        from netflowviz.services.formats import detect_format

        fmt = detect_format(args.servers) if args.servers.lower().endswith((".json", ".ndjson", ".jsonl")) else "csv"
        rows = generate_server_list(seed=args.seed)
        with open(args.servers, "w", encoding="utf-8", newline="") as fh:
            for chunk in serialise_records(rows, fmt, SERVER_FIELDS):
                fh.write(chunk)
        print(f"wrote {len(rows)} servers to {args.servers}", file=sys.stderr)
        return 0

    if args.load:
        from netflowviz import db

        db.init_engine(args.db)
        with db.SessionLocal() as session:
            print(json.dumps(load_sample(session, count=args.count, seed=args.seed, source=args.source), indent=2))
        return 0

    records = generate_records(count=args.count, seed=args.seed, days=args.days, include_apps=not args.no_apps)
    fields = [f for f in CANONICAL_FIELDS if f not in ("first_seen", "last_seen", "source")]
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        for chunk in serialise_records(records, args.format, fields):
            out.write(chunk)
    finally:
        if args.output:
            out.close()
    if args.output:
        print(f"wrote {len(records)} records to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
