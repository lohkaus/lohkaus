"""Netflow Visualizer syslog exporter.

Reads firewall traffic logs collected by a syslog server (files, stdin, tail or
a built-in UDP/TCP listener), parses them with vendor parsers, aggregates them
into canonical flow records and writes CSV/NDJSON/JSON files or pushes them to
the Netflow Visualizer API (``POST /api/v1/flows/import``).

Standard library only (Python 3.9+), so the package (or the single-file
``syslog-exporter.pyz`` built by ``build_pyz.sh``) can be copied to a syslog
server on its own.
"""

__version__ = "0.2.0"

# Copy of netflowviz.schemas.CANONICAL_FIELDS (kept here so the exporter has no
# dependency on the server package). Order = CSV column order.
CANONICAL_FIELDS = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "action",
    "connections",
    "bytes",
    "packets",
    "first_seen",
    "last_seen",
    "timestamp",
    "src_hostname",
    "dst_hostname",
    "src_app",
    "dst_app",
    "src_zone",
    "dst_zone",
    "device",
    "rule",
    "application_hint",
    "source",
    "dst_fqdn",
    "url",
    "fqdn_only",
]
