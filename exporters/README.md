# Syslog exporter for Netflow Visualizer

`syslog_exporter` reads firewall traffic logs from a syslog server and turns them into
Netflow Visualizer's canonical flow records (see `docs/API.md`). Firewalls usually send their
logs to a syslog server (rsyslog, syslog-ng). The exporter can:

- read the files that server writes: plain or `.gz`, globs, rotated files, or stdin,
- follow those files like `tail -F`,
- or receive syslog over UDP/TCP itself.

It parses each line with a vendor parser and aggregates the results into flows. Then it writes
CSV/NDJSON/JSON files or pushes the flows to `POST /api/v1/flows/import`.

It uses **only the Python standard library (3.9+)** and does not depend on the `netflowviz`
package. You can copy the `syslog_exporter/` directory, or the single-file zipapp, to a syslog
server on its own.

```
exporters/
  syslog_exporter/          package (python -m syslog_exporter)
    cli.py                  command line, batch / follow / listen loops
    envelope.py             RFC 3164 / RFC 5424 / file-prefix header parsing
    parsers/                one module per vendor + registry
    pipeline.py             parse -> filter -> aggregate
    reader.py               files, gzip, globs, state file (resume / rotation)
    output.py               CSV / NDJSON / JSON writers, API client with retry
    listener.py             built-in UDP/TCP syslog receiver
  build_pyz.sh              builds dist/syslog-exporter.pyz
  examples/                 systemd service+timer, cron, rsyslog, syslog-ng, logrotate, mapping
```

## Install

```sh
# Option 1: zipapp (one file, needs only python3 on the syslog server)
./build_pyz.sh                       # -> exporters/dist/syslog-exporter.pyz
scp dist/syslog-exporter.pyz syslog01:/opt/netflowviz/
ssh syslog01 python3 /opt/netflowviz/syslog-exporter.pyz --help

# Option 2: copy the package and run it as a module
cd exporters && python3 -m syslog_exporter --help
```

## Usage

```sh
# What would be exported? Prints statistics per parser (lines matched, skipped, records, unique flows)
python3 -m syslog_exporter '/var/log/firewalls/*.log' --dry-run

# Write a file, then import it in the UI or with: POST /api/v1/flows/import/file
python3 -m syslog_exporter /var/log/firewalls/paloalto.log* -o flows.csv
python3 -m syslog_exporter /var/log/firewalls/asa.log -o flows.ndjson --format cisco
zcat old.log.gz | python3 -m syslog_exporter - -o flows.json   # JSON = ready-to-POST ImportRequest body

# Push to the API in batches of 5000, resuming from where the last cron run stopped
python3 -m syslog_exporter '/var/log/firewalls/*.log' \
    --state /var/lib/netflowviz/exporter.state \
    --api-url http://netflowviz:8000 --source fw-dc1 --source-kind paloalto --api-key "$KEY"
# stdout: {"stats": {...}, "output": {"batches": 3, "received": 12000, "imported": 12000, "failed": 0, ...}}

# Long-running: follow files (handles rotation and truncation) and flush every 60 s
python3 -m syslog_exporter '/var/log/firewalls/*.log' --follow --flush-interval 60 \
    --state /var/lib/netflowviz/follow.state --api-url http://netflowviz:8000 --source fw-dc1

# Built-in receiver: point the firewalls straight at it
python3 -m syslog_exporter listen --udp 5514 --tcp 5514 --api-url http://netflowviz:8000 --source fw-dc1

python3 -m syslog_exporter formats      # list parsers
```

The default subcommand is `read`, so `python3 -m syslog_exporter FILE ...` is the same as
`python3 -m syslog_exporter read FILE ...`. If no output option is given, NDJSON goes to stdout.

### Main options

| option | meaning |
|---|---|
| `--format NAME[,NAME]` | use only these parsers, with no auto-detection (`paloalto`, `fortinet`, `cisco`, `checkpoint`, `juniper`, `nsx`, `pfsense`, `iptables`, `azure`, `squid`, `cef`, `leef`, `kv`) |
| `--mapping FILE` | JSON/INI field mapping for the generic `kv`/CEF/LEEF parsers (see below) |
| `--plugin FILE.py` | load an extra parser module |
| `--count-session-start` (alias `--asa-count-built`) | count sessions on their start/built event instead of the end/teardown event |
| `--asa-count-acl-permit` | also count ASA `106100 permitted` (off by default because the teardown already counts the session) |
| `--iptables-action REGEX=ACTION` | map a netfilter log prefix to `allow`/`deny`/`unknown`; repeatable and tried before the defaults |
| `--iptables-default-action` | action used when no prefix regex matches (default `unknown`) |
| `--assume-tz UTC\|local\|+01:00` | time zone for timestamps that have none (BSD syslog). Default UTC |
| `--no-aggregate` | one record per event |
| `--keep-src-port` | keep the source port in the aggregation key (`--ignore-src-port` is the default) |
| `--include-cidr` / `--exclude-cidr` | keep / drop a record when its source **or** destination is in one of the networks (repeatable or comma separated) |
| `--since` / `--until` | time window: ISO-8601 or relative (`2h`, `30m`, `1d`) |
| `--sample-limit N` | stop after N records (testing) |
| `-o PATH` | `.csv`, `.ndjson`/`.jsonl`, `.json`, or `-`. strftime codes allowed (`flows-%Y%m%d-%H%M.ndjson`, one file per flush) |
| `--api-url URL --source NAME --source-kind KIND --api-key KEY` | push to the API (`X-API-Key` header). `--api-key` defaults to `$NETFLOWVIZ_API_KEY`. Use an API token (`nfv_...`, created in the Admin view) scoped to the `--source`, so the exporter can only import into its own source |
| `--batch-size 5000 --retries 5 --backoff 1.0 --timeout 60` | API batching and retry. Retries cover connection errors, 408/425/429/5xx and `Retry-After`; the delay doubles each time |
| `--state FILE` | resume position (read mode) |
| `--follow`, `--from-end`, `--poll-interval`, `--flush-interval`, `--max-runtime` | follow mode |
| `--dry-run` | parse only and print statistics as JSON |
| `-v` / `-vv` / `-q` | log level on stderr |

**Exit codes:** `0` ok, `1` unexpected error, `2` usage error (bad option, unknown format,
bad mapping), `3` output/API failure, `4` no input file matched.

## Output records

Each record has the canonical fields, in the CSV column order of `netflowviz.schemas.CANONICAL_FIELDS`
(the list is copied into `syslog_exporter/__init__.py`, and a test checks that both stay the same):

`src_ip, dst_ip, src_port, dst_port, protocol, action, connections, bytes, packets, first_seen,
last_seen, timestamp, src_hostname, dst_hostname, src_app, dst_app, src_zone, dst_zone, device,
rule, application_hint, source, dst_fqdn, url, fqdn_only`

- `dst_fqdn` is the destination host name the client asked for (TLS SNI, HTTP Host, proxy
  CONNECT host, URL host, Azure Firewall application rule FQDN). With a name, `dst_ip` may be
  empty (FQDN-only record). `fqdn_only: true` marks records that only add a name to traffic a
  firewall log already counts (Squid, PAN-OS URL logs); the server keeps them for the internet
  egress view and does not add them to flows. `url` is not written: its host becomes `dst_fqdn`.

- `action` is normalised to `allow` / `deny` / `unknown`. `protocol` is a lowercase name
  (`tcp`, `udp`, `icmp`, `ipv6-icmp`, ... or the IANA number).
- `device` is the device name from the payload (PAN-OS device name, FortiGate `devname`, Check
  Point `origin`, CEF `dvchost`). If the payload has none, it is the syslog header host.
- Timestamps are written as ISO-8601 in UTC.

**Aggregation** is on by default. Records are grouped by `(src_ip, dst_ip, protocol, dst_port,
action, dst_fqdn, fqdn_only)` within one run (or one flush in follow/listen mode). For each group, `connections`,
`bytes` and `packets` are summed, and `first_seen`/`last_seen` are the min/max event time.
`device`, `rule`, the zones, the hostnames and `application_hint` come from the last event.

## Supported vendors and messages

| parser | input | counted | notes |
|---|---|---|---|
| `paloalto` | PAN-OS TRAFFIC syslog CSV, 8.x–11.x | `end`, `drop`, `deny` (and `start` with `--count-session-start`) | Field index map in `parsers/paloalto.py`: 7 src, 8 dst, 11 rule, 14 app, 16/17 zones, 23 repeat count (= connections), 24/25 ports, 29 proto, 30 action, 31 bytes, 34 packets, 46 session end reason, 52 device name. Actions `allow` → allow; `deny`, `drop`, `drop-icmp`, `reset-client/server/both` → deny. THREAT `url` logs (URL filtering) become `fqdn_only` records with the URL host as `dst_fqdn` (field 31); other THREAT/SYSTEM/CONFIG lines are skipped. |
| `cef` | CEF from any vendor (PAN-OS, Check Point, Fortinet, others) | every event with src+dst | `csN`/`cnN` + `csNLabel` (Rule, Source Zone, ...) are read through their labels. PAN-OS events other than TRAFFIC, and `start` events, are skipped. The action comes from `act`, else the header Signature ID or Name. |
| `leef` | LEEF 1.0/2.0 (tab, `\|`, or a delimiter declared in LEEF 2.0) | every event with src+dst | Handles PAN-OS LEEF fields (`SourceZone`, `RuleName`, `totalBytes`, ...). |
| `fortinet` | FortiOS key=value, `type="traffic"` | everything except `action=start` | accept/close/timeout/server-rst/client-rst → allow; deny/blocked/ip-conn → deny. Time from `eventtime` (s/ms/µs/ns) or `date`+`time`+`tz`. Bytes = sentbyte+rcvdbyte. Zones = `srcintf`/`dstintf`. Rule = `policyname` or `policyid`. `hostname` (HTTP Host / SNI) → `dst_fqdn`. |
| `cisco` | ASA / FTD `%ASA-`/`%FTD-` | 302014/302016 teardown (TCP/UDP, with bytes), 302021 (ICMP), 106001, 106006/7, 106015, 106023, 106100 denied (hit-cnt = connections), 710002/710003, FTD 430003 | Built messages (302013/15/20) are not counted. They only record the direction of each connection id, so a teardown can tell initiator from responder (inbound: first endpoint is the source; outbound: the second). If a teardown arrives without its built message, the side with the lower port is taken as the responder. With `--count-session-start`, built and 430002 are counted and teardown/430003 are skipped. Either way a connection is never counted twice. |
| `checkpoint` | Log Exporter `[key:"value"; ...]` and LEA/legacy key=value | logs with src+dst | Keys: action (Accept → allow; Drop/Reject/Block → deny), src, dst, s_port, service (a port or a name), proto, origin (device), rule_name, inzone/outzone, time (epoch), client_* bytes and packets. CEF output is handled by the `cef` parser. |
| `juniper` | SRX `RT_FLOW_SESSION_CLOSE` / `_DENY` (`_CREATE` with `--count-session-start`) | | Structured data (RFC 5424, or `[junos@...]` inside a BSD line) and the brief text form (`src/sport->dst/dport ... proto policy from-zone to-zone session-id pkts(bytes) pkts(bytes)`). |
| `nsx` | VMware NSX distributed firewall packet logs (`dfwpktlogs`), NSX-V 6.x, NSX-T 3.x, NSX 4.x, with or without the `[nsx@6876 ...]` structured data | `TERM` (allowed session end, with packets and bytes) and `match DROP`/`REJECT` (`match PASS` with `--count-session-start`) | Fields: `INET`/`INET6`, `match` + action or `TERM`, `[ruleset/]rule-id`, direction, length, protocol (`TCP`, `UDP`, `ICMP`, `PROTO n`), `src[/port]->dst[/port]`, TERM counters `pkts/pkts bytes/bytes`. Rule = the numeric rule id, which the NSX ruleset import keeps as the rule id, so hits count per rule. Device = ESXi host from the syslog header. Enable logging on the DFW rules you want to see. |
| `pfsense` | pfSense / OPNsense `filterlog` CSV, IPv4 and IPv6 | every line (one line = first packet of a state) | pass → allow; block/reject → deny. Rule = tracker id. Zone = interface. Bytes = IP length. |
| `iptables` | Linux netfilter kernel log: iptables, nftables, UFW, firewalld (`IN= OUT= SRC= DST= PROTO= SPT= DPT=`) | every line (one packet) | The action is taken from the log prefix with regexes. User rules (`--iptables-action`, or the mapping's `iptables_actions`) are tried first, then `block\|drop\|deny\|reject\|refuse` → deny and `accept\|allow\|pass\|permit` → allow, else `--iptables-default-action`. Zones = IN/OUT interface. |
| `azure` | Azure Firewall diagnostic logs as JSON lines (Storage account `PT1H.json` blobs, Event Hub messages with `records`, or a Log Analytics export): resource-specific `AZFWNetworkRule` / `AZFWNatRule` and legacy `AzureFirewallNetworkRule` / `AzureFirewallApplicationRule` (`properties.msg`) | every network / NAT record (one connection) | Fields `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol`, `Action`, `Rule`. NAT records use `TranslatedIp:TranslatedPort` as the destination and count as allow. Application rule records (`AZFWApplicationRule` `Fqdn` / `TargetUrl`, legacy `HTTPS request from ... to host:443`) name an FQDN instead of a destination IP: they become FQDN-only records (`dst_fqdn`, no `dst_ip`). Device = firewall name from `resourceId`. Pretty-printed (multi-line) JSON is not supported: one object per line. |
| `squid` | Squid access log, native format (`time elapsed client result/status bytes method URL ident hierarchy/peer type`) | every request, as `fqdn_only` | Source = client, `dst_fqdn` = request host (CONNECT `host:port` or URL), `dst_ip` = `HIER_DIRECT/<ip>` (empty behind a parent proxy), port from CONNECT / URL. `TCP_DENIED` (4xx) → deny. |
| `kv` | generic fallback for key=value, `key:"value";` or JSON lines | lines with a source and a destination IP or host name | Common key names (also `sni`, `server_name`, `http_host`, `fqdn`, `dhost` → `dst_fqdn`; `url`, `request` → `url`) (src/srcip/source_address/..., see `DEFAULT_FIELDS` in `parsers/generic.py`). Can be extended with `--mapping`. |

### Syslog envelope

On every line the exporter detects and strips the header:

- `<PRI>` is optional.
- RFC 3164 `Mmm dd hh:mm:ss host tag[pid]:`, also with a year (`Dec 19 2026 10:00:01`, as Cisco
  sends it) and with no host.
- RFC 5424 `<PRI>1 TS HOST APP PROCID MSGID [SD] MSG`, with structured data parsed.
- ISO-8601 file prefixes (`RSYSLOG_FileFormat`, syslog-ng `ISODATE`).
- A server prefix in front of a raw device line (`TS SENDER-IP <PRI>...` or `TS SENDER-IP Mmm dd ... host ...`).
  The device's own host wins. A timestamp with a zone wins over one without.

A year missing from a BSD timestamp is inferred, with Dec→Jan rollover. Timestamps with no zone
use `--assume-tz` (default UTC). Use `--assume-tz local` when your syslog server writes local time.

### Field mapping file (`--mapping`)

```json
{
  "fields":  {"src_ip": ["source"], "dst_ip": ["target"], "rule": ["acl_name"]},
  "actions": {"ok": "allow", "nok": "deny"},
  "match":   "fwlog",
  "replace": false,
  "iptables_actions": {"FW-CUSTOM-REJECT": "deny"}
}
```

`fields` adds key names in front of the built-in ones (`"replace": true` uses only yours).
Canonical names you can map: `src_ip dst_ip src_port dst_port protocol action bytes bytes_in
bytes_out packets packets_in packets_out connections timestamp src_zone dst_zone device rule
application_hint src_hostname dst_hostname src_app dst_app`. Key matching ignores case and `-`/`_`/`.`.
`match` limits the generic parser to lines that match a regex. An INI form with sections
`[fields]`, `[actions]`, `[options]` and `[iptables_actions]` works too
(see `tests/fixtures/syslog/mapping.ini` and `examples/mapping-example.json`).

## Resuming, rotation, cron

With `--state FILE`, each run continues where the previous one stopped. The state file is written
only after the output succeeded, so a failed API push is retried on the next run (at-least-once
delivery). A log file is recognised by the SHA-1 of its first ≤1024 bytes, not by its name or inode:

- **append**: reading continues from the stored offset. A trailing incomplete line is left for the next run.
- **rotation by rename** (`fw.log` → `fw.log.1`, new `fw.log`): the unread tail of `fw.log.1` is
  found next to the live file and read first. Then the new `fw.log` is read from the start.
- **compression later** (`fw.log.1` → `fw.log.2.gz`): the content is recognised and not read
  again, even if a glob such as `fw.log*` includes it.
- **truncation** (`copytruncate`): the file is read again from offset 0.

`--follow` uses the same logic every `--poll-interval`. It flushes every `--flush-interval`, and
on SIGTERM/SIGINT it does a final flush and saves the state. Without `--state`, `--follow` reads
existing content once, unless `--from-end` is given. Stdin with `--follow` streams, so it works
with rsyslog `omprog`.

See `examples/`:

- `netflowviz-exporter.service` + `.timer`: a oneshot run every 5 minutes.
- `netflowviz-exporter-follow.service`: a long-running follower.
- `crontab.example`: cron with `flock`.
- `rsyslog-firewalls.conf` / `syslog-ng-firewalls.conf`: a per-vendor file layout.
- `logrotate-firewalls`: rotation with `delaycompress`.

## Adding a vendor

1. Create `syslog_exporter/parsers/myvendor.py`:

   ```python
   from .base import Parser, make_record, register

   @register
   class MyVendorParser(Parser):
       name = "myvendor"                 # used by --format and in --dry-run stats
       description = "MyVendor NGFW traffic log"
       priority = 45                     # auto-detection order (lower = earlier; generic kv is 999)

       def detect(self, env):            # cheap check on env.message / env.app / env.msgid
           return "MYFW-TRAFFIC" in env.message

       def parse(self, env):             # -> list of records ([] = recognised but not counted)
           f = dict(x.split("=", 1) for x in env.message.split() if "=" in x)
           rec = make_record(env, f.get("src"), f.get("dst"), f.get("sport"), f.get("dport"),
                             f.get("proto"), f.get("verdict"), bytes_=f.get("bytes"),
                             rule=f.get("rule"), src_zone=f.get("from"), dst_zone=f.get("to"))
           return [rec] if rec else []
   ```

   `make_record` checks the IPs, normalises action, protocol and ports, and defaults `timestamp`
   and `device` from the syslog envelope. `env` is an `Envelope` with `message`, `timestamp`,
   `host`, `app`, `msgid`, `sd` (RFC 5424 structured data) and `raw`. `self.ctx` holds the
   options (`count_session_start`, `mapping`, a `cache` dict for state across lines).
2. Add the module name to `BUILTIN` in `parsers/__init__.py`.
3. Add a synthetic sample to `tests/fixtures/syslog/` and a test to `tests/test_exporters.py`.

To add a parser without changing the package (for example, on a zipapp install), keep the same
file anywhere and load it with `--plugin /path/myvendor.py`. Use
`from syslog_exporter.parsers import Parser, register, make_record` there.

## Tests

```sh
cd /home/user/netflow-visualizer && python -m pytest -q tests/test_exporters.py
```

The sample logs in `tests/fixtures/syslog/` are **synthetic**. They were written from the vendors'
published log formats and are not captured traffic. The test suite also runs a push against a
local HTTP stub (batching, API key, retry on 503). When `netflowviz` is importable, it imports
the exporter output through the real app.

## Known limitations

- Cisco ASA: a teardown whose built message was not seen (for example, built logged before the
  run started) gets its direction from the lower-port heuristic. Built directions are kept only in
  memory, up to 200k connections. Deny messages such as 106001/106006/106015 log the address the
  ASA saw on the interface, which may be the NAT-mapped address. 106015 (a stray RST/ACK with
  no connection) is reported as a deny flow.
- PAN-OS: only the default (BSD/CSV) syslog format, plus CEF/LEEF if you configured those custom
  formats. Other custom formats need `--mapping` with the `kv` parser. Addresses are pre-NAT.
- iptables/pfSense log packets, not sessions. `connections` counts logged packets, so log only
  NEW/SYN packets for meaningful numbers.
- NVIDIA/Mellanox switches: Onyx ACLs have no per-flow syslog, and switch flow telemetry (sFlow)
  is not a syslog format, so there is no Onyx parser. Cumulus Linux ACL rules with a `LOG` action
  write netfilter kernel lines, which the `iptables` parser reads (`--iptables-action` maps the
  log prefix to an action). Switch ACLs can still be imported for rule analysis.
- NSX: allowed sessions are counted from `TERM` records. If your NSX version or rule logging does
  not write them, use `--count-session-start` to count `match PASS` instead.
- Azure Firewall: application rule logs carry the FQDN, not the destination IP, so they are not
  flows. Network, NAT and (with explicit IP destinations) legacy records are.
- Aggregation is per run or per flush. The server aggregates further on import.
- RFC 3164 timestamps have no zone. Set `--assume-tz` to match your syslog server.
- The built-in listener has no TLS (RFC 5425) and no rate limiting. For production ingestion,
  put rsyslog or syslog-ng in front and read their files.
