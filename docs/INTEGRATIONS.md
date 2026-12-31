# Integrations: Akvorado, Aerleon and Aria Operations for Logs

Two open-source projects plug into Lohkaus at its existing seams (for VMware NSX, see
[NSX firewall logs](#nsx-firewall-logs-from-aria-operations-for-logs)):

| Project | Role | Seam | License / coupling |
|---|---|---|---|
| [Akvorado](https://github.com/akvorado/akvorado) | NetFlow / IPFIX / sFlow collector with ClickHouse storage | Flow **input**: aggregated flows become canonical flow records (source kind `akvorado`) | AGPLv3, reached over the network only (ClickHouse HTTP) |
| [Aerleon](https://github.com/aerleon/aerleon) (formerly Capirca) | Multi-vendor firewall config generator | Rule **output**: firewall rules become an Aerleon policy for `aclgen` | Apache-2.0; not a dependency, the export is plain YAML |

## Akvorado as a flow source

Akvorado collects flows from routers and switches, enriches them and stores them in ClickHouse. Lohkaus reads
the raw `flows` table and imports one time window at a time. Use it **next to** firewall logs, not instead of them:

* **Sampled data.** At 1:1000 rare flows (backups, monitoring, failover) can be
  missing entirely. Do not generate firewall rules from a sampled source alone.
* **No firewall semantics.** No rule name, App-ID or FQDN. Rule analysis and the internet egress view still need firewall
  or proxy logs.
* **One-way flows are folded.** For TCP / UDP / SCTP a record whose source port is lower than its destination port is
  treated as the reply and flipped, so the server (lower port) becomes `dst_ip` / `dst_port` and each conversation is one edge.
* **Action** comes from IPFIX `forwardingStatus`: 128–191 (dropped) = `deny`, 192–255 (consumed by the device) = `unknown`,
  anything else (forwarded, or not reported) = `allow`.
* **History.** Only the raw table has addresses and ports. Akvorado keeps it for 15 days by default
  (`clickhouse.resolutions`, interval `0`); import at least that often, or raise the TTL.

### Configure

Create a read-only ClickHouse user for Lohkaus, then set:

| Variable | Default | Meaning |
|---|---|---|
| `LOHKAUS_AKVORADO_CLICKHOUSE_URL` | empty (off) | ClickHouse HTTP interface, e.g. `http://clickhouse:8123` |
| `LOHKAUS_AKVORADO_CLICKHOUSE_USER` / `_PASSWORD` | empty | ClickHouse credentials (`_PASSWORD_FILE` works for Docker secrets) |
| `LOHKAUS_AKVORADO_CLICKHOUSE_DATABASE` | `default` | Database that holds Akvorado's `flows` table |

The URL is a server setting only; the API never accepts one.

### Import

* UI: **Import → Import from Akvorado** (shown when the URL is set).
* API: `POST /api/v1/akvorado/import` (see [API.md](API.md#akvorado)).
* CLI, for cron or a systemd timer (`--clickhouse-url` overrides the environment):

```sh
lohkaus import-akvorado --source akvorado                   # continue from the last import (24h back the first time)
lohkaus import-akvorado --since 7d --until 2026-12-20T00:00Z
lohkaus import-akvorado --netname-as app                     # Akvorado network names -> applications
```

Without `--since` / `since` the window starts at the newest `last_seen` already stored for the source and ends one minute
ago, so repeated runs read only what is new. One run returns at most 500,000 aggregated rows
(`--max-rows`); the result says `truncated: true` when it hit the cap, and the next run
continues from there.

`--netname-as app|zone` uses the `SrcNetName` / `DstNetName` attributes from Akvorado's `networks` configuration as
application or zone names.

### Offline handoff (no network path to ClickHouse)

Run the same query with `clickhouse-client` where ClickHouse is reachable and import the file anywhere:

```sh
python -c "from lohkaus.services.akvorado import build_query; print(build_query())" > akvorado.sql
clickhouse-client --param_since='2026-12-19 00:00:00' --param_until='2026-12-20 00:00:00' \
    --queries-file akvorado.sql > akvorado.ndjson
lohkaus import akvorado.ndjson --source akvorado --kind akvorado --format ndjson
```

The query output already has the canonical columns (`src_net` / `dst_net` are ignored by the file import).

### Feed our inventory back to Akvorado

`GET /api/v1/akvorado/networks` returns applications, zones and environments as Akvorado network attributes
(`name` = application or host name, `role` = zone, `tenant` = environment, `site` = current subnet), so Akvorado's own
graphs can be split by application and zone. In Akvorado's outlet configuration:

```yaml
outlet:
  metadata: {}
  networks: {}
  network-sources:
    lohkaus:
      url: http://lohkaus:8000/api/v1/akvorado/networks
      interval: 10m
      transform: .networks[]
      # headers: {X-API-Key: nfv_...}   # when reads need authentication (oidc mode)
```

## NSX firewall logs from Aria Operations for Logs

Raw events exported from the Aria Operations for Logs (Log Insight) API can be imported without converting them first:
JSON Lines, one event per line with the log line in `text` and epoch milliseconds in `timestamp`, plain or gzip. An export
is often one file per minute or second, in one folder per day.

* **UI:** *Import*, then **Choose a folder…** or drop the folder. Subfolders are included, and thousands of files are sent
  in parts that take some seconds each (at most 1000 files or 32 MB). If it stops half way, import the same folder again: flows are stored once.
* **API:** repeat the `file` field, or join the gzip files, which gives one valid gzip file:
  `cat 2026-12-20/*.jsonl.gz | curl --data-binary @- "https://lohkaus.example.com/api/v1/flows/import/file?source=nsx-dfw&source_kind=nsx"`
* **On the server:** `cat 2026-12-20/*.jsonl.gz | lohkaus import - --source nsx-dfw --kind nsx`

Read are the packet logs of the distributed and the gateway firewall (NSX-V 6.x, NSX-T 3.x, NSX 4.x): `match` and
`reason-match` with `PASS` (allow) or `DROP` / `REJECT` (deny), and `TERM`. `rule` is the NSX rule id and `device` the
`hostname` field of the event. Other lines are skipped, counted and shown with examples. Session ends (`TERM`) add nothing
to a flow whose start is in the export, so leave them out of the export to make it smaller.

## Aerleon policy export

Every firewall rule export (recommendations and subnet plans) has an `aerleon` format: a zip laid out the way `aclgen`
expects.

```
def/networks.yaml      one network token per subnet (DMZ_WEB: 10.0.0.0/26)
def/services.yaml      one service token per protocol / port range (TCP_8443: 8443/tcp)
policies/<name>.yaml   one filter, a term per rule (source, destination, protocol, port, comment), default deny last
README.txt
```

Generate device configs:

```sh
unzip rules-aerleon.zip -d aerleon && cd aerleon
pip install aerleon
aclgen --base_directory ./policies --definitions_directory ./def --output_directory ./out
```

The header lists `cisco`, `juniper` and `arista` by default. Pick others with `aerleon_targets` (API), the "Aerleon
targets" field (UI) or `-AerleonTarget` (PowerShell): `cisco`, `ciscoxr`, `cisconx`, `ciscoasa`, `juniper`,
`juniperevo`, `arista`, `nokiasrl`, `sonic`, `openconfig`, `nsxt`, `packetfilter`, `nftables`, `windows_advfirewall`.
Every one of them is generated by Aerleon itself in the test suite. Filter names, address families and directions in
the header are starting points: adjust them for your devices, or add targets Aerleon supports that need device context
(zone-based `paloalto`, `srx`, `fortigate` need `from-zone` / `to-zone`; `k8s` and `gce` need their own options).

The built-in renderers (iptables, nftables, Palo Alto, FortiGate, Cisco ASA) and the internet egress exports (Azure
Firewall, FQDN objects, Squid) stay as they are: Aerleon has no Azure targets and FQDN support only on Juniper SRX.
