# Netflow Visualizer

Netflow Visualizer shows the network flows between applications in an existing environment. It then recommends a subnet structure that keeps as much traffic as possible inside subnets while still meeting your segmentation requirements, and generates the firewall rules that design needs. Claude can review and refine the recommendation.

![Flow map with zone and environment border crossings highlighted](docs/screenshots/flow-map.png)

## How it works

```
 firewalls ──syslog──► syslog server ──► exporters/syslog_exporter ──┐
 NetFlow / cloud flow logs / CSV / any other source ──────────────────┤ canonical flow records
 server list (name, IP, type, environment, zone) ─────────────────────┤ (JSON / NDJSON / CSV)
                                                                      ▼
                                      ┌──────────────── netflowviz (FastAPI) ────────────────┐
                                      │ flow DB (SQLite / PostgreSQL)  ◄── REST API /api/v1   │
                                      │ graph builder ─► subnet optimizer ─► Claude review    │
                                      │                     │                                 │
                                      │                     └─► firewall rules (7 formats)    │
                                      │ web UI (flow map, inventory, policies, recommendations)│
                                      └────────────────────────────────────────────────────────┘
```

* **Generic flow database and API.** Every source is converted into one [canonical flow record](docs/API.md#canonical-flow-record). Only `src_ip` and `dst_ip` are required. Flows are stored aggregated per (source, src, dst, protocol, port, action), so importing the same traffic again only adds to the counters. Endpoints are mapped to applications from app hints in the flows, from CIDR mapping rules, or from an imported server list.
* **Visualization.** An interactive map at application or endpoint level. Nodes can be coloured or grouped by zone, environment or current subnet. Connections that cross **security zone** or **environment** borders are highlighted, and there is a border-crossings table.
* **Subnet recommendation.** Hard segmentation requirements are applied first: zone isolation, environment isolation, apps kept together or apart, isolated apps, max hosts per subnet, and denied zone pairs. Within those limits, apps are grouped to minimise traffic crossing subnets. Address blocks are then allocated from your base range, with each zone kept contiguous so it can be summarised. Claude (`claude-opus-5-5`) then reviews the proposal. It can propose moves between subnets, names and rationales. Every move is checked against the hard constraints, and the AI version is only kept if cross-subnet traffic doesn't get worse. If no API credentials are configured, the deterministic result is used.
* **Firewall rules** for the target design are exported as JSON, CSV, iptables, nftables, Palo Alto (set commands), FortiGate or Cisco ASA.
* **Syslog exporters** ([exporters/](exporters/README.md)) are standard-library Python only. They parse Palo Alto, FortiGate, Cisco ASA/FTD, Check Point, Juniper SRX, pfSense/OPNsense, iptables/nftables, CEF/LEEF and generic key=value logs. Output is canonical files, or batches pushed to the API, with resume state for cron runs or a follow mode.

## Quick start

```sh
pip install -e ".[ai]"            # Python 3.10+; drop [ai] to skip Claude integration
netflowviz sample                 # load a synthetic demo environment (optional)
netflowviz serve --port 8000      # UI at http://localhost:8000, API docs at /docs
```

Import your own data:

```sh
netflowviz import flows.csv --source fw-dc1 --kind paloalto
netflowviz import-servers servers.csv          # name, ip, server_type, environment, zone, application
# or over HTTP
curl -F file=@flows.csv "http://localhost:8000/api/v1/flows/import/file?source=fw-dc1"
curl -F file=@servers.csv http://localhost:8000/api/v1/servers/import
```

Export from syslog servers (see [exporters/README.md](exporters/README.md)):

```sh
cd exporters
python3 -m syslog_exporter '/var/log/firewalls/*.log' --state /var/lib/netflowviz/exporter.state \
    --api-url http://netflowviz:8000 --source fw-dc1
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `NETFLOWVIZ_DATABASE_URL` | `sqlite:///./netflowviz.db` | SQLAlchemy URL, e.g. `postgresql+psycopg://user:pw@host/netflowviz` (`pip install -e ".[postgres]"`) |
| `NETFLOWVIZ_API_KEY` | empty | If set, all write requests need the header `X-API-Key` |
| `NETFLOWVIZ_AI_MODEL` | `claude-opus-5-5` | Claude model used for recommendation review |
| `NETFLOWVIZ_AI_ENABLED` | `1` | Set to `0` to never call the AI |
| `ANTHROPIC_API_KEY` | | Credentials for Claude. An `ant auth login` profile also works |

## Project layout

| Path | Contents |
|---|---|
| `netflowviz/models.py`, `schemas.py` | Database schema and canonical flow record |
| `netflowviz/api/` | REST endpoints (contract in [docs/API.md](docs/API.md)) |
| `netflowviz/services/` | Ingest, format parsing, CIDR mapping, server import, graph builder |
| `netflowviz/analysis/` | Subnet optimizer, Claude refinement, firewall rule generation |
| `netflowviz/static/` | Web UI (plain ES modules, Cytoscape.js bundled, no build step) |
| `exporters/` | Standalone syslog exporters |
| `tests/` | pytest suite, including Playwright UI smoke tests in `tests/e2e/` |

## Development

```sh
pip install -e ".[ai,dev]"
python -m pytest -q
```

The Playwright UI tests are skipped automatically when Playwright or Chromium isn't installed.

## Screenshots

| | |
|---|---|
| ![Border crossings](docs/screenshots/border-crossings.png) | ![Grouped flow map](docs/screenshots/flow-map-grouped.png) |
| ![Recommendation](docs/screenshots/recommendation.png) | ![Proposed topology](docs/screenshots/recommendation-topology.png) |
