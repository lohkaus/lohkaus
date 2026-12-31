# Lohkaus API (v1)

Base path: `/api/v1`. JSON everywhere unless stated. Interactive docs: `/docs` (FastAPI OpenAPI).

Authentication depends on `LOHKAUS_AUTH_MODE` (see [Authentication](#authentication)). Default (`none`): reads are open; if `LOHKAUS_API_KEY` is set, every non-GET request needs header `X-API-Key: <key>`.

## Canonical flow record

Defined in `lohkaus/schemas.py` (`FlowRecord`). Field list (`CANONICAL_FIELDS`):

| field | type | notes |
|---|---|---|
| src_ip | string | **required**, IPv4 or IPv6 |
| dst_ip | string | **required** unless `dst_fqdn` or `url` is given (FQDN-only record) |
| src_port | int | informational |
| dst_port | int | null / -1 if not applicable |
| protocol | string or int | `tcp`, `udp`, `icmp` ... or IANA number; normalised to lowercase name |
| action | string | normalised to `allow` / `deny` / `unknown` (accept, permit, pass, built, close -> allow; drop, reject, block, deny -> deny) |
| first_seen, last_seen, timestamp | ISO-8601 datetime | `timestamp` fills first/last_seen if those are missing. Without any of the three, the import time is used |
| src_hostname, dst_hostname | string | stored on endpoint |
| src_app, dst_app | string | application name; app auto-created, endpoint mapped to it |
| src_zone, dst_zone | string | source firewall's zone names (informational) |
| device, rule, application_hint | string | informational |
| source | string | per-record source override |
| dst_fqdn | string | destination host name as requested (TLS SNI, HTTP Host, proxy CONNECT host, application rule FQDN); feeds the [internet egress view](#internet-egress-fqdn) |
| url | string | requested URL; its host is used when `dst_fqdn` is empty, its scheme gives the port (443 / 80) when `dst_port` is empty |
| fqdn_only | bool | `true` = the record only names traffic another source already logs (proxy / URL logs next to firewall logs): stored for the egress view, **not** added to flows. Records without `dst_ip` are always FQDN-only |

Formats accepted for import and produced by export: `json` (array of records or `{"flows": [...]}`), `ndjson`, `csv` (header row = field names). Unknown fields are ignored, e.g. byte and connection counters.

Each flow is stored once, per `(src_ip, dst_ip, protocol, dst_port, action)`, whichever and however many sources saw it. Importing a known flow again keeps `first_seen` and moves `last_seen`. The server keeps which sources saw a flow, with the `device`, `rule`, zones and `application_hint` each of them last logged. It stores no traffic volumes and no connection counts: every `flows` number in the API is a number of different flows.

## Endpoints

### Health / stats
- `GET /api/v1/health` -> `{"status": "ok", "version": "0.1.0"}`
- `GET /api/v1/stats` -> `{"flows", "endpoints", "applications", "sources", "policies", "recommendations", "unmapped_endpoints", "zone_crossing_flows", "environment_crossing_flows", "zone_crossing_pairs", "environment_crossing_pairs"}`
  Crossing counts cover all actions and use the endpoints' effective zone / environment (see `/crossings`).

### Management summary
The UI front page ("Summary"): how well today's network and a planned target meet the segmentation requirements (`analysis/summary.py`, `api/summary.py`).
The server calculates the summary in the background, in a separate process, and stores it. No request calculates it. It is calculated when an admin asks for it. With `LOHKAUS_SUMMARY_AUTO=1` it is also calculated again by itself when
no flow import has arrived for 2 minutes (or, with imports all the time, at most once an hour) and at least `LOHKAUS_SUMMARY_MIN_CHANGE` percent of the flows, endpoints or mapped endpoints
are new or gone, a new ruleset analysis, vulnerability scan or exposure import exists, or the requirements, applications' zones / environments, CIDR mappings, SQL Server or RPC ports or the target changed.
Only the default target and environment are kept up to date; others are calculated when somebody opens them.
- `POST /api/v1/summary/recalculate?target=&target_id=&environment=` (admin) -> 202 and the `job` below: calculates it now. Poll `GET /api/v1/summary`. `lohkaus summary [--all]` does the same from the command line.
- `GET /api/v1/summary?target=auto|plan|recommendation|none&target_id=&environment=auto|all|<name>` -> `{endpoints, without_environment, environment, environments, current, target, requirements, changes, notes, disabled_requirements, target_info, targets, hygiene, job}`.
  `job`: `{status: none|queued|running|ok|failed, calculated_at, started_at, seconds, error, flows (now), flows_calculated (at the last calculation)}`. Before the first calculation `current` and `target` are null.
  `target=auto` (default) picks the most recently saved re-subnet plan, else the approved (or newest) completed recommendation; `plan` / `recommendation` need `target_id` (404 when it doesn't exist); `none` evaluates today only. `targets` lists every plan and completed recommendation that can be picked.
  `environment=auto` (default) picks production: the first environment named `prod`, `production`, `prd`, `live` or `tuotanto`, alone or followed by something like `-eu`; without one, all environments. `all` = every environment; a name that doesn't exist is a 404. Upper and lower case are the same. For one environment, only its endpoints are judged: the traffic to or from them, and the subnets they are in, so a subnet shared with another environment is still a finding. Each combination of target and environment has its own stored result. `environment` in the response is the chosen one (null = all), `without_environment` the endpoints that no environment includes. `hygiene` is always about all environments.
  `requirements`: one row per enabled segmentation policy, each checked on its own on the endpoint-level graph of allowed flows: `{name, kind, kind_label, description, current: {met, findings, details, forbidden_flows}, target: {met, findings, details, blocked_flows} | null, change: fixed|broken|still_open|kept|null}`. Subnet findings are the plan evaluator's violations (mixed zones / environments, apps apart or together, isolated apps, [dedicated zones](#applications), subnet size, both sides of a boundary in one subnet). Today, observed allowed traffic that a `deny_flow` policy or a deny-first boundary forbids is a finding too; in the target that traffic is denied by the generated rules (`blocked_flows`).
  `current` / `target`: `{requirements_total, requirements_met, score (met / total), status: good|warning|bad|unknown, findings, warnings, security: {total_flows, crossing_flows, crossing_ratio, subnets, firewall_rules, risky_paths, mean_reach: {direct_hosts, lateral_hosts}, endpoints_moved}}`. Today's risky numbers are observed flows on risky ports crossing a border (as `/risk`); the target's are its allow rules on risky ports. `mean_reach` is the mean blast radius (see `/risk/blast-radius`).
  `hygiene`: numbers from the other views, each `null` without data: `inventory {endpoints, unmapped, mapped_ratio}`, `risk {hosts_scored, hosts_high_risk, vulnerable_hosts}`, `exposure {public_ips, services, open_vulns, findings_high, findings, risky_services}`, `egress {destinations, unapproved, denied, allowed}`, `rules {rulesets, rules, unused, broad_high, shadowed}` (latest analysis of each ruleset).

### Sources
- `GET /api/v1/sources` -> `[Source]` where Source = `{id, name, kind, description, created_at, flow_count}`
- `POST /api/v1/sources` `{name, kind?, description?}` -> Source (201)
- `DELETE /api/v1/sources/{id}` -> 204 (deletes the flows that no other source saw)

### Import / export
- `POST /api/v1/flows/import` body `ImportRequest` `{source, source_kind?, flows: [FlowRecord]}` -> `ImportResult` `{batch_id, source, received, imported, failed, errors[]}`
  Invalid records are skipped and reported; valid ones are imported (no all-or-nothing).
- `POST /api/v1/flows/import/file?source=<name>&source_kind=<kind>&format=csv|ndjson|json|nsx` multipart field `file` (repeat it for more files, at most 5000) **or** raw request body. Files may be gzip. `format` defaults from file extension, then content sniffing; all files of a request must have the same format. -> `ImportResult`
  - `format=nsx`: raw NSX firewall log lines exported from Aria Operations for Logs as JSON Lines ([details](INTEGRATIONS.md#nsx-firewall-logs-from-aria-operations-for-logs)), recognised without `format` too. Lines of the same flow are combined, so `received` and `imported` count flows. The result also has `files`, `log_lines`, `skipped_lines` (not NSX firewall packet logs) and `skipped_examples` (first 3). A damaged gzip file counts as one failed record, and what could be read of it is imported.
- `GET /api/v1/imports` -> recent ImportBatch list `[{id, source, format, received, imported, failed, errors, created_at}]`
- `GET /api/v1/flows/export?format=csv|ndjson|json&source=<name>` -> canonical records, one per flow, with what the source that saw it last (or `source`) logged about it. Round-trips through import.
- `DELETE /api/v1/flows?confirm=true[&source=<name>]` -> `{"deleted": n}`. With `source` only the flows that no other source saw are deleted.

### Akvorado
Flows from [Akvorado](INTEGRATIONS.md#akvorado-as-a-flow-source)'s ClickHouse (server settings `LOHKAUS_AKVORADO_CLICKHOUSE_*`).
- `GET /api/v1/akvorado/status` -> `{"configured": false}` or `{"configured": true, "host", "database", "table"}`
- `POST /api/v1/akvorado/import` `{source="akvorado", since?, until?, lookback_hours=24, netname_as="none"|"app"|"zone"}` -> `ImportResult` + `window` `{since, until, rows, truncated, sampled}`.
  Without `since` the window starts at the newest `last_seen` of the source (new source: `until - lookback_hours`); `until` defaults to now - 1 minute. Source kind `akvorado`. 409 when not configured, 502 when ClickHouse fails. Analyst role; scoped API tokens may only import into their source.
- `GET /api/v1/akvorado/networks` -> `{"networks": [{prefix, name?, role?, tenant?, site?}]}`: CIDR mappings to applications and internal endpoints as Akvorado `network-sources` attributes (name = application or host name, role = zone, tenant = environment, site = current subnet). Use `transform: .networks[]`.

### Flows
- `GET /api/v1/flows?src=&dst=&ip=&port=&protocol=&action=&application=&source=&limit=100&offset=0&sort=last_seen|first_seen`
  -> `{"total": n, "items": [Flow]}`, Flow = `{id, sources, src_ip, dst_ip, protocol, dst_port, action, first_seen, last_seen, device, rule, src_zone, dst_zone, application_hint, src_hostname, dst_hostname, src_app, dst_app}`
  Newest first. `sources` = the sources that saw the flow, latest first; `device`, `rule`, zones and `application_hint` are from the first of them.
  `ip` matches either side; `application` matches app name on either side.

### Server inventory
Import a server list (CMDB / VM inventory export) to give endpoints a name, server type, environment and security zone.
- `POST /api/v1/servers/import?format=csv|ndjson|json[&dry_run=true][&skip_existing=true]` multipart field `file` **or** raw body. `format` defaults from file extension, then content sniffing. CSV may be separated by commas or semicolons. JSON = array of records or `{"servers": [...]}`; NDJSON = one record per line.
  -> `{"received", "created", "updated", "unchanged", "skipped", "failed", "errors": ["record N: reason", ...], "repeated_rows", "ignored_rows", "ignored_ips", "ignored_examples"}` (`created`, `updated`, `unchanged` and `skipped` count endpoints, i.e. IPs; first 50 errors).
  - `dry_run=true` writes nothing and adds `"changes": [{"ip", "name", "action": "update"|"create", "fields": [{"field", "old", "new"}]}]` and `"new_applications"`. The UI shows this before every import. New endpoints also get what [CIDR mappings](#cidr-mappings) say; the preview does not list that.
  - `skip_existing=true` leaves endpoints that already exist (same IP) as they are and only creates new ones. The multipart field `skip` (IP addresses separated by spaces or commas) leaves out single endpoints.
  - An IP on several rows becomes one endpoint: the rows are combined and later rows win. `repeated_rows` counts the rows whose IP an earlier row already has. When the rows of an IP differ, the dry run lists it in `"repeated": [{"ip", "name", "action", "rows": [{"row": N, "name", "fields"}]}]` (what each row alone would do; row 1 is the first record). The multipart field `rows` (`10.0.0.1=3 10.0.0.2=7`) then imports only that row for the IP.
  - Addresses in an [ignored range](#ignored-ip-ranges-admin) are left out and counted in `ignored_ips`; a row with no other address is skipped and counted in `ignored_rows`.

  | column | aliases (case-insensitive; spaces/dashes = `_`) | notes |
  |---|---|---|
  | `name` | hostname, host, server, server_name, fqdn, vm_name | stored as endpoint `hostname` |
  | `ip` | ip_address, address, ips, ipv4, ipv6, primary_ip | **required**; several IPs per row separated by `;`, `|`, `,` or spaces (JSON: list), or repeat the row |
  | `server_type` | type, role, server_role, kind | e.g. web, db, app, lb, vm, k8s-node |
  | `environment` | env, stage | e.g. prod, test, dev |
  | `zone` | security_zone, segment, sec_zone, network_zone | security zone |
  | `domain` | ad_domain, dns_domain, windows_domain, os_domain, domain_name | DNS / Active Directory domain, stored as the tag `domain`; without it the domain part of a full host name counts, also from an `fqdn` column next to a short `name` |
  | `application` | app, app_name, application_name | created if missing; endpoint assigned to it |
  | `owner`, `description` | team / desc, comment, notes | stored in endpoint `tags` (`owner`, `description`); `owner` also fills an empty application owner |
  | `current_subnet` | subnet, network | CIDR, validated |
  | `tags` | labels | JSON object, or text `"pci;team=shop"` |

  Upsert by IP: only columns present (non-empty) in the row change the endpoint; later rows win for the same IP. New endpoints get CIDR mappings applied. Unknown columns are ignored.
- `GET /api/v1/servers/export?format=csv|json|ndjson` -> one record per endpoint: the columns above plus `external`, `effective_environment`, `effective_zone` (CSV `tags` as `k=v;flag`). Round-trips through import.
- CLI: `lohkaus import-servers FILE [--format csv|ndjson|json] [--db URL]` (alias `lohkaus servers`). Sample list: `python scripts/generate_sample_data.py --servers servers.csv`.

### Ignored IP ranges (admin)
Addresses the server list and CMDB imports leave out. `0.0.0.0/32` and `169.254.0.0/16` are built in; admins add their own. Endpoints that already exist and flow imports are not affected. UI: "Admin → Ignored IP ranges".
- `GET /api/v1/settings/ignored-ranges` -> `[{"id", "cidr", "description", "builtin", "created_by", "created_at"}]` (`id` is null for the built-in ranges)
- `POST /api/v1/settings/ignored-ranges` `{"cidr": "192.168.122.0/24", "description": "libvirt"}` -> 201; 409 when already listed, 422 for an invalid range
- `DELETE /api/v1/settings/ignored-ranges/{id}` -> 204

### SQL Server ports (admin)
Ports that identify the core service `mssql` ([SQL Server](#core-services)). `tcp/1433`, `udp/1434` and `tcp/135` (MSDTC) are built in; admins add the static TCP ports of other instances. UI: "Admin → SQL Server ports".
- `GET /api/v1/settings/sql-ports` -> `[{"id", "protocol", "port", "description", "builtin", "created_by", "created_at"}]` (`id` is null for the built-in ports)
- `POST /api/v1/settings/sql-ports` `{"port": 14330, "description": "SQL01\\FINANCE"}` -> 201; 409 when it is already listed or a port of another core service, 422 for an invalid port
- `DELETE /api/v1/settings/sql-ports/{id}` -> 204

### Dynamic RPC ports (admin)
The TCP range Windows servers use for dynamic RPC, per environment. MSDTC rules of [SQL Server](#core-services) use the range of the destination's environment. Without a setting it is the Windows default `49152-65535`. UI: "Admin → Dynamic RPC ports".
- `GET /api/v1/settings/rpc-ranges` -> `[{"id", "environment", "port_from", "port_to", "builtin", "created_by", "created_at"}]`; the default (`environment` null) comes first, with `builtin` true while no admin has set it
- `PUT /api/v1/settings/rpc-ranges` `{"environment": "prod", "port_from": 50000, "port_to": 50500}` sets or replaces the range of an environment (upper and lower case are the same), or the default without `environment`; 422 for ports below 1024 or a range that isn't ascending
- `DELETE /api/v1/settings/rpc-ranges/{id}` -> 204

### Applications
- `GET /api/v1/applications` -> `[Application]` = `{id, name, description, owner, environment, criticality, zone, dedicated_zone, tags, endpoint_count}`
  `tags` is a JSON object (dict), e.g. `{"pci": true, "team": "shop"}`.
- `POST /api/v1/applications`, `GET|PATCH|DELETE /api/v1/applications/{id}`
- `dedicated_zone` (bool, default false) marks an application that requires a zone of its own. Recommendations, plan evaluation and the management summary treat the marked applications as one more segmentation requirement (kind `dedicated_zone`; it is set here, not through `/policies`):
  - A recommendation puts the application into subnets and a zone that hold no other application or unmapped endpoint. Those subnets have `"dedicated_zone": true`. The zone keeps the application's current zone name when nothing else is in that zone, else it is named after the application (`<name>-dedicated` when that name is taken).
  - Policies that name a zone (`deny_flow`, boundaries) keep matching the application's current zone, so a marked PCI application stays covered by its PCI rules.
  - Current subnets, plans and older recommendations where the application shares a zone or a subnet are reported as violations.

### Endpoints
- `GET /api/v1/endpoints?application=&unmapped=true&q=&ip=&environment=&zone=&server_type=&label=key=value&limit=&offset=` -> `{"total", "items": [Endpoint]}`,
  Endpoint = `{id, ip, hostname, domain, application_id, application, current_subnet, region, external, server_type, environment, zone, effective_environment, effective_zone, tags, labels, first_seen, last_seen}`
  `q` searches in address and host name; `ip` is one exact address.
  `domain` = the DNS / Active Directory domain: the endpoint's own `domain` tag, else the domain part of its host name (`web01.corp.example.com` -> `corp.example.com`, not for external endpoints), else its application's `domain` tag, else null. It is also the [label](#labels) `domain` (`label=domain=corp.example.com`).
  `region` = the [region](#regions-data-centres-private-and-public-cloud) whose most specific range holds the IP (null when none does).
  `labels` = effective [labels](#labels). `label` filters by label (`key=value`, `key=*` for any value; repeat to require several).
  `environment`/`zone` are the endpoint's own values (from the server list or PATCH); **effective** values = endpoint value, else its application's value (else null). The `environment`/`zone` filters match effective values. `tags` is a JSON object (dict).
- `GET /api/v1/endpoints/names` -> `{"environments": [..], "zones": [..], "subnets": [..], "server_types": [..]}`: every name in use, including environments and zones set on applications
- `PATCH /api/v1/endpoints/{id}` `{application_id?, hostname?, current_subnet?, external?, server_type?, environment?, zone?, domain?, tags?}` (empty string / null clears an override so the app value is inherited again)
- `POST /api/v1/endpoints/bulk-assign` `{ips: [..] | cidr: "10.0.0.0/24", application_id | application: name}` -> `{"updated": n}`

### Labels
Key/value labels on endpoints (`analysis/labels.py`). Built-in labels: `app` (application), `env` (effective environment), `zone` (effective zone) and `type` (server type), and `domain` (from the tag or the [host name](#endpoints)). Custom labels (`role`, `tier`, `location`, `owner`, `core_service`...) live in the endpoint's `tags` (application tags are inherited; endpoint tags win); flag tags become `key=true`; `description` is not a label. Writing a built-in label writes the field (`app` assigns, and if needed creates, the application).
- `GET /api/v1/labels` -> `{endpoint_count, keys: [{key, builtin, endpoints, value_count, values: [{value, count}]}]}`
- `PUT /api/v1/labels` `{"ips": [...], "set": {"role": "db"}, "remove": ["tier"]}` -> `{matched, updated, missing}`
- `POST /api/v1/labels/suggest` `{"pattern": "(?P<location>[a-z]{3})-(?P<env>[a-z]+)-(?P<role>[a-z]+)\\d*", "sources": ["naming", "traffic"], "traffic_share": 0.8}` -> `{total, items: [{ip, hostname, labels, current, sources}]}`. `naming`: a regex whose named groups are label keys, or (no pattern) built-in host name tokens (`prd`/`prod` -> `env=prod`, `tst` -> `env=test`, `web01` -> `role=web`, `sql`/`db` -> `role=db`, `dc`/`ldap` -> `role=directory`, `jmp`/`bastion` -> `role=jump`...). `traffic`: an endpoint without an application whose allowed traffic goes at least `traffic_share` to one application's endpoints gets `app=<it>`. Nothing is written.
- `POST /api/v1/labels/apply` `{"items": [{"ip": "10.0.0.1", "labels": {"env": "prod"}}]}` -> `{matched, updated, missing}`
- `POST /api/v1/labels/import[?format=csv|json|ndjson][&create_missing=true][&dry_run=true][&skip_existing=true]` (multipart `file` or raw body): export of any CMDB as CSV (comma or semicolon separated), JSON array or NDJSON; ServiceNow `cmdb_ci_server` list exports and Table API answers (`{"result": [...]}`) work as is. Rows match endpoints by IP (`ip`, `ip_address`...), else by host name (`name`, `hostname`, `fqdn`; short names match too). Rows that match nothing are counted as `unmatched` and skipped; with `create_missing=true` every IP address not in the inventory yet becomes a new endpoint (CIDR mappings applied, counted in `created`, not in `matched`), so only rows without a valid IP stay unmatched if no host name matches. Every other column becomes a label: `u_` prefixes and `.display_value` suffixes are dropped, `sys_*` columns ignored, and common columns mapped (`used_for`/`environment` -> `env`, `location` -> `location`, `support_group`/`owned_by` -> `owner`, `os`...). `dry_run`, `skip_existing`, `skip`, `rows` (by the IP of the matched server) and ignored ranges work as in the [server list import](#server-inventory); a row whose addresses are all ignored can still match by host name. -> `{received, rows, failed, created, matched, updated, unchanged, skipped, unmatched, unmatched_examples, repeated_rows, ignored_ips, ignored_examples, errors, keys}`

Graph nodes carry `labels` (endpoint: its labels; application: the labels all its endpoints share). Recommendation subnets get `labels` (shared by every endpoint) and firewall rules get `src_selector` / `dst_selector` = `{"apps": [...], "addresses": [...]}`: the applications wholly inside the subnet, and the addresses of anything else (unmapped endpoints, applications split over several subnets). The `labels` firewall rule format renders them as a label-based policy that survives re-addressing:
```json
{"format": "lohkaus-label-policy/v1", "address_fallbacks": 0,
 "rules": [{"id": 1, "action": "allow", "consumers": {"subnet": "dmz-web", "labels": [{"app": "web"}]},
            "providers": {"subnet": "data-db", "labels": [{"app": "db"}]},
            "services": [{"protocol": "tcp", "port": 5432}], "flows": 10, "rules": ["dmz-web_to_data-db_tcp_5432"]}]}
```
`consumers` / `providers` can also be `{"scope": "any" | "external" | "internal"}`. Rules of re-subnet plans have no selectors and fall back to the subnet CIDR.

### CIDR mappings
- `GET|POST /api/v1/mappings`, `PATCH|DELETE /api/v1/mappings/{id}`; Mapping = `{id, cidr, application_id, application, is_subnet, environment, server_type, region, ip_count, external, priority, description}` (read-only: `region` is the [region](#regions-data-centres-private-and-public-cloud) whose range contains the CIDR, `ip_count` the number of known endpoints with an address in the CIDR, also when a narrower mapping covers them). Matching endpoints without an environment or server type of their own get the `environment` / `server_type` of the most specific mapping that has one. PATCH changes the fields sent (null clears one); endpoints keep what they already got until the mappings are applied with `overwrite=true`. Many subnets at once: [subnet import](#subnet-import).
- `POST /api/v1/mappings/apply?overwrite=false` -> `{"updated": n}`

### Graph (for visualization)
- `GET /api/v1/graph?level=application|endpoint&action=allow|deny|all&min_flows=0&source=&include_external=true&crossing=&environment=&env_mode=either&zone=&zone_mode=either&applications=&app_mode=either&neighbors=true&group_by=&infra=&external=each&max_edges=0&max_nodes=0`
  ```json
  {
    "level": "application",
    "nodes": [{"id": "app:web", "label": "web", "type": "application|endpoint|unmapped|external",
               "application": "web", "zone": "dmz", "environment": "prod", "server_type": "web",
               "subnet": "10.0.1.0/24", "endpoint_count": 3,
               "ip": null, "ips": ["10.0.1.5"], "flows": 1234}],
    "edges": [{"id": "app:web->app:db", "source": "app:web", "target": "app:db",
               "flows": 2, "actions": ["allow"],
               "services": [{"protocol": "tcp", "port": 5432, "flows": 2}],
               "src_zone": "dmz", "dst_zone": "data", "src_environment": "prod", "dst_environment": "prod",
               "crosses_zone": true, "crosses_environment": false, "border_unknown": false}]
  }
  ```
  Node `zone` / `environment` / `server_type`: endpoint-level nodes carry the endpoint's effective values; application nodes carry the application's zone / environment, or (when the app has none) the most common effective value of its member endpoints, and `server_type` = the most common member type. When members differ, application nodes also carry `zones`, `environments`, `server_types` (sorted distinct values).
  Edge border flags compare the two nodes' values: `crosses_zone` / `crosses_environment` are true only when both sides are known and differ; `border_unknown` is true when any of the four values is null (self-loops: always false).
  `crossing=zone|environment|any` (default empty = all edges) returns only edges crossing that border (and the nodes they touch).
  At application level, endpoints without an app become nodes `ip:<addr>` with `type` `unmapped` (or `external`). Self-loops (intra-app traffic) are included as edges with `source == target`.

  **Filters** (applied per flow on the endpoints' *effective* environment / zone / application, combined with AND):
  - `environment=prod,test` — comma-separated. `env_mode=either` (default): at least one flow end is in the set; `both`: both ends are (an unknown value never matches).
  - `zone=dmz,app` with `zone_mode=either|both` — same semantics.
  - `applications=web,api` with `app_mode=either|both` and `neighbors=true|false`. Default (`either`, `neighbors=true`): the selected applications plus their direct peers (flows with a selected app on either side). `neighbors=false` (or `app_mode=both`): only traffic among the selected applications.

  **Large networks** `external=group` puts all external addresses into one node `external` (`collapsed: true`, `endpoint_count`, the first 200 in `ips`). `max_edges=80` returns only the 80 biggest edges and those inside a node, and `hidden_edges` = how many are left out; nodes still count all of their flows. `max_nodes=500` leaves out the smallest nodes without a returned edge above 500 nodes, and `hidden_nodes` = how many. Results with `max_edges` are kept in memory until the flows, the inventory or the settings change. The UI uses all three.
  **Infrastructure servers** `infra=hide|show` (empty, the default, = no detection; the UI sends `hide`). Infra servers are the applied [core services](#core-services) (detected or confirmed) and endpoints with server type `infra`, except those marked `core_service=none`. `hide` leaves out every flow to or from them, unless their application is named in `applications`; `show` keeps them. Both set `infra` (the role) on infra nodes (an application when at least half of its endpoints are infra) and add `"infra": {"mode": "hide", "servers": 10, "hidden_servers": 10, "hidden_flows": 884}`.

  **Aggregation** `group_by=zone|environment|subnet|application` (empty / `none` = off; `application` is the same as `level=application`, no group nodes). The member granularity is `level` (applications or endpoints). Members with a value for the key are collapsed into group nodes; members without a value (unmapped / external / unknown) stay individual nodes with their own edges to the groups:
  ```json
  {"id": "grp:zone:web", "label": "web", "type": "group", "group_by": "zone",
   "zone": "web", "environment": "prod", "subnet": "10.10.0.0/23", "server_type": "web",
   "member_count": 4, "endpoint_count": 15, "internal_flows": 470, 
   "flows": 812, "application": null, "ip": null,
   "ips": ["10.10.0.5"], "ips_truncated": false,
   "members": [{"id": "app:web-shop", "label": "web-shop", "type": "application", "application": "web-shop",
                "zone": "web", "environment": "prod", "subnet": "10.10.0.0/23", "endpoint_count": 4, "flows": 400}],
   "members_truncated": false}
  ```
  The grouping attribute equals the group value; the other attributes are the most common member value (plus `zones` / `environments` / `subnets` lists when members differ). `members` (sorted by traffic) and `ips` are capped at 200 entries. Traffic inside a group is reported as `internal_flows`, never as a self-loop edge. Group edges sum `flows` of their member edges, union `actions`, merge `services` (top 20), carry `member_edges` (count), `crosses_zone` / `crosses_environment` = true if any member edge crosses, `border_unknown` = some member edge has an unknown side and none crosses, and `src_zone` / `dst_zone` / `src_environment` / `dst_environment` when all member edges agree (else null). `min_flows` applies to the aggregated edges; groups without a remaining edge are kept when their `internal_flows` reach `min_flows` (min 1).

  **Response extras**: `group_by` (echo or null), `filters` (`{"environment": [...], "env_mode": "either", "zone": [...], "zone_mode": ..., "applications": [...], "app_mode": ..., "neighbors": true}`) and `available` — facets for pickers, computed from the flows in the `action` / `source` / `include_external` scope *before* the environment / zone / application filters, plus the inventory:
  ```json
  {"available": {"environments": [{"name": "prod", "endpoints": 91, "flows": 4959}],
                 "zones": [{"name": "dmz", "endpoints": 3, "flows": 1672}],
                 "applications": [{"name": "web-shop", "endpoints": 4, "flows": 812}]}}
  ```
  (`endpoints` = endpoints with that effective value; `flows` = flows touching it, sorted by name.) Invalid `group_by` / modes return 422.

### Border crossings
- `GET /api/v1/crossings?type=zone|environment|any&action=allow|deny|unknown|all&source=&limit=200&infra=` (defaults `any`, `allow`; `infra=hide` leaves out infrastructure servers, also from the totals)
  Traffic between different zones / environments, aggregated per (src, dst) pair, computed per flow on the endpoints' **effective** values (flows with an unknown side are counted in `unknown_flows`, never as crossings):
  ```json
  {"type": "any", "action": "allow", "total_flows": 24,
   "crossing_flows": {"zone": 10, "environment": 3}, "unknown_flows": {"zone": 2, "environment": 2},
   "rows": [{"kind": "zone", "src": "dmz", "dst": "app", "flows": 10,
             "services": [{"protocol": "tcp", "port": 8080, "flows": 10}],
             "applications": ["web->api"], "application_pairs": 1}]}
  ```
  `rows` sorted by flows; `services` / `applications` = top 5 (`applications` are `src->dst` app names, hostname or IP for unmapped endpoints).

### Core services
Shared infrastructure that most systems talk to: DNS, Active Directory / LDAP / Kerberos, NTP, DHCP, logging / SIEM, monitoring, backup, patching / configuration management, web proxy, mail relay, jump hosts, SQL servers, file servers, CI/CD agents, security scanners and VPN gateways (`analysis/core_services.py`).
- `GET /api/v1/core-services?level=endpoint|application&min_clients=3&min_share=0.1&source=` -> `{level, items, roles}`. A node is detected for a role when at least `max(min_clients, ceil(min_share * internal hosts))` distinct internal client hosts reach it on one of the role's fan-in ports (e.g. `udp/53`, `tcp/389`, `udp/123`, `udp/514`), or it reaches that many hosts on the role's fan-out ports (jump hosts on `tcp/22`, `tcp/3389`, `tcp/5985`; monitoring on `tcp/10050`, `tcp/9100`, `udp/161`; backup agents). DNS (`udp/53`, `tcp/53`) and SMB (`tcp/445`) also belong to the `directory` role (Active Directory), but do not identify it: a server that is detected on the AD ports (e.g. `tcp/88`, `tcp/389`) or marked as `directory` has them covered by the role and is not listed as DNS, while SMB to any other server is never detected as a core service. Other services with a fan-in of at least 25% of the hosts are listed as `shared` suggestions and never applied automatically.
  Item: `{node, label, application, ips, endpoint_count, zone, environment, role, role_label, direction (in | out), services, clients, share, source (detected | confirmed | generic), override, applied}`. `roles`: `[{role, label, in: ["udp/53"], out: [...]}]`.
- `PUT /api/v1/core-services` `{"ips": [...], "role": "dns"}` sets the endpoint label `core_service`: a role confirms (applied even when not detected), `"none"` rejects a detection, `null` clears the mark. -> `{updated, matched, missing, role}`. At application level an application carries the mark when at least half of its endpoints do. The roles `file` (file server), `cicd` (CI/CD agent), `scanner` (security scanner), `vpn` (VPN gateway) and `infra` (other infrastructure) have no well-known ports: they are never detected, only marked by hand, and get per-subnet firewall rules instead of a broad one. In a server list, use the tag `core_service=<role>` or the server type `infra`.

**SQL Server** (`mssql`): detected by `tcp/1433`, `udp/1434` and the [static ports of an admin](#sql-server-ports-admin). SQL servers get shared-services subnets like the other roles, but one rule per client subnet instead of a broad one, and they stay on the flow map and the Risk page. MSDTC, the coordinator of distributed transactions, makes the SQL server connect to the application server on `tcp/135`, so that port belongs to the role as an outgoing port. `tcp/135` from a SQL server to any internal server except a domain controller counts as MSDTC:
- A [`server_type_access`](#segmentation-policies) policy that only allows the application server's type to connect to the SQL server's type lets it through. Its allow rule comes before that policy's deny rules. A `boundary` or `deny_flow` policy still blocks it.
- It is not a risky crossing: the Risk page, host scores and the summary leave it out (`msdtc_crossings` of `GET /api/v1/risk` counts it).
- The allow rules open `tcp/135` and the whole [dynamic RPC range](#dynamic-rpc-ports-admin) of the application server's environment instead of the single ports seen so far.

A SQL server here is a server marked as `mssql`, one with a server type such as `SQL` or `MSSQL`, or one that any client uses on a SQL port. The application server's own SQL connection does not have to be in the flows. A server marked `none` or with another role is not one. `tcp/135` *to* a SQL server is ordinary traffic.

**Active Directory domains** (`analysis/ad_domains.py`). The AD ports (`tcp/udp 53, 88, 389, 464`, `tcp 445, 636, 3268, 3269`) are only allowed to domain controllers of the client's own [domain](#endpoints). It applies to every `directory` core service with a known domain, in recommendations and re-subnet plans:
- Traffic on the AD ports from another domain, from an endpoint without a known domain or from an external address gets no allow rule and is reported as an `ad_domain` violation. This includes domain controllers of other domains, so trusts between domains need rules of their own. Other ports are not affected.
- Domain controllers get per-subnet rules from the subnets of their domain instead of one broad rule from `internal`.
- Rules are per subnet, so recommendations keep each domain, and endpoints without a domain, in separate subnets, and the domain controllers of a domain in subnets of their own. Current subnets and plans that mix domains are reported as violations.
- At level `application`, an application with servers in several domains counts as having no known domain; use level `endpoint`.
- A domain controller without a known domain is not limited; the result `notes` name it. A domain controller with too few clients to be detected must be marked as `directory`. With `core_services` = `confirmed` or `off`, recommendations apply this only to marked domain controllers.

### Segmentation policies
- `GET|POST /api/v1/policies`, `GET|PATCH|DELETE /api/v1/policies/{id}`; Policy = `{id, name, kind, params, enabled, description}`. Kinds and params are documented on `models.SegmentationPolicy`. POST validates `kind` and `params`.
  Kinds: `zone_isolation {"zones": [...]}` ([] = all), `separate`/`together {"applications": [a, b, ...]}`, `max_hosts {"max_hosts": n}`, `deny_flow {"src_zone", "dst_zone"}`, `isolate_application {"application"}`, `environment_isolation {"environments": [...]}` ([] = all), `server_type_access {"from": ["WEB"], "to": ["SQL"]}` (servers of the `from` types may connect to the `to` types, never the other way around; works like the one-way boundary `{"src": {"type": ["SQL"]}, "dst": {"type": ["WEB"]}, "bidirectional": false}`), `boundary` (below). At level `application`, an application with servers of several types is not covered by `server_type_access` (the result `notes` name it); use level `endpoint`.
  `boundary {"src": {labels}, "dst": {labels}, "across": "env", "services": ["tcp/445", "udp/137-139"], "bidirectional": true}`: a **deny-first boundary** by [label](#labels). `src` / `dst` are label selectors (key -> value or list; `*` any value, `!x` not x; an empty side = anything internal that does not match the other side); `across` limits it to endpoints whose values of that label differ (both known); `services` = `proto/port`, `proto/lo-hi` or `proto` (empty = all traffic); `bidirectional` (default true) also covers dst -> src. Examples: `{"across": "env", "services": ["tcp/445", "tcp/3389", "tcp/5985-5986"]}` (no SMB / RDP / WinRM between environments), `{"src": {"env": "prod"}, "dst": {"env": ["dev", "test"]}}` (prod never talks to dev or test). The optimizer (and re-subnet plans) honour it three ways: endpoints on the two sides never share a subnet (traffic inside a subnet cannot be filtered; current subnets that mix them are baseline violations), covered observed traffic gets no allow rule and is reported as a `boundary` violation, and the rulebase starts with explicit deny rules (`deny_<src>_to_<dst>_<proto>_<port>`) between the affected subnets, before every allow rule (so broad core service rules cannot open them). `metrics.boundary_deny_rule_count` counts them. `GET /api/v1/policies/boundary-presets` lists ready-made boundaries.
  `environment_isolation`: subnets never mix environments — nodes of each listed environment only share subnets with the same environment (nodes with other/unknown environments stay together, apart from every isolated one). The optimizer partition key becomes (environment-if-isolated, zone-if-isolated) and subnet names get the environment as prefix, e.g. `prod-dmz-web`. Graph nodes provide the (effective) environment.

### Recommendations (subnet optimizer + AI)
- `POST /api/v1/recommendations` body:
  ```json
  {"name": "proposal 1", "base_cidr": "10.0.0.0/16", "level": "application",
   "max_hosts_per_subnet": 250, "min_prefix": 28, "headroom": 0.5,
   "use_ai": true, "include_deny": false, "min_flows": 0, "ai_model": null, "core_services": "auto"}
  ```
  `core_services`: `auto` (default; detected and confirmed [core services](#core-services)), `confirmed` (only endpoints labelled `core_service=<role>`) or `off`. Core service units only share subnets with other core services (named `<zone>-core-<role>` or `<zone>-core-services`), their traffic is not used for grouping, and their well-known ports get one broad-but-explicit rule from (fan-in) or to (fan-out) the pseudo subnet `internal` (CIDR = `base_cidr`) instead of one rule per subnet. A `deny_flow` policy that names the core service's zone keeps per-subnet rules. Subnets get `core_services: [roles]`; the result lists every candidate in `core_services` and `metrics` adds `core_service_count` and `core_service_flows`.
  `ai_model` (optional) overrides `LOHKAUS_AI_MODEL` for this run. The AI provider, base URL and API key are server-side configuration only.
  -> Recommendation (201) `{id, name, status, params, result, error, created_at, approved_by, approved_at}` (approval: see [Recommendation approval](#recommendation-approval)). Result:
  ```json
  {
    "subnets": [{"name": "dmz-web", "cidr": "10.0.0.0/26", "zone": "dmz", "environment": "prod", "applications": ["web"],
                 "endpoints": ["10.1.2.3"], "endpoint_count": 3, "rationale": "..."}],
    "assignments": {"web": "dmz-web"},
    "metrics": {"total_flows": 0, "intra_subnet_flows": 0, "inter_subnet_flows": 0,
                "crossing_ratio": 0.0, "baseline": {"crossing_ratio": 0.0, "subnet_count": 0} ,
                "subnet_count": 0, "firewall_rule_count": 0},
    "violations": [{"policy": "name", "kind": "deny_flow", "detail": "..."}],
    "firewall_rules": [{"id": 1, "name": "dmz-web_to_app-db_tcp_5432", "src_subnet": "dmz-web", "src_cidr": "10.0.0.0/26",
                        "dst_subnet": "app-db", "dst_cidr": "10.0.1.0/27", "protocol": "tcp", "port": 5432,
                        "action": "allow", "flows": 100, "applications": ["web->db"], "comment": "..."}],
    "ai": {"used": true, "provider": "anthropic", "model": "<model>", "summary": "...", "changes": ["..."], "error": null}
  }
  ```
  `ai.provider` is `anthropic` or `openai` (OpenAI-compatible endpoint); `provider`/`model` are null when AI was not requested or is disabled. When `used` is false, `error` says why (missing credentials or model, unreachable endpoint, unparseable answer, ...) and the deterministic result is returned. For `openai`, `changes` may start with notes such as `endpoint does not support response_format 'schema'; fell back to 'json_object'`.
  Subnet `environment` = dominant environment of its members (null if unknown); `environments` is added when a subnet holds several. `notes` may report applications whose endpoints span isolated environments (use `level=endpoint` to separate them).
- `GET /api/v1/recommendations` (list, without full result: `{id, name, status, created_at, metrics}`), `GET /api/v1/recommendations/{id}`, `DELETE /api/v1/recommendations/{id}`
- `GET /api/v1/recommendations/{id}/firewall-rules?format=json|csv|iptables|nftables|paloalto|fortigate|cisco-asa|labels|aerleon[&aerleon_targets=cisco,juniper]` -> rules in that syntax (text/plain except json/csv). `aerleon` returns a zip with an [Aerleon](INTEGRATIONS.md#aerleon-policy-export) policy (`policies/`, `def/`) for `aclgen`; `aerleon_targets` picks the header targets (default `cisco,juniper,arista`, unknown targets -> 422).

### Migration plan
Phased plan from the current addresses to a recommendation's subnets. It is stored in the recommendation's `result.migration_plan`, and generating a new plan replaces it. The planner rebuilds the flow graph with the recommendation's parameters and uses the currently enabled policies.
- `POST /api/v1/recommendations/{id}/migration-plan` (201; 404 unknown recommendation, 409 recommendation not completed) body (all optional):
  ```json
  {"max_apps_per_wave": 5, "max_endpoints_per_wave": 50, "strategy": "risk", "infrastructure_last": true,
   "risk_window": 10, "order": ["app moved first"], "exclude": ["app that stays"], "use_ai": false, "ai_model": null}
  ```
  Response (shortened):
  ```json
  {"version": 1, "recommendation_id": 1, "generated_at": "...", "options": {...}, "assumptions": ["..."],
   "units": [{"id": "web", "label": "web", "applications": ["web"], "endpoints": 4, "zone": "web", "criticality": "high",
              "infrastructure": false, "risk": 41.2, "risk_factors": {...}, "old_subnets": ["10.10.0.0/23"],
              "target_subnets": ["prod-web"], "wave": 2, "status": "moves"}],
   "waves": [{"index": 0, "kind": "prepare", "subnets_created": [...], "target_rules_activated": [1, 2]},
             {"index": 1, "kind": "move", "units": ["reporting"], "applications": ["reporting"], "endpoint_count": 2,
              "moves": [{"unit": "reporting", "application": "reporting", "ip": "10.20.0.5", "hostname": "rep-01",
                         "old_subnet": "10.20.0.0/24", "new_subnet": "prod-app", "new_cidr": "10.0.1.0/27", "suggested_ip": "10.0.1.4"}],
              "subnets_opened": ["prod-app"], "target_rules_effective": [7], "temp_rules_added": ["T1"], "temp_rules_removed": [],
              "pre_checks": ["..."], "rollback": ["..."], "blast_radius": {"peers": 3, "flows": 120}, "risk": 30.5,
              "validation": {"ok": true, "flows_checked": 211, "violations": 0, "active_temp_rules": 4}},
             {"index": 7, "kind": "cleanup", "legacy_rules": "...", "decommission": ["10.20.0.0/24"], "temp_rules_removed": []}],
   "temp_rules": [{"id": "T1", "kind": "temporary", "src_name": "prod-app", "src": ["10.0.1.0/27"], "dst_name": "orders-db (old)",
                   "dst": ["10.10.4.12", "10.10.4.13"], "protocol": "tcp", "port": 5432, "port_end": null, "flows": 32,
                   "applications": ["reporting->orders-db"], "added_in_wave": 1, "removed_in_wave": 4, "reason": "..."}],
   "target_rules": [{"id": 1, "src_subnet": "...", "src_cidr": "...", "activated_in_wave": 0}],
   "excluded": [], "unplaced": [], "decommission": ["10.20.0.0/24"], "blocked_flows": [], "warnings": ["..."],
   "totals": {"waves": 6, "units": 29, "endpoints": 99, "temp_rules": 85, "temp_rules_peak": 62, "supplementary_rules": 0,
              "retained_rules": 0, "target_rules": 77, "blocked_flows": 0, "flows": 279},
   "validation": {"ok": true, "states_checked": 8, "flow_checks": 1200, "errors": [], "error_count": 0, "blocked_by_design": []},
   "ai": {"used": false, "accepted": false, "provider": null, "model": null, "summary": "", "reasons": [], "changes": [],
          "error": "AI review not requested (use_ai=false)"}}
  ```
  Semantics:
  * **Units of movement.** Applications move as units, and the apps of a `together` policy move as one unit. Unmapped endpoints move individually. At `level=endpoint`, all endpoints of an application form one unit.
  * **Risk.** Higher risk moves later. Risk adds up criticality (from the inventory), zone (pci > data > dmz > mgmt), endpoint count, number of flows, distinct peers, a shared-infrastructure role and external exposure.
  * **Packing.** Each wave starts with the lowest-risk remaining unit. Units coupled to the wave by traffic or a shared target subnet are pulled in if their risk is within `risk_window`. Then the wave is filled in risk order, up to the per-wave limits. A single unit that is bigger than a limit gets a wave of its own. Units listed in `order` start the first waves.
  * **Shared infrastructure** (DNS, NTP, LDAP, syslog, monitoring and similar) is detected by name, by inbound traffic on infrastructure ports, or by many internal inbound peers. With `infrastructure_last`, it moves in dedicated final waves.
  * **Rule states.** State *k* is the network after wave *k*. Flows between two unmoved nodes (old ↔ old, old ↔ external) are permitted by the existing legacy rules, which are assumed to stay until the cleanup wave. All other flows need one of:
    * a target rule (all target rules are installed in wave 0),
    * a temporary rule (new subnet CIDR ↔ old IPs of the peer, per protocol and port),
    * both ends in the same new subnet.
  * **Temporary rules.** Each one is removed in the wave where its peer moves. A rule involving an `exclude`d app becomes `retained` and stays after cleanup. If the recommendation's rules miss a new ↔ new flow (for example, the data changed since the recommendation), it gets a permanent `supplementary` rule and a warning.
  * **`deny_flow`.** Flows matching a `deny_flow` policy never get a temporary rule. They are listed in `blocked_flows`, with the wave from which they are blocked, as in the target design.
  * **Validation.** Units of one wave are cut over in the same change window. `validation` re-derives every state from the plan and checks each observed flow against the rules active in that state.
  * **AI review (`use_ai`).** Uses the configured provider (`anthropic` or `openai`-compatible), and the same fallbacks as recommendations. The AI may only reorder and regroup units across waves. Its order is applied only if:
    * every movable unit appears exactly once,
    * the per-wave limits and `infrastructure_last` are respected,
    * the validator passes,
    * temporary rules grow by no more than 10%.
    
    Otherwise the deterministic plan is kept and `ai.changes` says why. AI never fails the plan.
- `GET /api/v1/recommendations/{id}/migration-plan`: the stored plan (404 if none yet).
- `GET /api/v1/recommendations/{id}/migration-plan.md`: Markdown export with an overview, assumptions, warnings, the wave table, and per-wave subnets, moves, temporary rules, pre-checks and rollback (`text/markdown`, attachment).
- `GET /api/v1/recommendations/{id}/migration-plan.csv`: one row per action, columns `wave,wave_kind,action,object,details`. Actions are `create-subnet`, `activate-target-rule`, `add-temp-rule`, `add-supplementary-rule`, `move`, `remove-temp-rule` and `cleanup`.

### Subnet plans (user-driven re-subnetting)
A plan is a subnet layout you design yourself. It is compared with the current subnets and, optionally, a recommendation on the same **endpoint-level** flow graph (allowed flows), so the numbers are directly comparable. UI: "Re-subnet".

Plan fields: `{"name", "description", "base_cidr", "recommendation_id", "seed", "subnets": [{"name", "cidr" | null, "zone", "environment", "description"}], "assignments": {"app:<application>" | "ip:<address>": "<subnet name>"}}`.
* An `ip:` assignment (a single server) wins over the `app:` assignment of the endpoint's application; the application's other servers follow the `app:` assignment. A plan subnet whose CIDR equals a current subnet is that subnet renamed: endpoints that stay put are counted in it, and `endpoints_moved` compares networks, not names. Endpoints without an assignment **keep their current subnet** (named by its CIDR), so a plan can be a few moves on top of today's addressing or a full new design.
* Subnets without `cidr` get the smallest aligned block for `ceil(endpoints * 1.5) + 5` addresses (never smaller than /28) from `base_cidr` that overlaps neither another plan subnet nor any current subnet.
* Errors (422): duplicate or blank subnet names, invalid CIDR, assignments to undefined subnets, keys not starting with `app:` / `ip:`.

Endpoints:
- `GET /api/v1/plans` -> `[{"id", "name", "recommendation_id", "seed", "subnet_count", "assignment_count", "created_by", "updated_at"}]`
- `POST /api/v1/plans` `{"name", "seed": "current" | "recommendation" | "empty", "recommendation_id", "base_cidr"?}` -> 201 plan. `current` lists today's subnets and assigns nothing; `recommendation` copies the recommendation's subnets / CIDRs and assigns every application to its proposed subnet (per endpoint for applications the optimizer split); `subnets` / `assignments` in the body override the seed.
- `GET /api/v1/plans/{id}`, `PUT /api/v1/plans/{id}` (any subset of the plan fields), `DELETE /api/v1/plans/{id}` (admin)
- `GET /api/v1/plans/{id}/compare[?recommendation_id=]` (defaults to the plan's `recommendation_id`)
- `POST /api/v1/plans/compare[?page=true][&wait=20]` `{"plan": {...plan fields}, "recommendation_id"}` - same result for an unsaved plan (live preview; viewer role, not audited). `page=true` = what the UI shows: the 300 biggest `links` of each layout (`link_count` = all) and no `firewall_rules`. With 200,000 flows or more, comparisons run one at a time in a process of their own; with `wait`, a request that takes longer than that many seconds gets 202 `{"status": "running", "seconds"}`, and the same request again gets the result
- `GET /api/v1/plans/{id}/firewall-rules?format=json|csv|iptables|nftables|paloalto|fortigate|cisco-asa|labels|aerleon[&aerleon_targets=]` - allow rules the plan needs (deny_flow traffic gets none) + default deny

Compare result:
```json
{"layouts": {"current": L, "recommendation": L | null, "plan": L},
 "recommendation": {"id", "name"} | null, "endpoint_count": 60,
 "nodes": [{"key": "app:orders", "label", "application", "zone", "environment", "endpoint_count", "flows", "ips",
            "assigned": "subnet" | null, "overrides": {"10.2.0.5": "subnet"},
            "endpoints": [{"ip", "key": "ip:10.2.0.5", "label", "server_type", "zone", "environment", "assigned", "current", "recommendation", "plan"}],
            "current": [{"subnet", "endpoints"}], "recommendation": [...] | null, "plan": [...]}],
 "pairs": [{"source", "target", "source_key", "target_key", "flows", "services": ["tcp/5432"],
            "current": {"crossing": 1200, "subnets": ["10.2.0.0/24 → 10.2.1.0/24"]}, "recommendation": {...} | null, "plan": {...}}],
 "pair_count": 36, "notes": []}
```
Each layout `L`: `metrics` (`total_flows`, `intra_subnet_flows`, `inter_subnet_flows`, `crossing_ratio`, `external_flows`, `subnet_count`, `host_subnets` (endpoints without a subnet, counted as /32), `firewall_rule_count`, `subnet_pairs`, `violation_count`, `endpoints_moved` vs current), `subnets` (`name`, `cidr`, `kind`: current | proposed | planned | host, `zone`, `environment`, `applications`, `endpoint_count`, `intra_flows`, `boundary_flows`, `auto_cidr`), `links` (subnet-to-subnet traffic incl. `external`: `source`, `target`, `flows`, `services`, `applications`), `violations` (mixed isolated segments, `separate`, `isolate_application`, `dedicated_zone`, `together`, `max_hosts` policies) and `warnings` (CIDR overlaps of planned subnets, too-small CIDRs, endpoints the recommendation doesn't cover). `firewall_rules` is included for `plan` only. `pairs` (application pairs that cross a subnet in at least one layout) is capped at 500, busiest first.

### Regions (data centres, private and public cloud)
Admins map address ranges, **private (RFC 1918, CGNAT, ULA...) or public**, to the places workloads run: on-premises data centres, private clouds (VMware, OpenStack, Nutanix...) and public cloud regions (Azure, AWS, GCP...). An address belongs to the region of the **most specific** range that contains it, so a /24 carved out of a data centre's /16 can belong to another region; addresses outside every range have no region (`"(no region)"`, which also covers the internet). UI: "Regions".

Region fields: `{"id", "name", "kind": "on-prem" | "private-cloud" | "public-cloud", "provider", "location", "description", "ranges": [{"id", "cidr", "description"}], "created_by", "created_at"}`. `provider` (azure, aws, gcp, vmware, own...) and `location` (swedencentral, eu-north-1, Helsinki DC1...) are free text.

- `GET /api/v1/regions` -> `[region]`; `GET /api/v1/regions/{id}`
- `POST /api/v1/regions` (admin) `{"name", "kind", "provider", "location", "description", "ranges": [{"cidr": "10.120.0.0/16", "description": "spokes"}]}` -> 201. 409 when the name exists (case-insensitive) or a range already belongs to another region; 422 for invalid CIDRs or a range listed twice.
- `PATCH /api/v1/regions/{id}` (admin) - any subset; `ranges` replaces the whole list. `DELETE /api/v1/regions/{id}` (admin).
- `GET /api/v1/regions/overview` -> `{"regions": [{"name", "kind", "provider", "location", "endpoints", "external_endpoints", "applications", "subnets", "flows_within", "flows_out", "flows_in", "ranges": [{"cidr", "description", "endpoints"}]}], "unmapped": {...same counters, "top_subnets", "networks": [{"cidr", "endpoints"}], "servers": [{"ip", "label", "application", "environment", "subnet", "network"}]} | null, "matrix": [{"source", "target", "flows", "edges", "services"}], "subnets": [{"cidr", "region", "mapped", "environment", "description", "server_environments": [{"environment", "endpoints"}], "endpoints"}], "spanning_subnets": [{"subnet", "regions": [{"region", "endpoints"}]}], "spanning_applications": [{"application", "regions"}], "summary": {"regions", "endpoints", "unmapped_endpoints", "flows", "cross_region_flows"}, "warnings"}` (allowed flows, endpoint level). Counts every server in the inventory, also without flows; only bare addresses seen solely in traffic that was not allowed (no name, type, environment, zone or tags, e.g. targets of a blocked scan) are left out. The migration planner uses the same servers. `unmapped.servers` lists the servers outside every range (by address, at most 10000) and `unmapped.networks` the /24 (IPv6: /64) networks they are in, most servers first.

#### Subnet import
- `GET /api/v1/regions/subnets/proposals?prefix=24` -> subnets of that size (IPv6: /64) for the internal endpoints without a current subnet: `{"prefix", "prefix6", "without_subnet", "covered", "skipped", "subnets": [{"cidr", "endpoints", "applications", "application_count", "environments": [{"environment", "endpoints"}], "overlaps": ["10.0.0.0/26"]}]}`. `covered` = endpoints that a known subnet contains (applying the mappings is enough), `skipped` = multicast, link-local and similar addresses, `overlaps` = known smaller subnets inside. Nothing is saved.
- `POST /api/v1/regions/subnets/proposals` `{"cidrs": [...]}` (admin): saves the chosen ones as CIDR mappings with `is_subnet` and gives every endpoint without a subnet its subnet. Same result as the import below. UI: "Regions → Propose subnets".
- `POST /api/v1/regions/subnets/import[?format=csv|json|ndjson][&overwrite=true]` (admin; multipart `file` or raw body): subnets with their environment and region. UI: "Regions → Import subnets".

  ```csv
  subnet,environment,region,description
  10.10.1.0/24,prod,helsinki-dc,Web servers
  10.120.0.0/22,dev,azure-swedencentral,AKS spoke
  ```

  | Column | Aliases | Notes |
  |---|---|---|
  | `subnet` | cidr, prefix, network, address_prefix, address_range, network_address | **required**; CIDR, or an address with a `netmask` / `prefix_length` column |
  | `environment` | env, stage, lifecycle | e.g. prod, test, dev |
  | `server_type` | type, role, server_role | e.g. WEB, SQL |
  | `region` | site, datacenter, dc, location | optional; default: the region whose most specific range contains the subnet |
  | `description` | name, subnet_name, comment, notes, vlan_name | |

  Every row becomes a [CIDR mapping](#cidr-mappings) with `is_subnet`, upserted by CIDR; empty values keep what is stored. A row that names a region adds the subnet to that region's ranges unless the region already contains it, and creates the region (as `on-prem`) if it is missing; a subnet that is itself a range of another region fails. Servers in the subnets get the subnet and its environment, also when they are imported later. Their own values win unless `overwrite=true`, which only touches servers in the file's subnets. Applications are not changed.
  -> `{received, created, updated, failed, errors, regions_created, ranges_added, servers_updated, outside_regions, outside_examples}` (`outside_regions` = imported subnets in no region)

  To export the subnets of an NSX Manager in this format, see [Subnets from NSX](#subnets-from-nsx).

The overview's `subnets` lists the imported or mapped subnets (`mapped: true`, also when empty) and the current subnets of the servers, with the region they are in (null = none). `environment` is the subnet's own; `server_environments` counts the servers' effective environments.

#### Subnets from NSX
These scripts write `nsx-subnets.csv` for the [subnet import](#subnet-import) from an NSX Manager (Policy API). The account must be able to read `/policy/api/v1/infra/segments` and, for segments created under a Tier-1 gateway, `/policy/api/v1/infra/tier-1s`; it doesn't need the whole `/infra` tree.

PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
$nsx = 'https://nsx.example.com'; $cred = Get-Credential
$region = ''                         # optional: region for every subnet, e.g. 'helsinki-dc'
$envScopes = 'env', 'environment'    # NSX tag scopes that hold the environment
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'  # 5.1 may default to older versions
$login = "$($cred.UserName):$($cred.GetNetworkCredential().Password)"
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($login)) }

function Get-NsxList($path) {
    $next = ''
    do {
        $res = $page = $null
        $res = Invoke-WebRequest "$nsx/policy/api/v1/infra/${path}?page_size=250$next" -Headers $auth -UseBasicParsing
        if ($res) { $page = [Text.Encoding]::UTF8.GetString($res.RawContentStream.ToArray()) | ConvertFrom-Json }
        if ($page) { $page.results }
        $next = "&cursor=$($page.cursor)"
    } while ($page.cursor)
}

$segments = @(Get-NsxList 'segments') + @(Get-NsxList 'tier-1s' | ForEach-Object { Get-NsxList "tier-1s/$($_.id)/segments" }) |
    Where-Object { $_ }
$rows = foreach ($s in $segments) {
    $tag = $s.tags | Where-Object { $_.scope -in $envScopes } | Select-Object -First 1
    foreach ($n in $s.subnets) {
        [pscustomobject]@{
            subnet      = if ($n.network) { $n.network } else { $n.gateway_address }
            environment = $tag.tag
            region      = $region
            description = $s.display_name
        }
    }
}
if ($rows) { $rows | Export-Csv nsx-subnets.csv -NoTypeInformation -Encoding UTF8 }
"$(@($rows).Count) subnets written to nsx-subnets.csv"
$segments | Where-Object { -not $_.subnets } | ForEach-Object { "No subnet in NSX: $($_.display_name) (VLAN $($_.vlan_ids -join ','))" }
```

Bash (`curl`, `jq`):

```bash
NSX=https://nsx.example.com; read -rp 'User: ' U; read -rsp 'Password: ' P; echo
REGION=   # optional: region for every subnet, e.g. helsinki-dc
get() { curl -sSf -K - "$NSX/policy/api/v1/infra/$1" <<<"user = \"$U:$P\""; echo; }
list() { local c= r; while r=$(get "$1?page_size=1000${c:+&cursor=$c}"); do echo "$r"; c=$(jq -r '.cursor // empty' <<<"$r"); [ -n "$c" ] || break; done; }
segments=$(list segments; for t in $(list tier-1s | jq -r '.results[]?.id'); do list "tier-1s/$t/segments"; done)
{ echo subnet,environment,region,description
  jq -r --arg region "$REGION" '.results[]? | . as $s
    | (first($s.tags[]? | select((.scope // "" | ascii_downcase) | IN("env", "environment")) | .tag) // "") as $env
    | .subnets[]? | [.network // .gateway_address, $env, $region, $s.display_name] | @csv' <<<"$segments"
} > nsx-subnets.csv
echo "$(($(wc -l < nsx-subnets.csv) - 1)) subnets written to nsx-subnets.csv"
jq -r '.results[]? | select(.subnets | not) | "No subnet in NSX: \(.display_name) (VLAN \(.vlan_ids // [] | join(",")))"' <<<"$segments"
```

- **Environment** comes from the segment's NSX tag with scope `env` or `environment`. Without such a tag the column is empty: fill it in before the import, or import as is and what is already stored stays.
- **Region** can stay empty when the region's ranges already contain the subnets.
- **Segments without a subnet** are listed, not exported. NSX only knows the subnet of segments that have a gateway address, so VLAN segments routed outside NSX usually have none; take those from your IPAM or router.
- Segments in NSX projects and VPC subnets (NSX 4.1+) are not read.

#### Region migration (subnets refactored on the way)
Moves a selection of endpoints into a target region and gives them **new subnets carved from the target region's ranges**, around every subnet and address already using those ranges, instead of copying the old addressing.

Request (`POST /api/v1/regions/migration`, viewer: a read-only preview):
```json
{"target_region": "azure-swedencentral", "source_region": "helsinki-dc",
 "applications": ["web-shop", "order-service"], "ips": ["10.10.0.21"],
 "strategy": "keep" | "zone" | "recommendation", "recommendation_id": 2,
 "headroom": 0.5, "min_prefix": 28, "target_ranges": [], "name": "Migrate web tier to Azure"}
```
* Selection: endpoints in `source_region` (all of them, or only those of `applications` / `ips` when given); without a source region, `applications` / `ips` anywhere. Endpoints already in the target region stay put (warning).
* `strategy`: `keep` = one new subnet per current subnet (`from-<old CIDR>`, same grouping, right-sized); `zone` = one subnet per environment + zone (`prod-app`, `test-data`...), which consolidates legacy VLAN sprawl; `recommendation` = the subnets of a completed recommendation (endpoints it doesn't cover keep their grouping).
* Sizing: `ceil(endpoints * (1 + headroom)) + 5` addresses, never smaller than `/min_prefix`, biggest subnets first, from `target_ranges` (must be inside the region's ranges; default: all of them).
* Proposed host addresses start at offset 4 in public cloud regions (Azure and AWS reserve .0-.3) and 2 elsewhere (network, gateway).

Response: `{"target": {"name", "kind", "provider", "location", "ranges"}, "source_region", "options", "recommendation", "summary": {"endpoints", "applications", "old_subnets", "new_subnets", "unallocated_subnets", "addresses_allocated", "cross_region_before", "cross_region_after", "now_local_flows", "left_behind_flows", "flows_touching_moved", "first_host_offset"}, "subnets": [{"name", "cidr" | null, "zone", "environment", "endpoints", "capacity", "range", "from_subnets": [{"subnet", "endpoints"}], "applications"}], "moves": [{"ip", "label", "application", "zone", "environment", "current_region", "current_subnet", "target_region", "target_subnet", "target_cidr", "new_ip"}], "left_behind": [{"moved", "peer", "peer_region", "peer_external", "direction", "flows", "services"}], "now_local": {"flows", "edges"}, "matrix_after": [...], "suggestions": [{"key", "label", "application", "region", "flows", "endpoints"}], "plan": {...re-subnet plan fields}, "warnings"}`. `left_behind` is traffic that stays inside one region today and crosses regions after the move (latency and firewall rules to check); `suggestions` are the applications that stay behind but talk most to what moves. 422 for unknown regions, an empty selection or a target region without ranges; a subnet that doesn't fit gets `cidr: null` and a warning.

- `POST /api/v1/regions/migration.csv` (viewer) - same body, the address plan (`moves`) as CSV.
- `POST /api/v1/regions/migration/plan` (analyst) - same body; saves the target layout as a [re-subnet plan](#subnet-plans-user-driven-re-subnetting) (`seed: "region-migration"`, whole applications as `app:` assignments, partial ones per `ip:`) so it can be refined, compared with today and turned into firewall rules -> 201 `{"id", "name", "subnets", "assignments"}`. 409 when a subnet didn't fit.

### Rule analysis (existing rulesets)
Import the firewall policy that runs today and compare it with the observed flows (code: `lohkaus/analysis/rulesets/`, `lohkaus/analysis/rule_analysis.py`).

- `POST /api/v1/rulesets/import?name=&vendor=auto&device=&source=` -> 201 ruleset incl. `rules` and `warnings`. Body: multipart field `file` (form fields `name`, `vendor`, `device`, `source` also accepted) or the raw config text. Max 20 MB (413). 422 when the format can't be detected / parsed or no rules are found.
  * NSX only: the input can be split over several files by repeating the `file` field. `split_policies=true` creates one ruleset per policy that has rules, named after the policy (`<name> / <policy>` when `name` is given), and returns `{"rulesets": [...]}` without their `rules`; groups and services are shared by all of them.
  * `vendor`: `auto` (default) | `paloalto` (set commands or XML export: address, address-group static, service, service-group, `rulebase`/`pre-rulebase`/`post-rulebase security rules`) | `fortigate` (`config firewall address/addrgrp/service custom/service group/policy`, predefined services such as HTTP, HTTPS, SSH, DNS, ALL built in) | `asa` (object / object-group network+service+protocol, `access-list ... extended`, `inactive`, remarks, `access-group` interface = zone) | `iptables` (`iptables-save` filter table or `iptables -A` scripts; chain policies in `meta.policies`) | `nftables` (`nft list ruleset`, named sets) | `mellanox` (NVIDIA Onyx `ipv4 access-list` rules with `seq-number`, `mask` / CIDR, `dest-port-eq` / `dest-port-range`, bound with `interface ... ipv4 port access-group` = zone; Cumulus Linux NVUE `nv set acl ...` commands or `nv config show -o json`; Cumulus `cl-acltool` policy files with `[iptables]` sections) | `nsx` (VMware NSX-T 3.x / NSX 4.x Policy API JSON: hierarchical `GET /policy/api/v1/infra?filter=Type-Domain\|Group\|Service\|SecurityPolicy\|Rule`, or concatenated security-policies / groups / services responses, see [NSX without access to the whole tree](#nsx-without-access-to-the-whole-tree); IP-based groups and nested groups are resolved, tag-based membership is unresolved; DFW rules are ordered by category, then policy and rule sequence number; the numeric `rule_id` matches `dfwpktlogs`) | `azure` (Azure Firewall Policy rule collection groups and classic rule collections as JSON from an ARM export, REST or `az network firewall policy rule-collection-group list`; IP groups in the same input are resolved, FQDNs / FQDN tags / service tags are unresolved; order is DNAT, network, application rules, then parent before child policy, group and collection priority; DNAT rules are evaluated as allow rules to the translated address).
  Aliases: `onyx`, `cumulus`, `nvue` -> `mellanox`; `nsx-t`, `dfw` -> `nsx`; `azure-firewall`, `azfw` -> `azure`.
  * Unparseable lines and unresolved objects (FQDN objects, ipsets, dynamic groups...) become `warnings`; unresolved names make that side of the rule match any address and are flagged. conntrack state, loopback, LOG and jump rules are kept with `action: "other"` and not evaluated.
  * Normalised rule: `{"name", "position", "group" (rulebase / ACL / chain), "action" (allow|deny|other), "enabled", "src"/"dst" (CIDRs or ["any"]), "src_names"/"dst_names", "src_unresolved"/"dst_unresolved", "src_negate"/"dst_negate", "src_zones"/"dst_zones", "services": [{"protocol", "port_from", "port_to"}], "service_labels", "service_names", "applications", "application_default", "rule_id", "device", "line", "raw", "comment"}`.
- `GET /api/v1/rulesets` -> list (without rules) with `latest_analysis: {id, created_at, summary}`; `GET /api/v1/rulesets/{id}` -> incl. `rules`, `warnings`; `DELETE /api/v1/rulesets/{id}` -> 204 (also deletes analyses).
- `POST /api/v1/rulesets/{id}/analyze?window_days=&since=&until=&source=&device=&broad_port_threshold=100&aggregate_prefix=24` -> stores and returns the analysis.
  * Window: `since`/`until` (ISO-8601) or `window_days` ending at the newest observed flow; default all data. Flows count when their first/last-seen interval overlaps the window.
  * Flows: `source` (default: the ruleset's source) and `device` (default: the ruleset's device if flows carry that `Flow.device`; `*` = all devices).
  * Evaluation: first match per rule group in group order, disabled rules skipped. Zones are compared only when both the flow and the rule have them and the rule's zone/interface name occurs in the flow data (otherwise listed in `zones_ignored`); PAN-OS applications are compared with `application_hint` the same way. A flow whose `rule` field names a rule of the ruleset is attributed to that rule; disagreements with first-match are `mismatches`.
  * Result: `summary` (`rules, enabled, disabled, not_evaluated, evaluated, used, unused, broad, broad_high, shadowed, redundant, conflicting, overlaps, deny_groups, possible_breakage, allowed_not_permitted, mismatches, flows, allowed_flows, denied_flows, covered_flows, coverage` = covered / allowed flows, `first_seen, last_seen`), `window`, `params`, `ruleset`, and
    * `rules[]`: rule + `hits {flows, allowed_flows, denied_flows, unique_sources, unique_destinations, unique_services, by_logged_name, by_first_match, evaluated_flows, first_seen, last_seen, last_seen_any}` + `flags` (unused, broad, shadowed, conflicting, disabled, unresolved, zones-ignored);
    * `unused[]`: enabled rules without hits in the window (neither attributed nor first-match), with `last_seen` from older traffic;
    * `broad[]`: allow rules with `reasons` (any source / any destination / any service / large port range > threshold / all ports / wide destination /16+), `severity` (high: any service, large range or any-to-any; medium: unzoned any or wide destination; low: any address inside a zone pair), `observed {services, sources, destinations}` (top 25 with app names and flows) and `suggestion {src, dst, services, text, note}` — observed sources aggregated to /`aggregate_prefix`, destination hosts, observed services; many public peers keep `any`;
    * `shadowed[]`: rules fully covered by one earlier rule of the same group (`kind` redundant = same action, conflicting = different action, `shadowed_by`); `overlaps[]`: partial overlaps with a different action (info);
    * `deny_flows[]`: denied flows grouped by source / destination label (application, else zone or external) + service, `category` (`explicit_deny`, `implicit_deny` = no rule, `permitted_by_rule` = the ruleset would allow it), `likelihood` of breakage (high: internal app-to-app hitting no rule or a cleanup rule; medium: a specific deny rule or mismatch; low: from outside), sample IPs; `allowed_not_permitted[]`: allowed flows the ruleset would not permit (`denied_by_rule` / `no_matching_rule`);
    * `mismatches[]` (`logged_rule`, `evaluated_rule`, counts, examples), `unknown_logged_rules[]` (rule names in flows that are not in the ruleset), `zones_ignored[]`, `group_policies` (iptables / nftables chain policies).
- `GET /api/v1/rulesets/{id}/analysis` -> latest stored result (404 before the first run). `GET /api/v1/rulesets/{id}/analysis.csv` -> findings, columns `type,severity,rule_position,rule,detail,flows,suggestion` (types `unused`, `broad`, `shadowed-redundant|conflicting`, `overlap`, `deny-<category>`, `allowed-<category>`, `logged-rule-mismatch`).

#### NSX without access to the whole tree
An account that can't read `/policy/api/v1/infra` can often still read `/policy/api/v1/infra/domains/default/security-policies`. That list names the policies but leaves out their rules, so read each policy as well. Every response can be its own file. Groups and services are optional: without them, groups (and services that aren't built in) are unresolved and match anything.

Bash (`curl`, `jq`):

```bash
NSX=https://nsx.example.com; read -rp 'User: ' U; read -rsp 'Password: ' P; echo
get() { curl -sSf -K - "$NSX/policy/api/v1/infra/$1" <<<"user = \"$U:$P\""; echo; }
list() { local c= r; while r=$(get "$1?page_size=1000${c:+&cursor=$c}"); do echo "$r"; c=$(jq -r '.cursor // empty' <<<"$r"); [ -n "$c" ] || break; done; }
D=domains/default
mkdir -p nsx
for id in $(list $D/security-policies | jq -r '.results[]?.id'); do get "$D/security-policies/$id" > "nsx/policy-$id.json"; done
list $D/groups > nsx/groups.json
list services > nsx/services.json
```

PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
$nsx = 'https://nsx.example.com'; $cred = Get-Credential
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'  # 5.1 may default to older versions
$login = "$($cred.UserName):$($cred.GetNetworkCredential().Password)"
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($login)) }

function Get-Nsx($path) {
    $res = $null
    $res = Invoke-WebRequest "$nsx/policy/api/v1/infra/$path" -Headers $auth -UseBasicParsing
    if ($res) { [Text.Encoding]::UTF8.GetString($res.RawContentStream.ToArray()) }  # .Content breaks non-ASCII names in 5.1
}
function Get-NsxList($path) {
    $next = ''
    do {
        $json = Get-Nsx "${path}?page_size=250$next"
        $json
        $cursor = if ($json) { ($json | ConvertFrom-Json).cursor }
        $next = "&cursor=$cursor"
    } while ($cursor)
}

$d = 'domains/default'
New-Item nsx -ItemType Directory -Force | Out-Null
function Save-Nsx($name, $json) { if ($json) { $json | Set-Content "nsx/$name.json" -Encoding utf8 } }

$n = 0
foreach ($page in @(Get-NsxList "$d/security-policies")) {
    foreach ($policy in ($page | ConvertFrom-Json).results) {
        $n++
        $name = 'policy-{0:d3}-{1}' -f $n, ($policy.display_name -replace '[^\w.-]', '_')
        Save-Nsx $name (Get-Nsx "$d/security-policies/$($policy.id)")
    }
}
$n = 0; foreach ($page in @(Get-NsxList "$d/groups")) { $n++; Save-Nsx "groups-$n" $page }
$n = 0; foreach ($page in @(Get-NsxList 'services')) { $n++; Save-Nsx "services-$n" $page }
```

This writes one file per policy, plus the groups and services, to the folder `nsx`. Always choose the groups and services files together with the policies, because the policy files only refer to them by path. If the account can't read them, those calls print an error and the policies can still be imported.

- **One ruleset per policy**, for example when environments share one NSX Manager: choose the policy files (one or many) and the groups and services files in the UI and keep *create a separate ruleset for each policy* ticked. In the API, repeat the multipart field `file` and add `split_policies=true`. Rulesets are named after the policies.
- **One ruleset for several policies**: untick that option, or leave out `split_policies`.

A ruleset only knows its own rules. When it holds one policy of many, traffic that belongs to the other policies shows up as not permitted, and rules in other policies that match first are not considered.

### Load balancers / reverse proxies
Import load balancer configurations to see through them: clients talk to a VIP and backends see the load balancer's SNAT addresses, so both halves of every load-balanced connection otherwise look like traffic of the load balancer (code: `lohkaus/analysis/loadbalancers/`, `lohkaus/analysis/lb_analysis.py`).

- `POST /api/v1/loadbalancers/import?name=&vendor=auto&device=` -> 201 config incl. `config` (normalised) and `warnings`. Body: multipart field `file` (form fields `name`, `vendor`, `device` also accepted) or the raw config text. Max 20 MB (413). 422 when the format can't be detected / parsed or no virtual servers are found.
  * `vendor`: `auto` (default) | `netscaler` (Citrix NetScaler / ADC `ns.conf`: servers, services, service groups, LB vservers, content switching vservers / policies / actions with default-syntax rules such as `HTTP.REQ.HOSTNAME.EQ("shop.example.com")`, `HTTP.REQ.URL.PATH.STARTSWITH("/api")`, SNI, pattern sets, classic `-domain` / `-url`; SNIPs are the SNAT addresses, `-usip YES` keeps the client IP, `netProfile -srcIP`; `add dns addRec` and GSLB domains give name -> address records) | `f5` (BIG-IP `bigip.conf` / `tmsh list`: nodes, pools, virtuals, virtual addresses, snatpools, self IPs for automap, LTM policies with `http-host` / `http-uri` / SNI conditions, iRules with `[HTTP::host]` / `[HTTP::uri]` comparisons and `switch` statements selecting a pool (heuristic); iControl REST JSON with `expandSubcollections=true`; AS3 declarations) | `avi` (VMware NSX Advanced Load Balancer configuration export or API JSON: virtual services, VS VIPs with `dns_info`, pools, pool groups, HTTP policy sets with host / path switching, SNI parent / child, `snat_ip`) | `azure` (ARM export or `az` CLI JSON: Load Balancer rules and inbound NAT rules with NIC-based pools, client IP kept; Application Gateway listeners with host names, Basic and path-based routing rules, backend pools with IPs / FQDNs / NICs, the gateway subnet as SNAT; Front Door Standard / Premium routes with endpoint and custom domain host names and origin groups; classic Front Door). Aliases: `citrix`, `adc` -> `netscaler`; `bigip`, `as3` -> `f5`; `nsx-alb`, `alb` -> `avi`; `appgw`, `front-door` -> `azure`.
  * Normalised model: `virtual_servers[]` `{"name", "vip" (null = non-addressable / anycast), "ports" ([] = any), "protocol", "service_type", "kind" (lb|cs|gateway|frontdoor), "hostnames", "routes": [{"name", "hosts", "paths", "pool" | "vserver", "priority", "expression"}], "default_pool", "default_vserver", "snat", "snat_mode" (auto = device SNAT addresses | pool | none = client IP kept | unknown), "enabled", "group"}`, `pools` `{name: {"name", "members": [{"ip", "port" (null = frontend port), "name", "fqdn", "enabled"}], "monitor"}}`, `snat` (device-wide), `dns` `[{"fqdn", "ip", "origin"}]`. Host patterns: `name`, `*.domain`, `prefix*`, `*part*`; paths `"/api*"`.
- `GET /api/v1/loadbalancers` -> list (without `config`); `GET /api/v1/loadbalancers/{id}`; `DELETE /api/v1/loadbalancers/{id}` -> 204.
- `GET /api/v1/loadbalancers/{id}/analysis?action=allow|deny|unknown|all` -> computed on request:
  * `frontends[]`: the virtual servers clients reach (VIP, or host names for Front Door) with `entries[]` - host / path conditions -> `chain` of virtual servers -> `pool` -> `members` (with application) and the source towards the pool (`snat_mode`, `snat`) - plus `front` (client -> VIP:port flows), `back` (SNAT -> member:port; with SNAT unknown every flow to the members counts, `exact: false`), `clients`, `backend_apps`, `vip_app`, `status` (ok | unused = no client traffic | no-backend-traffic | no-backend | disabled), `members_idle` per entry;
  * `dns[]`: DNS name -> address table, one row per name and entry: `fqdn`, `origin` (`route` = host condition, `listener` = listener / SNI / Front Door host name, `dns` = a DNS record in the config pointing at the VIP, `any` = no name known), `vip`, `ports`, `paths`, `frontend`, `chain`, `pool`, `members` (`ip:port`), `member_ips`, `member_fqdns`, `snat`, `enabled`. Names without a host condition on their VIP go to the frontend's default target; DNS records for addresses that are no VIP of the config are listed with `frontend: null`. `GET /api/v1/loadbalancers/dns` returns the rows of every config;
  * `e2e[]`: both legs joined - client (application, `external` or IP) -> frontend -> backend applications, with front and back flows;
  * `rules[]`: firewall rules for both legs - `front` (observed client addresses, or `any` when internet clients use it -> VIP:ports) and `back` (SNAT addresses, the client addresses when the client IP is kept, else `any` -> members:ports), `observed` and `flows`;
  * `unmatched[]`: traffic to VIP addresses on ports no virtual server listens on; `suggestions[]`: VIPs that serve one application (`suggested_app`), shared VIPs and SNAT addresses; `summary`.
- `GET /api/v1/loadbalancers/{id}/dns.csv` (`fqdn,origin,vip,ports,protocol,paths,frontend,chain,pool,members,snat,enabled`), `GET /api/v1/loadbalancers/{id}/rules.csv` (`leg,frontends,pool,sources,source_apps,destinations,destination_apps,protocol,ports,flows,observed`).
- `POST /api/v1/loadbalancers/{id}/apply` `{"dns_records": true, "tag_endpoints": true, "assign_vips": false, "overwrite": false}` -> `{"dns_records", "endpoints_tagged", "vips_assigned", "hostnames_set"}`. Idempotent. `dns_records`: concrete names -> VIP (and FQDN pool members -> IP) as DNS evidence with origin `loadbalancer`, so the egress view and DNS lookups know them; `tag_endpoints`: `tags.lb` = `{"role": "vip"|"snat"|"member", ...}` on existing endpoints and the first name as hostname of VIPs without one; `assign_vips`: VIPs that serve exactly one application are assigned to it (only unassigned ones unless `overwrite`), so the subnet recommendation keeps them with their application.

### Risk scoring
Ransomware-risky ports crossing borders, host risk scores, imported vulnerability scans and blast radius (`analysis/risk.py`, `analysis/vuln_import.py`). Risky ports: SMB `tcp/445`, RDP `tcp|udp/3389`, WinRM `tcp/5985-5986`, Telnet `tcp/23`, MS RPC `tcp/135`, NetBIOS `tcp/139`, `udp/137-138`, VNC `tcp/5900`, SSH `tcp/22`, FTP `tcp/21` (each with a weight).
- `GET /api/v1/risk?source=&limit=500&infra=&crosses=` -> `{summary, infra, msdtc_crossings, crosses, crossings, hosts, ports}` from the endpoint-level graph of allowed flows. `infra=hide` leaves out crossings to or from infrastructure servers (the same servers as [`/graph`](#graph-for-visualization)), also from the crossing counts in `summary`; `hosts` always counts all traffic. `infra`: `{hidden_servers, hidden_crossings}`.
  `crosses` (comma-separated, empty = all) keeps crossings of at least one of these types: `external` (from outside), `environment`, `zone`, `subnet` (only a subnet border, inside one zone) and `subnet_unzoned` (only a subnet border, but the zone of the source or destination is not set). It also applies to `risky_crossings` and `by_service` in `summary`, not to the counts per border or to `hosts`. In the response, `crosses` is `{types: {type: crossings before this filter}, hidden_crossings}`. The UI leaves out `subnet` by default.
  `crossings`: observed allowed flows on risky ports that cross an `environment`, `zone` or (current) `subnet` border, or come from outside (`external`), `{score, service, protocol, port, src, src_label, src_application, src_zone, src_environment, dst, ..., crossings, dst_max_cvss}`, highest score first. Score = port weight × border factor (external 2, environment 1.6, zone 1.3, subnet 1) × (1 + destination max CVSS / 10).
  `hosts`: `{ip, label, application, zone, environment, score (0-100), parts: {vulnerabilities, lateral_exposure, internet_exposure}, max_cvss, critical, high, cves, risky_sources, internet_sources, risky_services}`. Vulnerabilities = 40 × max CVSS / 10 (+5 with a critical finding), lateral exposure = 30 × min(1, distinct hosts reaching it on risky ports across a border / 10), internet exposure = 20 when a risky port is reached from outside, +5 when an exposed host has CVSS ≥ 7.
  `summary`: `{risky_crossings, from_internet, across_environments, across_zones, hosts_scored, hosts_high_risk (score >= 60), vulnerable_hosts, by_service}`.
- `GET /api/v1/risk/crossings.csv?source=&infra=&crosses=` - the crossings as CSV.
- `POST /api/v1/risk/vulns/import?format=auto|tenable|qualys|generic&name=` (multipart `file` or raw body) -> 201 scan `{id, name, format, filename, finding_count, host_count, warnings, created_by, created_at}`. Tenable / Nessus CSV (`Plugin ID, CVE, CVSS v3.0 Base Score, Risk, Host / IP Address, Protocol, Port, Name`), Qualys CSV reports (preamble skipped; `IP, DNS, QID, Title, Severity 1-5, Port, Protocol, CVE ID, CVSS3.1 Base`) or a generic CSV / JSON / NDJSON (`ip, hostname, cve, cvss, severity, port, protocol, title`). Informational findings are dropped. `GET /api/v1/risk/vulns` lists scans, `GET /api/v1/risk/vulns/hosts` summarises all of them per host (`{ip, max_cvss, critical, high, medium, low, count, cves, cve_urls}`), `DELETE /api/v1/risk/vulns/{id}` (admin).
- `GET /api/v1/risk/blast-radius?ip=&recommendation_id=` -> `{ip, current, target, lateral_reduction, recommendation}`; `current` / `target` = `{subnet, direct_hosts, direct_subnets, risky_hosts, lateral_hosts, lateral_subnets}`. Today's reach: the host's current subnet (not filtered inside) plus every destination observed from any host of that subnet; target: its target subnet plus what the recommendation's rules let that subnet reach (deny rules first, internet rules ignored). `lateral_*` follows risky ports (or any-port rules) from subnet to subnet. 404 when the IP is not an internal endpoint seen in flows.
- Recommendation results include `risk`: `{current_risky_crossings, target_risky_rules, current_mean_reach: {direct_hosts, lateral_hosts}, target_mean_reach}`.

### Internet exposure
What the internet sees on the public addresses, and which load balancer rule answers (code: `lohkaus/analysis/exposure_import.py`, `lohkaus/analysis/exposure.py`). Three kinds of data are combined with the imported load balancer configurations and NAT entries.

- `POST /api/v1/exposure/import?kind=auto&name=` -> 201 import (without `records`). Body: multipart field `file` (form fields `kind`, `name` also accepted) or the raw text. Max 50 MB (413). 422 when the format can't be detected / parsed.
  * `kind=internetdb`: Shodan InternetDB responses (`GET https://internetdb.shodan.io/<ip>` -> `{"ip", "ports", "hostnames", "cpes", "tags", "vulns"}`): one object, an array or NDJSON; `{"detail": "No information available"}` entries are skipped; also a CSV with `ip,ports`. Records are merged per IP.
  * `kind=scan`: HTTP / HTTPS probes *without a host name*. Records `{"ip", "port", "scheme" (http|https), "probe" (no-host = no Host header and no SNI | ip-host = `Host: <ip>` | unknown), "status", "server", "title", "location", "tls_names" (CN / SANs of the certificate the server presents), "error"}` as NDJSON / JSON / CSV (the output of `scripts/exposure_scan.py`), ProjectDiscovery `httpx -json` (an IP input = `ip-host`) or `nmap -oX` with `-sV --script http-title,ssl-cert` (only `<!DOCTYPE nmaprun>` is accepted, no other DOCTYPE / ENTITY).
  * `kind=dns`: public DNS names. DNSDumpster API JSON (`GET https://api.dnsdumpster.com/domain/<domain>`: `a`, `mx`, `ns`, `cname` entries with `host` and `ips[]` incl. `ptr`, `asn_name` and `banners`), a CSV with a `host` / `hostname` / `fqdn` column (optional `ip`, `type`) or one name per line (`name [ip ...]`). Records `{"fqdn", "type", "ips", "ptr", "banners", "asn", "target"}`; TXT records are ignored.
- `GET /api/v1/exposure/imports` -> list; `GET /api/v1/exposure/imports/{id}` (with `records`, `warnings`); `DELETE /api/v1/exposure/imports/{id}` -> 204.
- `POST /api/v1/exposure/fetch/internetdb` `{"ips": ["94.237.10.0/28", ...], "name"}` and `POST /api/v1/exposure/fetch/dnsdumpster` `{"domain": "example.com", "name"}` -> 201 import: the server queries the service itself. Off unless `LOHKAUS_EXPOSURE_FETCH=1` (403), because it sends the addresses / the domain to that service; DNSDumpster also needs `LOHKAUS_DNSDUMPSTER_API_KEY`. InternetDB: max 256 addresses, only global ones are sent, empty `ips` = every public address known to the view. `GET /api/v1/auth/me` reports `features.exposure_fetch` / `features.dnsdumpster_fetch`.
- NAT: `GET /api/v1/exposure/nat`; `POST /api/v1/exposure/nat` `{"public_ip", "public_port" (null = every port), "private_ip", "private_port" (null = same), "description"}` -> 201 (replaces the entry of the same public ip / port); `POST /api/v1/exposure/nat/import` CSV `public_ip,public_port,private_ip,private_port,description` -> `{"written", "errors", "messages"}`; `DELETE /api/v1/exposure/nat/{id}` -> 204.
- `GET /api/v1/exposure` -> computed on request:
  * **Mapping** of a public `ip:port` to a load balancer frontend: an explicit NAT entry (port specific first) -> the address is itself a VIP (Azure public IPs, internet-facing VIPs) -> an *inferred* NAT: the names that point at the address (DNS, InternetDB host names, certificate names and redirects from the scan) are served by host rules / listeners / DNS records of one VIP, so the address is translated to that VIP (a tie between VIPs is reported as `ambiguous` and not used) -> the address is an endpoint of an application in the inventory.
  * `services[]`: every `ip:port` from InternetDB or the scan: `sources`, `target` `{"ip", "port", "via" (nat|direct|inferred|inventory|null)}`, `frontends[]` (virtual servers on the target with `host_rules`, `defaults` = the entries without a host condition with pool and backend applications, `ip_only`), `lb_ip_only` (`default-pool` = a request without a known host name reaches a pool | `l4` = a layer 4 virtual server forwards every connection | `rejected` = host rules only | `no-backend`), `probes[]` with `verdict` (serves | redirect | auth | forbidden | rejected | no-response) and the worst `verdict`, `names`, `leaked_names` (certificate / redirect names that are not in public DNS), `risky` (SSH, RDP, databases... ports), `observed` (flows from public sources in the flows, to the public address or its target, by action), `flags`.
  * `names[]`: public names with `sources`, `routes[]` (for each address, ports 443 / 80: the frontend and `match` = host-rule | listener | default | none with the entries reached) and `status` (host-rule | default | rejected | no-lb | lb-elsewhere = a load balancer answers for the name but its public address doesn't map to that VIP).
  * `lb_names[]`: names in load balancer rules with `publicly_known`, `public_names` (for wildcards), `public_ips` and `exposed_via` (public addresses that map to the VIP).
  * `vulns[]`: one row per public IP and known vulnerability (InternetDB): `{"ip", "cve", "url" (NVD description page, `https://nvd.nist.gov/vuln/detail/<CVE>`; null for non-CVE ids), "status" (open | solved | risk_accepted), "note", "marked_by", "marked_at", "hostnames", "cpes"}`, open ones first. `summary.vulns` counts the open ones; `summary.vulns_solved`, `summary.vulns_risk_accepted` the marked ones.
  * `nat[]`: explicit (`kind: explicit`) and inferred entries (`kind: inferred` with `names`, `sources`, `ambiguous`, `candidates`); `hosts[]`: per public IP; `imports`, `load_balancers`, `fetch`, `summary`.
  * `findings[]` `{"severity" (high|medium|low), "kind", "title", "detail", "ip", "port", "name"}`: `ip-only-content` (the scan got content without a host name), `ip-only-redirect`, `lb-default-pool` (the config sends requests without a known host name to a pool; not confirmed by a scan), `scan-mismatch`, `names-leaked`, `not-behind-lb` / `unmapped` (open port no load balancer rule serves; high on risky ports), `disabled-vs` (open port whose virtual server is disabled), `vulns` (InternetDB CVEs not yet marked solved / risk accepted, with `vulns[]` and `links` CVE -> NVD page; the finding is gone once every CVE of the address is marked), `tags` (e.g. `self-signed`, `eol-product`), `name-default-route` (a public name no host rule matches reaches the default pool; low when the config lists the name for the VIP), `name-unmapped`, `nat-ambiguous`.
- `GET /api/v1/exposure/findings.csv` (`severity,kind,title,detail,ip,port,name`), `GET /api/v1/exposure/services.csv` (`ip,port,risky,sources,verdict,lb_ip_only,target,frontends,names,flags`), `GET /api/v1/exposure/vulns.csv` (`cve,ip,status,note,marked_by,marked_at,url,hostnames`).
- `PUT /api/v1/exposure/vulns` `{"items": [{"ip", "cve", "status" (solved | risk_accepted | open), "note"}]}` (analyst) -> the marks `[{"ip", "cve", "status", "note", "marked_by", "marked_at"}]`. Marks a known vulnerability on a public address as solved or risk accepted (a risk acceptance needs a `note` with the reason, 422 otherwise); `open` clears the mark. `marked_by` is the signed-in user (e-mail, name or token name; `anonymous` without authentication) and `marked_at` the time. The mark is kept per IP + CVE, also while the address has no current InternetDB data, and every change is written to the audit log (`exposure.vulns.mark`).
- `POST /api/v1/exposure/apply` `{"dns_records": true, "accept_nat": false, "nat": []}` -> `{"dns_records", "nat_added"}`. Idempotent. `dns_records`: public names -> IPs as DNS evidence with origin `public-dns`; `accept_nat`: store the unambiguous inferred NAT entries (only the listed public IPs when `nat` is given).

### Internet egress (FQDN)
Mounted only when `LOHKAUS_EGRESS_ENABLED` is not `0` (default on; `GET /api/v1/auth/me` reports `"features": {"egress": true|false}` and the UI hides the view when it is off). Logic: `lohkaus/analysis/egress.py`.

**What counts as egress.** Each destination is classified with the admin-defined network ranges: inside a `managed` range -> egress with scope = the range name (most specific range wins); a non-global address (RFC 1918, CGNAT, link-local, ULA, multicast) or inside an `internal` range -> not egress; anything else -> scope `internet`. FQDN-only records count as `internet`.

**Names.** Traffic imported with `dst_fqdn` / `url` is named directly (`resolved_by: "observed"`). Flows with only an IP are named from DNS evidence (`/egress/dns/import`, plus every observed name / IP pair) when the IP maps to exactly one name (`"dns"`); an IP behind several names keeps the IP as destination and lists them in `dns_names`. Parts of a flow already counted by named records are not counted twice.

- `GET /api/v1/egress/ranges` -> `[{"id", "name", "cidr", "kind", "description", "created_by", "created_at"}]`
- `POST /api/v1/egress/ranges` `{"name": "partner-x", "cidr": "145.40.12.0/24", "kind": "internal|managed", "description"}` -> 201 (**admin**). `PATCH` / `DELETE /api/v1/egress/ranges/{id}` (admin). The name `internet` is reserved.
- `GET /api/v1/egress/destinations?source=&application=&scope=&status=allowed|denied|unapproved&flag=new|ip_only|nonstandard_port|blocked&category=&q=&days_new=1&limit=2000` -> `{"summary", "total", "items"}`. One item per (source application, scope, destination, protocol, port): `application` (null = no application), `scope`, `destination` (FQDN or IP), `fqdn`, `domain`, `protocol`, `port`, `flows`, `allowed_flows`, `denied_flows`, `first_seen`, `last_seen`, `source_ips` / `source_ip_count`, `dst_ips` / `dst_ip_count`, `dns_names`, `resolved_by`, `category`, `category_source`, `sources`, `status`, `rule_id`, `flags`, `suggested_pattern`. `application=-` selects sources without an application. `new` = first seen within `days_new` days of the newest egress traffic (only when the data goes back further). `summary`: `destinations`, `flows`, `by_status`, `by_scope`, `new`, `ip_only`, `named`, `applications[]`, `domains[]` (top 50), `by_category[]` (`category`, `destinations`, `flows`, `unapproved`), `categories` (all names), `scopes`, `reference_time`.
**Categories.** Every destination gets `category` / `category_source`: from custom entries first (`custom`), then the built-in catalogue in `lohkaus/analysis/egress_categories.py` (`builtin`), else `uncategorized`. The most specific matching pattern wins. Patterns: `example.com` (domain and subdomains), `*.example.com` (subdomains only), IP / CIDR (custom only, for unnamed destinations).
- `GET /api/v1/egress/categories` -> `{"custom": [{"id", "name", "pattern", "description", "created_by", "created_at"}], "builtin": {"<name>": ["domain", ...]}, "names": [...], "uncategorized": "uncategorized"}`
- `POST /api/v1/egress/categories` `{"name": "business-partners", "pattern": "partner.example", "description"}` -> 201 (409 if the entry exists); `POST /api/v1/egress/categories/bulk` `{"categories": [...]}` -> `{"created", "skipped"}`; `PATCH` / `DELETE /api/v1/egress/categories/{id}`.
- Allowlist: `GET /api/v1/egress/rules`; `POST /api/v1/egress/rules` `{"application": "web-shop" | null, "pattern": "api.stripe.com" | "*.stripe.com" | "category:payments" | "*" | "203.0.113.0/24", "ports": "443,8443" | [443] | "", "action": "allow|deny", "scope": "" | "internet" | "<managed range>", "description"}` -> 201; `POST /api/v1/egress/rules/bulk` `{"rules": [...]}` -> `{"created", "skipped", "rules"}` (exact duplicates skipped); `PATCH` / `DELETE /api/v1/egress/rules/{id}`. `*.domain` matches subdomains, not the domain itself; `category:<name>` matches every destination of that category and is expanded to the category's patterns on export. A rule for the source application beats a rule for every source; among equally specific rules a deny beats an allow.
- `GET /api/v1/egress/export?format=json|csv|azure|paloalto|fortigate|squid&include_deny=true` -> the allowlist as config (attachment). Rules are grouped per (action, application, scope, ports); deny first. Sources = the application's CIDR mappings plus endpoint IPs outside them. `azure`: a Firewall Policy rule collection group (`properties.ruleCollections`); names on 80/443 (or no ports) -> application rules (`targetFqdns`), other ports -> network rules with `destinationFqdns` (needs DNS proxy; wildcards skipped with a note in `_notes`), IP patterns -> network rules. `paloalto`: custom URL categories for web ports, FQDN address objects otherwise. `fortigate`: FQDN / wildcard FQDN addresses (FortiOS 6.4+). `squid`: `dstdomain` ACLs + `http_access` lines ending in `http_access deny all`.
- `POST /api/v1/egress/dns/import` (multipart `file` or raw body) -> `{"records", "pairs", "errors"}`. CSV / JSON / NDJSON with a name column (`fqdn`, `name`, `query`, `qname`, `domain`) and an IP column (`ip`, `answer`, `address`, `rdata`; several IPs comma / space separated or a JSON list), optional `timestamp`; or text lines `name ip` and dnsmasq `reply name is ip`. Non-IP answers (CNAME) are ignored. `GET /api/v1/egress/dns?fqdn=&ip=&limit=200`, `DELETE /api/v1/egress/dns` (admin) clears it.

### AI backend status
- `GET /api/v1/ai/status` -> which AI backend recommendations use. Never returns secrets; `base_url` is reduced to `scheme://host[:port]`.
  ```json
  {"enabled": true, "provider": "openai", "model": "llama3.1:70b", "base_url": "http://localhost:11434",
   "credentials_configured": false, "json_mode": "schema", "timeout": 300.0, "sdk_installed": true,
   "ready": true, "problems": []}
  ```
  `ready` is false when `problems` lists something blocking (AI disabled, SDK missing, model unset, no OpenAI key without a self-hosted base URL). For `anthropic`, `credentials_configured` only checks env vars; an `ant auth login` profile may still work.

### Review in an AI chat (MCP and copy/paste)
Have an AI chat app or coding agent review a recommendation without an AI API key on the server. Both ways re-run the optimizer with the run parameters of the chosen recommendation (deterministic), apply the proposal with the same validation as the API-key review (`ai.apply_proposal`: hard constraints, crossing tolerance) and store a **new** recommendation whose `ai.provider` is `mcp` or `paste`.

**Chat links (admin).** Short-lived tokens for the MCP endpoint. Only the SHA-256 is stored.
- `POST /api/v1/ai/chat-links` `{"recommendation_id": 12 | null, "ttl_minutes": 60, "name": null}` (`ttl_minutes` 5..1440) -> 201 `{"id", "name", "prefix", "recommendation_id", "params", "created_by", "created_at", "expires_at", "last_used_at", "submissions", "revoked", "expired", "token": "lhc_...", "mcp_url": "<base>/mcp/t/lhc_...", "mcp_endpoint": "<base>/mcp"}`. `<base>` is `LOHKAUS_PUBLIC_URL` or the request's base URL. `recommendation_id: null` uses the default run parameters.
- `GET /api/v1/ai/chat-links[?include_inactive=true]` (active links by default), `DELETE /api/v1/ai/chat-links/{id}` -> 204 (revoked).
- A link allows at most 20 submitted reviews.

**MCP endpoint.** `POST /mcp/t/<token>` or `POST /mcp` with `Authorization: Bearer <token>`. Streamable HTTP with JSON responses, stateless (no `Mcp-Session-Id`, `GET`/`DELETE` -> 405). Modern clients (protocol `2026-07-28`: `_meta` version on each request, `server/discover`, `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers checked against the body, `-32020` / `-32022` errors) and legacy clients (`2024-11-05` .. `2025-11-25`: `initialize`, `ping`) are both served. A request with an `Origin` header from another site -> 403. Bad, expired or revoked token -> 401. Tools:

| Tool | Does |
|---|---|
| `get_review_context` | Reviewer instructions, the environment summary (units, top edges, constraints, the optimizer's subnets and metrics; the same JSON the API-key review sends) and the response JSON schema |
| `submit_review` | `{moves, subnet_names, rationales, summary, name?, model?}` -> validated and stored as a new recommendation; returns `{id, name, status, metrics, changes, violations, url}`. Refused on a read-only server |
| `list_recommendations` | Recommendations with key metrics |
| `get_recommendation` | `{id}` -> parameters, metrics, subnets, `ai` block, violations |

Submissions are audited as `recommendation.chat_review` (actor = the link's name, details `via: mcp`).

**Copy/paste.**
- `GET /api/v1/ai/chat-prompt?recommendation_id=12` -> `{"recommendation_id", "name", "params", "prompt"}`: the instructions, summary and JSON schema as one prompt for any chat.
- `POST /api/v1/ai/chat-review` `{"response": "<the chat's answer>", "recommendation_id": 12, "name": null, "model": null}` (analyst) -> 201 `{id, name, status, error, metrics, changes, violations}`. The answer may be plain JSON, a ```json block or JSON inside text; unparseable -> 422.

### UI
- `GET /` serves the single-page UI from `lohkaus/static/index.html`; static assets under `/static/`. The page loads them from `/static/v<version>/` and they are sent with `Cache-Control: no-cache`, so browsers pick up a new version on the next page load.

### Schema upgrades
Tables are created with `create_all`; on startup `db.migrate()` additionally adds columns introduced later (currently `recommendations.approved_by`, `recommendations.approved_at`) to existing SQLite / PostgreSQL / SQL Server databases (`ALTER TABLE .. ADD [COLUMN] ..`, type compiled per dialect). It is idempotent.

Environments, zones, current subnets and server types of endpoints have their own tables (`environments`, `zones`, `subnets`, `server_types`); an endpoint refers to them by id. The first start of 0.9.15 moves existing values there. The old text columns stay in `endpoints`, unused, so that a rollback to 0.9.14 works; changes made after the upgrade are not written to them.

## Authentication

`LOHKAUS_AUTH_MODE`:

* `none` (default) - no login. Reads are open. Writes are open unless `LOHKAUS_API_KEY` is set; then they need `X-API-Key: <key>` (401 otherwise). API tokens (below) work too.
* `oidc` - every request except the public ones needs one of:
  * a browser session (cookie `nfv_session`, set by the login flow),
  * `Authorization: Bearer <JWT>` - an ID or access token from the configured issuer, validated against its JWKS (signature, `iss`, `aud` = `LOHKAUS_OIDC_AUDIENCE` or the client id, `exp`),
  * an API token `nfv_...` in `X-API-Key` or `Authorization: Bearer`,
  * the legacy `LOHKAUS_API_KEY` (admin-equivalent; a warning is logged at start).

Public (no auth in any mode): `GET /`, `/static/*`, `/auth/*`, `GET /api/v1/health`, `GET /api/v1/auth/me`, `/docs`, `/openapi.json`. `/mcp` checks its own chat-link tokens (see [Review in an AI chat](#review-in-an-ai-chat-mcp-and-copypaste)).

Errors: `401` (no / invalid credentials; `WWW-Authenticate: Bearer`), `403` (authenticated, role too low, or a source-scoped token used outside its scope).

### Browser login (OIDC authorization code + PKCE)
- `GET /auth/login?next=/#/flows` -> 302 to the IdP (`state`, `nonce`, S256 `code_challenge`; short-lived signed cookie `nfv_oidc`).
- `GET /auth/callback?code&state` -> exchanges the code at the token endpoint (`client_secret` sent when configured; public PKCE clients work without), validates the ID token (signature via JWKS, `iss`, `aud`, `exp`, `nonce`), maps the role, sets `nfv_session` (HttpOnly, SameSite=Lax, Secure when `LOHKAUS_PUBLIC_URL` is https; lifetime `LOHKAUS_SESSION_MAX_AGE`, default 8 h) and redirects to `next` (relative paths only). No mapped role -> 403 page.
- `GET /auth/logout` -> clears the session; redirects to the IdP's `end_session_endpoint` when it has one.
- `GET /api/v1/auth/me` -> `{"mode": "none|oidc", "authenticated": bool, "user", "email", "role", "kind": "anonymous|session|bearer|token|api_key", "source_scope", "api_key_required", "login_url", "logout_url"}`. In `none` mode without a key the anonymous role is `admin` (everything open); with `LOHKAUS_API_KEY` it is `viewer`.

### Roles
Roles come from the claim `LOHKAUS_OIDC_ROLES_CLAIM` (default `roles`; dotted path for nested claims, e.g. `realm_access.roles`; list or space/comma separated string) mapped by `LOHKAUS_OIDC_ROLE_MAP` (`admin:LohkausAdmins,analyst:LohkausAnalysts|Ops,viewer:*`; highest matching role wins; `*` matches everyone; empty map = claim values `admin` / `analyst` / `viewer` used as-is). No match -> `LOHKAUS_OIDC_DEFAULT_ROLE` (empty = no role -> 403).

Anonymous read access: with `LOHKAUS_OIDC_ANONYMOUS_ROLE=viewer` a request without credentials gets the `viewer` role (`kind: "anonymous"`, `authenticated: false` in `/api/v1/auth/me`) instead of `401`, so the UI opens without a sign-in screen and only changes need one (a change without credentials gets `401`). Empty (default) = every request needs credentials.

### Role matrix

| Request | viewer | analyst | admin |
|---|---|---|---|
| `GET` anything under `/api/v1` (flows, graph, inventory, policies, recommendations, exports, ...) | yes | yes | yes |
| `POST/PUT/PATCH` - imports (flows, servers), inventory edits (applications, endpoints, mappings), sources, policies, run recommendations / analyses / migration plans | - | yes | yes |
| `POST /api/v1/plans/compare` (read-only preview of an unsaved plan) | yes | yes | yes |
| `DELETE` anything | - | - | yes |
| `POST /api/v1/recommendations/{id}/approve` | - | - | yes |
| `POST /api/v1/summary/recalculate` | - | - | yes |
| `/api/v1/tokens`, `/api/v1/audit`, `/api/v1/settings*`, `/api/v1/ai/chat-links*` (any method) | - | - | yes |
| `POST/PATCH/DELETE /api/v1/egress/ranges*` (what counts as egress) | - | - | yes |
| `POST/PATCH/DELETE /api/v1/regions*` (region ranges are the organisation's address plan) | - | - | yes |
| `POST /api/v1/regions/migration`, `POST /api/v1/regions/migration.csv` (read-only migration preview) | yes | yes | yes |
| `POST /api/v1/regions/migration/plan` (saves a re-subnet plan) | - | yes | yes |

Implemented in `lohkaus/auth.py` (`required_role`) as one global FastAPI dependency, so new routers follow the same rules.

### API tokens (admin)
For exporters and scripts. Only the SHA-256 is stored; the value is shown once.
- `GET /api/v1/tokens[?include_revoked=true]` -> `[{"id", "name", "prefix", "role", "source_scope", "created_by", "created_at", "last_used_at", "revoked"}]`
- `POST /api/v1/tokens` `{"name": "fw-dc1 exporter", "role": "analyst", "source_scope": "fw-dc1"}` -> 201, same fields + `"token": "nfv_..."`. A token with `source_scope` may **only** call `POST /api/v1/flows/import*`, and only for that source: `source` must be the scope (or omitted/`default`, which is pinned to the scope); records with another per-record `source` -> 403 (JSON body) or counted as failed (file import). `role` must be analyst or admin for scoped tokens.
- `DELETE /api/v1/tokens/{id}` -> 204 (revoked; further use -> 401).

Use: `X-API-Key: nfv_...` or `Authorization: Bearer nfv_...`.

### Audit log (admin)
- `GET /api/v1/audit?action=&actor=&since=&limit=100&offset=0` -> `{"total", "items": [{"id", "at", "actor", "role", "action", "target", "details", "ip"}]}` newest first. `action` matches exactly or as prefix (`policies` matches `policies.create`).

Recorded actions: `flows.import` (target = source, details = format / received / imported / failed), `servers.import` (counts), `recommendation.approve`, `recommendation.chat_review`, `chat_link.create`, `chat_link.revoke`, `token.create`, `token.revoke`, `auth.login`, `auth.logout`, `auth.login_denied`, and every other successful write under `/api/v1` generically as `<resource>.<create|update|delete>` or `<resource>.<sub-action>` (e.g. `policies.create`, `endpoints.update`, `mappings.apply`, `recommendations.delete`; target = the id in the path).

### Recommendation approval
- `POST /api/v1/recommendations/{id}/approve` (admin) -> the recommendation with `approved_by` / `approved_at` set (idempotent; 409 if the run failed). `GET /api/v1/recommendations[/{id}]` include both fields (null when not approved).
