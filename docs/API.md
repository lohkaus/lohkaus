# Netflow Visualizer API (v1)

Base path: `/api/v1`. JSON everywhere unless stated. Interactive docs: `/docs` (FastAPI OpenAPI).

If `NETFLOWVIZ_API_KEY` is set, every non-GET request needs header `X-API-Key: <key>`.

## Canonical flow record

Defined in `netflowviz/schemas.py` (`FlowRecord`). Field list (`CANONICAL_FIELDS`):

| field | type | notes |
|---|---|---|
| src_ip, dst_ip | string | **required**, IPv4 or IPv6 |
| src_port | int | informational |
| dst_port | int | null / -1 if not applicable |
| protocol | string or int | `tcp`, `udp`, `icmp` ... or IANA number; normalised to lowercase name |
| action | string | normalised to `allow` / `deny` / `unknown` (accept, permit, pass, built, close -> allow; drop, reject, block, deny -> deny) |
| connections | int | sessions represented by this record (default 1) |
| bytes, packets | int | default 0 |
| first_seen, last_seen, timestamp | ISO-8601 datetime | `timestamp` fills first/last_seen if those are missing |
| src_hostname, dst_hostname | string | stored on endpoint |
| src_app, dst_app | string | application name; app auto-created, endpoint mapped to it |
| src_zone, dst_zone | string | source firewall's zone names (informational) |
| device, rule, application_hint | string | informational |
| source | string | per-record source override |

Formats accepted for import and produced by export: `json` (array of records or `{"flows": [...]}`), `ndjson`, `csv` (header row = field names; unknown columns ignored).

## Endpoints

### Health / stats
- `GET /api/v1/health` -> `{"status": "ok", "version": "0.1.0"}`
- `GET /api/v1/stats` -> `{"flows", "endpoints", "applications", "sources", "policies", "recommendations", "total_connections", "total_bytes", "unmapped_endpoints", "zone_crossing_connections", "environment_crossing_connections", "zone_crossing_pairs", "environment_crossing_pairs"}`
  Crossing counts cover all actions and use the endpoints' effective zone / environment (see `/crossings`).

### Sources
- `GET /api/v1/sources` -> `[Source]` where Source = `{id, name, kind, description, created_at, flow_count}`
- `POST /api/v1/sources` `{name, kind?, description?}` -> Source (201)
- `DELETE /api/v1/sources/{id}` -> 204 (deletes its flows)

### Import / export
- `POST /api/v1/flows/import` body `ImportRequest` `{source, source_kind?, flows: [FlowRecord]}` -> `ImportResult` `{batch_id, source, received, imported, failed, errors[]}`
  Invalid records are skipped and reported; valid ones are imported (no all-or-nothing).
- `POST /api/v1/flows/import/file?source=<name>&source_kind=<kind>&format=csv|ndjson|json` multipart field `file` **or** raw request body. `format` defaults from file extension, then content sniffing. -> `ImportResult`
- `GET /api/v1/imports` -> recent ImportBatch list `[{id, source, format, received, imported, failed, errors, created_at}]`
- `GET /api/v1/flows/export?format=csv|ndjson|json&source=<name>` -> canonical records (aggregated rows, `connections` = count). Round-trips through import.
- `DELETE /api/v1/flows?confirm=true[&source=<name>]` -> `{"deleted": n}`

### Flows
- `GET /api/v1/flows?src=&dst=&ip=&port=&protocol=&action=&application=&source=&limit=100&offset=0&sort=connections|bytes|last_seen`
  -> `{"total": n, "items": [Flow]}`, Flow = `{id, source, src_ip, dst_ip, protocol, dst_port, action, connections, bytes, packets, first_seen, last_seen, device, rule, src_zone, dst_zone, application_hint, src_app, dst_app}`
  `ip` matches either side; `application` matches app name on either side.

### Server inventory
Import a server list (CMDB / VM inventory export) to give endpoints a name, server type, environment and security zone.
- `POST /api/v1/servers/import?format=csv|ndjson|json` multipart field `file` **or** raw body. `format` defaults from file extension, then content sniffing. JSON = array of records or `{"servers": [...]}`; NDJSON = one record per line.
  -> `{"received", "created", "updated", "failed", "errors": ["record N: reason", ...]}` (`created`/`updated` count endpoints, i.e. IPs; first 50 errors).

  | column | aliases (case-insensitive; spaces/dashes = `_`) | notes |
  |---|---|---|
  | `name` | hostname, host, server, server_name, fqdn, vm_name | stored as endpoint `hostname` |
  | `ip` | ip_address, address, ips, ipv4, ipv6, primary_ip | **required**; several IPs per row separated by `;`, `|`, `,` or spaces (JSON: list), or repeat the row |
  | `server_type` | type, role, server_role, kind | e.g. web, db, app, lb, vm, k8s-node |
  | `environment` | env, stage | e.g. prod, test, dev |
  | `zone` | security_zone, segment, sec_zone, network_zone | security zone |
  | `application` | app, app_name, application_name | created if missing; endpoint assigned to it |
  | `owner`, `description` | team / desc, comment, notes | stored in endpoint `tags` (`owner`, `description`); `owner` also fills an empty application owner |
  | `current_subnet` | subnet, network | CIDR, validated |
  | `tags` | labels | JSON object, or text `"pci;team=shop"` |

  Upsert by IP: only columns present (non-empty) in the row change the endpoint; later rows win for the same IP. New endpoints get CIDR mappings applied. Unknown columns are ignored.
- `GET /api/v1/servers/export?format=csv|json|ndjson` -> one record per endpoint: the columns above plus `external`, `effective_environment`, `effective_zone` (CSV `tags` as `k=v;flag`). Round-trips through import.
- CLI: `netflowviz import-servers FILE [--format csv|ndjson|json] [--db URL]` (alias `netflowviz servers`). Sample list: `python scripts/generate_sample_data.py --servers servers.csv`.

### Applications
- `GET /api/v1/applications` -> `[Application]` = `{id, name, description, owner, environment, criticality, zone, tags, endpoint_count}`
  `tags` is a JSON object (dict), e.g. `{"pci": true, "team": "shop"}`.
- `POST /api/v1/applications`, `GET|PATCH|DELETE /api/v1/applications/{id}`

### Endpoints
- `GET /api/v1/endpoints?application=&unmapped=true&q=&environment=&zone=&server_type=&limit=&offset=` -> `{"total", "items": [Endpoint]}`,
  Endpoint = `{id, ip, hostname, application_id, application, current_subnet, external, server_type, environment, zone, effective_environment, effective_zone, tags, first_seen, last_seen}`
  `environment`/`zone` are the endpoint's own values (from the server list or PATCH); **effective** values = endpoint value, else its application's value (else null). The `environment`/`zone` filters match effective values. `tags` is a JSON object (dict).
- `PATCH /api/v1/endpoints/{id}` `{application_id?, hostname?, current_subnet?, external?, server_type?, environment?, zone?, tags?}` (empty string / null clears an override so the app value is inherited again)
- `POST /api/v1/endpoints/bulk-assign` `{ips: [..] | cidr: "10.0.0.0/24", application_id | application: name}` -> `{"updated": n}`

### CIDR mappings
- `GET|POST /api/v1/mappings`, `DELETE /api/v1/mappings/{id}`; Mapping = `{id, cidr, application_id, application, is_subnet, external, priority, description}`
- `POST /api/v1/mappings/apply?overwrite=false` -> `{"updated": n}`

### Graph (for visualization)
- `GET /api/v1/graph?level=application|endpoint&action=allow|deny|all&min_connections=0&source=&include_external=true&crossing=&environment=&env_mode=either&zone=&zone_mode=either&applications=&app_mode=either&neighbors=true&group_by=`
  ```json
  {
    "level": "application",
    "nodes": [{"id": "app:web", "label": "web", "type": "application|endpoint|unmapped|external",
               "application": "web", "zone": "dmz", "environment": "prod", "server_type": "web",
               "subnet": "10.0.1.0/24", "endpoint_count": 3,
               "ip": null, "ips": ["10.0.1.5"], "connections": 1234, "bytes": 5678}],
    "edges": [{"id": "app:web->app:db", "source": "app:web", "target": "app:db",
               "connections": 100, "bytes": 2000, "flow_count": 2, "actions": ["allow"],
               "services": [{"protocol": "tcp", "port": 5432, "connections": 100}],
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

  **Aggregation** `group_by=zone|environment|subnet|application` (empty / `none` = off; `application` is the same as `level=application`, no group nodes). The member granularity is `level` (applications or endpoints). Members with a value for the key are collapsed into group nodes; members without a value (unmapped / external / unknown) stay individual nodes with their own edges to the groups:
  ```json
  {"id": "grp:zone:web", "label": "web", "type": "group", "group_by": "zone",
   "zone": "web", "environment": "prod", "subnet": "10.10.0.0/23", "server_type": "web",
   "member_count": 4, "endpoint_count": 15, "internal_connections": 470, "internal_bytes": 123456,
   "connections": 812, "bytes": 99999, "application": null, "ip": null,
   "ips": ["10.10.0.5"], "ips_truncated": false,
   "members": [{"id": "app:web-shop", "label": "web-shop", "type": "application", "application": "web-shop",
                "zone": "web", "environment": "prod", "subnet": "10.10.0.0/23", "endpoint_count": 4, "connections": 400}],
   "members_truncated": false}
  ```
  The grouping attribute equals the group value; the other attributes are the most common member value (plus `zones` / `environments` / `subnets` lists when members differ). `members` (sorted by traffic) and `ips` are capped at 200 entries. Traffic inside a group is reported as `internal_connections` / `internal_bytes`, never as a self-loop edge. Group edges sum `connections`, `bytes`, `flow_count` of their member edges, union `actions`, merge `services` (top 20), carry `member_edges` (count), `crosses_zone` / `crosses_environment` = true if any member edge crosses, `border_unknown` = some member edge has an unknown side and none crosses, and `src_zone` / `dst_zone` / `src_environment` / `dst_environment` when all member edges agree (else null). `min_connections` applies to the aggregated edges; groups without a remaining edge are kept when their `internal_connections` reach `min_connections` (min 1).

  **Response extras**: `group_by` (echo or null), `filters` (`{"environment": [...], "env_mode": "either", "zone": [...], "zone_mode": ..., "applications": [...], "app_mode": ..., "neighbors": true}`) and `available` — facets for pickers, computed from the flows in the `action` / `source` / `include_external` scope *before* the environment / zone / application filters, plus the inventory:
  ```json
  {"available": {"environments": [{"name": "prod", "endpoints": 91, "connections": 4959}],
                 "zones": [{"name": "dmz", "endpoints": 3, "connections": 1672}],
                 "applications": [{"name": "web-shop", "endpoints": 4, "connections": 812}]}}
  ```
  (`endpoints` = endpoints with that effective value; `connections` = connections of flows touching it, sorted by name.) Invalid `group_by` / modes return 422.

### Border crossings
- `GET /api/v1/crossings?type=zone|environment|any&action=allow|deny|unknown|all&source=&limit=200` (defaults `any`, `allow`)
  Traffic between different zones / environments, aggregated per (src, dst) pair, computed per flow on the endpoints' **effective** values (flows with an unknown side are counted in `unknown_connections`, never as crossings):
  ```json
  {"type": "any", "action": "allow", "total_connections": 24,
   "crossing_connections": {"zone": 10, "environment": 3}, "unknown_connections": {"zone": 2, "environment": 2},
   "rows": [{"kind": "zone", "src": "dmz", "dst": "app", "connections": 10, "bytes": 0, "flow_count": 1,
             "services": [{"protocol": "tcp", "port": 8080, "connections": 10}],
             "applications": ["web->api"], "application_pairs": 1}]}
  ```
  `rows` sorted by connections; `services` / `applications` = top 5 (`applications` are `src->dst` app names, hostname or IP for unmapped endpoints).

### Segmentation policies
- `GET|POST /api/v1/policies`, `GET|PATCH|DELETE /api/v1/policies/{id}`; Policy = `{id, name, kind, params, enabled, description}`. Kinds and params are documented on `models.SegmentationPolicy`. POST validates `kind` and `params`.
  Kinds: `zone_isolation {"zones": [...]}` ([] = all), `separate`/`together {"applications": [a, b, ...]}`, `max_hosts {"max_hosts": n}`, `deny_flow {"src_zone", "dst_zone"}`, `isolate_application {"application"}`, `environment_isolation {"environments": [...]}` ([] = all).
  `environment_isolation`: subnets never mix environments — nodes of each listed environment only share subnets with the same environment (nodes with other/unknown environments stay together, apart from every isolated one). The optimizer partition key becomes (environment-if-isolated, zone-if-isolated) and subnet names get the environment as prefix, e.g. `prod-dmz-web`. Graph nodes provide the (effective) environment.

### Recommendations (subnet optimizer + AI)
- `POST /api/v1/recommendations` body:
  ```json
  {"name": "proposal 1", "base_cidr": "10.0.0.0/16", "level": "application",
   "max_hosts_per_subnet": 250, "min_prefix": 28, "headroom": 0.5,
   "use_ai": true, "include_deny": false, "min_connections": 0, "ai_model": null}
  ```
  `ai_model` (optional) overrides `NETFLOWVIZ_AI_MODEL` for this run. The AI provider, base URL and API key are server-side configuration only.
  -> Recommendation (201) `{id, name, status, params, result, error, created_at}`. Result:
  ```json
  {
    "subnets": [{"name": "dmz-web", "cidr": "10.0.0.0/26", "zone": "dmz", "environment": "prod", "applications": ["web"],
                 "endpoints": ["10.1.2.3"], "endpoint_count": 3, "rationale": "..."}],
    "assignments": {"web": "dmz-web"},
    "metrics": {"total_connections": 0, "intra_subnet_connections": 0, "inter_subnet_connections": 0,
                "crossing_ratio": 0.0, "baseline": {"crossing_ratio": 0.0, "subnet_count": 0} ,
                "subnet_count": 0, "firewall_rule_count": 0},
    "violations": [{"policy": "name", "kind": "deny_flow", "detail": "..."}],
    "firewall_rules": [{"id": 1, "name": "dmz-web_to_app-db_tcp_5432", "src_subnet": "dmz-web", "src_cidr": "10.0.0.0/26",
                        "dst_subnet": "app-db", "dst_cidr": "10.0.1.0/27", "protocol": "tcp", "port": 5432,
                        "action": "allow", "connections": 100, "applications": ["web->db"], "comment": "..."}],
    "ai": {"used": true, "provider": "anthropic", "model": "claude-opus-5-5", "summary": "...", "changes": ["..."], "error": null}
  }
  ```
  `ai.provider` is `anthropic` or `openai` (OpenAI-compatible endpoint); `provider`/`model` are null when AI was not requested or is disabled. When `used` is false, `error` says why (missing credentials or model, unreachable endpoint, unparseable answer, ...) and the deterministic result is returned. For `openai`, `changes` may start with notes such as `endpoint does not support response_format 'schema'; fell back to 'json_object'`.
  Subnet `environment` = dominant environment of its members (null if unknown); `environments` is added when a subnet holds several. `notes` may report applications whose endpoints span isolated environments (use `level=endpoint` to separate them).
- `GET /api/v1/recommendations` (list, without full result: `{id, name, status, created_at, metrics}`), `GET /api/v1/recommendations/{id}`, `DELETE /api/v1/recommendations/{id}`
- `GET /api/v1/recommendations/{id}/firewall-rules?format=json|csv|iptables|nftables|paloalto|fortigate|cisco-asa` -> rules in that syntax (text/plain except json/csv).

### AI backend status
- `GET /api/v1/ai/status` -> which AI backend recommendations use. Never returns secrets; `base_url` is reduced to `scheme://host[:port]`.
  ```json
  {"enabled": true, "provider": "openai", "model": "llama3.1:70b", "base_url": "http://localhost:11434",
   "credentials_configured": false, "json_mode": "schema", "timeout": 300.0, "sdk_installed": true,
   "ready": true, "problems": []}
  ```
  `ready` is false when `problems` lists something blocking (AI disabled, SDK missing, model unset, no OpenAI key without a self-hosted base URL). For `anthropic`, `credentials_configured` only checks env vars; an `ant auth login` profile may still work.

### UI
- `GET /` serves the single-page UI from `netflowviz/static/index.html`; static assets under `/static/`.

### Schema upgrades
Tables are created with `create_all`; on startup `db.migrate()` additionally adds columns introduced later (currently `endpoints.server_type`, `endpoints.environment`, `endpoints.zone`) to existing SQLite / PostgreSQL databases. It is idempotent.
