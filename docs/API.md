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
- `GET /api/v1/stats` -> `{"flows", "endpoints", "applications", "sources", "policies", "recommendations", "total_connections", "total_bytes", "unmapped_endpoints"}`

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

### Applications
- `GET /api/v1/applications` -> `[Application]` = `{id, name, description, owner, environment, criticality, zone, tags, endpoint_count}`
- `POST /api/v1/applications`, `GET|PATCH|DELETE /api/v1/applications/{id}`

### Endpoints
- `GET /api/v1/endpoints?application=&unmapped=true&q=&limit=&offset=` -> `{"total", "items": [Endpoint]}`, Endpoint = `{id, ip, hostname, application_id, application, current_subnet, external, tags, first_seen, last_seen}`
- `PATCH /api/v1/endpoints/{id}` `{application_id?, hostname?, current_subnet?, external?, tags?}`
- `POST /api/v1/endpoints/bulk-assign` `{ips: [..] | cidr: "10.0.0.0/24", application_id | application: name}` -> `{"updated": n}`

### CIDR mappings
- `GET|POST /api/v1/mappings`, `DELETE /api/v1/mappings/{id}`; Mapping = `{id, cidr, application_id, application, is_subnet, external, priority, description}`
- `POST /api/v1/mappings/apply?overwrite=false` -> `{"updated": n}`

### Graph (for visualization)
- `GET /api/v1/graph?level=application|endpoint&action=allow|deny|all&min_connections=0&source=&include_external=true`
  ```json
  {
    "level": "application",
    "nodes": [{"id": "app:web", "label": "web", "type": "application|endpoint|unmapped|external",
               "application": "web", "zone": "dmz", "subnet": "10.0.1.0/24", "endpoint_count": 3,
               "ip": null, "connections": 1234, "bytes": 5678}],
    "edges": [{"id": "app:web->app:db", "source": "app:web", "target": "app:db",
               "connections": 100, "bytes": 2000, "flow_count": 2, "actions": ["allow"],
               "services": [{"protocol": "tcp", "port": 5432, "connections": 100}]}]
  }
  ```
  At application level, endpoints without an app become nodes `ip:<addr>` with `type` `unmapped` (or `external`). Self-loops (intra-app traffic) are included as edges with `source == target`.

### Segmentation policies
- `GET|POST /api/v1/policies`, `GET|PATCH|DELETE /api/v1/policies/{id}`; Policy = `{id, name, kind, params, enabled, description}`. Kinds and params are documented on `models.SegmentationPolicy`. POST validates `kind` and `params`.

### Recommendations (subnet optimizer + AI)
- `POST /api/v1/recommendations` body:
  ```json
  {"name": "proposal 1", "base_cidr": "10.0.0.0/16", "level": "application",
   "max_hosts_per_subnet": 250, "min_prefix": 28, "headroom": 0.5,
   "use_ai": true, "include_deny": false, "min_connections": 0}
  ```
  -> Recommendation (201) `{id, name, status, params, result, error, created_at}`. Result:
  ```json
  {
    "subnets": [{"name": "dmz-web", "cidr": "10.0.0.0/26", "zone": "dmz", "applications": ["web"],
                 "endpoints": ["10.1.2.3"], "endpoint_count": 3, "rationale": "..."}],
    "assignments": {"web": "dmz-web"},
    "metrics": {"total_connections": 0, "intra_subnet_connections": 0, "inter_subnet_connections": 0,
                "crossing_ratio": 0.0, "baseline": {"crossing_ratio": 0.0, "subnet_count": 0} ,
                "subnet_count": 0, "firewall_rule_count": 0},
    "violations": [{"policy": "name", "kind": "deny_flow", "detail": "..."}],
    "firewall_rules": [{"id": 1, "name": "dmz-web_to_app-db_tcp_5432", "src_subnet": "dmz-web", "src_cidr": "10.0.0.0/26",
                        "dst_subnet": "app-db", "dst_cidr": "10.0.1.0/27", "protocol": "tcp", "port": 5432,
                        "action": "allow", "connections": 100, "applications": ["web->db"], "comment": "..."}],
    "ai": {"used": true, "model": "claude-opus-5-5", "summary": "...", "changes": ["..."], "error": null}
  }
  ```
- `GET /api/v1/recommendations` (list, without full result: `{id, name, status, created_at, metrics}`), `GET /api/v1/recommendations/{id}`, `DELETE /api/v1/recommendations/{id}`
- `GET /api/v1/recommendations/{id}/firewall-rules?format=json|csv|iptables|nftables|paloalto|fortigate|cisco-asa` -> rules in that syntax (text/plain except json/csv).

### UI
- `GET /` serves the single-page UI from `netflowviz/static/index.html`; static assets under `/static/`.
