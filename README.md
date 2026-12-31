# Lohkaus

**[Documentation](https://lohkaus.eu/) · [Live demo](https://demo.lohkaus.eu/) (read-only)**

> **About the name.** *Lohkaus* (say "LOH-kows") is Finnish for splitting something into blocks or segments. It comes from *lohko*, "block, segment", which is what the tool does to a network: it divides flat networks into segments based on the traffic that really flows between them.

Lohkaus shows the network flows between applications in an existing environment. It then recommends a subnet structure that keeps as much traffic as possible inside subnets while still meeting your segmentation requirements, and generates the firewall rules that design needs. An AI model can review and refine the recommendation. Map your address ranges to data centres and private or public cloud regions to see the traffic between them, and plan a migration to a new region that re-subnets what moves.

![Flow map with zone and environment border crossings highlighted](docs/screenshots/flow-map.png)

## How it works

```
 firewalls ──syslog──► syslog server ──► exporters/syslog_exporter ──┐
 routers / switches ──NetFlow/sFlow──► Akvorado (ClickHouse) ─────────┤
 cloud flow logs / CSV / any other source ────────────────────────────┤ canonical flow records
 server list (name, IP, type, environment, zone) ─────────────────────┤ (JSON / NDJSON / CSV)
                                                                      ▼
                                      ┌──────────────── lohkaus (FastAPI) ────────────────┐
                                      │ flow DB (SQLite / PostgreSQL)  ◄── REST API /api/v1   │
                                      │ graph builder ─► subnet optimizer ─► AI review        │
                                      │                     │                                 │
                                      │                     └─► firewall rules (7 formats)    │
                                      │ regions (DC / cloud) ─► region migration + re-subnet   │
                                      │ web UI (summary, flow map, inventory, recommendations) │
                                      └────────────────────────────────────────────────────────┘
```

* **Management summary** ([API](docs/API.md#management-summary), the UI front page). One page for managers and directors: how many segmentation requirements your network meets today (production by default, or another environment, or all) and how many the planned target (a re-subnet plan or a recommendation) would meet, each requirement side by side with what breaks it, what the target fixes or still leaves open, and the security posture of both (risky-port traffic across borders, blast radius, traffic crossing firewalls, rules needed). Hygiene of all environments from the other views (inventory coverage, high-risk hosts, internet exposure, unapproved egress, overly broad firewall rules) sits below. The page prints cleanly for a report.

  ![Management summary: the current network vs the planned target](docs/screenshots/summary.png)
* **Generic flow database and API.** Every source is converted into one [canonical flow record](docs/API.md#canonical-flow-record). Only `src_ip` and `dst_ip` are required. Each flow (src, dst, protocol, port, action) is stored once with when it was first and last seen, whichever sources saw it; importing it again only updates last seen. Traffic volumes and connection counts are not kept. Endpoints are mapped to applications from app hints in the flows, from CIDR mapping rules, or from an imported server list.
* **Visualization.** An interactive map at application or endpoint level. Nodes can be coloured or grouped by zone, environment or current subnet. Connections that cross **security zone** or **environment** borders are highlighted, and there is a border-crossings table. You can filter by environment, zone or selected applications (with or without their neighbours). Group view collapses each zone, environment or subnet into one node, so only group-to-group connections are drawn; servers without a group stay as individual nodes. You can expand a group to drill into it. On busy maps the smallest connections are hidden until you click "show". Infrastructure servers (Active Directory, DNS, monitoring, backup, jump hosts...) are hidden by default, so application traffic stands out; "Infra servers: Show" brings them back.
* **Subnet recommendation.** Hard segmentation requirements are applied first: zone isolation, environment isolation, apps kept together or apart, isolated apps, apps marked as requiring a dedicated zone, max hosts per subnet, denied zone pairs, and **deny-first boundaries** by label (for example "no RDP / SMB / WinRM between environments" or "prod never talks to dev"; the two sides never share a subnet, covered traffic gets no allow rule, and the exported rulebase starts with explicit deny rules). Within those limits, apps are grouped to minimise traffic crossing subnets. Address blocks are then allocated from your base range, with each zone kept contiguous so it can be summarised. An LLM then reviews the proposal: the Anthropic API (default) or any OpenAI-compatible model, including self-hosted ones (see [AI backends](#ai-backends)). It can propose moves between subnets, names and rationales. Every move is checked against the hard constraints, and the AI version is only kept if cross-subnet traffic doesn't get worse. If no API credentials are configured, the deterministic result is used.

  ![Deny-first boundary: no RDP / SMB / WinRM / SSH between environments](docs/screenshots/boundary-policy.png)
* **Labels** ([API](docs/API.md#labels), UI "Inventory → Labels"). Besides the built-in application, environment, zone and server type, endpoints carry any key/value labels (`role`, `tier`, `location`, `owner`...). Labels come from server lists, exports of any CMDB (CSV, JSON or ServiceNow Table API answers; extra columns become labels, and servers missing from the inventory can be created), by hand, or from suggestions: host name conventions (built-in tokens such as `prd` → `env=prod` and `web01` → `role=web`, or your own regex with named groups) and traffic (an unmapped server that talks mostly to one application). Endpoints can be filtered by label, and firewall rules also export as a **label-based policy** (consumers and providers by application label instead of CIDR), so the rules survive re-addressing. A synthetic ServiceNow export for the demo data is in `tests/fixtures/labels/`.

  ![Labels: built-in fields, CMDB labels and host name suggestions](docs/screenshots/labels.png)
* **Core services** ([API](docs/API.md#core-services), UI "Inventory → Core services"). DNS, Active Directory / LDAP, NTP, logging, monitoring, backup, patching, proxies and jump hosts are found from their fan-in (or fan-out) on well-known ports. Instead of pulling every application into one big group, they get shared-services subnets, and each of their services gets one broad-but-explicit rule from every internal subnet rather than one rule per subnet. Detections can be confirmed, rejected or added by hand, also per server in Inventory → Endpoints. Active Directory ports, DNS and SMB included, are only allowed to domain controllers of the client's own domain; an endpoint's domain comes from its host name, a server list or CMDB, or is set by hand. SQL servers are recognised by the default ports and static ports an admin adds, keep one rule per client subnet, and may connect to application servers for MSDTC (tcp/135 and the dynamic RPC range an admin sets per environment). File servers, CI/CD agents, security scanners and VPN gateways are only marked by hand. The flow map hides core services by default, together with servers of type `infra`; a node's panel on the map marks or unmarks it.

  ![Core services detected from fan-in on well-known ports](docs/screenshots/core-services.png)
* **User-driven re-subnetting** ([API](docs/API.md#subnet-plans-user-driven-re-subnetting), UI "Re-subnet"). Design your own layout: start from today's subnets or from a recommendation, create subnets and move applications into them, or expand an application and move single servers (the rest follow their application); anything you don't move stays where it is, and new subnets get CIDRs that don't clash with today's. The plan is evaluated live, side by side with the current subnets and a recommendation, on the same endpoint-level flows: crossing traffic, firewall rules needed, subnet pairs, requirement violations and endpoints re-addressed, three subnet-traffic graphs, and a per application pair table showing whether each flow stays inside a subnet or crosses (and between which subnets) in each layout. The plan's firewall rules export in the same seven formats.
* **Regions and cloud migration** ([API](docs/API.md#regions-data-centres-private-and-public-cloud), UI "Regions"). Admins map address ranges, private (RFC 1918) or public, to on-premises data centres, private clouds (VMware, OpenStack...) and public cloud regions (Azure, AWS, GCP...); the most specific range wins, so a /24 carved out of a data centre's /16 can belong to a cloud region. You see endpoints, applications and subnets per region, the traffic between regions, and applications or subnets that span regions. Imported servers count even before they appear in any flow, and the Inventory shows each endpoint's region. **Import subnets** takes a CSV or JSON list of subnets with their environment and region (e.g. from an IPAM), lists them per region and gives the servers in them that environment. Servers outside every range are listed with the networks they are in, so you can see which ranges are missing. The **migration** planner moves a source region, applications or single servers into a target region and **refactors their subnets on the way**: new subnets are carved from the target region's ranges around what already uses them, either keeping today's grouping (re-addressed and right-sized), consolidating into one subnet per environment + zone, or adopting a recommendation's traffic-based design. You get a per-server address plan with proposed new IPs (respecting the addresses Azure and AWS reserve), how cross-region traffic changes, the dependencies left behind in the old region and which applications to consider moving along. One click saves the result as a re-subnet plan, so it can be refined and turned into firewall rules; the address plan exports as CSV.

  ![Regions: data centres and cloud regions by address range](docs/screenshots/regions.png)

  ![Region migration: new subnets in Azure, dependencies left behind](docs/screenshots/region-migration.png)
* **Firewall rules** for the target design are exported as JSON, CSV, iptables, nftables, Palo Alto (set commands), FortiGate, Cisco ASA or a label-based policy (JSON), or as an [Aerleon](docs/INTEGRATIONS.md#aerleon-policy-export) policy that `aclgen` turns into configs for Cisco IOS / NX-OS / IOS XR, Juniper, Arista, Nokia SR Linux, SONiC, OpenConfig, NSX-T, PF, nftables, Windows and more.
* **Rule analysis of existing firewalls** ([API](docs/API.md#rule-analysis-existing-rulesets), UI "Rule analysis"). Import today's ruleset (PAN-OS set commands or XML, FortiGate, Cisco ASA, iptables-save, `nft list ruleset`, NVIDIA/Mellanox switch ACLs from Onyx or Cumulus Linux, VMware NSX distributed / gateway firewall rules from the Policy API, Azure Firewall policies from an ARM export or the `az` CLI; objects and groups are resolved) and compare it with the observed flows: hits per rule (the `rule` name in flow logs counts directly, first-match evaluation otherwise), unused rules, overly broad rules (any/any, large port ranges, /16+ destinations) with the traffic that really uses them and a suggested tightened rule, shadowed rules (redundant or conflicting), denied flows that may indicate breakage, and allowed flows no rule permits. Findings export as CSV. Synthetic sample configs for the demo data are in `tests/fixtures/rulesets/`.
* **Phased migration plan** from today's addressing to the proposed subnets ([API](docs/API.md#migration-plan)). Wave 0 prepares the new subnets and target rules. Applications then move in waves, lowest risk first, with coupled apps and `together` groups moving together and shared infrastructure last. Each wave lists the temporary firewall rules it needs (new subnet ↔ old addresses of peers that haven't moved), which earlier rules can be removed, pre-checks, rollback notes and blast radius. A final cleanup wave removes legacy rules and decommissions the old subnets. A validator checks that every observed flow stays permitted in every intermediate state; `deny_flow` traffic gets no temporary rule. An optional AI review may reorder the waves; its order is used only if it passes validation and doesn't add more than 10% temporary rules. Export as Markdown or CSV.
* **Load balancers and reverse proxies** ([API](docs/API.md#load-balancers--reverse-proxies), UI "Load balancers"). Import Citrix NetScaler `ns.conf`, F5 BIG-IP (`bigip.conf`, iControl REST JSON or AS3), NSX Advanced Load Balancer (Avi) or Azure Load Balancer / Application Gateway / Front Door configurations. Content switching and routing rules, LTM policies, iRules, listeners and DNS records in the config give a **DNS name → VIP → backend** map (for example `shop.example.com` → `172.16.10.10:443` → `cs_www_https` → `lb_shop` → six web servers on 8080, and `/api/*` on the same name to the API gateway). The observed flows are matched to both legs of each virtual server: client → VIP and SNAT address → pool member, joined into end-to-end client → application rows. You also get firewall rules for both legs, idle virtual servers and members, traffic to VIPs on ports nothing listens on, and VIPs that serve one application. One click writes the names to the DNS evidence used by the egress view, tags VIP / SNAT / member endpoints and maps single-application VIPs to their application.

  ![Load balancers view](docs/screenshots/load-balancers.png)
* **Risk scoring** ([API](docs/API.md#risk-scoring), UI "Risk"). Ransomware-risky ports (SMB, RDP, WinRM, SSH, Telnet, RPC, NetBIOS, VNC, FTP) that cross an environment, zone or subnet border, or are reached from the internet, are listed and scored. Filter them by what they cross; those that only change subnet inside one zone are hidden by default. "Hide infra servers" leaves out the flows of jump hosts, monitoring and other infrastructure. Import a **Tenable / Nessus** or **Qualys** CSV (or a generic CSV / JSON) to weight them by the destination's CVSS and to score every host (vulnerabilities, lateral exposure, internet exposure). The **blast radius** view shows what a compromised host could reach directly and by lateral movement on risky ports, today and under a recommendation's target rules; recommendations report the mean lateral-movement reach before and after. A synthetic Tenable scan for the demo data is in `tests/fixtures/vulns/`.

  ![Risk: ransomware-risky ports crossing borders, weighted by CVSS](docs/screenshots/risk.png)

  ![Blast radius of a compromised host, today vs a recommendation](docs/screenshots/blast-radius.png)
* **Internet exposure** ([API](docs/API.md#internet-exposure), UI "Internet exposure"). Import what the internet sees on your public addresses: open ports, host names, CPEs and known CVEs from **Shodan InternetDB**; a **scan** of HTTP / HTTPS ports without a host name (no `Host` header and no SNI, or `Host: <ip>`) from the bundled `scripts/exposure_scan.py`, `httpx -json` or `nmap -oX`; and the **public DNS names** DNSDumpster knows (API JSON, CSV or a name list). The server can also fetch InternetDB and DNSDumpster itself when you turn that on. Every public `ip:port` is mapped to the load balancer rule that serves it automatically: through NAT entries, VIPs that are public themselves, or NAT inferred from public names that host rules of a VIP answer for. You see which services hand out content to requests without a known host name and which default pool answers them, open ports no load balancer rule covers (SSH, RDP and databases flagged), disabled virtual servers whose port still answers, certificate names that are not in public DNS, public names that fall through to a default pool, and which names in load balancer rules are publicly known. Each known CVE links to its NVD description and can be marked solved or risk accepted (with a reason); who marked it and when is kept and audited. Findings, services and vulnerabilities export as CSV.

  ![Internet exposure view](docs/screenshots/internet-exposure.png)
* **Internet egress by FQDN** ([API](docs/API.md#internet-egress-fqdn), UI "Internet egress", can be turned off with `LOHKAUS_EGRESS_ENABLED=0`). Admins define the organisation's own address space (`internal` ranges; private addresses always count as internal) and `managed` ranges (partner, cloud or own public networks that should get the same treatment). Every connection leaving them is shown by destination **name**: from TLS SNI / HTTP Host / proxy / URL fields in the logs (`dst_fqdn`, `url`, also FQDN-only records without an IP), or from DNS evidence for flows that only have an IP. CDN addresses shared by many names are listed, never guessed. Every destination gets a **category** (a built-in list of well-known services such as Microsoft 365, OS updates, package registries, file sharing or paste sites, plus your own entries, which win) that you can filter on and use in allowlist rules (`category:file-sharing`). Each application's destinations are checked against an allowlist (`host`, `*.domain`, IP / CIDR, ports, scope, allow or deny) with new, unnamed, non-web-port and firewall-blocked destinations flagged; one click approves a destination. The allowlist exports as Azure Firewall application / network rules, Palo Alto URL categories and FQDN objects, FortiGate FQDN addresses or a Squid allowlist.

  ![Internet egress view](docs/screenshots/egress.png)
* **Akvorado as a flow source** ([docs](docs/INTEGRATIONS.md#akvorado-as-a-flow-source)). If you run [Akvorado](https://github.com/akvorado/akvorado) for NetFlow / IPFIX / sFlow, point `LOHKAUS_AKVORADO_CLICKHOUSE_URL` at its ClickHouse and import from the UI, the API or `lohkaus import-akvorado` (cron friendly, incremental). Replies are folded into their requests. Sampled data can miss rare flows, so keep firewall logs as a source before generating rules. Our applications, zones and environments are also served as an Akvorado `network-sources` feed.
* **PowerShell module** ([powershell/](powershell/README.md), also manages the internet egress ranges, allowlist and categories, and imports internet exposure data) for Windows PowerShell 5.1 and PowerShell 7+: import flows and server lists from files or from any objects in the pipeline, import firewall rulesets and load balancer configs, and export flows, the inventory, firewall rules, migration plans and rule analysis findings to files or as objects.
* **Syslog exporters** ([exporters/](exporters/README.md)) are standard-library Python only. They parse Palo Alto, FortiGate, Cisco ASA/FTD, Check Point, Juniper SRX, VMware NSX distributed firewall (`dfwpktlogs`), Azure Firewall diagnostic logs, Squid proxy access logs, pfSense/OPNsense, iptables/nftables (also Cumulus Linux ACL `LOG` lines), CEF/LEEF and generic key=value logs. Destination host names (SNI / HTTP Host, FortiGate `hostname`, PAN-OS URL logs, Azure Firewall application rules, Squid, CEF `dhost` / `request`, key=value `sni` / `http_host` / `url`) are passed on as `dst_fqdn` for the egress view. Output is canonical files, or batches pushed to the API, with resume state for cron runs or a follow mode.

## Quick start

```sh
pip install -e ".[ai]"            # Python 3.10+; [ai]=Anthropic, [openai]=OpenAI-compatible, [ai-all]=both, none=no AI
lohkaus sample                 # load a synthetic demo environment (optional)
lohkaus serve --port 8000      # UI at http://localhost:8000, API docs at /docs
```

Import your own data:

```sh
lohkaus import flows.csv --source fw-dc1 --kind paloalto
lohkaus import-akvorado --clickhouse-url http://clickhouse:8123   # flows from Akvorado
lohkaus import-servers servers.csv          # name, ip, server_type, environment, zone, application
# or over HTTP
curl -F file=@flows.csv "http://localhost:8000/api/v1/flows/import/file?source=fw-dc1"
cat aria-export/*/*.jsonl.gz | curl --data-binary @- "http://localhost:8000/api/v1/flows/import/file?source=nsx-dfw&source_kind=nsx"   # raw NSX logs, see docs/INTEGRATIONS.md
curl -F file=@servers.csv http://localhost:8000/api/v1/servers/import
```

Or from PowerShell (Windows PowerShell 5.1 or PowerShell 7+, see [powershell/README.md](powershell/README.md)):

```powershell
Import-Module ./powershell/Lohkaus
Connect-Lohkaus http://localhost:8000
Import-NfvFlow -Path flows.csv -Source fw-dc1 -SourceKind paloalto
Import-NfvServer -Path servers.csv
Export-NfvFlow -Path backup.ndjson
```

Export from syslog servers (see [exporters/README.md](exporters/README.md)):

```sh
cd exporters
python3 -m syslog_exporter '/var/log/firewalls/*.log' --state /var/lib/lohkaus/exporter.state \
    --api-url http://lohkaus:8000 --source fw-dc1
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LOHKAUS_DATABASE_URL` | `sqlite:///./lohkaus.db` | SQLAlchemy URL: SQLite, PostgreSQL (`postgresql+psycopg://user:pw@host/lohkaus`) or SQL Server (`mssql+pyodbc://user:pw@host:1433/lohkaus?driver=ODBC+Driver+18+for+SQL+Server&TrustServerCertificate=yes`). See [Databases](#databases) |
| `LOHKAUS_API_KEY` | empty | Legacy shared key. `none` auth mode: if set, all write requests need the header `X-API-Key`. Accepted as an admin-equivalent key in every mode. See [Authentication](#authentication) |
| `LOHKAUS_CORS_ORIGINS` | empty | Comma-separated browser origins allowed to call the API cross-origin. Empty = same-origin only |
| `LOHKAUS_AUTH_MODE` | `none` | `none` (reads open) or `oidc` (OIDC login, roles viewer / analyst / admin, reads need auth unless `LOHKAUS_OIDC_ANONYMOUS_ROLE=viewer`) |
| `LOHKAUS_OIDC_ISSUER` | | oidc: issuer URL (discovery via `/.well-known/openid-configuration`) |
| `LOHKAUS_OIDC_CLIENT_ID` / `LOHKAUS_OIDC_CLIENT_SECRET` | | oidc: client; the secret is optional for public (PKCE-only) clients |
| `LOHKAUS_OIDC_SCOPES` | `openid profile email` | oidc: requested scopes |
| `LOHKAUS_OIDC_AUDIENCE` | client id | oidc: accepted `aud` values of bearer tokens (comma separated), e.g. `api://lohkaus` |
| `LOHKAUS_OIDC_ROLES_CLAIM` | `roles` | oidc: claim with roles / groups; dotted for nested claims (`realm_access.roles`), or `groups` |
| `LOHKAUS_OIDC_ROLE_MAP` | empty (claim values `admin`/`analyst`/`viewer` as-is) | oidc: `admin:LohkausAdmins,analyst:LohkausAnalysts\|Ops,viewer:*` |
| `LOHKAUS_OIDC_DEFAULT_ROLE` | empty (= 403) | oidc: role for users matching no mapping |
| `LOHKAUS_OIDC_ANONYMOUS_ROLE` | empty (= sign-in required) | oidc: role for visitors who have not signed in. `viewer` = anyone can read without signing in; signing in is only needed to change things (`analyst` is also accepted) |
| `LOHKAUS_SESSION_SECRET` | | oidc: **required**, random string used to sign session cookies |
| `LOHKAUS_SESSION_MAX_AGE` | `28800` | oidc: session lifetime in seconds |
| `LOHKAUS_PUBLIC_URL` | request URL | External base URL; redirect URI = `<url>/auth/callback`; https makes cookies `Secure` |
| `LOHKAUS_READ_ONLY` | `0` | `1` = read-only server (public demo): every request that would change data gets 403 and the UI treats every visitor as a viewer |
| `LOHKAUS_SUMMARY_AUTO` | `0` | The management summary is calculated in the background, in its own process, when an admin presses Recalculate (or `lohkaus summary` runs, e.g. from cron). `1` = also by itself, when imports have finished and the data has changed enough, or when the requirements or the planned target change |
| `LOHKAUS_SUMMARY_MIN_CHANGE` | `5` | Percent of flows or endpoints that must be new or gone before the summary is calculated again by itself (with `LOHKAUS_SUMMARY_AUTO=1`) |
| `LOHKAUS_EGRESS_ENABLED` | `1` | Set to `0` to hide the Internet egress view and its `/api/v1/egress` API |
| `LOHKAUS_EXPOSURE_FETCH` | `0` | Set to `1` to let the Internet exposure view fetch Shodan InternetDB and DNSDumpster data itself (sends your public addresses / domain to those services) |
| `LOHKAUS_DNSDUMPSTER_API_KEY` | empty | DNSDumpster API key for the fetch; `LOHKAUS_INTERNETDB_URL` / `LOHKAUS_DNSDUMPSTER_URL` override the service URLs |
| `LOHKAUS_AKVORADO_CLICKHOUSE_URL` | empty | Akvorado's ClickHouse HTTP URL (e.g. `http://clickhouse:8123`) to import flows from; `_USER`, `_PASSWORD`, `_DATABASE` (default `default`) set the read-only login. See [Integrations](docs/INTEGRATIONS.md) |
| `LOHKAUS_AI_ENABLED` | `1` | Set to `0` to never call the AI |
| `LOHKAUS_AI_PROVIDER` | `anthropic` | `anthropic` (Anthropic API) or `openai` (any OpenAI-compatible Chat Completions endpoint: OpenAI, Azure OpenAI, vLLM, Ollama, LM Studio, LocalAI, llama.cpp server, LiteLLM) |
| `LOHKAUS_AI_MODEL` | `claude-opus-5-5` (anthropic); `OPENAI_MODEL` or unset (openai) | Model used for recommendation review. Required for `openai`: if unset, AI is skipped with a message asking you to set it. Can be overridden per run with `ai_model` in the recommendation request |
| `LOHKAUS_AI_BASE_URL` | SDK default | API base URL, e.g. `http://localhost:11434/v1` (Ollama), `http://vllm:8000/v1` |
| `LOHKAUS_AI_API_KEY` | empty | API key. Falls back to `OPENAI_API_KEY` (openai) or `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` / `ant auth login` profile (anthropic). For a self-hosted server without auth leave it empty; a placeholder key is sent |
| `LOHKAUS_AI_TIMEOUT` | `300` | Request timeout in seconds (local models can be slow) |
| `LOHKAUS_AI_JSON_MODE` | `schema` | openai only: `schema` (strict `response_format` JSON schema), `json_object`, or `none` (JSON requested in the prompt only, then extracted from the answer, code fences allowed). With `schema`, if the server rejects `response_format` the request is retried with `json_object`, then `none` |

Provider, base URL and key are server-side settings only; the API never accepts them. `GET /api/v1/ai/status` shows the active backend (no secrets).

### AI backends

The prompt, the JSON response schema, validation, the hard-constraint check and the "crossing must not get worse" rule are the same for every backend. Only the transport differs.

```sh
# Anthropic (default)
pip install -e ".[ai]"
export ANTHROPIC_API_KEY=sk-ant-...

# OpenAI
pip install -e ".[openai]"
export LOHKAUS_AI_PROVIDER=openai LOHKAUS_AI_MODEL=gpt-4o OPENAI_API_KEY=sk-...

# Azure OpenAI (v1 API; the model is your deployment name)
export LOHKAUS_AI_PROVIDER=openai LOHKAUS_AI_MODEL=my-gpt4o-deployment \
       LOHKAUS_AI_BASE_URL=https://my-resource.openai.azure.com/openai/v1/ LOHKAUS_AI_API_KEY=<azure key>

# Ollama (self-hosted, no key)
export LOHKAUS_AI_PROVIDER=openai LOHKAUS_AI_MODEL=llama3.1:70b \
       LOHKAUS_AI_BASE_URL=http://localhost:11434/v1

# vLLM (self-hosted; key only if started with --api-key)
export LOHKAUS_AI_PROVIDER=openai LOHKAUS_AI_MODEL=Qwen/Qwen2.5-72B-Instruct \
       LOHKAUS_AI_BASE_URL=http://vllm:8000/v1 LOHKAUS_AI_API_KEY=token-abc

# Older or minimal servers without response_format support
export LOHKAUS_AI_JSON_MODE=none
```

Small local models often give poor or invalid proposals. That is safe: unparseable answers and moves that break a constraint or increase crossing traffic are rejected, and the deterministic result is kept. The `ai` block of each recommendation reports `provider`, `model`, the changes applied and any error.

### Review in an AI chat or coding agent (no API key)

An AI chat app or coding agent can also review a recommendation, with no AI API key on the server. Open a recommendation and choose **✦ Review in AI chat**.

* **MCP link (admin).** Creates a short-lived link (30 minutes to 24 hours, revocable under Admin → AI chat links) to Lohkaus's remote MCP endpoint. The link can only read the review context and recommendations and submit reviews. Add it to your client and ask *"Review the Lohkaus subnet recommendation with the lohkaus tools and submit your review."* The model reads the same summary the API-key review sends, and its review goes through the same checks: moves that break a hard constraint are rejected, and all moves are reverted if cross-subnet traffic would grow past the tolerance. The result is saved as a new recommendation.

  ```toml
  # Codex: ~/.codex/config.toml
  [mcp_servers.lohkaus]
  url = "https://lohkaus.example.com/mcp/t/lhc_..."
  ```
  ```json
  // OpenCode: opencode.json
  {"mcp": {"lohkaus": {"type": "remote", "url": "https://lohkaus.example.com/mcp/t/lhc_...", "oauth": false}}}
  ```
  Chat apps with custom MCP connectors: add the link as a connector. Any other MCP client that speaks Streamable HTTP can use `https://<host>/mcp` with `Authorization: Bearer lhc_...`. The endpoint supports both the current MCP revision (2026-07-28, stateless) and older clients that start with `initialize`.

  **Private networks:** a web chat app connects from its provider's servers, so it needs a URL reachable from the internet. A coding agent (Codex, OpenCode, ...) connects from the machine it runs on, so inside your network an internal `http://` URL works and the review is still pushed back to Lohkaus. Set `LOHKAUS_PUBLIC_URL` if the links should use another host name than the one the browser uses.
* **Copy and paste.** For a chat that can't reach the server at all: **Copy prompt**, paste it into any AI chat, then paste the JSON answer back into the dialog.

## Databases

| Database | URL | Install |
|---|---|---|
| SQLite (default) | `sqlite:///./lohkaus.db` | built in; fine for a single instance and millions of flows |
| PostgreSQL | `postgresql+psycopg://user:pw@host:5432/lohkaus` | `pip install -e ".[postgres]"` |
| Microsoft SQL Server / Azure SQL | `mssql+pyodbc://user:pw@host:1433/lohkaus?driver=ODBC+Driver+18+for+SQL+Server&TrustServerCertificate=yes` | `pip install -e ".[mssql]"` (pyodbc) **plus** the [Microsoft ODBC Driver 18 for SQL Server](https://learn.microsoft.com/sql/connect/odbc/download-odbc-driver-for-sql-server) (`msodbcsql18` package on Linux) |
| SQL Server via pymssql | `mssql+pymssql://user:pw@host:1433/lohkaus` | `pip install pymssql` (no ODBC driver needed) |

Create the empty database first (`CREATE DATABASE lohkaus`); tables are created on start and later columns are added automatically (`ALTER TABLE .. ADD ..`). On SQL Server, drop `TrustServerCertificate=yes` once the server has a trusted certificate; for Entra ID authentication add `&Authentication=ActiveDirectoryMsi` (or `ActiveDirectoryPassword`) to the URL. Special characters in the password must be URL-encoded. Queries are kept portable: IN-lists are chunked below SQL Server's 2100-parameter limit or sent as JSON (`OPENJSON`, SQL Server 2016 or later), no row-value `IN`, booleans compared with `= 1`, paging always ordered (`tests/test_mssql_compat.py` compiles the schema and key statements for SQL Server).

## Authentication

Off by default (`LOHKAUS_AUTH_MODE=none`): reads are open and `LOHKAUS_API_KEY`, when set, protects writes, as in earlier versions.

With `LOHKAUS_AUTH_MODE=oidc` the UI shows a sign-in screen (OIDC authorization code flow with PKCE against your IdP) and every API call needs a session, an IdP bearer token or an API token. `pip install -e ".[auth]"` (PyJWT). Roles:

* **viewer** - read everything
* **analyst** - + imports, inventory edits, policies, run recommendations / analyses / migration plans
* **admin** - + deletes, recommendation approval, API tokens, audit log

The full role matrix is in [docs/API.md](docs/API.md#role-matrix). Imports, policy / inventory changes, approvals, token changes and logins are written to an audit log (Admin view, `GET /api/v1/audit`).

**Microsoft Entra ID** - register an app (Web platform, redirect URI `https://lohkaus.example.com/auth/callback`), create a client secret, define app roles `LohkausAdmins` / `LohkausAnalysts` / `LohkausViewers` and assign users or groups:

```sh
LOHKAUS_AUTH_MODE=oidc
LOHKAUS_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
LOHKAUS_OIDC_CLIENT_ID=<application-id>
LOHKAUS_OIDC_CLIENT_SECRET=<secret>
LOHKAUS_OIDC_ROLES_CLAIM=roles
LOHKAUS_OIDC_ROLE_MAP=admin:LohkausAdmins,analyst:LohkausAnalysts,viewer:LohkausViewers
LOHKAUS_OIDC_AUDIENCE=<application-id>,api://<application-id>   # to accept access tokens from scripts
LOHKAUS_SESSION_SECRET=$(openssl rand -hex 32)
LOHKAUS_PUBLIC_URL=https://lohkaus.example.com
```

**Keycloak** - create a confidential (or public + PKCE) OpenID Connect client with valid redirect URI `https://lohkaus.example.com/auth/callback` and realm roles `netflow-admin`, `netflow-analyst`:

```sh
LOHKAUS_AUTH_MODE=oidc
LOHKAUS_OIDC_ISSUER=https://keycloak.example.com/realms/corp
LOHKAUS_OIDC_CLIENT_ID=lohkaus
LOHKAUS_OIDC_CLIENT_SECRET=<secret>             # omit for a public client
LOHKAUS_OIDC_ROLES_CLAIM=realm_access.roles     # or "groups" with a group-membership mapper
LOHKAUS_OIDC_ROLE_MAP=admin:netflow-admin,analyst:netflow-analyst,viewer:*
LOHKAUS_SESSION_SECRET=$(openssl rand -hex 32)
LOHKAUS_PUBLIC_URL=https://lohkaus.example.com
```

Any other OIDC provider (Okta, Auth0, Authentik, Dex, Google) works the same way: issuer, client and the claim that carries roles or groups.

**Exporters and scripts** use API tokens: Admin view -> *API tokens* (or `POST /api/v1/tokens`). A token scoped to a source may only import flows into that source, e.g. one token per firewall:

```sh
curl -X POST -H "X-API-Key: $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name": "fw-dc1 exporter", "role": "analyst", "source_scope": "fw-dc1"}' http://localhost:8000/api/v1/tokens
python3 -m syslog_exporter ... --source fw-dc1 --api-key nfv_...      # sent as X-API-Key
```

`LOHKAUS_API_KEY` keeps working in both modes as an admin-equivalent key (a warning is logged in `oidc` mode); prefer scoped tokens.

## Docker

Released images are published to `ghcr.io/lohkaus/lohkaus` (tags `latest`, `0.9`, `0.9.33`, for linux/amd64 and linux/arm64). Each [GitHub release](https://github.com/lohkaus/lohkaus/releases) ships a `docker-compose.yml` pinned to its image, the Swarm stack and the syslog exporter `.pyz`. To publish a release, push a `vX.Y.Z` tag (see `.github/workflows/release.yml`).

The image includes the SQLite, PostgreSQL and SQL Server (ODBC Driver 18) drivers, both AI providers and OIDC support. Every `LOHKAUS_*`, `ANTHROPIC_*` and `OPENAI_*` setting can also be read from a file by setting `<NAME>_FILE`, for example from Docker secrets: `LOHKAUS_DATABASE_URL_FILE=/run/secrets/lohkaus_db_url`. The file wins over a plain `<NAME>` value (the image itself sets `LOHKAUS_DATABASE_URL` to SQLite in `/data`), and a file that cannot be read stops startup instead of falling back to SQLite.

The container runs as non-root UID 10001 (GID 0) and needs no Linux capabilities, so `--cap-drop ALL --security-opt no-new-privileges` (or `cap_drop: [ALL]` in Compose and Swarm) works. Any UID with GID 0 can write the SQLite database in `/data`, for example `--user 12345:0` or OpenShift.

### Local: docker compose (app + SQL Server 2022)

```sh
cp deploy/compose/.env.example .env        # set MSSQL_SA_PASSWORD, optional AI keys
docker compose up -d --build               # SQL Server, one-shot database creation, app
docker compose exec app lohkaus sample  # optional demo data
# UI: http://localhost:8000
```

SQL Server needs about 2 GB of RAM. To run only the app on SQLite instead, use `docker compose -f docker-compose.yml -f deploy/compose/sqlite.override.yml up -d --build app`.

### Docker Swarm (external SQL Server)

[deploy/swarm/stack.yml](deploy/swarm/stack.yml) runs 2 app replicas with rolling, start-first updates. It does not deploy SQL Server: the app connects to your existing SQL Server through a secret.

```sh
# image defaults to ghcr.io/lohkaus/lohkaus:latest; set LOHKAUS_IMAGE to pin a version or use your own registry
printf '%s' 'mssql+pyodbc://lohkaus:PASSWORD@sql01.example.com:1433/lohkaus?driver=ODBC+Driver+18+for+SQL+Server&Encrypt=yes' \
  | docker secret create lohkaus_db_url -
openssl rand -hex 32 | docker secret create lohkaus_session_secret -
LOHKAUS_IMAGE=ghcr.io/lohkaus/lohkaus:0.9.33 docker stack deploy -c deploy/swarm/stack.yml lohkaus
```

The database must already exist. The SQL login needs `db_ddladmin`, because tables are created and upgraded on startup, plus `db_datareader` and `db_datawriter`. Sessions and OIDC login state live in signed cookies, so any replica can serve any request. Put a TLS-terminating proxy in front and set `LOHKAUS_PUBLIC_URL` when you use OIDC.

## Security headers

Every response sets `Content-Security-Policy` (same-origin scripts only, no inline script or eval, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`. API responses also set `Cache-Control: no-store`. `Strict-Transport-Security` is added when the request arrives over HTTPS (through `--proxy-headers` behind a TLS proxy) or when `LOHKAUS_PUBLIC_URL` is `https://`. The `/docs` page gets a CSP that also allows the Swagger UI bundle from jsDelivr. CORS is off unless `LOHKAUS_CORS_ORIGINS` is set.

## Project layout

| Path | Contents |
|---|---|
| `lohkaus/models.py`, `schemas.py` | Database schema and canonical flow record |
| `lohkaus/api/` | REST endpoints (contract in [docs/API.md](docs/API.md)) |
| `lohkaus/auth.py`, `audit.py`, `dbcompat.py` | Authentication / role matrix / API tokens, audit log, portable-SQL helpers (SQL Server) |
| `lohkaus/services/` | Ingest, format parsing, CIDR mapping, server import, graph builder |
| `lohkaus/analysis/` | Subnet optimizer, AI refinement (Anthropic / OpenAI-compatible), firewall rule generation, core services, labels, boundaries, risk scoring |
| `lohkaus/static/` | Web UI (plain ES modules, Cytoscape.js bundled, no build step) |
| `exporters/` | Standalone syslog exporters |
| `powershell/` | `Lohkaus` PowerShell module for importing and exporting data |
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
| ![Rule analysis of an existing ruleset](docs/screenshots/rule-analysis.png) | ![Re-subnet: current vs recommendation vs your plan](docs/screenshots/resubnet.png) |
| ![Re-subnet: assign applications to subnets](docs/screenshots/resubnet-editor.png) | ![Re-subnet: traffic flows in each layout](docs/screenshots/resubnet-flows.png) |
| ![Region migration: dependencies left behind and applications to move along](docs/screenshots/region-migration-dependencies.png) | ![Load balancers: DNS name to VIP to backend](docs/screenshots/load-balancers.png) |
| ![Risk: host scores from vulnerabilities, lateral and internet exposure](docs/screenshots/risk-hosts.png) | ![Core services detected from fan-in on well-known ports](docs/screenshots/core-services.png) |
