# NetflowViz PowerShell module

Import and export Netflow Visualizer data from PowerShell: flows, the server inventory, firewall rulesets, and the generated firewall rules, migration plans and rule analysis findings. It talks to the [REST API](../docs/API.md) and needs nothing besides PowerShell. It works on Windows PowerShell 5.1 and PowerShell 7+ (Windows, Linux, macOS).

## Install

Copy the `NetflowViz` folder to a folder in `$env:PSModulePath`, or import it from where it is:

```powershell
Import-Module .\powershell\NetflowViz
Get-Command -Module NetflowViz
Get-Help Import-NfvFlow -Full
```

Each release also has `NetflowViz-<version>.zip` with the module folder.

## Connect

```powershell
Connect-NetflowViz -Uri http://netflowviz:8000                                  # auth off
Connect-NetflowViz -Uri https://netflowviz.example.com -ApiKey (Read-Host -AsSecureString 'API token')
Connect-NetflowViz -Uri https://netflowviz.example.com -BearerToken $accessToken  # OIDC access token
```

`-ApiKey` takes an API token (`nfv_...`, see [API tokens](../docs/API.md#api-tokens-admin)) or the server's `NETFLOWVIZ_API_KEY`, as a string or a SecureString. Imports need the analyst role. `-SkipCertificateCheck` accepts self-signed certificates on PowerShell 7.

For scheduled tasks, skip `Connect-NetflowViz` and set `NETFLOWVIZ_URL` plus `NETFLOWVIZ_API_KEY` (or `NETFLOWVIZ_BEARER_TOKEN`) in the environment. A token with a `source_scope` can only import flows into that source.

## Commands

| Command | What it does |
|---|---|
| `Import-NfvFlow` | Uploads CSV / JSON / NDJSON flow files, or sends objects from the pipeline in batches (`-BatchSize`, default 5000). `-Source`, `-SourceKind`. Supports `-WhatIf` |
| `Export-NfvFlow` | Writes flows to `-Path` (format from `-Format` or the extension) or returns them as objects. `-Source` filters |
| `Get-NfvImport` | Recent flow import batches |
| `Import-NfvServer` | Uploads a server list file, or sends objects from the pipeline. Supports `-WhatIf` |
| `Export-NfvServer` | Writes the inventory to `-Path` or returns it as objects |
| `Import-NfvRuleset` | Imports a firewall configuration for rule analysis (`-Vendor auto`, paloalto, fortigate, asa, iptables, nftables, mellanox, nsx, azure). `-Analyze` runs the analysis straight away |
| `Import-NfvLoadBalancer` | Imports a load balancer / reverse proxy configuration (`-Vendor auto`, netscaler, f5, avi, azure). `-Apply` writes its DNS names and endpoint tags into the inventory |
| `Export-NfvLoadBalancer` | Exports the DNS name → VIP → backend map (`-Kind dns`), the firewall rules for both legs (`-Kind rules`) or the full analysis (`-Kind analysis`) to a file or as objects |
| `Import-NfvExposure` | Imports internet exposure data (`-Kind auto`, internetdb, scan, dns): Shodan InternetDB JSON, scan results (`scripts/exposure_scan.py`, `httpx -json`, `nmap -oX`), DNSDumpster JSON or a name list |
| `Export-NfvExposure` | Exports the internet exposure findings (`-Kind findings`), the public services with the load balancer rule behind each (`-Kind services`) or the full analysis (`-Kind analysis`) to a file or as objects |
| `Add-NfvExposureNat` | Adds a NAT entry public address[:port] → private address (VIP); `-AcceptInferred` stores the NAT entries inferred from public names |
| `Export-NfvRuleAnalysis` | Latest rule analysis findings as CSV (file or objects), or `-Format json` for the full result |
| `Export-NfvFirewallRule` | Firewall rules of a recommendation (`-RecommendationId`) or subnet plan (`-PlanId`) in json, csv, iptables, nftables, paloalto, fortigate, cisco-asa or aerleon (zip with an Aerleon policy, `-AerleonTarget cisco, juniper`) |
| `Export-NfvMigrationPlan` | Migration plan of a recommendation as Markdown or CSV |
| `Get-NfvEgressDestination` | Internet egress destinations by name, with category, status and flags. Filters `-Application`, `-Scope`, `-Category`, `-Status`, `-Flag`, `-Search`, `-Source`; `-Summary` for totals and breakdowns |
| `Get-NfvEgressRange`, `Add-NfvEgressRange`, `Remove-NfvEgressRange` | Network ranges that decide what counts as egress (`-Kind internal` or `managed`; admin role to change) |
| `Get-NfvEgressRule`, `Add-NfvEgressRule`, `Remove-NfvEgressRule` | Egress allowlist. `Add-NfvEgressRule` takes `-Pattern` (`host`, `*.domain`, `category:<name>`, `*`, IP / CIDR), `-Application`, `-Ports`, `-Scope`, `-Action`, or destinations piped from `Get-NfvEgressDestination` (sent as one bulk request) |
| `Get-NfvEgressCategory`, `Add-NfvEgressCategory`, `Remove-NfvEgressCategory` | Your destination category entries (`-Builtin` lists the built-in catalogue); pipeline input is one bulk request |
| `Import-NfvDnsLog` | Uploads DNS evidence (IP -> name) so IP-only egress flows get names |
| `Export-NfvEgressRule` | The egress allowlist as azure, paloalto, fortigate, squid, csv or json, to `-Path` or as objects / text |
| `Invoke-NfvApi` | Any other API call, with the current connection |
| `Connect-NetflowViz`, `Get-NfvConnection`, `Disconnect-NetflowViz` | Connection handling |

Exports to a file refuse to overwrite an existing file unless you pass `-Force`, and return the file. Errors from the API are thrown with the HTTP status and the server's message, for example `HTTP 403 - this API token may only import flows into source 'fw-dc1'`.

## Examples

Import flow and inventory files:

```powershell
Import-NfvFlow -Path .\flows.csv -Source fw-dc1 -SourceKind paloalto
Get-ChildItem D:\exports\*.ndjson | Import-NfvFlow -Source fw-dc1
Import-NfvServer -Path .\servers.csv
```

Map any CSV to canonical flow records on the fly (the property names are the [canonical fields](../docs/API.md#canonical-flow-record); empty values are left out):

```powershell
Import-Csv .\nsg-flows.csv | ForEach-Object {
    [pscustomobject]@{
        src_ip = $_.SourceIP; dst_ip = $_.DestinationIP; dst_port = $_.DestinationPort
        protocol = $_.Protocol; action = $_.Decision; connections = $_.Count
    }
} | Import-NfvFlow -Source azure-nsg -SourceKind azure
```

Build the server list from another system:

```powershell
Get-VM | ForEach-Object {
    [pscustomobject]@{ name = $_.Name; ip = @($_.NetworkAdapters.IPAddresses); server_type = 'vm'; environment = 'prod' }
} | Import-NfvServer
```

Copy data between two servers, or back it up:

```powershell
Connect-NetflowViz http://old:8000
Export-NfvFlow -Path .\flows.ndjson
Export-NfvServer -Path .\servers.csv
Connect-NetflowViz http://new:8000 -ApiKey $key
Import-NfvServer .\servers.csv
Import-NfvFlow .\flows.ndjson
```

Exported flow records carry their `source`, and a record's own `source` wins over `-Source`. To import an export under another source name, drop the field:

```powershell
Import-Csv .\flows.csv | Select-Object * -ExcludeProperty source | Import-NfvFlow -Source lab
```

Work with exports as objects:

```powershell
Export-NfvFlow -Source fw-dc1 | Where-Object action -eq deny |
    Sort-Object connections -Descending | Select-Object -First 20 src_ip, dst_ip, dst_port, connections
Export-NfvServer | Where-Object { -not $_.application } | Select-Object ip, name
```

Rulesets, load balancers, recommendations and migration plans:

```powershell
$rs = Import-NfvRuleset .\pa-dc1.xml -Vendor paloalto -Source fw-dc1 -Analyze
$lb = Import-NfvLoadBalancer .\ns.conf -Vendor netscaler -Apply
Export-NfvLoadBalancer $lb.id -Path .\lb-dns.csv
'94.237.10.10', '94.237.10.11' | ForEach-Object { Invoke-RestMethod "https://internetdb.shodan.io/$_" } |
    ConvertTo-Json -Depth 5 | Set-Content .\internetdb.json
Import-NfvExposure .\internetdb.json, .\scan.ndjson, .\dnsdumpster.json
Add-NfvExposureNat -AcceptInferred
Export-NfvExposure | Where-Object severity -eq high
$rs.analysis_summary
Export-NfvRuleAnalysis $rs.id | Where-Object type -eq unused

$rec = Invoke-NfvApi -Method POST recommendations -Body @{ name = 'weekly'; base_cidr = '10.0.0.0/16'; use_ai = $false }
Export-NfvFirewallRule -RecommendationId $rec.id -Format paloalto -Path .\target-rules.set
Invoke-NfvApi -Method POST "recommendations/$($rec.id)/migration-plan" -Body @{} | Out-Null
Export-NfvMigrationPlan $rec.id -Path .\migration.md
```

Internet egress (needs `NETFLOWVIZ_EGRESS_ENABLED`, on by default):

```powershell
Add-NfvEgressRange -Name corp-public -Cidr 85.10.20.0/24                       # our own public range: not egress
Add-NfvEgressRange -Name partner-x -Cidr 145.40.12.0/24 -Kind managed            # gets the FQDN allowlist
Import-Csv .\webfilter-categories.csv | Add-NfvEgressCategory                    # name, pattern, description
Import-NfvDnsLog .\dns-answers.csv

Get-NfvEgressDestination -Status unapproved | Format-Table application, destination, category, port, connections
Get-NfvEgressDestination -Category microsoft-365 -Status unapproved | Add-NfvEgressRule   # approve what is shown
Add-NfvEgressRule -Pattern category:file-sharing -Action deny
Export-NfvEgressRule -Format azure -Path .\egress-rcg.json
```

## Tests

`tests/test_powershell_module.py` runs the module against a live test server. It is skipped when `pwsh` is not installed.
