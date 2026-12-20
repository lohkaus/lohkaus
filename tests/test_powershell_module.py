"""PowerShell module (powershell/NetflowViz) against a live server. Skipped when pwsh is not installed."""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

PWSH = shutil.which("pwsh")
MODULE = Path(__file__).resolve().parents[1] / "powershell" / "NetflowViz"

pytestmark = pytest.mark.skipif(PWSH is None, reason="pwsh (PowerShell 7) not installed")


@pytest.fixture()
def server_url(app):
    import uvicorn

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("test server did not start")
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(10)


def run_ps(script: str, cwd: Path) -> str:
    # A script file (not -Command -), so that a throw ends the run with a non-zero exit code.
    path = cwd / "test.ps1"
    path.write_text(f"$ErrorActionPreference = 'Stop'\nImport-Module '{MODULE}' -Force\n" + script, encoding="utf-8")
    proc = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(path)],
        capture_output=True, text=True, cwd=cwd, timeout=180,
        env={**os.environ, "TERM": "dumb", "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", proc.stdout)


FLOWS_CSV = """src_ip,dst_ip,dst_port,protocol,action,connections,src_app,dst_app
10.0.0.1,10.0.1.1,443,tcp,allow,5,web,api
10.0.0.2,10.0.1.1,443,tcp,allow,3,web,api
10.0.1.1,10.0.2.1,5432,tcp,allow,7,api,db
"""

SERVERS_CSV = """name,ip,server_type,environment,zone,application
web01,10.0.0.1,web,prod,dmz,web
db01,10.0.2.1,db,prod,data,db
"""


def test_module_manifest_is_valid(tmp_path):
    out = run_ps(
        f"$m = Test-ModuleManifest '{MODULE / 'NetflowViz.psd1'}'\n"
        "$exported = (Get-Module NetflowViz).ExportedFunctions.Keys | Sort-Object\n"
        "$declared = $m.ExportedFunctions.Keys | Sort-Object\n"
        "if (Compare-Object $exported $declared) { throw \"manifest/module mismatch: $exported / $declared\" }\n"
        "'ok'\n",
        tmp_path,
    )
    assert out.strip().endswith("ok")


def test_import_and_export_round_trip(server_url, tmp_path, client):
    (tmp_path / "flows.csv").write_text(FLOWS_CSV)
    (tmp_path / "servers.csv").write_text(SERVERS_CSV)
    run_ps(
        f"""
$null = Connect-NetflowViz '{server_url}'
function Assert($cond, $msg) {{ if (-not $cond) {{ throw "assert failed: $msg" }} }}

$r = Import-NfvFlow -Path flows.csv -Source fw-a -SourceKind paloalto
Assert ($r.Imported -eq 3 -and $r.Failed -eq 0 -and $r.Path -like '*flows.csv') "file import: $($r | ConvertTo-Json)"

$s = Import-NfvServer servers.csv
Assert ($s.Received -eq 2 -and $s.Failed -eq 0) "server file import"

# objects, in batches, with one bad record
$objs = @(
    @{{ src_ip = '10.0.3.1'; dst_ip = '10.0.1.1'; dst_port = 443; protocol = 'tcp' }},
    [pscustomobject]@{{ src_ip = '10.0.3.2'; dst_ip = '10.0.1.1'; dst_port = ''; protocol = 'icmp' }},
    [pscustomobject]@{{ src_ip = 'bad'; dst_ip = '10.0.1.1' }}
)
$o = $objs | Import-NfvFlow -Source fw-b -BatchSize 2
Assert ($o.Batches -eq 2 -and $o.Imported -eq 2 -and $o.Failed -eq 1 -and $o.Errors.Count -eq 1) "object import: $($o | ConvertTo-Json)"

$w = Import-NfvFlow -Path flows.csv -Source whatif -WhatIf
Assert ($null -eq $w) 'WhatIf must not import'

$flows = @(Export-NfvFlow -Source fw-a)
Assert ($flows.Count -eq 3) "export objects: $($flows.Count)"
Assert (($flows | Measure-Object connections -Sum).Sum -eq 15) 'connections sum'

$file = Export-NfvFlow -Path out.ndjson
Assert ($file.Length -gt 0) 'export file'
$failed = $false
try {{ Export-NfvFlow -Path out.ndjson }} catch {{ $failed = $true }}
Assert $failed 'existing file needs -Force'
$null = Export-NfvFlow -Path out.ndjson -Force

# re-import an export under another source name
$re = Import-Csv (Export-NfvFlow -Path all.csv).FullName | Select-Object * -ExcludeProperty source | Import-NfvFlow -Source fw-c
Assert ($re.Imported -eq 5) "re-import: $($re | ConvertTo-Json)"

$servers = @(Export-NfvServer)
Assert (($servers | Where-Object ip -eq '10.0.0.1').name -eq 'web01') 'server export'
$s2 = $servers | Import-NfvServer
Assert ($s2.Failed -eq 0 -and $s2.Received -eq $servers.Count) 'server round trip'
$s3 = [pscustomobject]@{{ name = 'new01'; ip = @('10.9.0.1', '10.9.0.2'); environment = 'test' }} | Import-NfvServer
Assert ($s3.Created -eq 2) "server object import: $($s3 | ConvertTo-Json)"

Assert (@(Get-NfvImport -Limit 10).Count -ge 3) 'import history'
Assert ((Invoke-NfvApi stats).sources -ge 3) 'Invoke-NfvApi'

$msg = ''
try {{ Invoke-NfvApi recommendations/9999 }} catch {{ $msg = "$_" }}
Assert ($msg -match 'HTTP 404') "error message: $msg"
""",
        tmp_path,
    )
    sources = {s["name"]: s["flow_count"] for s in client.get("/api/v1/sources").json()}
    assert sources["fw-a"] == 3 and sources["fw-b"] == 2 and sources["fw-c"] == 5
    assert "whatif" not in sources


def test_ruleset_and_generated_exports(server_url, tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "rulesets" / "iptables.rules"
    (tmp_path / "flows.csv").write_text(FLOWS_CSV)
    run_ps(
        f"""
$null = Connect-NetflowViz '{server_url}'
function Assert($cond, $msg) {{ if (-not $cond) {{ throw "assert failed: $msg" }} }}
$null = Import-NfvFlow flows.csv -Source fw-a

$rs = Import-NfvRuleset -Path '{fixture}' -Vendor iptables -Analyze
Assert ($rs.name -eq 'iptables' -and @($rs.rules).Count -gt 0 -and $null -ne $rs.analysis_summary) 'ruleset import'
$findings = @(Export-NfvRuleAnalysis $rs.id)
Assert ($findings.Count -gt 0 -and $findings[0].PSObject.Properties['severity']) 'analysis csv objects'
Assert ((Export-NfvRuleAnalysis $rs.id -Format json).summary) 'analysis json'

$rec = Invoke-NfvApi -Method POST -Endpoint recommendations -Body @{{ name = 'ps'; base_cidr = '10.10.0.0/16'; use_ai = $false }}
$rules = @(Export-NfvFirewallRule -RecommendationId $rec.id)
Assert ($rules.Count -gt 0 -and $rules[0].src_cidr) 'firewall rules json'
Assert ((Export-NfvFirewallRule -RecommendationId $rec.id -Format nftables) -match 'table') 'nftables text'
$f = Export-NfvFirewallRule -RecommendationId $rec.id -Path rules.csv
Assert ((Import-Csv $f.FullName).Count -eq $rules.Count) 'rules csv file'

$null = Invoke-NfvApi -Method POST -Endpoint "recommendations/$($rec.id)/migration-plan" -Body @{{}}
Assert ((Export-NfvMigrationPlan $rec.id) -match '# Migration plan') 'migration markdown'
Assert (@(Export-NfvMigrationPlan $rec.id -Format csv)[0].wave -eq '0') 'migration csv'

$plan = Invoke-NfvApi -Method POST -Endpoint plans -Body @{{ name = 'p'; seed = 'recommendation'; recommendation_id = $rec.id }}
Assert (@(Export-NfvFirewallRule -PlanId $plan.id).Count -gt 0) 'plan rules'
""",
        tmp_path,
    )


def test_api_key_and_environment_connection(server_url, tmp_path, monkeypatch):
    (tmp_path / "flows.csv").write_text(FLOWS_CSV)
    monkeypatch.setenv("NETFLOWVIZ_API_KEY", "s3cret")
    out = run_ps(
        f"""
function Assert($cond, $msg) {{ if (-not $cond) {{ throw "assert failed: $msg" }} }}
$env:NETFLOWVIZ_URL = '{server_url}'
$env:NETFLOWVIZ_API_KEY = 's3cret'
Assert ((Import-NfvFlow flows.csv -Source env).Imported -eq 3) 'env connection'
$env:NETFLOWVIZ_API_KEY = 'wrong'
Disconnect-NetflowViz
$msg = ''
try {{ Import-NfvFlow flows.csv -Source env }} catch {{ $msg = "$_" }}
Assert ($msg -match 'HTTP 401') "401 expected: $msg"
'ok'
""",
        tmp_path,
    )
    assert out.strip().endswith("ok")


def test_egress_cmdlets(server_url, tmp_path, client):
    r = client.post("/api/v1/flows/import", json={"source": "fw", "flows": [
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.112.6", "dst_port": 443, "dst_fqdn": "api.github.com",
         "src_app": "ci", "timestamp": "2026-12-10T10:00:00Z"},
        {"src_ip": "10.0.0.5", "dst_ip": "52.1.1.9", "dst_port": 443, "dst_fqdn": "www.dropbox.com",
         "src_app": "ci", "timestamp": "2026-12-10T10:00:00Z"},
        {"src_ip": "10.0.0.5", "dst_ip": "145.40.12.10", "dst_port": 22, "src_app": "ci",
         "timestamp": "2026-12-10T10:00:00Z"},
    ]})
    assert r.status_code == 200
    (tmp_path / "dns.txt").write_text("sftp.partner.example 145.40.12.10\n")
    out = run_ps(
        f"Connect-NetflowViz -Uri '{server_url}' | Out-Null\n"
        "Add-NfvEgressRange -Name partner -Cidr 145.40.12.0/24 -Kind managed | Out-Null\n"
        "'ranges=' + (Get-NfvEgressRange).Count\n"
        "'dns=' + (Import-NfvDnsLog .\\dns.txt).pairs\n"
        "[pscustomobject]@{ name = 'partners'; pattern = 'partner.example' } | Add-NfvEgressCategory | Out-Null\n"
        "'custom=' + (Get-NfvEgressCategory | Select-Object -First 1).name\n"
        "'builtin=' + [bool](Get-NfvEgressCategory -Builtin | Where-Object name -eq 'file-sharing')\n"
        "$d = Get-NfvEgressDestination\n"
        "'dest=' + (($d | Sort-Object destination | ForEach-Object { \"$($_.destination)/$($_.category)/$($_.scope)\" }) -join ',')\n"
        "Get-NfvEgressDestination -Category code-repository | Add-NfvEgressRule | Out-Null\n"
        "Add-NfvEgressRule -Pattern category:file-sharing -Action deny | Out-Null\n"
        "Add-NfvEgressRule -Pattern category:partners -Application ci -Ports 22 -Scope partner | Out-Null\n"
        "'status=' + ((Get-NfvEgressDestination | Sort-Object destination | ForEach-Object status) -join ',')\n"
        "'unapproved=' + @(Get-NfvEgressDestination -Status unapproved).Count\n"
        "'by_category=' + (Get-NfvEgressDestination -Summary).by_category.Count\n"
        "'rules=' + (Get-NfvEgressRule).Count\n"
        "Export-NfvEgressRule -Format azure -Path .\\rcg.json | Out-Null\n"
        "'azure=' + ((Get-Content .\\rcg.json -Raw | ConvertFrom-Json).properties.ruleCollections.Count)\n"
        "'squid=' + [bool]((Export-NfvEgressRule -Format squid) -match 'dstdomain .*\\.dropbox\\.com')\n"
        "'csv=' + @(Export-NfvEgressRule -Format csv).Count\n"
        "Get-NfvEgressRule | Where-Object action -eq deny | Remove-NfvEgressRule -Confirm:$false\n"
        "'after=' + (Get-NfvEgressRule).Count\n",
        tmp_path,
    )
    assert "ranges=1" in out and "dns=1" in out and "custom=partners" in out and "builtin=True" in out
    assert ("dest=api.github.com/code-repository/internet,sftp.partner.example/partners/partner,"
            "www.dropbox.com/file-sharing/internet") in out
    assert "status=allowed,allowed,denied" in out and "unapproved=0" in out and "by_category=3" in out
    assert "rules=3" in out and "azure=3" in out and "squid=True" in out and "csv=3" in out and "after=2" in out


def test_load_balancer_cmdlets(server_url, tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "loadbalancers" / "f5_bigip.conf"
    run_ps(
        f"""
$null = Connect-NetflowViz '{server_url}'
function Assert($cond, $msg) {{ if (-not $cond) {{ throw "assert failed: $msg" }} }}
$lb = Import-NfvLoadBalancer -Path '{fixture}' -Apply
Assert ($lb.vendor -eq 'f5' -and $lb.name -eq 'f5_bigip' -and $lb.virtual_server_count -eq 3) 'lb import'
Assert ($null -ne $lb.apply_result) 'apply'
$dns = @(Export-NfvLoadBalancer $lb.id)
Assert (@($dns | Where-Object {{ $_.fqdn -eq 'api.example.com' -and $_.vip -eq '10.50.0.10' }}).Count -eq 1) 'dns csv objects'
$rules = @(Export-NfvLoadBalancer $lb.id -Kind rules)
Assert (@($rules | Where-Object leg -eq 'back').Count -gt 0) 'rules csv objects'
Assert ((Export-NfvLoadBalancer $lb.id -Kind analysis).summary.frontends -eq 3) 'analysis json'
$f = Export-NfvLoadBalancer $lb.id -Path dns.csv
Assert ((Import-Csv $f.FullName).Count -eq $dns.Count) 'dns csv file'
""",
        tmp_path,
    )


def test_exposure_cmdlets(server_url, tmp_path):
    fix = Path(__file__).parent / "fixtures"
    run_ps(
        f"""
$null = Connect-NetflowViz '{server_url}'
function Assert($cond, $msg) {{ if (-not $cond) {{ throw "assert failed: $msg" }} }}
$null = Import-NfvLoadBalancer -Path '{fix / "loadbalancers" / "netscaler_ns.conf"}'
$i = @(Get-ChildItem '{fix / "exposure"}' -Include *.json, *.ndjson -Recurse | Import-NfvExposure)
Assert ($i.Count -eq 3 -and ($i.kind -join ',') -match 'internetdb') 'imports'
$n = Add-NfvExposureNat -PublicIp 94.237.10.12 -PrivateIp 172.16.10.12 -Description 'status page'
Assert ($n.private_ip -eq '172.16.10.12' -and $null -eq $n.public_port) 'nat'
$acc = Add-NfvExposureNat -AcceptInferred
Assert ($acc.nat_added -eq 2) 'accept inferred'
$f = @(Export-NfvExposure)
Assert (@($f | Where-Object {{ $_.severity -eq 'high' -and $_.kind -eq 'ip-only-content' }}).Count -ge 2) 'findings'
$s = @(Export-NfvExposure -Kind services)
Assert (@($s | Where-Object {{ $_.ip -eq '94.237.10.10' -and $_.port -eq '443' -and $_.frontends -match 'cs_www_https' }}).Count -eq 1) 'services'
Assert ((Export-NfvExposure -Kind analysis).summary.load_balancers -eq 1) 'analysis'
$file = Export-NfvExposure -Kind services -Path svc.csv
Assert ((Import-Csv $file.FullName).Count -eq $s.Count) 'csv file'
""",
        tmp_path,
    )
