#Requires -Version 5.1
<#
    Lohkaus PowerShell module: import and export data through the Lohkaus REST API (/api/v1).
    Works on Windows PowerShell 5.1 and PowerShell 7+. See powershell/README.md.
#>

if ($PSVersionTable.PSEdition -ne 'Core') {
    # Windows PowerShell 5.1 does not offer TLS 1.2 by default on older .NET setups.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

$script:Connection = $null
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)

# --------------------------------------------------------------------------- private helpers

function ConvertFrom-NfvSecret {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [securestring]) {
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    }
    return [string]$Value
}

function New-NfvConnection {
    param([string]$Uri, [string]$ApiKey, [string]$BearerToken, [bool]$SkipCertificateCheck)
    $base = $Uri.TrimEnd('/')
    if ($base -match '/api/v1$') { $base = $base.Substring(0, $base.Length - 7) }
    $headers = @{}
    if ($ApiKey) { $headers['X-API-Key'] = $ApiKey }
    if ($BearerToken) { $headers['Authorization'] = "Bearer $BearerToken" }
    [pscustomobject]@{
        Uri                  = $base
        Headers              = $headers
        SkipCertificateCheck = $SkipCertificateCheck
    }
}

function Get-NfvActiveConnection {
    if ($script:Connection) { return $script:Connection }
    if ($env:LOHKAUS_URL) {
        # Non-interactive use (scheduled tasks, CI): connect from environment variables.
        $script:Connection = New-NfvConnection -Uri $env:LOHKAUS_URL -ApiKey $env:LOHKAUS_API_KEY `
            -BearerToken $env:LOHKAUS_BEARER_TOKEN -SkipCertificateCheck $false
        return $script:Connection
    }
    throw 'Not connected to Lohkaus. Run Connect-Lohkaus -Uri <url> first, or set $env:LOHKAUS_URL.'
}

function Get-NfvQueryString {
    param([System.Collections.IDictionary]$Query)
    if (-not $Query) { return '' }
    $parts = foreach ($key in $Query.Keys) {
        $value = $Query[$key]
        if ($null -eq $value -or ($value -is [string] -and $value -eq '')) { continue }
        if ($value -is [bool]) { $value = $value.ToString().ToLowerInvariant() }
        '{0}={1}' -f [uri]::EscapeDataString([string]$key), [uri]::EscapeDataString([string]$value)
    }
    if ($parts) { return '?' + ($parts -join '&') }
    return ''
}

function Get-NfvErrorMessage {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)
    $status = $null
    $response = $null
    if ($ErrorRecord.Exception.PSObject.Properties['Response']) { $response = $ErrorRecord.Exception.Response }
    if ($response) { try { $status = [int]$response.StatusCode } catch { $status = $null } }
    $detail = $null
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        $detail = $ErrorRecord.ErrorDetails.Message
        try {
            $parsed = $detail | ConvertFrom-Json -ErrorAction Stop
            if ($parsed.PSObject.Properties['detail']) {
                $detail = $parsed.detail
                if ($detail -isnot [string]) { $detail = $detail | ConvertTo-Json -Depth 6 -Compress }
            }
        } catch { $null = $_ }
    }
    if (-not $detail) { $detail = $ErrorRecord.Exception.Message }
    if ($status) { return "HTTP $status - $detail" }
    return $detail
}

function Invoke-NfvRequest {
    <# Sends one request to /api/v1/<Endpoint>. Returns the web response, or nothing with -OutFile. #>
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Endpoint,
        [System.Collections.IDictionary]$Query,
        [object]$Body,
        [string]$InFile,
        [string]$OutFile,
        [string]$ContentType
    )
    $conn = Get-NfvActiveConnection
    $uri = '{0}/api/v1/{1}{2}' -f $conn.Uri, $Endpoint.TrimStart('/'), (Get-NfvQueryString $Query)
    $params = @{
        Uri             = $uri
        Method          = $Method
        Headers         = $conn.Headers
        UseBasicParsing = $true
        ErrorAction     = 'Stop'
    }
    if ($conn.SkipCertificateCheck) { $params['SkipCertificateCheck'] = $true }
    if ($ContentType) { $params['ContentType'] = $ContentType }
    if ($PSBoundParameters.ContainsKey('Body')) { $params['Body'] = $Body }
    if ($InFile) { $params['InFile'] = $InFile }
    if ($OutFile) { $params['OutFile'] = $OutFile }
    Write-Verbose "$Method $uri"
    $oldProgress = $ProgressPreference
    try {
        $ProgressPreference = 'SilentlyContinue'   # the progress bar makes Windows PowerShell 5.1 downloads very slow
        Invoke-WebRequest @params
    } catch {
        throw "Lohkaus API $Method /api/v1/$($Endpoint.TrimStart('/')) failed: $(Get-NfvErrorMessage $_)"
    } finally {
        $ProgressPreference = $oldProgress
    }
}

function Get-NfvResponseText {
    param($Response)
    # Decode as UTF-8 on every PowerShell version (5.1 falls back to ISO-8859-1 without a charset).
    return $script:Utf8.GetString($Response.RawContentStream.ToArray())
}

function Invoke-NfvJson {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Endpoint,
        [System.Collections.IDictionary]$Query,
        [object]$Body
    )
    $request = @{ Method = $Method; Endpoint = $Endpoint; Query = $Query }
    if ($PSBoundParameters.ContainsKey('Body') -and $null -ne $Body) {
        if ($Body -isnot [string] -and $Body -isnot [byte[]]) { $Body = ConvertTo-Json -InputObject $Body -Depth 20 -Compress }
        if ($Body -is [string]) { $Body = $script:Utf8.GetBytes($Body) }
        $request['Body'] = $Body
        $request['ContentType'] = 'application/json; charset=utf-8'
    }
    $response = Invoke-NfvRequest @request
    $text = Get-NfvResponseText $response
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    # Write-Output -NoEnumerate is not reliable on 5.1; unroll arrays so the pipeline gets the items.
    $parsed = $text | ConvertFrom-Json
    if ($parsed -is [array]) { foreach ($item in $parsed) { $item } } else { $parsed }
}

function Resolve-NfvFormat {
    param([string]$Path, [string]$Format)
    if ($Format) { return $Format }
    if (-not $Path) { return $null }
    switch -Regex ([IO.Path]::GetExtension($Path)) {
        '^\.csv$' { return 'csv' }
        '^\.json$' { return 'json' }
        '^\.(ndjson|jsonl)$' { return 'ndjson' }
    }
    return $null   # the server sniffs the content
}

function Get-NfvContentType {
    param([string]$Format)
    switch ($Format) {
        'csv' { 'text/csv' }
        'json' { 'application/json' }
        'ndjson' { 'application/x-ndjson' }
        default { 'application/octet-stream' }
    }
}

function Resolve-NfvInputFile {
    param([System.Management.Automation.PSCmdlet]$Cmdlet, [string[]]$Path, [string[]]$LiteralPath)
    $items = if ($LiteralPath) { Get-Item -LiteralPath $LiteralPath -ErrorAction Stop } else { Get-Item -Path $Path -ErrorAction Stop }
    foreach ($item in $items) {
        if ($item.PSIsContainer) {
            $Cmdlet.WriteError((New-Object Management.Automation.ErrorRecord (
                        New-Object ArgumentException "'$($item.FullName)' is a directory."), 'NfvPathIsDirectory', 'InvalidArgument', $item))
            continue
        }
        $item.FullName
    }
}

function Resolve-NfvOutputFile {
    param([System.Management.Automation.PSCmdlet]$Cmdlet, [string]$Path, [bool]$Force)
    $full = $Cmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ((Test-Path -LiteralPath $full) -and -not $Force) {
        throw "File '$full' already exists. Use -Force to overwrite it."
    }
    return $full
}

function ConvertTo-NfvRecord {
    <# Object / hashtable -> ordered dictionary without null or empty values (Import-Csv gives '' for empty cells). #>
    param([object]$InputObject)
    $record = [ordered]@{}
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) { $record[[string]$key] = $InputObject[$key] }
    } else {
        foreach ($prop in $InputObject.PSObject.Properties) {
            if ($prop.MemberType -notmatch 'Property$' -or -not $prop.IsGettable) { continue }
            $record[$prop.Name] = $prop.Value
        }
    }
    foreach ($key in @($record.Keys)) {
        $value = $record[$key]
        if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) { $record.Remove($key) }
    }
    return $record
}

function ConvertFrom-NfvNdjson {
    param([string]$Text)
    foreach ($line in $Text -split "`r?`n") {
        if ($line.Trim()) { $line | ConvertFrom-Json }
    }
}

function New-NfvTotal {
    param([string[]]$Counters, [string]$Source)
    $total = [ordered]@{ Path = $null }
    if ($Source) { $total['Source'] = $Source }
    $total['Batches'] = 0
    foreach ($c in $Counters) { $total[$c] = 0 }
    $total['Errors'] = New-Object System.Collections.Generic.List[string]
    return $total
}

function Add-NfvTotal {
    param([System.Collections.IDictionary]$Total, $Result, [string[]]$Counters)
    $Total.Batches++
    foreach ($c in $Counters) {
        $name = $c.ToLowerInvariant()
        if ($Result.PSObject.Properties[$name]) { $Total[$c] += [long]$Result.$name }
    }
    if ($Result.PSObject.Properties['errors']) {
        foreach ($e in $Result.errors) {
            $Total.Errors.Add(('batch {0}: {1}' -f $Total.Batches, $e))
        }
    }
}

# --------------------------------------------------------------------------- connection

function Connect-Lohkaus {
    <#
    .SYNOPSIS
        Connects to a Lohkaus server for the other Lohkaus commands.
    .DESCRIPTION
        Checks that the server answers (GET /api/v1/health) and shows how it authenticates you
        (GET /api/v1/auth/me). The connection is kept for this PowerShell session.
        Without Connect-Lohkaus the commands use $env:LOHKAUS_URL with $env:LOHKAUS_API_KEY
        or $env:LOHKAUS_BEARER_TOKEN, which suits scheduled tasks.
    .PARAMETER Uri
        Base URL of the server, for example http://lohkaus:8000.
    .PARAMETER ApiKey
        An API token (nfv_...) or the server's LOHKAUS_API_KEY, sent as X-API-Key. String or SecureString.
    .PARAMETER BearerToken
        An OIDC access / ID token, sent as Authorization: Bearer. String or SecureString.
    .PARAMETER SkipCertificateCheck
        Accept self-signed TLS certificates (PowerShell 7+ only).
    .EXAMPLE
        Connect-Lohkaus -Uri http://localhost:8000
    .EXAMPLE
        Connect-Lohkaus -Uri https://lohkaus.example.com -ApiKey (Read-Host -AsSecureString 'API token')
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][uri]$Uri,
        [object]$ApiKey,
        [object]$BearerToken,
        [switch]$SkipCertificateCheck
    )
    if ($SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -lt 6) {
        throw '-SkipCertificateCheck needs PowerShell 7 or later.'
    }
    $previous = $script:Connection
    $script:Connection = New-NfvConnection -Uri $Uri.AbsoluteUri -ApiKey (ConvertFrom-NfvSecret $ApiKey) `
        -BearerToken (ConvertFrom-NfvSecret $BearerToken) -SkipCertificateCheck ([bool]$SkipCertificateCheck)
    try {
        $health = Invoke-NfvJson -Endpoint 'health'
        $me = Invoke-NfvJson -Endpoint 'auth/me'
    } catch {
        $script:Connection = $previous
        throw
    }
    if ($me.mode -eq 'oidc' -and -not $me.authenticated) {
        Write-Warning 'The server uses OIDC login and these credentials were not accepted; pass -ApiKey with an API token or -BearerToken.'
    } elseif ($me.api_key_required -and -not $ApiKey -and -not $BearerToken) {
        Write-Warning 'The server needs an API key for imports and other writes; reads will work. Reconnect with -ApiKey to write.'
    }
    Get-NfvConnection
}

function Disconnect-Lohkaus {
    <#
    .SYNOPSIS
        Forgets the current Lohkaus connection and its credentials.
    #>
    [CmdletBinding()]
    param()
    $script:Connection = $null
}

function Get-NfvConnection {
    <#
    .SYNOPSIS
        Shows the server, version and role of the current connection.
    #>
    [CmdletBinding()]
    param()
    $conn = Get-NfvActiveConnection
    $health = Invoke-NfvJson -Endpoint 'health'
    $me = Invoke-NfvJson -Endpoint 'auth/me'
    [pscustomobject]@{
        PSTypeName    = 'Lohkaus.Connection'
        Uri           = $conn.Uri
        Version       = $health.version
        AuthMode      = $me.mode
        Authenticated = $me.authenticated
        User          = $me.user
        Role          = $me.role
        SourceScope   = $me.source_scope
    }
}

function Invoke-NfvApi {
    <#
    .SYNOPSIS
        Calls any Lohkaus API endpoint with the current connection and returns the JSON answer.
    .PARAMETER Endpoint
        Path under /api/v1, for example 'stats' or 'recommendations/3'.
    .PARAMETER Query
        Query string parameters as a hashtable.
    .PARAMETER Body
        Request body: an object or hashtable (sent as JSON) or a JSON string.
    .EXAMPLE
        Invoke-NfvApi stats
    .EXAMPLE
        Invoke-NfvApi -Method POST -Endpoint recommendations -Body @{ name = 'weekly'; base_cidr = '10.0.0.0/16'; use_ai = $false }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Endpoint,
        [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')][string]$Method = 'GET',
        [System.Collections.IDictionary]$Query,
        [object]$Body
    )
    $request = @{ Method = $Method; Endpoint = $Endpoint; Query = $Query }
    if ($PSBoundParameters.ContainsKey('Body')) { $request['Body'] = $Body }
    Invoke-NfvJson @request
}

# --------------------------------------------------------------------------- flows

function Import-NfvFlow {
    <#
    .SYNOPSIS
        Imports flow records from files or from objects in the pipeline.
    .DESCRIPTION
        Files (CSV, JSON or NDJSON canonical flow records) are uploaded as they are to
        POST /api/v1/flows/import/file. The format comes from -Format, else the file extension, else the
        server sniffs the content.
        Raw NSX firewall logs from Aria Operations for Logs (.jsonl or .jsonl.gz) can be uploaded as they are too.
        Each file is one request: for a folder with thousands of them use the Import page, which sends many at once.
        Objects (Import-Csv rows, hashtables, Export-NfvFlow output, objects you build) are sent in batches
        to POST /api/v1/flows/import. Property names are the canonical field names (src_ip, dst_ip,
        dst_port, protocol, action, first_seen, last_seen, ...); empty values are left out. For the internet
        egress view, dst_fqdn / url name the destination (dst_ip may then be empty) and fqdn_only = $true
        marks proxy / URL log records that must not be counted as flows.
        Invalid records are skipped and reported in Errors; valid ones are imported.
        A record with its own `source` field (Export-NfvFlow output has one) is stored under that source,
        not under -Source. To re-import an export under another name, drop the field:
        Import-Csv .\flows.csv | Select-Object * -ExcludeProperty source | Import-NfvFlow -Source new-name
    .PARAMETER Source
        Source name the flows belong to (for example the firewall), created if missing. Default: default.
    .PARAMETER SourceKind
        Kind of a new source, for example paloalto, fortigate, netflow. Default: generic.
    .PARAMETER BatchSize
        Records per request when importing objects. Default 5000.
    .EXAMPLE
        Import-NfvFlow -Path .\flows.csv -Source fw-dc1 -SourceKind paloalto
    .EXAMPLE
        Get-ChildItem D:\exports\*.ndjson | Import-NfvFlow -Source fw-dc1
    .EXAMPLE
        Import-NfvFlow -Path .\aria-export\2026-12-20\*.jsonl.gz -Source nsx-dfw -SourceKind nsx
    .EXAMPLE
        Import-Csv .\azure-flows.csv | ForEach-Object {
            [pscustomobject]@{ src_ip = $_.SrcIp; dst_ip = $_.DestIp; dst_port = $_.DestPort; protocol = $_.Proto; action = $_.Action }
        } | Import-NfvFlow -Source azure-nsg
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path', SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path')][SupportsWildcards()][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'LiteralPath')][Alias('PSPath')][string[]]$LiteralPath,
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'InputObject')][object[]]$InputObject,
        [string]$Source = 'default',
        [string]$SourceKind = 'generic',
        [ValidateSet('csv', 'ndjson', 'json', 'nsx')][string]$Format,
        [ValidateRange(1, 1000000)][int]$BatchSize = 5000
    )
    begin {
        $counters = @('Received', 'Imported', 'Failed')
        $total = New-NfvTotal $counters -Source $Source
        $batch = New-Object System.Collections.Generic.List[object]
        $self = $PSCmdlet

        function Send-FlowFile([string]$File) {
            if (-not $self.ShouldProcess($File, "Import flows into source '$Source'")) { return }
            $fmt = Resolve-NfvFormat -Path $File -Format $Format
            if (-not $Format -and $fmt -eq 'ndjson') { $fmt = $null }   # flow records or raw NSX logs: the server looks
            $query = [ordered]@{ source = $Source; source_kind = $SourceKind; format = $fmt }
            $response = Invoke-NfvRequest -Method POST -Endpoint 'flows/import/file' -Query $query -InFile $File -ContentType (Get-NfvContentType $fmt)
            $result = (Get-NfvResponseText $response) | ConvertFrom-Json
            [pscustomobject]@{
                PSTypeName = 'Lohkaus.FlowImportResult'
                Path       = $File
                Source     = $result.source
                BatchId    = $result.batch_id
                Received   = $result.received
                Imported   = $result.imported
                Failed     = $result.failed
                Errors     = @($result.errors)
            }
        }

        function Send-FlowBatch {
            if ($batch.Count -eq 0) { return }
            if ($self.ShouldProcess("$($batch.Count) flow records", "Import into source '$Source'")) {
                $body = @{ source = $Source; source_kind = $SourceKind; flows = $batch.ToArray() }
                $result = Invoke-NfvJson -Method POST -Endpoint 'flows/import' -Body $body
                Add-NfvTotal -Total $total -Result $result -Counters $counters
            }
            $batch.Clear()
        }
    }
    process {
        if ($PSCmdlet.ParameterSetName -ne 'InputObject') {
            foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -Path $Path -LiteralPath $LiteralPath)) { Send-FlowFile $file }
            return
        }
        foreach ($item in $InputObject) {
            if ($null -eq $item) { continue }
            if ($item -is [IO.FileInfo]) { Send-FlowFile $item.FullName; continue }
            $batch.Add((ConvertTo-NfvRecord $item))
            if ($batch.Count -ge $BatchSize) { Send-FlowBatch }
        }
    }
    end {
        Send-FlowBatch
        if ($total.Batches -gt 0) {
            $out = [pscustomobject]$total
            $out.PSObject.TypeNames.Insert(0, 'Lohkaus.FlowImportResult')
            $out.Errors = $total.Errors.ToArray()
            $out
        }
    }
}

function Export-NfvFlow {
    <#
    .SYNOPSIS
        Exports flow records, to a file or as objects.
    .DESCRIPTION
        GET /api/v1/flows/export: canonical records, one per flow. The output
        round-trips through Import-NfvFlow.
        With -Path the file is written in -Format, else the format of the extension (.csv, .json,
        .ndjson / .jsonl), else CSV. Without -Path the records are returned as objects.
    .PARAMETER Source
        Only export the flows of this source.
    .EXAMPLE
        Export-NfvFlow -Path .\flows.csv
    .EXAMPLE
        Export-NfvFlow -Source fw-dc1 | Where-Object action -eq deny | Sort-Object last_seen -Descending
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$Path,
        [ValidateSet('csv', 'ndjson', 'json')][string]$Format,
        [string]$Source,
        [switch]$Force
    )
    Export-NfvRecordSet -Cmdlet $PSCmdlet -Endpoint 'flows/export' -Path $Path -Format $Format -Force:$Force `
        -Query ([ordered]@{ source = $Source })
}

function Export-NfvRecordSet {
    # Shared by Export-NfvFlow and Export-NfvServer.
    param($Cmdlet, [string]$Endpoint, [string]$Path, [string]$Format, [switch]$Force, [System.Collections.IDictionary]$Query)
    if (-not $Query) { $Query = [ordered]@{} }
    if ($Path) {
        $file = Resolve-NfvOutputFile -Cmdlet $Cmdlet -Path $Path -Force $Force
        $fmt = Resolve-NfvFormat -Path $file -Format $Format
        if (-not $fmt) { $fmt = 'csv' }
        $Query['format'] = $fmt
        Invoke-NfvRequest -Endpoint $Endpoint -Query $Query -OutFile $file
        Get-Item -LiteralPath $file
    } else {
        $Query['format'] = 'ndjson'   # streamable, typed, and no JSON size limits on Windows PowerShell
        $response = Invoke-NfvRequest -Endpoint $Endpoint -Query $Query
        ConvertFrom-NfvNdjson (Get-NfvResponseText $response)
    }
}

function Get-NfvImport {
    <#
    .SYNOPSIS
        Lists recent flow import batches (source, format, received, imported, failed, errors).
    .EXAMPLE
        Get-NfvImport -Limit 10 | Format-Table id, source, received, imported, failed, created_at
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 1000)][int]$Limit = 50)
    Invoke-NfvJson -Endpoint 'imports' -Query @{ limit = $Limit }
}

# --------------------------------------------------------------------------- server inventory

function Import-NfvServer {
    <#
    .SYNOPSIS
        Imports a server list (CMDB / VM inventory) from files or from objects in the pipeline.
    .DESCRIPTION
        Gives endpoints a name, server type, environment, security zone and application.
        Columns / properties: name, ip (required; several separated by ; | , or space, or an array),
        server_type, environment, zone, application, owner, description, current_subnet, tags.
        Common aliases are accepted by the server (hostname, ip_address, env, security_zone, app ...).
        Upsert by IP: only non-empty values change an endpoint.
        Files go to POST /api/v1/servers/import as they are; objects are sent as JSON in batches.
    .EXAMPLE
        Import-NfvServer -Path .\servers.csv
    .EXAMPLE
        Get-VM | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; ip = @($_.NetworkAdapters.IPAddresses); server_type = 'vm'; environment = 'prod' }
        } | Import-NfvServer
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path', SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path')][SupportsWildcards()][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'LiteralPath')][Alias('PSPath')][string[]]$LiteralPath,
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'InputObject')][object[]]$InputObject,
        [ValidateSet('csv', 'ndjson', 'json')][string]$Format,
        [ValidateRange(1, 1000000)][int]$BatchSize = 5000
    )
    begin {
        $counters = @('Received', 'Created', 'Updated', 'Failed')
        $total = New-NfvTotal $counters
        $batch = New-Object System.Collections.Generic.List[object]
        $self = $PSCmdlet

        function Send-ServerFile([string]$File) {
            if (-not $self.ShouldProcess($File, 'Import server list')) { return }
            $fmt = Resolve-NfvFormat -Path $File -Format $Format
            $response = Invoke-NfvRequest -Method POST -Endpoint 'servers/import' -Query ([ordered]@{ format = $fmt }) `
                -InFile $File -ContentType (Get-NfvContentType $fmt)
            $result = (Get-NfvResponseText $response) | ConvertFrom-Json
            [pscustomobject]@{
                PSTypeName = 'Lohkaus.ServerImportResult'
                Path       = $File
                Received   = $result.received
                Created    = $result.created
                Updated    = $result.updated
                Failed     = $result.failed
                Errors     = @($result.errors)
            }
        }

        function Send-ServerBatch {
            if ($batch.Count -eq 0) { return }
            if ($self.ShouldProcess("$($batch.Count) server records", 'Import server list')) {
                $result = Invoke-NfvJson -Method POST -Endpoint 'servers/import' -Query @{ format = 'json' } `
                    -Body (ConvertTo-Json -InputObject $batch.ToArray() -Depth 10 -Compress)
                Add-NfvTotal -Total $total -Result $result -Counters $counters
            }
            $batch.Clear()
        }
    }
    process {
        if ($PSCmdlet.ParameterSetName -ne 'InputObject') {
            foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -Path $Path -LiteralPath $LiteralPath)) { Send-ServerFile $file }
            return
        }
        foreach ($item in $InputObject) {
            if ($null -eq $item) { continue }
            if ($item -is [IO.FileInfo]) { Send-ServerFile $item.FullName; continue }
            $batch.Add((ConvertTo-NfvRecord $item))
            if ($batch.Count -ge $BatchSize) { Send-ServerBatch }
        }
    }
    end {
        Send-ServerBatch
        if ($total.Batches -gt 0) {
            $out = [pscustomobject]$total
            $out.PSObject.TypeNames.Insert(0, 'Lohkaus.ServerImportResult')
            $out.Errors = $total.Errors.ToArray()
            $out
        }
    }
}

function Export-NfvServer {
    <#
    .SYNOPSIS
        Exports the server inventory (one record per endpoint), to a file or as objects.
    .DESCRIPTION
        GET /api/v1/servers/export: the import columns plus external, effective_environment and
        effective_zone. Round-trips through Import-NfvServer.
    .EXAMPLE
        Export-NfvServer -Path .\servers.csv
    .EXAMPLE
        Export-NfvServer | Where-Object { -not $_.application } | Select-Object ip, name
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$Path,
        [ValidateSet('csv', 'ndjson', 'json')][string]$Format,
        [switch]$Force
    )
    Export-NfvRecordSet -Cmdlet $PSCmdlet -Endpoint 'servers/export' -Path $Path -Format $Format -Force:$Force
}

# --------------------------------------------------------------------------- rulesets and generated artefacts

function Import-NfvRuleset {
    <#
    .SYNOPSIS
        Imports an existing firewall ruleset for rule analysis.
    .DESCRIPTION
        POST /api/v1/rulesets/import with the configuration text. Vendors: auto (default), paloalto,
        fortigate, asa, iptables, nftables, mellanox (onyx, cumulus, nvue), nsx, azure.
        Returns the stored ruleset with its rules and parse warnings.
    .PARAMETER Name
        Ruleset name. Default: the file name without extension.
    .PARAMETER Device
        Device name that flows from this firewall carry (Flow.device), used to pick flows for analysis.
    .PARAMETER Source
        Flow source to analyse against by default.
    .PARAMETER Analyze
        Run the rule analysis right after the import and return its summary as well.
    .EXAMPLE
        Import-NfvRuleset -Path .\pa-dc1.set -Vendor paloalto -Source fw-dc1
    .EXAMPLE
        az network firewall policy rule-collection-group list -g rg -n policy > azfw.json
        Import-NfvRuleset .\azfw.json -Vendor azure -Analyze
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)][Alias('PSPath')][string[]]$Path,
        [string]$Name,
        [string]$Vendor = 'auto',
        [string]$Device,
        [string]$Source,
        [switch]$Analyze
    )
    process {
        foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -LiteralPath $Path)) {
            $rsName = if ($Name) { $Name } else { [IO.Path]::GetFileNameWithoutExtension($file) }
            if (-not $PSCmdlet.ShouldProcess($file, "Import ruleset '$rsName' ($Vendor)")) { continue }
            $query = [ordered]@{ name = $rsName; vendor = $Vendor; device = $Device; source = $Source }
            $response = Invoke-NfvRequest -Method POST -Endpoint 'rulesets/import' -Query $query -InFile $file -ContentType 'text/plain'
            $ruleset = (Get-NfvResponseText $response) | ConvertFrom-Json
            $ruleset | Add-Member -NotePropertyName path -NotePropertyValue $file
            if ($Analyze) {
                $analysis = Invoke-NfvJson -Method POST -Endpoint "rulesets/$($ruleset.id)/analyze"
                $ruleset | Add-Member -NotePropertyName analysis_summary -NotePropertyValue $analysis.summary
            }
            $ruleset
        }
    }
}

function Import-NfvLoadBalancer {
    <#
    .SYNOPSIS
        Imports a load balancer / reverse proxy configuration.
    .DESCRIPTION
        POST /api/v1/loadbalancers/import with the configuration text. Vendors: auto (default), netscaler
        (Citrix NetScaler / ADC ns.conf), f5 (bigip.conf, iControl REST JSON, AS3), avi (NSX Advanced Load
        Balancer configuration export or API JSON), azure (Load Balancer, Application Gateway, Front Door
        ARM export or az CLI JSON). Returns the stored configuration with its virtual servers, pools and warnings.
    .PARAMETER Apply
        Also write the DNS names (name -> VIP) and endpoint tags into the inventory
        (POST /api/v1/loadbalancers/<id>/apply) and return the counts as apply_result.
    .EXAMPLE
        Import-NfvLoadBalancer -Path .\ns.conf -Vendor netscaler -Apply
    .EXAMPLE
        az network application-gateway show -g rg -n agw > agw.json
        Import-NfvLoadBalancer .\agw.json
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)][Alias('PSPath')][string[]]$Path,
        [string]$Name,
        [string]$Vendor = 'auto',
        [string]$Device,
        [switch]$Apply
    )
    process {
        foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -LiteralPath $Path)) {
            $cfgName = if ($Name) { $Name } else { [IO.Path]::GetFileNameWithoutExtension($file) }
            if (-not $PSCmdlet.ShouldProcess($file, "Import load balancer config '$cfgName' ($Vendor)")) { continue }
            $query = [ordered]@{ name = $cfgName; vendor = $Vendor; device = $Device }
            $response = Invoke-NfvRequest -Method POST -Endpoint 'loadbalancers/import' -Query $query -InFile $file -ContentType 'text/plain'
            $config = (Get-NfvResponseText $response) | ConvertFrom-Json
            $config | Add-Member -NotePropertyName path -NotePropertyValue $file
            if ($Apply) {
                $result = Invoke-NfvJson -Method POST -Endpoint "loadbalancers/$($config.id)/apply" -Body @{}
                $config | Add-Member -NotePropertyName apply_result -NotePropertyValue $result
            }
            $config
        }
    }
}

function Export-NfvLoadBalancer {
    <#
    .SYNOPSIS
        Exports the DNS name -> VIP -> backend map or the two-leg firewall rules of a load balancer config.
    .DESCRIPTION
        -Kind dns (default): fqdn, origin, vip, ports, protocol, paths, frontend, chain, pool, members, snat.
        -Kind rules: firewall rules for the client -> VIP and LB -> backend legs.
        -Kind analysis: the full analysis as JSON (frontends with traffic, end-to-end flows, suggestions).
        With -Path the CSV / JSON is written to the file, otherwise objects are returned.
    .EXAMPLE
        Export-NfvLoadBalancer -Id 1 -Path .\lb-dns.csv
    .EXAMPLE
        Export-NfvLoadBalancer 1 -Kind rules | Where-Object observed -eq 'False'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][int]$Id,
        [ValidateSet('dns', 'rules', 'analysis')][string]$Kind = 'dns',
        [string]$Path,
        [switch]$Force
    )
    $endpoint = switch ($Kind) { 'dns' { "loadbalancers/$Id/dns.csv" } 'rules' { "loadbalancers/$Id/rules.csv" } default { "loadbalancers/$Id/analysis" } }
    $format = if ($Kind -eq 'analysis') { 'json' } else { 'csv' }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint $endpoint -Path $Path -Force:$Force -Kind $format
}

function Import-NfvExposure {
    <#
    .SYNOPSIS
        Imports internet exposure data: Shodan InternetDB, HTTP/HTTPS scan results or public DNS names.
    .DESCRIPTION
        POST /api/v1/exposure/import with the file. Kinds: auto (default), internetdb (JSON from
        internetdb.shodan.io/<ip>: one response, an array or NDJSON), scan (scripts/exposure_scan.py output,
        httpx -json or nmap -oX with http-title / ssl-cert), dns (DNSDumpster API JSON, CSV with a host
        column or a list of names). The data is mapped to the imported load balancer rules.
    .EXAMPLE
        '94.237.10.10','94.237.10.11' | ForEach-Object { Invoke-RestMethod "https://internetdb.shodan.io/$_" } |
            ConvertTo-Json -Depth 5 | Set-Content idb.json
        Import-NfvExposure .\idb.json
    .EXAMPLE
        Import-NfvExposure .\scan.ndjson -Kind scan -Name 'edge scan 2026-12'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)][Alias('PSPath')][string[]]$Path,
        [string]$Name,
        [ValidateSet('auto', 'internetdb', 'scan', 'dns')][string]$Kind = 'auto'
    )
    process {
        foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -LiteralPath $Path)) {
            $importName = if ($Name) { $Name } else { [IO.Path]::GetFileName($file) }
            if (-not $PSCmdlet.ShouldProcess($file, "Import exposure data '$importName' ($Kind)")) { continue }
            $query = [ordered]@{ name = $importName; kind = $Kind }
            $response = Invoke-NfvRequest -Method POST -Endpoint 'exposure/import' -Query $query -InFile $file -ContentType 'text/plain'
            $result = (Get-NfvResponseText $response) | ConvertFrom-Json
            $result | Add-Member -NotePropertyName path -NotePropertyValue $file
            $result
        }
    }
}

function Export-NfvExposure {
    <#
    .SYNOPSIS
        Exports the internet exposure findings, the public services or the full analysis.
    .DESCRIPTION
        -Kind findings (default): severity, kind, title, detail, ip, port, name.
        -Kind services: every public ip:port with what answers without a host name, the NAT / VIP it maps to
        and the load balancer rule behind it.
        -Kind analysis: everything as JSON (services, public names, load balancer names, NAT, findings).
        With -Path the CSV / JSON is written to the file, otherwise objects are returned.
    .EXAMPLE
        Export-NfvExposure | Where-Object severity -eq high
    .EXAMPLE
        Export-NfvExposure -Kind services -Path .\exposure-services.csv
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('findings', 'services', 'analysis')][string]$Kind = 'findings',
        [string]$Path,
        [switch]$Force
    )
    $endpoint = switch ($Kind) { 'findings' { 'exposure/findings.csv' } 'services' { 'exposure/services.csv' } default { 'exposure' } }
    $format = if ($Kind -eq 'analysis') { 'json' } else { 'csv' }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint $endpoint -Path $Path -Force:$Force -Kind $format
}

function Add-NfvExposureNat {
    <#
    .SYNOPSIS
        Adds (or replaces) a destination NAT entry: public address[:port] -> private address[:port].
    .DESCRIPTION
        Public addresses of the exposure view are mapped to load balancer VIPs through these entries.
        Without ports the whole address is translated. -AcceptInferred instead stores every NAT translation
        the view inferred from public names served by load balancer rules.
    .EXAMPLE
        Add-NfvExposureNat -PublicIp 94.237.10.12 -PrivateIp 172.16.10.12 -Description 'status page'
    .EXAMPLE
        Add-NfvExposureNat -AcceptInferred
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Entry')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Entry', ValueFromPipelineByPropertyName)][Alias('public_ip')][string]$PublicIp,
        [Parameter(ParameterSetName = 'Entry', ValueFromPipelineByPropertyName)][Alias('public_port')][Nullable[int]]$PublicPort,
        [Parameter(Mandatory, ParameterSetName = 'Entry', ValueFromPipelineByPropertyName)][Alias('private_ip')][string]$PrivateIp,
        [Parameter(ParameterSetName = 'Entry', ValueFromPipelineByPropertyName)][Alias('private_port')][Nullable[int]]$PrivatePort,
        [Parameter(ParameterSetName = 'Entry', ValueFromPipelineByPropertyName)][string]$Description,
        [Parameter(Mandatory, ParameterSetName = 'Inferred')][switch]$AcceptInferred
    )
    process {
        if ($AcceptInferred) {
            if ($PSCmdlet.ShouldProcess('exposure NAT', 'Store inferred NAT translations')) {
                Invoke-NfvJson -Method POST -Endpoint 'exposure/apply' -Body @{ dns_records = $false; accept_nat = $true }
            }
            return
        }
        if (-not $PSCmdlet.ShouldProcess("$PublicIp -> $PrivateIp", 'Add NAT entry')) { return }
        $body = [ordered]@{ public_ip = $PublicIp; private_ip = $PrivateIp }
        if ($null -ne $PublicPort) { $body.public_port = $PublicPort }
        if ($null -ne $PrivatePort) { $body.private_port = $PrivatePort }
        if ($Description) { $body.description = $Description }
        Invoke-NfvJson -Method POST -Endpoint 'exposure/nat' -Body $body
    }
}

function Export-NfvFirewallRule {
    <#
    .SYNOPSIS
        Exports the firewall rules of a recommendation or a subnet plan.
    .DESCRIPTION
        Formats: json, csv, iptables, nftables, paloalto, fortigate, cisco-asa, aerleon.
        With -Path the rules are written to the file. Without it json / csv come back as objects and
        the other formats as text. aerleon is a zip with an Aerleon policy (policies/, def/) for aclgen
        and needs -Path; -AerleonTarget sets the targets in its header (default cisco, juniper, arista).
    .EXAMPLE
        Export-NfvFirewallRule -RecommendationId 3 -Format paloalto -Path .\rules.set
    .EXAMPLE
        Export-NfvFirewallRule -PlanId 2 | Format-Table name, src_cidr, dst_cidr, protocol, port
    .EXAMPLE
        Export-NfvFirewallRule -RecommendationId 3 -Format aerleon -AerleonTarget cisco, nokiasrl -Path .\aerleon.zip
    #>
    [CmdletBinding(DefaultParameterSetName = 'Recommendation')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Recommendation')][int]$RecommendationId,
        [Parameter(Mandatory, ParameterSetName = 'Plan')][int]$PlanId,
        [ValidateSet('json', 'csv', 'iptables', 'nftables', 'paloalto', 'fortigate', 'cisco-asa', 'aerleon')][string]$Format,
        [string[]]$AerleonTarget,
        [string]$Path,
        [switch]$Force
    )
    $endpoint = if ($PSCmdlet.ParameterSetName -eq 'Plan') { "plans/$PlanId/firewall-rules" } else { "recommendations/$RecommendationId/firewall-rules" }
    if (-not $Format) {
        $ext = if ($Path) { [IO.Path]::GetExtension($Path) } else { '' }
        $Format = if ($ext -eq '.csv') { 'csv' } elseif ($ext -eq '.zip') { 'aerleon' } else { 'json' }
    }
    if ($Format -eq 'aerleon') {
        if (-not $Path) { throw 'The aerleon format is a zip file: give -Path.' }
        $file = Resolve-NfvOutputFile -Cmdlet $PSCmdlet -Path $Path -Force $Force
        $query = [ordered]@{ format = 'aerleon' }
        if ($AerleonTarget) { $query['aerleon_targets'] = ($AerleonTarget -join ',') }
        Invoke-NfvRequest -Endpoint $endpoint -Query $query -OutFile $file
        return Get-Item -LiteralPath $file
    }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint $endpoint -Query @{ format = $Format } -Path $Path -Force:$Force -Kind $Format
}

function Export-NfvMigrationPlan {
    <#
    .SYNOPSIS
        Exports the phased migration plan of a recommendation as Markdown or CSV.
    .DESCRIPTION
        The plan must have been generated first (UI, or Invoke-NfvApi -Method POST "recommendations/<id>/migration-plan").
        Without -Path Markdown comes back as text and CSV as objects (wave, wave_kind, action, object, details).
    .EXAMPLE
        Export-NfvMigrationPlan -RecommendationId 3 -Path .\migration.md
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][int]$RecommendationId,
        [ValidateSet('markdown', 'csv')][string]$Format,
        [string]$Path,
        [switch]$Force
    )
    if (-not $Format) { $Format = if ($Path -and [IO.Path]::GetExtension($Path) -eq '.csv') { 'csv' } else { 'markdown' } }
    $ext = if ($Format -eq 'csv') { 'csv' } else { 'md' }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint "recommendations/$RecommendationId/migration-plan.$ext" -Path $Path -Force:$Force -Kind $Format
}

function Export-NfvRuleAnalysis {
    <#
    .SYNOPSIS
        Exports the latest rule analysis findings of a ruleset.
    .DESCRIPTION
        CSV findings (type, severity, rule_position, rule, detail, flows, suggestion) to -Path or as
        objects. With -Format json the full stored analysis is returned instead.
    .EXAMPLE
        Export-NfvRuleAnalysis -RulesetId 1 -Path .\findings.csv
    .EXAMPLE
        Export-NfvRuleAnalysis 1 | Where-Object type -eq unused
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][int]$RulesetId,
        [ValidateSet('csv', 'json')][string]$Format = 'csv',
        [string]$Path,
        [switch]$Force
    )
    $endpoint = if ($Format -eq 'csv') { "rulesets/$RulesetId/analysis.csv" } else { "rulesets/$RulesetId/analysis" }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint $endpoint -Path $Path -Force:$Force -Kind $Format
}

# --------------------------------------------------------------------------- internet egress (FQDN)

function Get-NfvEgressDestination {
    <#
    .SYNOPSIS
        Lists internet egress destinations: connections leaving your ranges, by destination name.
    .DESCRIPTION
        GET /api/v1/egress/destinations. One object per (source application, scope, destination,
        protocol, port) with category, status (allowed / denied / unapproved), flags (new, ip_only,
        nonstandard_port, blocked), counters and suggested_pattern. Pipe the output to Add-NfvEgressRule
        to approve destinations. Needs the egress feature on the server (LOHKAUS_EGRESS_ENABLED).
    .PARAMETER Application
        Source application; '-' = sources without an application.
    .PARAMETER Scope
        'internet' or the name of a managed range.
    .PARAMETER Category
        Destination category, for example file-sharing, microsoft-365 or uncategorized.
    .PARAMETER Summary
        Return the summary (totals, by_status, by_scope, by_category, applications, domains) instead of the items.
    .EXAMPLE
        Get-NfvEgressDestination -Status unapproved | Format-Table application, destination, category, port, flows
    .EXAMPLE
        Get-NfvEgressDestination -Application web-shop -Status unapproved | Add-NfvEgressRule
    .EXAMPLE
        (Get-NfvEgressDestination -Summary).by_category
    #>
    [CmdletBinding()]
    param(
        [string]$Application,
        [string]$Scope,
        [string]$Category,
        [ValidateSet('allowed', 'denied', 'unapproved')][string]$Status,
        [ValidateSet('new', 'ip_only', 'nonstandard_port', 'blocked')][string]$Flag,
        [string]$Search,
        [string]$Source,
        [ValidateRange(0, 365)][int]$DaysNew = 1,
        [ValidateRange(1, 20000)][int]$Limit = 5000,
        [switch]$Summary
    )
    $query = [ordered]@{ application = $Application; scope = $Scope; category = $Category; status = $Status
        flag = $Flag; q = $Search; source = $Source; days_new = $DaysNew; limit = $Limit }
    $result = Invoke-NfvJson -Endpoint 'egress/destinations' -Query $query
    if ($Summary) { return $result.summary }
    foreach ($item in $result.items) { $item }
}

function Get-NfvEgressRange {
    <#
    .SYNOPSIS
        Lists the network ranges that decide what counts as egress (internal / managed).
    .EXAMPLE
        Get-NfvEgressRange | Format-Table name, cidr, kind
    #>
    [CmdletBinding()]
    param()
    Invoke-NfvJson -Endpoint 'egress/ranges'
}

function Add-NfvEgressRange {
    <#
    .SYNOPSIS
        Adds network ranges (admin role). internal = our own address space (not egress); managed =
        destinations that get the FQDN allowlist logic, with the range name as scope.
    .EXAMPLE
        Add-NfvEgressRange -Name corp-public -Cidr 85.10.20.0/24
    .EXAMPLE
        Add-NfvEgressRange -Name partner-x -Cidr 145.40.12.0/24 -Kind managed -Description 'payment partner'
    .EXAMPLE
        Import-Csv .\ranges.csv | Add-NfvEgressRange    # columns name, cidr, kind, description
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$Name,
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$Cidr,
        [Parameter(ValueFromPipelineByPropertyName)][ValidateSet('internal', 'managed')][string]$Kind = 'internal',
        [Parameter(ValueFromPipelineByPropertyName)][string]$Description
    )
    process {
        if (-not $PSCmdlet.ShouldProcess("$Name ($Cidr)", "Add $Kind range")) { return }
        $body = [ordered]@{ name = $Name; cidr = $Cidr; kind = $Kind }
        if ($Description) { $body['description'] = $Description }
        Invoke-NfvJson -Method POST -Endpoint 'egress/ranges' -Body $body
    }
}

function Remove-NfvEgressRange {
    <#
    .SYNOPSIS
        Deletes network ranges by id (admin role).
    .EXAMPLE
        Get-NfvEgressRange | Where-Object name -like 'old-*' | Remove-NfvEgressRange
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][int]$Id)
    process {
        if ($PSCmdlet.ShouldProcess("range $Id", 'Delete')) { Invoke-NfvJson -Method DELETE -Endpoint "egress/ranges/$Id" }
    }
}

function Get-NfvEgressRule {
    <#
    .SYNOPSIS
        Lists the egress allowlist rules.
    .EXAMPLE
        Get-NfvEgressRule | Format-Table id, action, application, pattern, ports, scope
    #>
    [CmdletBinding()]
    param()
    Invoke-NfvJson -Endpoint 'egress/rules'
}

function Add-NfvEgressRule {
    <#
    .SYNOPSIS
        Adds egress allowlist rules, one by one or from the pipeline (sent in one bulk request).
    .DESCRIPTION
        Pattern: host.example.com, *.example.com (subdomains), category:<name>, * or an IP / CIDR.
        Ports: '443,8443' or empty for any. Scope: '' (any), 'internet' or a managed range name.
        Objects from Get-NfvEgressDestination can be piped directly: their suggested_pattern, application,
        port and scope are used. Exact duplicates of existing rules are skipped.
    .EXAMPLE
        Add-NfvEgressRule -Application web-shop -Pattern api.stripe.com -Ports 443
    .EXAMPLE
        Add-NfvEgressRule -Pattern category:file-sharing -Action deny -Description 'no unmanaged file sharing'
    .EXAMPLE
        Get-NfvEgressDestination -Category microsoft-365 -Status unapproved | Add-NfvEgressRule
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][Alias('suggested_pattern')][string]$Pattern,
        [Parameter(ValueFromPipelineByPropertyName)][string]$Application,
        [Parameter(ValueFromPipelineByPropertyName)][Alias('port')][string]$Ports,
        [Parameter(ValueFromPipelineByPropertyName)][string]$Scope,
        [ValidateSet('allow', 'deny')][string]$Action = 'allow',
        [string]$Description
    )
    begin { $rules = New-Object System.Collections.Generic.List[object] }
    process {
        $rule = [ordered]@{ pattern = $Pattern; action = $Action; ports = [string]$Ports }
        if ($Application) { $rule['application'] = $Application }
        if ($Scope -and $Scope -ne 'internet') { $rule['scope'] = $Scope }
        if ($Description) { $rule['description'] = $Description }
        $rules.Add($rule)
    }
    end {
        if ($rules.Count -eq 0) { return }
        if (-not $PSCmdlet.ShouldProcess("$($rules.Count) egress rule(s)", "Add ($Action)")) { return }
        $result = Invoke-NfvJson -Method POST -Endpoint 'egress/rules/bulk' -Body @{ rules = $rules.ToArray() }
        if ($result.skipped) { Write-Verbose "$($result.skipped) rule(s) already existed" }
        foreach ($r in $result.rules) { $r }
    }
}

function Remove-NfvEgressRule {
    <#
    .SYNOPSIS
        Deletes egress allowlist rules by id (admin role).
    .EXAMPLE
        Get-NfvEgressRule | Where-Object pattern -eq 'pastebin.com' | Remove-NfvEgressRule
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][int]$Id)
    process {
        if ($PSCmdlet.ShouldProcess("egress rule $Id", 'Delete')) { Invoke-NfvJson -Method DELETE -Endpoint "egress/rules/$Id" }
    }
}

function Get-NfvEgressCategory {
    <#
    .SYNOPSIS
        Lists your destination category entries, or the built-in catalogue with -Builtin.
    .EXAMPLE
        Get-NfvEgressCategory | Format-Table name, pattern, description
    .EXAMPLE
        Get-NfvEgressCategory -Builtin | Where-Object name -eq file-sharing
    #>
    [CmdletBinding()]
    param([switch]$Builtin)
    $cats = Invoke-NfvJson -Endpoint 'egress/categories'
    if (-not $Builtin) { foreach ($c in $cats.custom) { $c }; return }
    foreach ($p in $cats.builtin.PSObject.Properties) {
        [pscustomobject]@{ PSTypeName = 'Lohkaus.EgressCategory'; name = $p.Name; patterns = @($p.Value) }
    }
}

function Add-NfvEgressCategory {
    <#
    .SYNOPSIS
        Adds destination category entries (they beat the built-in catalogue); pipeline input is sent in one request.
    .DESCRIPTION
        Pattern: example.com (domain and subdomains), *.example.com (subdomains only) or an IP / CIDR.
        Entries that already exist are skipped.
    .EXAMPLE
        Add-NfvEgressCategory -Name business-partners -Pattern logistics-partner.example
    .EXAMPLE
        Import-Csv .\webfilter-blocklist.csv | Add-NfvEgressCategory    # columns name, pattern, description
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][Alias('category')][string]$Name,
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$Pattern,
        [Parameter(ValueFromPipelineByPropertyName)][string]$Description
    )
    begin { $entries = New-Object System.Collections.Generic.List[object] }
    process {
        $entry = [ordered]@{ name = $Name; pattern = $Pattern }
        if ($Description) { $entry['description'] = $Description }
        $entries.Add($entry)
    }
    end {
        if ($entries.Count -eq 0) { return }
        if (-not $PSCmdlet.ShouldProcess("$($entries.Count) category entries", 'Add')) { return }
        Invoke-NfvJson -Method POST -Endpoint 'egress/categories/bulk' -Body @{ categories = $entries.ToArray() }
    }
}

function Remove-NfvEgressCategory {
    <#
    .SYNOPSIS
        Deletes your category entries by id (admin role).
    .EXAMPLE
        Get-NfvEgressCategory | Where-Object name -eq test | Remove-NfvEgressCategory
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][int]$Id)
    process {
        if ($PSCmdlet.ShouldProcess("category entry $Id", 'Delete')) { Invoke-NfvJson -Method DELETE -Endpoint "egress/categories/$Id" }
    }
}

function Import-NfvDnsLog {
    <#
    .SYNOPSIS
        Imports DNS evidence (IP -> name) so egress flows that carry only an IP get a name.
    .DESCRIPTION
        POST /api/v1/egress/dns/import. CSV / JSON / NDJSON with a name column (fqdn, name, query) and an
        IP column (ip, answer, address), or text lines 'name ip' and dnsmasq 'reply name is ip' logs.
    .EXAMPLE
        Import-NfvDnsLog .\dns-answers.csv
    .EXAMPLE
        Get-DnsServerResourceRecord -ZoneName corp.example -RRType A |
            ForEach-Object { "$($_.HostName).corp.example $($_.RecordData.IPv4Address)" } | Set-Content dns.txt
        Import-NfvDnsLog .\dns.txt
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)][Alias('PSPath')][string[]]$Path)
    process {
        foreach ($file in (Resolve-NfvInputFile -Cmdlet $PSCmdlet -LiteralPath $Path)) {
            if (-not $PSCmdlet.ShouldProcess($file, 'Import DNS names')) { continue }
            $response = Invoke-NfvRequest -Method POST -Endpoint 'egress/dns/import' -InFile $file -ContentType 'text/plain'
            $result = (Get-NfvResponseText $response) | ConvertFrom-Json
            $result | Add-Member -NotePropertyName path -NotePropertyValue $file
            $result
        }
    }
}

function Export-NfvEgressRule {
    <#
    .SYNOPSIS
        Exports the egress allowlist as FQDN-based firewall / proxy configuration.
    .DESCRIPTION
        Formats: azure (Azure Firewall policy rule collection group), paloalto, fortigate, squid, csv, json.
        category:<name> rules are expanded to the category's domains. With -Path the result is written to
        the file; without it csv comes back as objects, json / azure as objects, the rest as text.
    .EXAMPLE
        Export-NfvEgressRule -Format azure -Path .\egress-rcg.json
    .EXAMPLE
        Export-NfvEgressRule -Format squid | Set-Content \\proxy01\squid\conf.d\allowlist.conf
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][ValidateSet('json', 'csv', 'azure', 'paloalto', 'fortigate', 'squid')][string]$Format = 'json',
        [string]$Path,
        [switch]$ExcludeDeny,
        [switch]$Force
    )
    $query = [ordered]@{ format = $Format; include_deny = (-not $ExcludeDeny).ToString().ToLowerInvariant() }
    $kind = if ($Format -in @('json', 'azure')) { 'json' } elseif ($Format -eq 'csv') { 'csv' } else { 'text' }
    Export-NfvDocument -Cmdlet $PSCmdlet -Endpoint 'egress/export' -Query $query -Path $Path -Force:$Force -Kind $kind
}

function Export-NfvDocument {
    # Writes the response to -Path, or returns objects (json / csv) or text.
    param($Cmdlet, [string]$Endpoint, [System.Collections.IDictionary]$Query, [string]$Path, [switch]$Force, [string]$Kind)
    if ($Path) {
        $file = Resolve-NfvOutputFile -Cmdlet $Cmdlet -Path $Path -Force $Force
        Invoke-NfvRequest -Endpoint $Endpoint -Query $Query -OutFile $file
        Get-Item -LiteralPath $file
        return
    }
    switch ($Kind) {
        'json' { Invoke-NfvJson -Endpoint $Endpoint -Query $Query }
        'csv' {
            $text = Get-NfvResponseText (Invoke-NfvRequest -Endpoint $Endpoint -Query $Query)
            if ($text.Trim()) { $text | ConvertFrom-Csv }
        }
        default { Get-NfvResponseText (Invoke-NfvRequest -Endpoint $Endpoint -Query $Query) }
    }
}

Export-ModuleMember -Function @(
    'Connect-Lohkaus', 'Disconnect-Lohkaus', 'Get-NfvConnection', 'Invoke-NfvApi',
    'Import-NfvFlow', 'Export-NfvFlow', 'Get-NfvImport',
    'Import-NfvServer', 'Export-NfvServer',
    'Import-NfvRuleset', 'Import-NfvLoadBalancer', 'Export-NfvLoadBalancer',
    'Import-NfvExposure', 'Export-NfvExposure', 'Add-NfvExposureNat',
    'Export-NfvFirewallRule', 'Export-NfvMigrationPlan', 'Export-NfvRuleAnalysis',
    'Get-NfvEgressDestination', 'Get-NfvEgressRange', 'Add-NfvEgressRange', 'Remove-NfvEgressRange',
    'Get-NfvEgressRule', 'Add-NfvEgressRule', 'Remove-NfvEgressRule', 'Get-NfvEgressCategory', 'Add-NfvEgressCategory',
    'Remove-NfvEgressCategory', 'Import-NfvDnsLog', 'Export-NfvEgressRule'
)
