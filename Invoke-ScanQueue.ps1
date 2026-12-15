<#
.SYNOPSIS
    Runs the rescans that people have asked for on the web site (Unknown Devices > Rescan).

.DESCRIPTION
    Run every minute by a scheduled task, as the same account as the daily scan. It takes the queued requests
    from dbo.ScanRequest and, if there are any, scans just those addresses with Invoke-AssetAudit.ps1, then records
    on each request whether the device answered. With nothing queued it ends at once, writing nothing.
    Each run that does work adds a few lines to Logs\ScanQueue.log; the scan itself writes its usual log.

.EXAMPLE
    .\Invoke-ScanQueue.ps1
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

# Settings, as Invoke-AssetAudit.ps1 reads them
$cfg = $null
$cfgPath = Join-Path $Root 'config.json'
if (Test-Path -LiteralPath $cfgPath) { $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json }
function Get-Setting([string]$Name, $Default) {
    if ($cfg -and $cfg.PSObject.Properties[$Name] -and $null -ne $cfg.$Name -and "$($cfg.$Name)" -ne '') { return $cfg.$Name }
    return $Default
}
function Resolve-LocalPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if ([IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $Root $Path)
}
$SqlServer = Get-Setting 'SqlServer' 'localhost'
$Database  = Get-Setting 'Database' 'AssetInventory'
$SqlCredFile = Resolve-LocalPath (Get-Setting 'SqlCredentialFile' '')
$LogFolder = Resolve-LocalPath (Get-Setting 'LogFolder' 'Logs')
$LogFile   = Join-Path $LogFolder 'ScanQueue.log'

function Write-Log([string]$Text) {
    if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder | Out-Null }
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text
    Add-Content -LiteralPath $LogFile -Value $line
    Write-Host $line
}

# Same sign-in as the scan: the saved SQL login if this account can read it, otherwise Windows authentication
$SqlCredential = $null
if ($SqlCredFile -and (Test-Path -LiteralPath $SqlCredFile)) { try { $SqlCredential = Import-Clixml -LiteralPath $SqlCredFile } catch { $SqlCredential = $null } }
function New-SqlConnection {
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $b['Data Source'] = $SqlServer; $b['Initial Catalog'] = $Database; $b['Application Name'] = 'Asset Discovery rescan queue'
    $b['Connect Timeout'] = 15; $b['TrustServerCertificate'] = $true
    if ($SqlCredential) { $b['User ID'] = $SqlCredential.UserName; $b['Password'] = $SqlCredential.GetNetworkCredential().Password }
    else { $b['Integrated Security'] = $true }
    $c = New-Object System.Data.SqlClient.SqlConnection $b.ConnectionString
    $c.Open(); return $c
}
function Invoke-Sql([string]$Sql, [hashtable]$Params = @{}) {
    $conn = New-SqlConnection
    try {
        $cmd = $conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
        foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $(if ($null -eq $Params[$k]) { [DBNull]::Value } else { $Params[$k] })) }
        $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader()); return ,$t
    } finally { $conn.Close() }
}

$requests = Invoke-Sql 'EXEC dbo.usp_TakeScanRequests;'
if ($requests.Rows.Count -eq 0) { exit 0 }   # nothing asked for

$ids = @($requests.Rows | ForEach-Object { [int]$_['RequestId'] })
$ips = @($requests.Rows | ForEach-Object { [string]$_['IPAddress'] } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } | Select-Object -Unique)
Write-Log "Rescan requested for $($ips -join ', ') (request $($ids -join ', '))"
if (-not $ips) {
    Invoke-Sql 'EXEC dbo.usp_FinishScanRequests @RequestIds = @Ids, @Failed = @Msg;' @{ '@Ids' = ($ids -join ','); '@Msg' = 'Not a valid IPv4 address' } | Out-Null
    Write-Log 'Nothing valid to scan.'; exit 1
}

$before = [int](Invoke-Sql 'SELECT ISNULL(MAX(ScanId), 0) AS Id FROM dbo.ScanRun;').Rows[0]['Id']
$targets = $ips -join ','
$exitCode = 0
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Invoke-AssetAudit.ps1') -Targets $targets *> $null
    $exitCode = $LASTEXITCODE
} catch { $exitCode = -1; Write-Log "The scan could not be started: $($_.Exception.Message)" }

# The scan run this started: after the one before, for exactly these addresses
$scan = Invoke-Sql 'SELECT TOP (1) ScanId, Status FROM dbo.ScanRun WHERE ScanId > @Before AND Targets = @Targets ORDER BY ScanId DESC;' @{ '@Before' = $before; '@Targets' = ($ips -join ', ') }
$scanId = if ($scan.Rows.Count) { [int]$scan.Rows[0]['ScanId'] } else { $null }
$failed = if (-not $scanId) { "The scan did not start or could not reach the database (exit code $exitCode); see the scan log in $LogFolder" }
          elseif ($exitCode -ne 0) { "The scan finished with problems (exit code $exitCode); see the scan log in $LogFolder" } else { $null }
Invoke-Sql 'EXEC dbo.usp_FinishScanRequests @RequestIds = @Ids, @ScanId = @ScanId, @Failed = @Msg;' @{ '@Ids' = ($ids -join ','); '@ScanId' = $scanId; '@Msg' = $failed } | Out-Null
Write-Log $(if ($failed) { "Failed: $failed" } else { "Done: scan $scanId" })
exit $(if ($failed) { 1 } else { 0 })
