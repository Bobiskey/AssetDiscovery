<#
.SYNOPSIS
    Updates the MAC vendor list (oui.csv) that the scanner uses to name each device's maker.

.DESCRIPTION
    Downloads the IEEE MA-L list (https://standards-oui.ieee.org/oui/oui.csv) to a temporary file in this
    folder and checks it before replacing oui.csv:
      - the header is the IEEE format the scanner reads (Registry, Assignment, Organization Name)
      - it has at least 20,000 prefixes, and no fewer than 90% of the current list
    The previous list is kept as oui.csv.previous. If anything fails, oui.csv is left as it was and the
    script exits with code 1. Writes a log to the Logs folder.
    Run monthly by the scheduled task "Asset Discovery - MAC vendor list".

.EXAMPLE
    .\Update-OuiList.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$here     = $PSScriptRoot
$target   = Join-Path $here 'oui.csv'
$download = Join-Path $here 'oui.csv.download'
$previous = Join-Path $here 'oui.csv.previous'
$logDir   = Join-Path $here 'Logs'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
$log = Join-Path $logDir ("OuiUpdate-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

function Write-Log([string]$Message, [string]$Level = 'INFO') {
    $line = "{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}" -f (Get-Date), $Level, $Message
    Add-Content -LiteralPath $log -Value $line
    Write-Host $line
}

try {
    Write-Log "Updating the MAC vendor list as $env:USERDOMAIN\$env:USERNAME"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri 'https://standards-oui.ieee.org/oui/oui.csv' -OutFile $download -UseBasicParsing `
        -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' -TimeoutSec 300
    Write-Log ("Downloaded {0:N1} MB" -f ((Get-Item -LiteralPath $download).Length / 1MB))

    $header = Get-Content -LiteralPath $download -TotalCount 1
    if ($header -notmatch '^Registry,Assignment,Organization Name') { throw "The download is not the IEEE OUI list (first line: '$header')." }
    $newCount = @(Import-Csv -LiteralPath $download | Where-Object { $_.Assignment -match '^[0-9A-F]{6}$' }).Count
    $oldCount = if (Test-Path -LiteralPath $target) { @(Import-Csv -LiteralPath $target).Count } else { 0 }
    Write-Log "New list: $newCount prefixes (current list: $oldCount)"
    if ($newCount -lt 20000) { throw "The download has only $newCount prefixes; expected at least 20,000." }
    if ($oldCount -gt 0 -and $newCount -lt [int]($oldCount * 0.9)) { throw "The download has $newCount prefixes, much fewer than the current $oldCount." }

    if (Test-Path -LiteralPath $target) { Copy-Item -LiteralPath $target -Destination $previous -Force }
    Move-Item -LiteralPath $download -Destination $target -Force
    Write-Log "oui.csv updated ($($newCount - $oldCount) more prefixes than before). Previous list kept as oui.csv.previous."

    # Keep 12 months of these logs
    Get-ChildItem -LiteralPath $logDir -Filter 'OuiUpdate-*.log' | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-400) } | Remove-Item -Force
    exit 0
}
catch {
    Write-Log "Update failed, oui.csv not changed: $($_.Exception.Message)" 'ERROR'
    if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
    exit 1
}
