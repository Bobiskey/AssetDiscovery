<#
.SYNOPSIS
    Deletes old generated files from the install folder: scan logs, CSV / JSON exports and database backups.

.DESCRIPTION
    Run once a day by a scheduled task, as the same account as the daily scan.

    Logs and exports: files in the log folder (Logs) and the export folder (Exports) last written more than
    KeepLogDays days ago (config.json; default 7) are deleted. Only .log, .csv, .json and .txt files are touched.
    ScanQueue.log is added to all the time, so it is never old as a file; its lines older than KeepLogDays are
    trimmed instead.

    Database backups: .bak files in the backup folder (dbBackups) last written more than KeepBackupDays days ago
    (config.json; default 7) are deleted, but the newest backup is always kept, so a run of failed backups never
    leaves you with none.

    Nothing outside those folders is touched. 0 days keeps everything of that kind. Each run writes what it removed
    to a dated log, Logs\Cleanup-yyyyMMdd.log, which is itself deleted once it is older than KeepLogDays.

.PARAMETER KeepDays
    Overrides KeepLogDays from config.json for this run.

.PARAMETER KeepBackupDays
    Overrides KeepBackupDays from config.json for this run.

.EXAMPLE
    .\Invoke-Cleanup.ps1 -WhatIf
    Lists what would be deleted, and deletes nothing.

.EXAMPLE
    .\Invoke-Cleanup.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [int]$KeepDays = -1,
    [int]$KeepBackupDays = -1
)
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
if ($KeepDays -lt 0)       { $KeepDays       = [int](Get-Setting 'KeepLogDays' 7) }
if ($KeepBackupDays -lt 0) { $KeepBackupDays = [int](Get-Setting 'KeepBackupDays' 7) }
$LogFolder    = Resolve-LocalPath (Get-Setting 'LogFolder' 'Logs')
$CsvFolder    = Resolve-LocalPath (Get-Setting 'CsvFolder' 'Exports')
$BackupFolder = Resolve-LocalPath (Get-Setting 'BackupFolder' 'dbBackups')
$LogFile      = Join-Path $LogFolder ('Cleanup-{0:yyyyMMdd}.log' -f (Get-Date))   # one per day, deleted like the scan logs
$AppendedLogs = @('ScanQueue.log')   # added to on every run: trimmed by line, not deleted

function Write-Log([string]$Text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text
    Write-Host $line
    if ($WhatIfPreference) { return }
    if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder | Out-Null }
    Add-Content -LiteralPath $LogFile -Value $line
}

# Never clean a folder that is the install folder itself, holds it, or is a drive root
$rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
function Get-SafeFolders([string[]]$Paths, [string]$Setting) {
    foreach ($f in @($Paths) | Where-Object { $_ } | Select-Object -Unique) {
        $full = [IO.Path]::GetFullPath($f).TrimEnd('\')
        if ($full -eq $rootFull -or $rootFull.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase) -or $full -match '^[A-Za-z]:$|^\\\\[^\\]+\\[^\\]+$') {
            Write-Log "SKIPPED $f : it is the install folder, holds it, or is a drive root. Set $Setting in config.json to its own folder."
            continue
        }
        if (Test-Path -LiteralPath $full) { $full }
    }
}

# Deletes the files of the given kinds last written before the cutoff; returns a one-line summary
function Remove-OldFiles([string]$Label, [string[]]$Folders, [string[]]$Extensions, [int]$Days, [string]$Setting, [switch]$KeepNewest) {
    if ($Days -le 0) { return "$Label kept ($Setting 0)" }
    $cutoff = (Get-Date).Date.AddDays(-$Days)
    $removed = 0; $bytes = [long]0; $failed = 0; $trimmed = 0
    $all = @(foreach ($folder in $Folders) {
        Get-ChildItem -LiteralPath $folder -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $Extensions -contains $_.Extension.ToLower() } })
    $newest = if ($KeepNewest) { $all | Sort-Object LastWriteTime -Descending | Select-Object -First 1 } else { $null }
    foreach ($file in $all) {
        if ($AppendedLogs -contains $file.Name) {
            # Keep the file, drop its old lines (each starts yyyy-MM-dd)
            $lines = @(Get-Content -LiteralPath $file.FullName)
            $keep = @($lines | Where-Object { -not ($_ -match '^(\d{4}-\d{2}-\d{2}) ' -and [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', $null) -lt $cutoff) })
            if ($keep.Count -lt $lines.Count -and $PSCmdlet.ShouldProcess($file.FullName, "Trim $($lines.Count - $keep.Count) lines before $($cutoff.ToString('yyyy-MM-dd'))")) {
                [IO.File]::WriteAllLines($file.FullName, [string[]]$keep, (New-Object Text.UTF8Encoding($false)))
                $trimmed += $lines.Count - $keep.Count
            }
            continue
        }
        if ($file.LastWriteTime -ge $cutoff) { continue }
        if ($newest -and $file.FullName -eq $newest.FullName) { Write-Log "Kept $($file.Name): it is the newest backup, though older than $Days days. Check the backups are still being made."; continue }
        if ($PSCmdlet.ShouldProcess($file.FullName, 'Delete')) {
            try { $len = $file.Length; Remove-Item -LiteralPath $file.FullName -Force; $removed++; $bytes += $len }
            catch { $failed++; $script:anyFailed = $true; Write-Log "Could not delete $($file.FullName): $($_.Exception.Message)" }
        }
    }
    $s = '{0}: {1} files removed ({2:N0} KB) last written before {3:yyyy-MM-dd} ({4} {5})' -f $Label, $removed, ($bytes / 1KB), $cutoff, $Setting, $Days
    if ($trimmed) { $s += "; $trimmed old lines trimmed from ScanQueue.log" }
    if ($failed)  { $s += "; $failed could not be deleted" }
    return $s
}

$script:anyFailed = $false
$logSummary    = Remove-OldFiles 'logs and exports' @(Get-SafeFolders @($LogFolder, $CsvFolder) 'LogFolder / CsvFolder') @('.log', '.csv', '.json', '.txt') $KeepDays 'KeepLogDays'
$backupSummary = Remove-OldFiles 'database backups' @(Get-SafeFolders @($BackupFolder) 'BackupFolder') @('.bak') $KeepBackupDays 'KeepBackupDays' -KeepNewest
Write-Log "$logSummary. $backupSummary."
if ($script:anyFailed) { exit 1 }
exit 0
