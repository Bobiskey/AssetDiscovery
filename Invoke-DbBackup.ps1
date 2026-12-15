<#
.SYNOPSIS
    Backs up the Asset Discovery database to the dbBackups folder of the install folder.

.DESCRIPTION
    SQL Server Express has no SQL Server Agent, so a scheduled task runs this once a day, as the same account as the
    daily scan. It makes a full COPY_ONLY backup with CHECKSUM (COPY_ONLY, so it never changes what other backup
    software, e.g. a VM or Windows Server Backup, takes next), to <BackupFolder>\<Database>-yyyyMMdd-HHmmss.bak,
    then checks the file can be read back (RESTORE VERIFYONLY) where the sign-in is allowed to.
    Compression is used when the edition supports it (not Express).

    SQL Server itself writes the file, so its service account needs Modify on the backup folder. The installer gives
    it; if it is missing and this runs elevated, it is given and the backup retried once.
    SQL Server must be on this machine: the backup path is a folder here.
    Old backups are deleted by Invoke-Cleanup.ps1 after KeepBackupDays (config.json). Each run writes
    Logs\DbBackup-yyyyMMdd.log.

.EXAMPLE
    .\Invoke-DbBackup.ps1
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
$SqlServer    = Get-Setting 'SqlServer' 'localhost'
$Database     = Get-Setting 'Database' 'AssetInventory'
$SqlCredFile  = Resolve-LocalPath (Get-Setting 'SqlCredentialFile' '')
$BackupFolder = [IO.Path]::GetFullPath((Resolve-LocalPath (Get-Setting 'BackupFolder' 'dbBackups')))
$LogFolder    = Resolve-LocalPath (Get-Setting 'LogFolder' 'Logs')
$LogFile      = Join-Path $LogFolder ('DbBackup-{0:yyyyMMdd}.log' -f (Get-Date))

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
    $b['Data Source'] = $SqlServer; $b['Initial Catalog'] = 'master'; $b['Application Name'] = 'Asset Discovery backup'
    $b['Connect Timeout'] = 15; $b['TrustServerCertificate'] = $true
    if ($SqlCredential) { $b['User ID'] = $SqlCredential.UserName; $b['Password'] = $SqlCredential.GetNetworkCredential().Password }
    else { $b['Integrated Security'] = $true }
    $c = New-Object System.Data.SqlClient.SqlConnection $b.ConnectionString
    $c.Open(); return $c
}
function Invoke-SqlScalar($Conn, [string]$Sql, [hashtable]$Params = @{}) {
    $cmd = $Conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 3600
    foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Params[$k]) }
    return $cmd.ExecuteScalar()
}
function Test-Elevated { return (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

$conn = $null
try {
    $conn = New-SqlConnection
    $who = Invoke-SqlScalar $conn 'SELECT SUSER_SNAME()'

    # The backup path is a folder on this machine, so SQL Server must be here too
    $sqlMachine = [string](Invoke-SqlScalar $conn "SELECT CAST(SERVERPROPERTY('MachineName') AS nvarchar(128))")
    if ($sqlMachine -and $sqlMachine -ne $env:COMPUTERNAME) {
        throw "SQL Server runs on $sqlMachine, not on this machine, so it cannot write to $BackupFolder. Back the database up on $sqlMachine instead."
    }
    $dbId = Invoke-SqlScalar $conn 'SELECT DB_ID(@db)' @{ '@db' = $Database }
    if ($null -eq $dbId -or $dbId -is [DBNull]) { throw "Database $Database was not found on $SqlServer." }

    # Account SQL Server runs as (needs Modify on the folder)
    $svc = $null
    try { $svc = [string](Invoke-SqlScalar $conn "SELECT TOP 1 service_account FROM sys.dm_server_services WHERE servicename = N'SQL Server (' + ISNULL(CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)), N'MSSQLSERVER') + N')'") } catch { }
    if (-not $svc) {
        $inst = Invoke-SqlScalar $conn "SELECT CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128))"
        $svc = if ($inst -is [DBNull] -or -not $inst) { 'NT Service\MSSQLSERVER' } else { "NT Service\MSSQL`$$inst" }
    }

    if (-not (Test-Path -LiteralPath $BackupFolder)) { New-Item -ItemType Directory -Path $BackupFolder | Out-Null }
    $safeName = $Database -replace '[\\/:*?"<>|]', '_'
    $file = Join-Path $BackupFolder ('{0}-{1:yyyyMMdd-HHmmss}.bak' -f $safeName, (Get-Date))
    $compress = [int](Invoke-SqlScalar $conn "SELECT CAST(SERVERPROPERTY('EngineEdition') AS int)") -ne 4   # 4 = Express
    $with = 'COPY_ONLY, CHECKSUM, INIT, FORMAT' + $(if ($compress) { ', COMPRESSION' } else { '' })
    $backupSql = "BACKUP DATABASE @db TO DISK = @file WITH $with, NAME = @name"
    $params = @{ '@db' = $Database; '@file' = $file; '@name' = "Asset Discovery daily backup of $Database" }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        [void](Invoke-SqlScalar $conn $backupSql $params)
    } catch {
        $msg = $_.Exception.InnerException.Message; if (-not $msg) { $msg = $_.Exception.Message }
        if ($msg -match 'Operating system error 5' -and (Test-Elevated)) {
            # SQL Server may not write to the folder: give its service account Modify, then try once more
            Write-Log "SQL Server ($svc) could not write to $BackupFolder; giving it Modify and trying again."
            & icacls.exe "$BackupFolder" /grant "$($svc):(OI)(CI)M" /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls could not give $svc access to $BackupFolder." }
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
            [void](Invoke-SqlScalar $conn $backupSql $params)
        } elseif ($msg -match 'Operating system error 5') {
            throw "SQL Server ($svc) may not write to $BackupFolder. Run in an administrator window: icacls `"$BackupFolder`" /grant `"$($svc):(OI)(CI)M`""
        } else { throw }
    }
    $secs = $sw.Elapsed.TotalSeconds

    if (-not (Test-Path -LiteralPath $file)) { throw "SQL Server reported success, but $file is not there." }
    $size = (Get-Item -LiteralPath $file).Length

    # Read it back. Needs CREATE DATABASE permission; without it, the CHECKSUM taken during the backup still stands.
    $verified = 'not verified (the sign-in may not run RESTORE VERIFYONLY; the backup checksum was still checked)'
    try { [void](Invoke-SqlScalar $conn 'RESTORE VERIFYONLY FROM DISK = @file WITH CHECKSUM' @{ '@file' = $file }); $verified = 'verified' }
    catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; if ($m -notmatch 'permission|denied') { throw "The backup file failed verification: $m" } }

    Write-Log ('Backed up {0} to {1} ({2:N1} MB{3}, {4:N0} s, as {5}); {6}.' -f $Database, $file, ($size / 1MB), $(if ($compress) { ', compressed' } else { '' }), $secs, $who, $verified)
    exit 0
} catch {
    $msg = $_.Exception.InnerException.Message; if (-not $msg) { $msg = $_.Exception.Message }
    Write-Log "BACKUP FAILED: $msg"
    exit 1
} finally {
    if ($conn) { $conn.Close() }
}
