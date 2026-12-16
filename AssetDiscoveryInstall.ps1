<#
.SYNOPSIS
    Installs Asset Discovery on this machine: the SQL database, the web site in IIS, the daily network scan and,
    optionally, the reports on SQL Server Reporting Services / Power BI Report Server.

.DESCRIPTION
    Run it from the folder it came in, wherever that is: everything is set up to run from this folder.
    Run in Windows PowerShell 5.1 as administrator (right-click PowerShell > Run as administrator):

        cd <this folder>
        .\AssetDiscoveryInstall.ps1

    1. Checks what is needed and stops, saying what to fix, if anything is missing:
         - IIS with ASP.NET 4.8 and Windows Authentication (required)
         - SQL Server 2017 or later, on this machine or another (required; SQL Server Express is free)
         - SQL Server Reporting Services or Power BI Report Server (optional: only for the reports)
    2. Asks for the networks to scan, SNMP communities, DNS servers, SQL details, the account the scan runs as,
       how many days to keep log files, CSV exports and database backups, the web site, who administers it, and the report server.
    3. Shows a summary, and changes nothing until you confirm.
    4. Sets up: folder permissions, database, SQL logins, settings, web site, firewall rule, scheduled tasks,
       and the reports if chosen.
    Safe to run again, e.g. to change answers or after moving the folder.

.PARAMETER CheckOnly
    Only check the prerequisites and report; changes nothing.

.EXAMPLE
    .\AssetDiscoveryInstall.ps1

.EXAMPLE
    .\AssetDiscoveryInstall.ps1 -CheckOnly
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root    = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$WebPath = Join-Path $Root 'Web'
$AppPool = 'AssetDiscoveryWeb'
$TaskScan = 'Asset Discovery - Daily scan'
$TaskOui  = 'Asset Discovery - MAC vendor list'
$TaskQueue = 'Asset Discovery - Rescan requests'
$TaskClean = 'Asset Discovery - Clean up'
$TaskBackup = 'Asset Discovery - Database backup'
$BackupTime = '21:00'
$SqlExpressUrl = 'https://www.microsoft.com/sql-server/sql-server-downloads'

$LogDir = Join-Path $Root 'Logs'
if (-not $CheckOnly -and -not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$LogFile = Join-Path $LogDir ('Install-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))

#region ---------------------------------------------------------------- Helpers

function Write-Log([string]$Text) {
    if (Test-Path -LiteralPath $LogDir) { Add-Content -LiteralPath $LogFile -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text) }
}
function Write-Title([string]$Text) { Write-Host ''; Write-Host $Text -ForegroundColor Cyan; Write-Host ('-' * $Text.Length) -ForegroundColor Cyan; Write-Log "== $Text" }
function Write-Ok([string]$Text)    { Write-Host "  [OK]   $Text" -ForegroundColor Green;  Write-Log "OK   $Text" }
function Write-Bad([string]$Text)   { Write-Host "  [FAIL] $Text" -ForegroundColor Red;    Write-Log "FAIL $Text" }
function Write-Note([string]$Text)  { Write-Host "         $Text" -ForegroundColor Gray;   Write-Log "     $Text" }
function Write-Warn([string]$Text)  { Write-Host "  [WARN] $Text" -ForegroundColor Yellow; Write-Log "WARN $Text" }
function Write-Step([string]$Text)  { Write-Host "-> $Text" -ForegroundColor Cyan; Write-Log "-> $Text" }

function Stop-Install([string]$Text) {
    Write-Host ''
    Write-Host $Text -ForegroundColor Red
    Write-Log "STOPPED: $Text"
    Write-Host 'Nothing more was changed. Fix the above and run the installer again.' -ForegroundColor Yellow
    exit 1
}

# Asks a question; Enter takes the default. $Check returns an error message, or nothing if the answer is fine.
function Read-Answer([string]$Question, [string]$Default = '', [scriptblock]$Check, [switch]$AllowEmpty) {
    while ($true) {
        $prompt = if ($Default) { "$Question [$Default]" } else { $Question }
        $a = (Read-Host $prompt).Trim()
        if (-not $a) { $a = $Default }
        if (-not $a -and -not $AllowEmpty) { Write-Host '  Please enter a value.' -ForegroundColor Yellow; continue }
        if ($Check -and $a) { $err = & $Check $a; if ($err) { Write-Host "  $err" -ForegroundColor Yellow; continue } }
        return $a
    }
}
function Read-YesNo([string]$Question, [bool]$Default = $true) {
    while ($true) {
        $a = (Read-Host ("$Question " + $(if ($Default) { '[Y/n]' } else { '[y/N]' }))).Trim()
        if (-not $a) { return $Default }
        if ($a -match '^(y|yes)$') { return $true }
        if ($a -match '^(n|no)$') { return $false }
    }
}
function Split-List([string]$Text) { return @($Text -split '[,;\s]+' | Where-Object { $_ }) }

function Test-IPv4([string]$Text) { return $Text -match '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$' }
function Test-Target([string]$Text) {
    if (Test-IPv4 $Text) { return $true }
    if ($Text -match '^([\d.]+)/(\d{1,2})$') { return (Test-IPv4 $Matches[1]) -and [int]$Matches[2] -ge 8 -and [int]$Matches[2] -le 32 }
    if ($Text -match '^([\d.]+)-([\d.]+)$') { return (Test-IPv4 $Matches[1]) -and ((Test-IPv4 $Matches[2]) -or $Matches[2] -match '^\d{1,3}$') }
    return $false
}

function Get-QuotedName([string]$Name) { return '[' + $Name.Replace(']', ']]') + ']' }
function Get-QuotedText([string]$Text) { return "N'" + $Text.Replace("'", "''") + "'" }

$script:SqlSetupCred = $null
function New-SqlConnection([string]$Server, [string]$Catalog = 'master') {
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $b['Data Source'] = $Server; $b['Initial Catalog'] = $Catalog; $b['TrustServerCertificate'] = $true; $b['Connect Timeout'] = 15
    if ($script:SqlSetupCred) { $b['User ID'] = $script:SqlSetupCred.UserName; $b['Password'] = $script:SqlSetupCred.GetNetworkCredential().Password }
    else { $b['Integrated Security'] = $true }
    $c = New-Object System.Data.SqlClient.SqlConnection $b.ConnectionString
    $c.Open()
    return $c
}
function Invoke-SqlText($Conn, [string]$Sql, [switch]$Scalar) {
    $cmd = $Conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
    try { if ($Scalar) { return $cmd.ExecuteScalar() } else { [void]$cmd.ExecuteNonQuery() } } finally { $cmd.Dispose() }
}

function Test-LocalServerName([string]$Server) {
    $hostPart = ($Server -split '[\\,]')[0].Trim().ToLower()
    $me = @('localhost', '.', '(local)', '127.0.0.1', $env:COMPUTERNAME.ToLower())
    try { $me += [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName.ToLower() } catch { }
    return $me -contains $hostPart
}

# The network each of this machine's IPv4 addresses is on, e.g. 192.168.1.0/24
function Get-LocalNetworks {
    $nets = @()
    foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixLength -ge 8 })) {
        $b = [Net.IPAddress]::Parse($a.IPAddress).GetAddressBytes(); [Array]::Reverse($b)
        $n = [int64][BitConverter]::ToUInt32($b, 0)
        $mask = [int64]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $a.PrefixLength))
        $nb = [BitConverter]::GetBytes([uint32]($n -band $mask)); [Array]::Reverse($nb)
        $nets += "$((New-Object Net.IPAddress (,$nb)).ToString())/$($a.PrefixLength)"
    }
    return @($nets | Select-Object -Unique)
}

function Test-Credential([pscredential]$Cred) {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $user = $Cred.UserName
    if ($user -match '@') { $type = 'Domain'; $ctxName = $null; $name = $user }
    else {
        if ($user -notmatch '\\') { $user = "$env:USERDOMAIN\$user" }
        $dom, $name = $user.Split('\', 2)
        if ($dom -eq '.' -or $dom -eq $env:COMPUTERNAME) { $type = 'Machine'; $ctxName = $env:COMPUTERNAME } else { $type = 'Domain'; $ctxName = $dom }
    }
    try {
        $ctx = if ($ctxName) { New-Object System.DirectoryServices.AccountManagement.PrincipalContext($type, $ctxName) } else { New-Object System.DirectoryServices.AccountManagement.PrincipalContext($type) }
        return $ctx.ValidateCredentials($name, $Cred.GetNetworkCredential().Password)
    } catch { return $null }   # couldn't check (e.g. domain controller not reachable)
}

# "DOMAIN\name" for any way an account can be typed
function Get-AccountName([string]$User) {
    try { $sid = (New-Object Security.Principal.NTAccount $User).Translate([Security.Principal.SecurityIdentifier]); return $sid.Translate([Security.Principal.NTAccount]).Value } catch { return $null }
}

#endregion

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name

Write-Host ''
Write-Host 'Asset Discovery - installer' -ForegroundColor White
Write-Host "Install folder: $Root"
Write-Log "Installer started by $me in $Root"

#region ---------------------------------------------------------------- 1. Prerequisites

Write-Title '1. Checking what is needed'
$problems = @()

# Windows PowerShell 5.1, elevated, .NET 4.8
if ($PSVersionTable.PSEdition -eq 'Core') { Write-Bad 'This is PowerShell 7. Run the installer in Windows PowerShell 5.1 (powershell.exe).'; $problems += 'PowerShell' }
else { Write-Ok "Windows PowerShell $($PSVersionTable.PSVersion)" }
if ($isAdmin) { Write-Ok "Running as administrator ($me)" }
else { Write-Bad 'Not running as administrator. Right-click Windows PowerShell > Run as administrator.'; $problems += 'Elevation' }
$netRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
if ($netRelease -ge 528040) { Write-Ok '.NET Framework 4.8 or later' }
else { Write-Bad '.NET Framework 4.8 is needed (the web site uses it). Install it from https://dotnet.microsoft.com/download/dotnet-framework/net48'; $problems += '.NET' }

# IIS (required)
$isServerOs = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
$iisMissing = @()
if ($isServerOs -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
    $need = [ordered]@{ 'Web-Server' = 'IIS web server'; 'Web-Asp-Net45' = 'ASP.NET 4.8'; 'Web-Windows-Auth' = 'Windows Authentication'; 'Web-Scripting-Tools' = 'IIS management scripts' }
    foreach ($k in $need.Keys) { $f = Get-WindowsFeature -Name $k -ErrorAction SilentlyContinue; if (-not $f -or -not $f.Installed) { $iisMissing += "$k ($($need[$k]))" } }
    $iisFix = 'Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Windows-Auth, Web-Scripting-Tools, Web-Mgmt-Console'
} else {
    $need = [ordered]@{ 'IIS-WebServer' = 'IIS web server'; 'IIS-ASPNET45' = 'ASP.NET 4.8'; 'IIS-WindowsAuthentication' = 'Windows Authentication'; 'IIS-ManagementScriptingTools' = 'IIS management scripts' }
    foreach ($k in $need.Keys) {
        $f = $null; try { $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction Stop } catch { }
        if (-not $f -or $f.State -ne 'Enabled') { $iisMissing += "$k ($($need[$k]))" }
    }
    $iisFix = 'Enable-WindowsOptionalFeature -Online -All -FeatureName IIS-WebServerRole, IIS-WebServer, IIS-ASPNET45, IIS-WindowsAuthentication, IIS-ManagementScriptingTools, IIS-ManagementConsole'
}
if (-not $iisMissing -and -not (Get-Service W3SVC -ErrorAction SilentlyContinue)) { $iisMissing += 'W3SVC (World Wide Web Publishing service)' }
if ($iisMissing) {
    Write-Bad ('IIS is not installed, or parts of it are missing: ' + ($iisMissing -join ', '))
    Write-Note 'Install them in an administrator PowerShell window, then run this installer again:'
    Write-Note "  $iisFix"
    $problems += 'IIS'
} else { Write-Ok 'IIS with ASP.NET 4.8 and Windows Authentication' }

# SQL Server (required)
$localSql = @()
$instKey = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
if (Test-Path $instKey) {
    foreach ($p in (Get-Item $instKey).Property) {
        $svcName = if ($p -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$p" }
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        $localSql += [pscustomobject]@{ Instance = $p; Server = $(if ($p -eq 'MSSQLSERVER') { 'localhost' } else { "localhost\$p" }); Running = ($svc -and $svc.Status -eq 'Running') }
    }
}
foreach ($s in $localSql) {
    if ($s.Running) { Write-Ok "SQL Server on this machine: $($s.Server) (running)" } else { Write-Warn "SQL Server on this machine: $($s.Server) is installed but not running" }
}

# Reporting (optional)
$reportSvc = @(Get-Service -Name 'PowerBIReportServer', 'SQLServerReportingServices', 'ReportServer', 'ReportServer$*' -ErrorAction SilentlyContinue)
if ($reportSvc) {
    foreach ($r in $reportSvc) {
        $what = if ($r.Name -eq 'PowerBIReportServer') { 'Power BI Report Server' } else { 'SQL Server Reporting Services' }
        if ($r.Status -eq 'Running') { Write-Ok "$what on this machine (optional, for the reports)" } else { Write-Warn "$what is installed on this machine but not running" }
    }
} else { Write-Note 'No report server on this machine (optional: only needed for the reports; one on another server can be used).' }

if ($problems) { Stop-Install ("Missing: " + ($problems -join ', ') + '.') }

# Which SQL Server: on this machine, or another one
Write-Host ''
$running = @($localSql | Where-Object { $_.Running })
if ($running) {
    $SqlServer = Read-Answer 'SQL Server to use (SERVER or SERVER\INSTANCE)' $running[0].Server
} else {
    Write-Warn 'No running SQL Server was found on this machine.'
    $SqlServer = Read-Answer 'If SQL Server is on another server, type its name (SERVER or SERVER\INSTANCE); press Enter if there is none' '' -AllowEmpty
    if (-not $SqlServer) {
        Stop-Install ("SQL Server is required. SQL Server Express is a free edition that is enough for this: download it from $SqlExpressUrl " +
                      '(choose Express, then the Basic installation), and run this installer again.')
    }
}
$SqlIsLocal = Test-LocalServerName $SqlServer

if (-not (Read-YesNo "Connect to $SqlServer with your Windows account ($me) to set it up?" $true)) {
    $script:SqlSetupCred = Get-Credential -Message "SQL Server login with sysadmin rights on $SqlServer (used only during setup, not saved)"
    if (-not $script:SqlSetupCred) { Stop-Install 'No SQL login was given.' }
}
try {
    $conn = New-SqlConnection $SqlServer
    $ver = [int](Invoke-SqlText $conn "SELECT CONVERT(INT, SERVERPROPERTY('ProductMajorVersion'))" -Scalar)
    $edition = [string](Invoke-SqlText $conn "SELECT CONVERT(NVARCHAR(128), SERVERPROPERTY('Edition'))" -Scalar)
    $isSysadmin = [int](Invoke-SqlText $conn "SELECT IS_SRVROLEMEMBER('sysadmin')" -Scalar)
    $conn.Close()
} catch {
    Stop-Install ("Could not connect to SQL Server '$SqlServer': $($_.Exception.Message)`n" +
                  "Check the name, that the SQL Server service is running and that TCP/IP is enabled for remote servers. " +
                  "If you don't have SQL Server, SQL Server Express is free: $SqlExpressUrl")
}
if ($ver -lt 14) { Stop-Install "SQL Server $SqlServer is version $ver. SQL Server 2017 (version 14) or later is needed. SQL Server Express (free): $SqlExpressUrl" }
Write-Ok "Connected to $SqlServer ($edition, version $ver)"
if ($isSysadmin -ne 1) { Stop-Install "The account used to connect is not sysadmin on $SqlServer. Setup needs to create the database and logins: use a sysadmin account." }
Write-Ok 'Setup account is sysadmin on SQL Server'

if ($CheckOnly) {
    Write-Host ''
    Write-Host 'All required parts are in place. Run without -CheckOnly to install.' -ForegroundColor Green
    exit 0
}

#endregion

#region ---------------------------------------------------------------- 2. Questions

Write-Title '2. Settings'
$cfgPath = Join-Path $Root 'config.json'
$cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
function Get-Current([string]$Name) { $p = $cfg.PSObject.Properties[$Name]; if ($p) { return $p.Value } else { return $null } }

# Networks
Write-Host 'Networks to scan, as 192.168.1.0/24, a range 192.168.1.10-192.168.1.50, or single addresses (comma separated).'
$defNets = @(Get-Current 'Targets'); if (-not $defNets) { $defNets = Get-LocalNetworks }
$Targets = Split-List (Read-Answer 'Networks' ($defNets -join ', ') {
    param($a) $bad = @(Split-List $a | Where-Object { -not (Test-Target $_) }); if ($bad) { "Not understood: $($bad -join ', ')" } })

# SNMP
Write-Host ''
Write-Host 'Read-only SNMP community names, so switches, firewalls, printers and Wi-Fi access points can be read (comma separated).'
$defComm = @(Get-Current 'SnmpCommunities'); if (-not $defComm) { $defComm = @('public') }
if (@($defComm | Where-Object { $_ -ne 'public' })) {
    # Already set up: don't show the saved names on screen
    $a = Read-Answer "SNMP communities (Enter keeps the $($defComm.Count) already saved)" 'keep'
    $Communities = if ($a -eq 'keep') { $defComm } else { Split-List $a }
} else {
    $Communities = Split-List (Read-Answer 'SNMP communities' ($defComm -join ', '))
}

# DNS
Write-Host ''
$ownDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
Write-Host ("Device names are looked up on this machine's own DNS servers" + $(if ($ownDns) { " ($($ownDns -join ', '))" } else { '' }) + '. Add any other DNS servers to ask (optional; type none for no extra ones).')
$DnsServers = Split-List (Read-Answer 'Extra DNS servers' ((@(Get-Current 'DnsServers')) -join ', ') {
    param($a) if ($a -eq 'none') { return }; $bad = @(Split-List $a | Where-Object { -not (Test-IPv4 $_) }); if ($bad) { "Not an IPv4 address: $($bad -join ', ')" } } -AllowEmpty)
if ($DnsServers -contains 'none') { $DnsServers = @() }

# Database
Write-Host ''
$Database = Read-Answer 'Database name' $(if (Get-Current 'Database') { Get-Current 'Database' } else { 'AssetInventory' }) {
    param($a) if ($a -notmatch '^[A-Za-z][A-Za-z0-9_]{0,99}$') { 'Use letters, digits and underscores only, starting with a letter.' } }

# Scan account
Write-Host ''
Write-Host 'The daily scan runs as a Windows account. To read Windows machines in detail (hardware, software, users) it must be'
Write-Host 'a local administrator on them, so a domain service account in a group that is local admin on your PCs and servers is best.'
$TaskCred = $null
for ($i = 1; $i -le 3 -and -not $TaskCred; $i++) {
    $c = Get-Credential -Message 'Account the daily scan runs as (DOMAIN\user)'
    if (-not $c) { Stop-Install 'No account was given for the scheduled task.' }
    $acct = Get-AccountName $c.UserName
    if (-not $acct) { Write-Host "  Account '$($c.UserName)' was not found." -ForegroundColor Yellow; continue }
    $ok = Test-Credential $c
    if ($ok -eq $false) { Write-Host '  The password is not right for that account.' -ForegroundColor Yellow; continue }
    if ($null -eq $ok) { Write-Warn 'The password could not be checked (the domain was not reachable); it will be checked when the task is created.' }
    $TaskCred = New-Object pscredential($acct, $c.Password)
}
if (-not $TaskCred) { Stop-Install 'No valid account was given for the scheduled task.' }
$TaskAccount = $TaskCred.UserName
if (-not $SqlIsLocal -and $TaskAccount.Split('\')[0] -eq $env:COMPUTERNAME) {
    Stop-Install "SQL Server is on another machine, so the scan needs a domain account to sign in to it; $TaskAccount is local to this machine."
}
$ScanTime = Read-Answer 'Time of the daily scan (24-hour, HH:mm; daytime, when PCs are switched on)' '09:30' {
    param($a) if ($a -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { 'Use HH:mm, e.g. 09:30' } }
$defKeep = if ($cfg -and $cfg.PSObject.Properties['KeepLogDays'] -and "$($cfg.KeepLogDays)" -match '^\d+$') { [string]$cfg.KeepLogDays } else { '7' }
$KeepLogDays = [int](Read-Answer 'Days to keep log files and exported CSV data (older ones are deleted every day; 0 keeps everything)' $defKeep {
    param($a) if ($a -notmatch '^\d{1,4}$') { 'Enter a number of days, e.g. 7' } })
$defUnseen = if ($cfg -and $cfg.PSObject.Properties['UnseenDays'] -and "$($cfg.UnseenDays)" -match '^\d+$' -and [int]$cfg.UnseenDays -ge 1) { [string]$cfg.UnseenDays } else { '90' }
$UnseenDays = [int](Read-Answer 'Days a device can go without being seen by the scan before it is listed on the Unseen Devices web page (nothing is deleted automatically)' $defUnseen {
    param($a) if ($a -notmatch '^\d{1,4}$' -or [int]$a -lt 1) { 'Enter a number of days from 1 to 3650, e.g. 90' } elseif ([int]$a -gt 3650) { 'At most 3650 days' } })
# Database backups (SQL Server Express has no Agent, so a scheduled task makes them); only when SQL Server is on this machine
$KeepBackupDays = 0
if ($SqlIsLocal) {
    $defKeepBak = if ($cfg -and $cfg.PSObject.Properties['KeepBackupDays'] -and "$($cfg.KeepBackupDays)" -match '^\d+$') { [string]$cfg.KeepBackupDays } else { '7' }
    $KeepBackupDays = [int](Read-Answer "Days to keep database backups (one a day at $BackupTime, in $Root\dbBackups; older ones are deleted, the newest is always kept; 0 keeps everything)" $defKeepBak {
        param($a) if ($a -notmatch '^\d{1,4}$') { 'Enter a number of days, e.g. 7' } })
}

# Web site
Write-Host ''
Write-Host "Web site (IIS on this machine, $env:COMPUTERNAME)."
Import-Module WebAdministration
$SiteName = Read-Answer 'Web site name' 'Asset Discovery'
$existing = Get-Website -Name $SiteName -ErrorAction SilentlyContinue
$defPort = if ($existing) { [string](($existing.bindings.Collection | Select-Object -First 1).bindingInformation -split ':')[1] } else { '8080' }
$Port = [int](Read-Answer 'Web site port' $defPort {
    param($a)
    if ($a -notmatch '^\d{2,5}$' -or [int]$a -gt 65535) { return 'Enter a port number, e.g. 8080' }
    $other = Get-WebBinding | Where-Object { $_.bindingInformation -like "*:$($a):*" -and $_.ItemXPath -notlike "*@name='$SiteName'*" }
    if ($other) { return "Port $a is used by another IIS site." }
    if (-not $existing -and (Get-NetTCPConnection -LocalPort ([int]$a) -State Listen -ErrorAction SilentlyContinue)) { return "Something on this machine is already listening on port $a." }
})
if ($existing -and $existing.physicalPath -ne $WebPath) {
    if (-not (Read-YesNo "An IIS site called '$SiteName' already exists ($($existing.physicalPath)). Point it at this folder instead?" $false)) { Stop-Install 'Choose another web site name.' }
}
Write-Host 'The site administrator can see every page and decides who else can (on the site''s Access page).'
$SiteAdmin = Read-Answer 'Site administrator (DOMAIN\user or DOMAIN\group)' $me { param($a) if (-not (Get-AccountName $a)) { "Account '$a' was not found." } }
$SiteAdmin = Get-AccountName $SiteAdmin

# Reports (optional)
$Reports = $false; $ReportUrl = $null; $ReportFolder = 'Asset Discovery'
Write-Host ''
$askReports = if ($reportSvc) { Read-YesNo 'A report server was found on this machine. Add the reports to it?' $true }
              else { Read-YesNo 'Add the reports to a report server on another machine (SQL Server Reporting Services or Power BI Report Server)?' $false }
if ($askReports) {
    $fqdn = try { [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName.ToLower() } catch { $env:COMPUTERNAME }
    $defUrl = if ($reportSvc) { "http://$fqdn/reports" } else { '' }
    while ($true) {
        $u = Read-Answer 'Report server web portal URL (e.g. http://server/reports; press Enter with nothing to skip reports)' $defUrl -AllowEmpty
        if (-not $u) { break }
        $u = $u.TrimEnd('/')
        try {
            [void](Invoke-RestMethod -Uri "$u/api/v2.0/System" -UseDefaultCredentials -TimeoutSec 30)
            Write-Ok "Report server answers at $u"
            $Reports = $true; $ReportUrl = $u
            $ReportFolder = Read-Answer 'Folder for the reports on the report server' 'Asset Discovery' { param($a) if ($a -match '[/\\:*?"<>|]') { 'No / \ : * ? " < > | in the name.' } }
            break
        } catch {
            Write-Warn "No report server answered at $u ($($_.Exception.Message)). Check the URL is the web portal (ending /reports) and that you are a Content Manager there."
        }
    }
}

$FirstScan = Read-YesNo 'Start a first scan when the installation is finished? (it runs in the background and can take hours on large networks)' $false

# Who the web site uses to read SQL: its own IIS account on this machine, or this computer's account for SQL on another server
$WebSqlLogin = if ($SqlIsLocal) { "IIS APPPOOL\$AppPool" } else { Get-AccountName "$env:COMPUTERNAME`$" }
if (-not $WebSqlLogin) { Stop-Install "SQL Server is on another machine, so the web site signs in to it as this computer's domain account, but $env:COMPUTERNAME is not in a domain. Use SQL Server on this machine instead." }

#endregion

#region ---------------------------------------------------------------- 3. Summary

Write-Title '3. Summary'
$sum = [ordered]@{
    'Install folder'       = $Root
    'Networks to scan'     = $Targets -join ', '
    'SNMP communities'     = "$($Communities.Count) entered"
    'Extra DNS servers'    = $(if ($DnsServers) { $DnsServers -join ', ' } else { 'none (this machine''s own DNS servers are used)' })
    'SQL Server'           = "$SqlServer, database $Database"
    'Daily scan'           = "$ScanTime every day, as $TaskAccount (task '$TaskScan')"
    'MAC vendor list'      = "updated every 4 weeks (task '$TaskOui')"
    'Rescan requests'      = "checked every minute (task '$TaskQueue'), for the Rescan button on Unknown Devices"
    'Clean up'             = $(if ($KeepLogDays -gt 0) { "logs and CSV exports older than $KeepLogDays days deleted daily at 06:00 (task '$TaskClean')" } else { "logs and CSV exports kept forever (task '$TaskClean' does nothing)" })
    'Database backup'      = $(if (-not $SqlIsLocal) { "not set up: SQL Server is on another machine, so back the database up there" }
                               elseif ($KeepBackupDays -gt 0) { "daily at $BackupTime to $Root\dbBackups, kept $KeepBackupDays days (task '$TaskBackup')" }
                               else { "daily at $BackupTime to $Root\dbBackups, all kept (task '$TaskBackup')" })
    'Unseen devices'       = "listed on the web site after $UnseenDays days without being seen"
    'Web site'             = "'$SiteName' on port $Port, Windows sign-in; administrator $SiteAdmin"
    'Web site reads SQL as' = $WebSqlLogin
    'Reports'              = $(if ($Reports) { "$ReportUrl, folder '$ReportFolder', reading SQL as $TaskAccount" } else { 'not added' })
    'First scan'           = $(if ($FirstScan) { 'started at the end' } else { 'at the next scheduled time' })
}
foreach ($k in $sum.Keys) { Write-Host ('  {0,-22} {1}' -f $k, $sum[$k]); Write-Log ('{0}: {1}' -f $k, $sum[$k]) }
Write-Host ''
Write-Host 'Also: the install folder becomes readable only by administrators, SYSTEM and the scan account (the Web folder also by'
Write-Host 'signed-in users, which IIS needs); the database logins above are created; Windows Firewall allows the web site port.'
if (-not (Read-YesNo 'Install now?' $true)) { Write-Host 'Nothing was changed.'; Write-Log 'Cancelled at the summary.'; exit 0 }

#endregion

#region ---------------------------------------------------------------- 4. Install

Write-Title '4. Installing'
try {
    # 4.1 Folder permissions
    Write-Step 'Folder permissions'
    $taskSid = (New-Object Security.Principal.NTAccount $TaskAccount).Translate([Security.Principal.SecurityIdentifier]).Value
    & icacls.exe "$Root" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($taskSid):(OI)(CI)M" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls could not set permissions on $Root." }
    & icacls.exe "$Root\*" /reset /T /C /Q | Out-Null

    # 4.2 Database
    Write-Step "Database $Database on $SqlServer"
    $sql = [IO.File]::ReadAllText((Join-Path $Root 'Database.sql'))
    $sql = $sql.Replace('[AssetInventory]', (Get-QuotedName $Database)).Replace("N'AssetInventory'", (Get-QuotedText $Database))
    $sql = $sql.Replace("N'__SITE_ADMIN__'", (Get-QuotedText $SiteAdmin))
    $conn = New-SqlConnection $SqlServer
    try {
        $batches = @([regex]::Split($sql, '^\s*GO\s*$', 'Multiline') | Where-Object { $_.Trim() })
        foreach ($b in $batches) { Invoke-SqlText $conn $b }
        Write-Ok "Database ready ($($batches.Count) steps)"

        # 4.3 SQL logins: the scan account reads and writes; the web site reads and may run its edit procedures
        Write-Step 'SQL logins'
        $db = Get-QuotedName $Database
        foreach ($login in @($TaskAccount, $WebSqlLogin) | Select-Object -Unique) {
            $q = Get-QuotedName $login; $t = Get-QuotedText $login
            Invoke-SqlText $conn "IF SUSER_ID($t) IS NULL CREATE LOGIN $q FROM WINDOWS WITH DEFAULT_DATABASE = $db;"
            Invoke-SqlText $conn "USE $db; IF DATABASE_PRINCIPAL_ID($t) IS NULL CREATE USER $q FOR LOGIN $q; ALTER ROLE db_datareader ADD MEMBER $q;"
        }
        $q = Get-QuotedName $TaskAccount
        Invoke-SqlText $conn "USE $db; ALTER ROLE db_datawriter ADD MEMBER $q; ALTER ROLE db_backupoperator ADD MEMBER $q; GRANT EXECUTE TO $q;"
        $q = Get-QuotedName $WebSqlLogin
        Invoke-SqlText $conn ("USE $db; GRANT INSERT, DELETE ON dbo.WebAccess TO $q; GRANT INSERT ON dbo.WebAccessLog TO $q; GRANT INSERT ON dbo.ConfigChange TO $q; " +
                              "GRANT EXECUTE ON dbo.usp_EditAsset TO $q; GRANT EXECUTE ON dbo.usp_SetDeviceReview TO $q; GRANT EXECUTE ON dbo.usp_RequestRescan TO $q; GRANT EXECUTE ON dbo.usp_DeleteAsset TO $q; GRANT EXECUTE ON dbo.usp_DeleteMonitor TO $q;")
        Write-Ok "$TaskAccount can read, write and back up; $WebSqlLogin can read and save edits"

        # 4.3b Backup folder: SQL Server writes the backup files itself, so its service account needs Modify there
        if ($SqlIsLocal) {
            Write-Step 'Database backup folder'
            $bakDir = Join-Path $Root 'dbBackups'
            if (-not (Test-Path -LiteralPath $bakDir)) { New-Item -ItemType Directory -Path $bakDir | Out-Null }
            $cmd = $conn.CreateCommand()
            $cmd.CommandText = "SELECT TOP 1 service_account FROM sys.dm_server_services WHERE servicename = N'SQL Server (' + ISNULL(CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)), N'MSSQLSERVER') + N')'"
            $sqlSvc = [string]$cmd.ExecuteScalar()
            if (-not $sqlSvc) { throw 'Could not find the account SQL Server runs as, to let it write backups.' }
            & icacls.exe "$bakDir" /grant "$($sqlSvc):(OI)(CI)M" /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls could not give $sqlSvc access to $bakDir." }
            Write-Ok "$bakDir (SQL Server, as $sqlSvc, may write there)"
        }
    } finally { $conn.Close() }

    # 4.4 Settings
    Write-Step 'Settings (config.json)'
    $cfg | Add-Member -NotePropertyName Targets -NotePropertyValue @($Targets) -Force
    $cfg | Add-Member -NotePropertyName SnmpCommunities -NotePropertyValue @($Communities) -Force
    $cfg | Add-Member -NotePropertyName DnsServers -NotePropertyValue @($DnsServers) -Force
    $cfg | Add-Member -NotePropertyName SqlServer -NotePropertyValue $SqlServer -Force
    $cfg | Add-Member -NotePropertyName Database -NotePropertyValue $Database -Force
    $cfg | Add-Member -NotePropertyName SqlCredentialFile -NotePropertyValue '' -Force   # the scan signs in to SQL as its own Windows account
    $cfg | Add-Member -NotePropertyName KeepLogDays -NotePropertyValue $KeepLogDays -Force
    $cfg | Add-Member -NotePropertyName UnseenDays -NotePropertyValue $UnseenDays -Force
    $cfg | Add-Member -NotePropertyName BackupFolder -NotePropertyValue 'dbBackups' -Force
    if ($SqlIsLocal) { $cfg | Add-Member -NotePropertyName KeepBackupDays -NotePropertyValue $KeepBackupDays -Force }
    [IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))

    $wc = Join-Path $WebPath 'web.config'
    $xml = New-Object Xml.XmlDocument; $xml.PreserveWhitespace = $true; $xml.Load($wc)
    $node = $xml.SelectSingleNode("/configuration/connectionStrings/add[@name='AssetInventory']")
    $node.SetAttribute('connectionString', "Server=$SqlServer;Database=$Database;Integrated Security=SSPI;Application Name=Asset Discovery web")
    $xml.Save($wc)
    Write-Ok 'Saved'

    # 4.5 Web site
    Write-Step "Web site '$SiteName' on port $Port"
    if (-not (Test-Path "IIS:\AppPools\$AppPool")) { New-WebAppPool -Name $AppPool | Out-Null }
    Set-ItemProperty "IIS:\AppPools\$AppPool" -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty "IIS:\AppPools\$AppPool" -Name managedPipelineMode -Value 'Integrated'
    Set-ItemProperty "IIS:\AppPools\$AppPool" -Name processModel.identityType -Value 'ApplicationPoolIdentity'
    Set-ItemProperty "IIS:\AppPools\$AppPool" -Name processModel.loadUserProfile -Value $true
    if (-not (Get-Website -Name $SiteName)) {
        New-Website -Name $SiteName -PhysicalPath $WebPath -ApplicationPool $AppPool -Port $Port | Out-Null
    } else {
        Set-ItemProperty "IIS:\Sites\$SiteName" -Name physicalPath -Value $WebPath
        Set-ItemProperty "IIS:\Sites\$SiteName" -Name applicationPool -Value $AppPool
        if (-not (Get-WebBinding -Name $SiteName -Port $Port)) {
            Get-WebBinding -Name $SiteName | Remove-WebBinding
            New-WebBinding -Name $SiteName -Protocol http -Port $Port -IPAddress '*' | Out-Null
        }
    }
    Set-WebConfigurationProperty -PSPath 'IIS:\' -Location $SiteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false
    Set-WebConfigurationProperty -PSPath 'IIS:\' -Location $SiteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true
    & icacls.exe "$WebPath" /grant '*S-1-5-11:(OI)(CI)RX' "IIS APPPOOL\$($AppPool):(OI)(CI)RX" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls could not give the web site read access to $WebPath." }
    # The Scan Settings page (Manage access only) reads and saves config.json; nothing else outside Web
    & icacls.exe "$Root\config.json" /grant "IIS APPPOOL\$($AppPool):(R,W)" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls could not give the web site access to $Root\config.json." }
    $ruleName = "Asset Discovery web site (TCP $Port)"
    if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port -Profile Domain, Private -Action Allow | Out-Null
    }
    Restart-WebAppPool -Name $AppPool -ErrorAction SilentlyContinue
    Start-Website -Name $SiteName
    Write-Ok 'Created'

    # 4.6 Scheduled tasks
    Write-Step 'Scheduled tasks'
    $pw = $TaskCred.GetNetworkCredential().Password
    $scan = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Root\Invoke-AssetAudit.ps1`"" -WorkingDirectory $Root
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 12) -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskScan -Description "Scans the network and updates the asset inventory in SQL Server. Installed from $Root." `
        -Action $scan -Trigger (New-ScheduledTaskTrigger -Daily -At $ScanTime) -Settings $settings -RunLevel Highest `
        -User $TaskAccount -Password $pw -Force | Out-Null
    $oui = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Root\Update-OuiList.ps1`"" -WorkingDirectory $Root
    $ouiSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskOui -Description 'Updates the MAC vendor list (oui.csv) from the IEEE.' `
        -Action $oui -Trigger (New-ScheduledTaskTrigger -Weekly -WeeksInterval 4 -DaysOfWeek Sunday -At '06:00') -Settings $ouiSettings `
        -User $TaskAccount -Password $pw -Force | Out-Null
    # Rescans asked for on the web site: checked every minute; ends at once when nothing is queued
    $queue = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\Invoke-ScanQueue.ps1`"" -WorkingDirectory $Root
    $queueSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -StartWhenAvailable -MultipleInstances IgnoreNew
    $queueTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TaskQueue -Description 'Runs the device rescans asked for on the web site (Unknown Devices > Rescan).' `
        -Action $queue -Trigger $queueTrigger -Settings $queueSettings -RunLevel Highest `
        -User $TaskAccount -Password $pw -Force | Out-Null
    # Old logs and CSV exports: deleted once a day, keeping KeepLogDays (config.json)
    $clean = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\Invoke-Cleanup.ps1`"" -WorkingDirectory $Root
    $cleanSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskClean -Description 'Deletes log files and CSV exports older than KeepLogDays, and database backups older than KeepBackupDays, keeping the newest (config.json).' `
        -Action $clean -Trigger (New-ScheduledTaskTrigger -Daily -At '06:00') -Settings $cleanSettings `
        -User $TaskAccount -Password $pw -Force | Out-Null
    # Database backup: SQL Server Express has no Agent, so a scheduled task makes it
    $bakNote = ''
    if ($SqlIsLocal) {
        $bak = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\Invoke-DbBackup.ps1`"" -WorkingDirectory $Root
        $bakSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -StartWhenAvailable -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $TaskBackup -Description "Backs up database $Database to $Root\dbBackups (old backups are deleted by '$TaskClean')." `
            -Action $bak -Trigger (New-ScheduledTaskTrigger -Daily -At $BackupTime) -Settings $bakSettings -RunLevel Highest `
            -User $TaskAccount -Password $pw -Force | Out-Null
        $bakNote = "; '$TaskBackup' daily at $BackupTime"
    }
    $pw = $null
    Write-Ok "'$TaskScan' daily at $ScanTime; '$TaskOui' every 4 weeks; '$TaskQueue' every minute; '$TaskClean' daily at 06:00$bakNote; all as $TaskAccount"
} catch {
    Stop-Install "Installation failed at the step above: $($_.Exception.Message)"
}

# 4.7 Reports (optional: a failure here doesn't undo the rest)
$reportsDone = $false
if ($Reports) {
    Write-Step "Reports on $ReportUrl"
    try {
        $dsServer = if ($SqlIsLocal) { $SqlServer -replace '^(localhost|\.|\(local\)|127\.0\.0\.1)', $env:COMPUTERNAME } else { $SqlServer }
        & (Join-Path $Root 'Reports\Build-Reports.ps1') -SqlServer $SqlServer -Database $Database | Out-Null
        & (Join-Path $Root 'Reports\Publish-Reports.ps1') -ReportServerUrl $ReportUrl -Folder $ReportFolder -SqlServer $dsServer -Database $Database `
            -SqlCredential $TaskCred -WindowsCredential | ForEach-Object { Write-Log "     $_" }
        Write-Ok "Published to folder '$ReportFolder'"
        $reportsDone = $true
    } catch {
        Write-Warn "The reports could not be added: $($_.Exception.Message)"
        Write-Note 'Everything else is installed. Fix the problem and run the installer again to add them.'
    }
}

# 4.8 Check the web site answers
$fqdn = try { [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName.ToLower() } catch { $env:COMPUTERNAME }
try {
    $r = Invoke-WebRequest "http://localhost:$Port/" -UseDefaultCredentials -UseBasicParsing -TimeoutSec 180
    Write-Ok "Web site answers (HTTP $($r.StatusCode))"
} catch { Write-Warn "The web site did not answer yet: $($_.Exception.Message)" }

if ($FirstScan) { Start-ScheduledTask -TaskName $TaskScan; Write-Ok "First scan started (task '$TaskScan'); its log is in $LogDir" }

#endregion

Write-Title 'Done'
Write-Host "  Web site:      http://$($fqdn):$Port/   (sign in as $SiteAdmin, then give others access on the Access page)"
if ($reportsDone) { Write-Host "  Reports:       $ReportUrl/browse/$([uri]::EscapeDataString($ReportFolder))" }
Write-Host "  Daily scan:    $ScanTime, task '$TaskScan'. Logs and CSV exports in $Root\Logs and $Root\Exports"
Write-Host "  Clean up:      $(if ($KeepLogDays -gt 0) { "logs and exports older than $KeepLogDays days deleted daily at 06:00" } else { 'off (KeepLogDays 0)' }), task '$TaskClean'"
if ($SqlIsLocal) { Write-Host "  DB backup:     daily at $BackupTime to $Root\dbBackups, $(if ($KeepBackupDays -gt 0) { "kept $KeepBackupDays days" } else { 'all kept' }), task '$TaskBackup'" }
Write-Host "  Install log:   $LogFile"
Write-Host ''
Write-Host 'For Windows machines to be read in detail, the scan account must be a local administrator on them, and their firewall'
Write-Host 'must allow WMI (Windows Management Instrumentation) from this machine. Network devices need SNMP enabled with one of'
Write-Host 'the community names you gave, allowed from this machine. See README.md.'
Write-Log 'Installer finished.'
