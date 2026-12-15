<#
.SYNOPSIS
    Builds a clean install folder of Asset Discovery in the folder you choose, ready to copy to another machine
    (or to publish) and install with AssetDiscoveryInstall.ps1.

.DESCRIPTION
    Run it from any copy of Asset Discovery: a fresh download, a copy that has been installed and is in use, or
    the development folder (one with a Package subfolder holding the installer and README). It copies only what is
    needed to run, and nothing specific to the copy it was run from:
      - config.json is rebuilt with no networks, DNS servers, saved logins or ARP routers, and only the "public"
        SNMP community; the other settings (ports, timeouts, what to scan) are kept
      - the web site's connection string goes back to the default (localhost, AssetInventory)
      - the web site administrator in Database.sql becomes a placeholder that the installer fills in
      - logs, exports, database backups (*.bak), saved logins (*.cred.xml) and built reports (*.rdl) are left out
      - the images folder (screenshots of the web site, made with made-up data) is copied as it is
    Then every copied file is searched, and the build fails, if it contains:
      - the SNMP community names or DNS servers from this copy's config.json
      - this computer's Windows domain or name, or the folder this copy is in
      - any line of sanitize-terms.txt, if there is one next to this script (it is never copied)

.PARAMETER Path
    The folder to build in. It is created if needed. It must not be this folder, or inside it.

.PARAMETER Force
    Build even if the folder has been installed from (has a Logs folder) or holds other files.

.EXAMPLE
    .\Build-Package.ps1 -Path D:\Packages\AssetDiscovery

.EXAMPLE
    .\Build-Package.ps1 \\fileserver\it\AssetDiscovery -Force
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)] [Alias('Destination')] [string]$Path,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot

# Where the installer and README come from: the Package folder (development copy) or this folder (any other copy)
$fromDev = Test-Path -LiteralPath (Join-Path $src 'Package\AssetDiscoveryInstall.ps1')
if (-not $fromDev -and -not (Test-Path -LiteralPath (Join-Path $src 'AssetDiscoveryInstall.ps1'))) {
    throw "AssetDiscoveryInstall.ps1 was not found in $src. Run Build-Package.ps1 from an Asset Discovery folder."
}
if (-not $Path) {
    if ($fromDev) { $Path = Join-Path (Split-Path -Parent $src) 'AssestDiscovery' }
    else { throw 'Give the folder to build in, for example:  .\Build-Package.ps1 -Path D:\Packages\AssetDiscovery' }
}
$dest = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path).TrimEnd('\')
$srcFull = $src.TrimEnd('\')
if ($dest -eq $srcFull -or $dest.StartsWith($srcFull + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "Build in a folder outside $srcFull." }
if ($srcFull.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "$dest contains this folder; choose another one." }

if (Test-Path -LiteralPath $dest) {
    if (-not $Force) {
        if (Test-Path -LiteralPath (Join-Path $dest 'Logs')) { throw "$dest has a Logs folder, so it has been installed from and is in use. Choose another folder, or add -Force to replace its files." }
        $others = @(Get-ChildItem -LiteralPath $dest -Force)
        if ($others -and -not (Test-Path -LiteralPath (Join-Path $dest 'AssetDiscoveryInstall.ps1'))) { throw "$dest already holds other files. Choose an empty folder, or add -Force." }
    }
} else { New-Item -ItemType Directory -Path $dest | Out-Null }

$utf8 = New-Object System.Text.UTF8Encoding($false)
function Save-Text([string]$Rel, [string]$Text) {
    $to = Join-Path $dest $Rel; $dir = Split-Path -Parent $to
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    [IO.File]::WriteAllText($to, $Text, $utf8)
}
function Copy-File([string]$From, [string]$Rel) {
    $to = Join-Path $dest $Rel; $dir = Split-Path -Parent $to
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    Copy-Item -LiteralPath $From -Destination $to -Force
}

Write-Host "Building a clean install folder in $dest" -ForegroundColor Cyan
foreach ($rel in 'Web', 'Reports', 'images') { $p = Join-Path $dest $rel; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force } }

# Scripts and data, as they are
foreach ($rel in 'Invoke-AssetAudit.ps1', 'Invoke-ScanQueue.ps1', 'Invoke-Cleanup.ps1', 'Invoke-DbBackup.ps1', 'Set-DeviceReview.ps1', 'Update-OuiList.ps1', 'Build-Package.ps1', 'Reports.sql', 'oui.csv',
                 'Reports\Build-Reports.ps1', 'Reports\Publish-Reports.ps1') {
    Copy-File (Join-Path $src $rel) $rel
}
# The package is called Asset Discovery: the original copy's own name (its log line, task names in help text,
# SQL and web client names) becomes that. No change in a copy built from a package.
$oldName = 'IT Asset' + ' Audit'
foreach ($rel in 'Invoke-AssetAudit.ps1', 'Invoke-ScanQueue.ps1', 'Invoke-Cleanup.ps1', 'Invoke-DbBackup.ps1', 'Set-DeviceReview.ps1', 'Update-OuiList.ps1',
                 'Reports\Build-Reports.ps1', 'Reports\Publish-Reports.ps1') {
    $text = [IO.File]::ReadAllText((Join-Path $dest $rel))
    if ($text.Contains($oldName)) { Save-Text $rel $text.Replace($oldName, 'Asset Discovery') }
}

# Installer, README and licence files
$docs = if ($fromDev) { Join-Path $src 'Package' } else { $src }
foreach ($f in Get-ChildItem -LiteralPath $docs -File -Force | Where-Object { $_.Name -in 'AssetDiscoveryInstall.ps1', 'README.md', '.gitignore' -or $_.Name -like 'LICENSE*' }) {
    Copy-File $f.FullName $f.Name
}

# Screenshots of the web site (made with made-up data), shown in the README
$imgSrc = Join-Path $docs 'images'
$imageExt = '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp'
if (Test-Path -LiteralPath $imgSrc) {
    foreach ($f in Get-ChildItem -LiteralPath $imgSrc -Recurse -File -Force | Where-Object { $imageExt -contains $_.Extension.ToLower() }) {
        Copy-File $f.FullName ('images\' + $f.FullName.Substring($imgSrc.Length + 1))
    }
} else { Write-Warning "No images folder in $docs; the package will have no screenshots." }

# Database: the web site administrator becomes a placeholder (already one in a downloaded copy)
$sql = [IO.File]::ReadAllText((Join-Path $src 'Database.sql'))
$seed = [regex]::Matches($sql, "N'([^']+)', v\.Area, N'Database\.sql'")
if ($seed.Count -ne 1) { throw 'Could not find the web site administrator in Database.sql (the "site owner has every area" step).' }
$owner = $seed[0].Groups[1].Value
if ($owner -ne '__SITE_ADMIN__') {
    $n = ([regex]::Matches($sql, [regex]::Escape("N'$owner'"))).Count
    if ($n -ne 2) { throw "Expected the web site administrator twice in Database.sql, found $n times." }
    $sql = $sql.Replace("N'$owner'", "N'__SITE_ADMIN__'")
}
Save-Text 'Database.sql' $sql

# Settings: the same tuning, nothing about this site
$cfg = Get-Content -LiteralPath (Join-Path $src 'config.json') -Raw | ConvertFrom-Json
$clean = [ordered]@{}
foreach ($p in $cfg.PSObject.Properties) { if ($p.Name -ne 'ArpRouters') { $clean[$p.Name] = $p.Value } }
$clean['Targets'] = @(); $clean['ExcludeTargets'] = @(); $clean['DnsServers'] = @(); $clean['SnmpCommunities'] = @('public')
$clean['SqlServer'] = 'localhost'; $clean['Database'] = 'AssetInventory'; $clean['SqlCredentialFile'] = ''; $clean['WmiCredentialFile'] = ''
Save-Text 'config.json' ($clean | ConvertTo-Json -Depth 5)

# Web site, with the default connection string
$webSrc = Join-Path $src 'Web'
foreach ($f in Get-ChildItem -LiteralPath $webSrc -Recurse -File -Force) {
    $rel = 'Web\' + $f.FullName.Substring($webSrc.Length + 1)
    if ($f.Name -eq 'web.config') {
        $xml = New-Object Xml.XmlDocument; $xml.PreserveWhitespace = $true; $xml.Load($f.FullName)
        $node = $xml.SelectSingleNode("/configuration/connectionStrings/add[@name='AssetInventory']")
        if (-not $node) { throw 'web.config has no AssetInventory connection string.' }
        $node.SetAttribute('connectionString', 'Server=localhost;Database=AssetInventory;Integrated Security=SSPI;Application Name=Asset Audit web')
        Save-Text $rel $xml.OuterXml
    } else { Copy-File $f.FullName $rel }
}

#region ---------------------------------------------------------------- Check nothing site-specific is left

$terms = New-Object System.Collections.Generic.List[object]
function Add-Term([string]$Text, [string]$Label, [switch]$WholeWord, [switch]$CaseSensitive) {
    if ($Text -and $Text.Trim().Length -ge 3) { $terms.Add([pscustomobject]@{ Text = $Text.Trim(); Label = $Label; WholeWord = [bool]$WholeWord; Case = [bool]$CaseSensitive }) }
}
$termFile = Join-Path $src 'sanitize-terms.txt'
if (Test-Path -LiteralPath $termFile) {
    foreach ($line in Get-Content -LiteralPath $termFile) { if ($line.Trim() -and -not $line.Trim().StartsWith('#')) { Add-Term $line "'$($line.Trim())' (sanitize-terms.txt)" } }
}
foreach ($c in @($cfg.SnmpCommunities)) { if ($c -and $c -ne 'public') { Add-Term $c 'an SNMP community name from config.json' } }
foreach ($d in @($cfg.DnsServers)) { Add-Term $d "DNS server $d from config.json" -WholeWord }
if ($env:USERDNSDOMAIN) { Add-Term $env:USERDNSDOMAIN "this domain ($env:USERDNSDOMAIN)" }
if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { Add-Term ($env:USERDOMAIN + '\') "an account in this domain ($env:USERDOMAIN\...)" }
# Exact case, so a computer called e.g. WEBSRV doesn't clash with ordinary words in the files
if ($env:COMPUTERNAME.Length -ge 4) { Add-Term $env:COMPUTERNAME "this computer's name ($env:COMPUTERNAME)" -WholeWord -CaseSensitive }
Add-Term $srcFull "this folder's path ($srcFull)"

$hits = @()
foreach ($f in Get-ChildItem -LiteralPath $dest -Recurse -File -Force | Where-Object { $_.Name -ne 'oui.csv' -and $_.FullName -notmatch '\\\.git\\' -and ($imageExt -notcontains $_.Extension.ToLower() -or $_.Extension -eq '.svg') }) {
    $text = [IO.File]::ReadAllText($f.FullName)
    $rel = $f.FullName.Substring($dest.Length + 1)
    foreach ($t in $terms) {
        $opt = if ($t.Case) { [Text.RegularExpressions.RegexOptions]::None } else { [Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $found = if ($t.WholeWord) { [regex]::IsMatch($text, '(?<![\w.-])' + [regex]::Escape($t.Text) + '(?![\w-])', $opt) }
                 else { [regex]::IsMatch($text, [regex]::Escape($t.Text), $opt) }
        if ($found) { $hits += "${rel}: $($t.Label)" }
    }
}
foreach ($f in Get-ChildItem -LiteralPath $dest -Recurse -File -Force | Where-Object { $_.Name -like '*.cred.xml' -or $_.Extension -in '.rdl', '.bak' }) { $hits += "$($f.FullName.Substring($dest.Length + 1)): not allowed in a package" }
if ($hits) { throw ("Found text specific to this site in the package; not finished. Fix the source and build again:`n  " + (($hits | Select-Object -Unique) -join "`n  ")) }

#endregion

$files = @(Get-ChildItem -LiteralPath $dest -Recurse -File -Force | Where-Object { $_.FullName -notmatch '\\\.git\\' })
Write-Host ("Done: {0} files, {1:N1} MB, checked against {2} site-specific terms. Copy the folder to the other machine and run AssetDiscoveryInstall.ps1 there." -f `
    $files.Count, (($files | Measure-Object Length -Sum).Sum / 1MB), $terms.Count) -ForegroundColor Green
