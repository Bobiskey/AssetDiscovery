<#
.SYNOPSIS
    Publishes the Asset Audit reports to Power BI Report Server / SQL Server Reporting Services.

.DESCRIPTION
    Creates (or updates) on the report server:
      /Asset Audit                      folder
      /Asset Audit/AssetInventory       shared data source (SQL login stored on the report server)
      /Asset Audit/Device Hardware
      /Asset Audit/Installed Software
      /Asset Audit/Uptime and Activity
    Run as an account that is Content Manager on the report server. Uses Windows PowerShell 5.1.

.EXAMPLE
    .\Publish-Reports.ps1
    Uses the SQL login saved by Install.ps1 (..\sql.cred.xml) for the data source.

.EXAMPLE
    .\Publish-Reports.ps1 -SqlCredential (Get-Credential)

.EXAMPLE
    .\Publish-Reports.ps1 -SqlCredential (Get-Credential DOMAIN\svc-assets) -WindowsCredential
    The reports read the database as that Windows account (it needs read access to the database).
#>
[CmdletBinding()]
param(
    [string]$ReportServerUrl = "http://$($env:COMPUTERNAME)/reports",
    [string]$Folder = 'Asset Audit',
    [string]$SqlServer = 'localhost',
    [string]$Database = 'AssetInventory',
    [pscredential]$SqlCredential,
    [switch]$WindowsCredential    # -SqlCredential is a Windows account, not a SQL login
)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$api = $ReportServerUrl.TrimEnd('/') + '/api/v2.0'
$folderPath = "/$Folder"
$dsPath = "$folderPath/AssetInventory"

if (-not $SqlCredential) {
    $credFile = Join-Path (Split-Path -Parent $here) 'sql.cred.xml'
    if (Test-Path -LiteralPath $credFile) { $SqlCredential = Import-Clixml -LiteralPath $credFile }
    else { $SqlCredential = Get-Credential -Message 'SQL login the reports use to read the AssetInventory database' }
}

function Invoke-Api([string]$Method, [string]$Path, $Body) {
    $p = @{ Method = $Method; Uri = "$api/$Path"; UseDefaultCredentials = $true; ContentType = 'application/json; charset=utf-8' }
    if ($null -ne $Body) { $p.Body = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 6)) }
    try { return Invoke-RestMethod @p }
    catch {
        $detail = $_.ErrorDetails.Message
        throw "$Method $Path failed: $($_.Exception.Message) $detail"
    }
}
function Get-CatalogItem([string]$ItemPath) {
    try { return Invoke-RestMethod -Uri "$api/CatalogItems(Path='$([uri]::EscapeDataString($ItemPath).Replace("'", "''"))')" -UseDefaultCredentials }
    catch { return $null }
}

# 1. Folder
if (-not (Get-CatalogItem $folderPath)) {
    [void](Invoke-Api 'POST' 'Folders' @{ Name = $Folder; Path = '/' })
    Write-Host "Created folder $folderPath" -ForegroundColor Green
} else { Write-Host "Folder $folderPath already exists" }

# 2. Shared data source with the SQL login stored on the report server
$ds = @{
    '@odata.type'       = '#Model.DataSource'
    Name                = 'AssetInventory'
    Path                = $dsPath
    Description         = 'Asset Audit database'
    DataSourceType      = 'SQL'
    ConnectionString    = "Data Source=$SqlServer;Initial Catalog=$Database"
    IsConnectionStringOverridden = $true   # without this the API ignores ConnectionString
    CredentialRetrieval = 'store'
    CredentialsInServer = @{
        UserName                     = $SqlCredential.UserName
        Password                     = $SqlCredential.GetNetworkCredential().Password
        UseAsWindowsCredentials      = [bool]$WindowsCredential
        ImpersonateAuthenticatedUser = $false
    }
    IsEnabled           = $true
}
$existing = Get-CatalogItem $dsPath
if ($existing) {
    [void](Invoke-Api 'PATCH' "DataSources($($existing.Id))" $ds)
    Write-Host "Updated data source $dsPath" -ForegroundColor Green
} else {
    [void](Invoke-Api 'POST' 'DataSources' $ds)
    Write-Host "Created data source $dsPath" -ForegroundColor Green
}

# 3. Reports
foreach ($rdl in Get-ChildItem -LiteralPath $here -Filter '*.rdl') {
    $name = $rdl.BaseName
    $path = "$folderPath/$name"
    $content = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($rdl.FullName))
    $item = Get-CatalogItem $path
    if ($item) {
        # PATCH accepts Content but the server ignores it, so replace the whole item with PUT (keeps its ID and permissions)
        [void](Invoke-Api 'PUT' "CatalogItems($($item.Id))" @{ '@odata.type' = '#Model.Report'; Id = $item.Id; Name = $name; Path = $path; Content = $content })
        $check = Invoke-WebRequest -Uri "$api/CatalogItems($($item.Id))/Content/`$value" -UseDefaultCredentials -UseBasicParsing
        if ([Convert]::ToBase64String($check.RawContentStream.ToArray()) -ne $content) { throw "The report server did not take the new content for $path." }
        Write-Host "Updated report $path" -ForegroundColor Green
    } else {
        $item = Invoke-Api 'POST' 'Reports' @{ '@odata.type' = '#Model.Report'; Name = $name; Path = $path; Content = $content }
        Write-Host "Created report $path" -ForegroundColor Green
    }

    # Point the report at the shared data source
    $bind = @(@{ Name = 'AssetInventory'; IsReference = $true; Path = $dsPath })
    $p = @{ Method = 'PUT'; Uri = "$api/Reports($($item.Id))/DataSources"; UseDefaultCredentials = $true; ContentType = 'application/json; charset=utf-8'
            Body = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $bind -Depth 4)) }
    try { [void](Invoke-RestMethod @p) } catch { throw "Linking $path to $dsPath failed: $($_.Exception.Message) $($_.ErrorDetails.Message)" }
}

Write-Host ''
Write-Host "Done. Open $ReportServerUrl/browse/$([uri]::EscapeDataString($Folder))" -ForegroundColor Cyan
