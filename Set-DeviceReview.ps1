<#
.SYNOPSIS
    Records what has been done about a device, normally one in the Unknown Devices report.

.EXAMPLE
    .\Set-DeviceReview.ps1 -IPAddress 192.168.1.23 -Status Investigating -Notes "Asked facilities - looks like the door controller"

.EXAMPLE
    .\Set-DeviceReview.ps1 -IPAddress 192.168.1.23 -Status Approved -DeviceType 'Door Controller' -Notes "Paxton Net2 controller, reception"

.EXAMPLE
    .\Set-DeviceReview.ps1 -IPAddress 192.168.1.23 -Status New      # clears the review

.NOTES
    Status values:
      New            - not looked at yet (the default for every unknown device)
      Investigating  - someone is finding out what it is
      Approved       - known and allowed; hidden from the report by default
      Removed        - taken off the network; hidden from the report by default
    -DeviceType is kept by future scans. Uses your Windows login to SQL (needs EXECUTE on dbo.usp_SetDeviceReview).
#>
[CmdletBinding(DefaultParameterSetName = 'ByIP')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByIP', Position = 0)] [string]$IPAddress,
    [Parameter(Mandatory, ParameterSetName = 'ById')] [int]$AssetId,
    [Parameter(Mandatory)] [ValidateSet('New', 'Investigating', 'Approved', 'Removed')] [string]$Status,
    [string]$Notes,
    [string]$DeviceType
)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content (Join-Path $PSScriptRoot 'config.json') -Raw | ConvertFrom-Json
$conn = New-Object System.Data.SqlClient.SqlConnection "Server=$($cfg.SqlServer);Database=$($cfg.Database);Integrated Security=True;TrustServerCertificate=True"
$conn.Open()
try {
    $cmd = $conn.CreateCommand()
    $cmd.CommandText = 'dbo.usp_SetDeviceReview'
    $cmd.CommandType = 'StoredProcedure'
    if ($PSCmdlet.ParameterSetName -eq 'ById') { [void]$cmd.Parameters.AddWithValue('@AssetId', $AssetId) } else { [void]$cmd.Parameters.AddWithValue('@IPAddress', $IPAddress) }
    [void]$cmd.Parameters.AddWithValue('@Status', $Status)
    [void]$cmd.Parameters.AddWithValue('@Notes', $(if ($Notes) { $Notes } else { [DBNull]::Value }))
    [void]$cmd.Parameters.AddWithValue('@DeviceType', $(if ($DeviceType) { $DeviceType } else { [DBNull]::Value }))
    $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader())
    $t | Format-List
}
finally { $conn.Close() }
