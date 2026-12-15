<#
.SYNOPSIS
    Builds the three paginated reports (.rdl) for the Asset Audit database.

.DESCRIPTION
    Writes Device Hardware.rdl, Installed Software.rdl and Uptime and Activity.rdl next to this script.
    The field list of each dataset is read from the database itself, so the reports always match the SQL.
    Run with -Test to also run every report query against the database and show how many rows it returns.

.EXAMPLE
    .\Build-Reports.ps1 -Test
#>
[CmdletBinding()]
param(
    [string]$SqlServer = 'localhost',
    [string]$Database = 'AssetInventory',
    [switch]$Test
)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

#region ---------------------------------------------------------------- Report SQL

$sqlDeviceTypes = @"
SELECT DISTINCT ISNULL(DeviceType, N'Unknown') AS DeviceType FROM dbo.Asset ORDER BY DeviceType;
"@

$sqlHardware = @"
SELECT
    a.AssetId,
    ISNULL(a.Hostname, a.IPAddress)            AS Device,
    a.IPAddress,
    a.MACAddress,
    ISNULL(a.DeviceType, N'Unknown')           AS DeviceType,
    COALESCE(a.Manufacturer, a.MacVendor)      AS Manufacturer,
    a.Model,
    a.SerialNumber,
    a.OperatingSystem,
    a.OSVersion,
    a.CPU,
    a.CPUCores,
    a.RAMGB,
    a.MemorySlotsUsed,
    a.MemorySlotsTotal,
    mem.Memory,
    dsk.Disks,
    vol.Drives,
    mon.Monitors,
    COALESCE(a.LoggedOnUser, a.LastLoggedOnUser) AS UserName,
    CASE WHEN a.LoggedOnUser IS NOT NULL THEN N'Logged on now'
         WHEN a.LastLoggedOnUser IS NOT NULL THEN N'Last user' END AS UserState,
    CASE WHEN a.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
    a.LastSeen
FROM dbo.Asset AS a
OUTER APPLY (
    SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(m.Slot, N': ', FORMAT(m.CapacityGB, N'0.##'), N' GB', N' ' + m.MemoryType, N' ' + m.Manufacturer)), CHAR(13) + CHAR(10))
           WITHIN GROUP (ORDER BY m.Bank, m.Slot) AS Memory
    FROM dbo.AssetMemory AS m WHERE m.AssetId = a.AssetId AND m.IsPresent = 1
) AS mem
OUTER APPLY (
    SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(d.Model, N' - ', FORMAT(d.SizeGB, N'0'), N' GB', N' ' + d.MediaType, N' ' + d.BusType,
                      CASE WHEN d.HealthStatus IS NOT NULL AND d.HealthStatus <> N'Healthy' THEN N' (' + d.HealthStatus + N')' END)), CHAR(13) + CHAR(10))
           WITHIN GROUP (ORDER BY d.DiskNumber) AS Disks
    FROM dbo.AssetDisk AS d WHERE d.AssetId = a.AssetId AND d.IsPresent = 1
) AS dsk
OUTER APPLY (
    SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(v.DriveLetter, N' ', FORMAT(v.UsedGB, N'0'), N' of ', FORMAT(v.SizeGB, N'0'), N' GB used, ',
                      FORMAT(v.FreeGB, N'0'), N' GB free (', v.PercentFree, N'%)')), CHAR(13) + CHAR(10))
           WITHIN GROUP (ORDER BY v.DriveLetter) AS Drives
    FROM dbo.AssetVolume AS v WHERE v.AssetId = a.AssetId AND v.IsPresent = 1
) AS vol
OUTER APPLY (
    SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(mo.Manufacturer, N' ' + mo.Model,
                      CASE WHEN mo.SizeInches IS NOT NULL THEN CONCAT(N' ', FORMAT(mo.SizeInches, N'0.#'), N'"') END,
                      N', SN ' + mo.SerialNumber,
                      CASE WHEN mo.IsInternal = 1 THEN N' (built-in screen)' END)), CHAR(13) + CHAR(10))
           WITHIN GROUP (ORDER BY ISNULL(mo.IsInternal, 0), mo.Manufacturer) AS Monitors
    FROM dbo.AssetMonitor AS mo WHERE mo.AssetId = a.AssetId AND mo.IsPresent = 1
) AS mon
WHERE ISNULL(a.DeviceType, N'Unknown') IN (@DeviceType)
  AND (@Status = N'All' OR (@Status = N'Online' AND a.IsOnline = 1) OR (@Status = N'Offline' AND a.IsOnline = 0))
  AND (ISNULL(@Search, N'') = N''
       OR a.Hostname LIKE N'%' + @Search + N'%'
       OR a.IPAddress LIKE @Search + N'%'
       OR a.SerialNumber LIKE N'%' + @Search + N'%'
       OR a.Model LIKE N'%' + @Search + N'%'
       OR a.LoggedOnUser LIKE N'%' + @Search + N'%'
       OR a.LastLoggedOnUser LIKE N'%' + @Search + N'%')
ORDER BY DeviceType, Device;
"@

$sqlSoftwareDevices = @"
SELECT DISTINCT ISNULL(a.Hostname, a.IPAddress) AS Device
FROM dbo.Asset AS a
WHERE EXISTS (SELECT 1 FROM dbo.AssetSoftware AS s WHERE s.AssetId = a.AssetId AND s.IsPresent = 1)
ORDER BY Device;
"@

$sqlSoftware = @"
SELECT
    ISNULL(a.Hostname, a.IPAddress)              AS Device,
    a.IPAddress,
    COALESCE(a.LoggedOnUser, a.LastLoggedOnUser) AS UserName,
    a.OperatingSystem,
    s.Name                                       AS Software,
    s.Version,
    s.Publisher,
    s.InstallDate,
    s.Architecture,
    s.FirstSeen
FROM dbo.AssetSoftware AS s
JOIN dbo.Asset AS a ON a.AssetId = s.AssetId
WHERE s.IsPresent = 1
  AND ISNULL(a.Hostname, a.IPAddress) IN (@Device)
  AND (ISNULL(@Software, N'') = N'' OR s.Name LIKE N'%' + @Software + N'%' OR s.Publisher LIKE N'%' + @Software + N'%')
ORDER BY Device, s.Name;
"@

$sqlUptimeDevices = @"
SELECT DISTINCT ISNULL(a.Hostname, a.IPAddress) AS Device
FROM dbo.Asset AS a
WHERE a.LastInventoryTime IS NOT NULL
ORDER BY Device;
"@

$sqlUptimeSummary = @"
SELECT
    ISNULL(a.Hostname, a.IPAddress) AS Device,
    a.IPAddress,
    CASE WHEN a.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
    a.LoggedOnUser,
    a.LastLoggedOnUser,
    a.LastBootTime,
    CASE WHEN a.IsOnline = 1 AND a.LastBootTime IS NOT NULL AND a.LastInventoryTime IS NOT NULL
         THEN CONCAT(DATEDIFF(MINUTE, a.LastBootTime, a.LastInventoryTime) / 1440, N'd ',
                     (DATEDIFF(MINUTE, a.LastBootTime, a.LastInventoryTime) % 1440) / 60, N'h') END AS Uptime,
    a.LastInventoryTime AS UptimeAsOf,
    s.LastPowerOn,
    pon.Detail          AS LastPowerOnType,
    s.LastShutdownRequested,
    s.ShutdownRequestedBy,
    CASE WHEN s.ShutdownRequestDetail LIKE N'restart%' THEN N'Restart'
         WHEN s.ShutdownRequestDetail IS NOT NULL THEN N'Shut down' END AS ShutdownRequestType,
    s.LastShutdown,
    s.LastUnexpectedShutdown,
    s.UnexpectedShutdowns30Days,
    s.LastSleep,
    s.LastWake,
    lo.EventTime        AS LastLogon,
    lo.UserName         AS LastLogonUser,
    lf.EventTime        AS LastLogoff,
    lf.UserName         AS LastLogoffUser
FROM dbo.Asset AS a
JOIN dbo.vw_AssetPowerSummary AS s ON s.AssetId = a.AssetId
OUTER APPLY (SELECT TOP (1) e.EventTime, e.UserName FROM dbo.AssetPowerEvent AS e
             WHERE e.AssetId = a.AssetId AND e.EventType = N'Logon' ORDER BY e.EventTime DESC) AS lo
OUTER APPLY (SELECT TOP (1) e.EventTime, e.UserName FROM dbo.AssetPowerEvent AS e
             WHERE e.AssetId = a.AssetId AND e.EventType = N'Logoff' ORDER BY e.EventTime DESC) AS lf
OUTER APPLY (SELECT TOP (1) e.Detail FROM dbo.AssetPowerEvent AS e
             WHERE e.AssetId = a.AssetId AND e.EventType = N'Boot type' ORDER BY e.EventTime DESC) AS pon
WHERE ISNULL(a.Hostname, a.IPAddress) IN (@Device)
ORDER BY Device;
"@

$sqlUptimeEvents = @"
SELECT
    ISNULL(a.Hostname, a.IPAddress) AS Device,
    a.IPAddress,
    e.EventTime,
    CASE e.EventType
        WHEN N'Logon'                  THEN N'Logged on'
        WHEN N'Logoff'                 THEN N'Logged off'
        WHEN N'Startup'                THEN N'Switched on / started'
        WHEN N'Shutdown'               THEN N'Shut down (Windows closed)'
        WHEN N'Shutdown requested'     THEN CASE WHEN e.Detail LIKE N'restart%' THEN N'Restart requested' ELSE N'Shutdown requested' END
        WHEN N'Sleep'                  THEN N'Sleep / hibernate (lid closed or idle)'
        WHEN N'Wake'                   THEN N'Woke from sleep'
        WHEN N'Modern Standby entered' THEN N'Standby (screen off / lid closed)'
        WHEN N'Modern Standby exited'  THEN N'Resumed from standby'
        WHEN N'Unexpected shutdown'    THEN N'Unexpected shutdown'
        WHEN N'Crash / power loss'     THEN N'Crash or power loss'
        WHEN N'Boot type'              THEN CONCAT(N'Start type: ', e.Detail)
        ELSE e.EventType
    END AS Activity,
    CASE WHEN e.EventType IN (N'Logon', N'Logoff') THEN N'User'
         WHEN e.EventType IN (N'Unexpected shutdown', N'Crash / power loss') THEN N'Problem'
         ELSE N'Power' END AS Category,
    e.UserName,
    CASE WHEN e.EventType IN (N'Startup', N'Shutdown', N'Boot type') THEN NULL ELSE e.Detail END AS Detail
FROM dbo.AssetPowerEvent AS e
JOIN dbo.Asset AS a ON a.AssetId = e.AssetId
WHERE ISNULL(a.Hostname, a.IPAddress) IN (@Device)
  AND e.EventTime >= @DateFrom
  AND e.EventTime <  DATEADD(DAY, 1, @DateTo)
  AND (@IncludeStandby = 1 OR e.EventType NOT IN (N'Modern Standby entered', N'Modern Standby exited'))
ORDER BY Device, e.EventTime DESC;
"@

$sqlFirewallDevices = @"
SELECT Device FROM dbo.vw_Firewalls ORDER BY Device;
"@

$sqlFirewallOverview = @"
SELECT
    f.Device, f.IPAddress, f.AdditionalIPs, f.SnmpLocation,
    CASE WHEN f.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
    N'Sophos ' + f.DeviceModel AS Model, f.DeviceType, f.ApplianceKey, f.FirmwareVersion, f.IPSVersion, f.WebcatVersion,
    CASE WHEN f.UptimeSeconds IS NOT NULL THEN CONCAT(f.UptimeSeconds / 86400, N'd ', (f.UptimeSeconds % 86400) / 3600, N'h') END AS Uptime,
    f.BootTime, f.ReadAt, f.CPUTempC, f.NPUTempC,
    f.MemoryCapacityMB, f.MemoryPercentUsed, f.DiskCapacityMB, f.DiskPercentUsed, f.SwapCapacityMB, f.SwapPercentUsed,
    f.LiveUsers, f.HttpHits,
    CASE WHEN f.HAEnabled = 1 THEN CONCAT(N'Enabled: ', f.HAState, N', peer ', f.HAPeerState, N' ' + f.HAPeerIP)
         WHEN f.HAEnabled = 0 THEN N'Not configured' END AS HighAvailability
FROM dbo.vw_Firewalls AS f
WHERE f.Device IN (@Device)
ORDER BY f.Device;
"@

$sqlFirewallChecks = @"
SELECT Device, Severity, Area, Issue
FROM (
    SELECT Device, CASE WHEN DaysLeft <= 30 THEN 1 ELSE 2 END AS SevOrder, N'Licence' AS Area,
           CONCAT(Name, N' expires ', CONVERT(NVARCHAR(10), ExpiryDate, 103), N' (', DaysLeft, N' days)') AS Issue
    FROM dbo.vw_FirewallItems WHERE Category = N'Licence' AND Status = N'Subscribed' AND DaysLeft <= 90
    UNION ALL
    SELECT Device, 1, N'Licence', CONCAT(Name, N' licence is ', LOWER(Status))
    FROM dbo.vw_FirewallItems WHERE Category = N'Licence' AND Status IN (N'Expired', N'Deactivated')
    UNION ALL
    SELECT Device, 1, N'Service', CONCAT(Name, N' service is ', LOWER(ISNULL(Status, N'unknown')))
    FROM dbo.vw_FirewallItems WHERE Category = N'Service' AND ISNULL(Status, N'') NOT IN (N'Running', N'Not used')
    UNION ALL
    SELECT Device, 1, N'Hardware', CONCAT(Name, N' is ', LOWER(Status))
    FROM dbo.vw_FirewallItems WHERE Category = N'Hardware' AND Status IN (N'Stopped', N'Down')
    UNION ALL
    SELECT Device, 1, N'VPN', CONCAT(N'VPN tunnel ', Name, N' is ', LOWER(Status))
    FROM dbo.vw_FirewallItems WHERE Category = N'VPN tunnel' AND Status IN (N'Inactive', N'Partly active')
    UNION ALL
    SELECT Device, 3, N'VPN', CONCAT(N'VPN policy ', Name, N' allows weak encryption (', Detail, N')')
    FROM dbo.vw_FirewallItems WHERE Category = N'VPN policy' AND Status = N'Weak encryption'
    UNION ALL
    SELECT Device, CASE WHEN CPUTempC >= 80 THEN 1 ELSE 2 END, N'Temperature', CONCAT(N'CPU at ', FORMAT(CPUTempC, N'0.0'), NCHAR(176), N'C')
    FROM dbo.vw_Firewalls WHERE CPUTempC >= 70
    UNION ALL
    SELECT Device, CASE WHEN MemoryPercentUsed >= 90 THEN 1 ELSE 2 END, N'Memory', CONCAT(N'Memory ', MemoryPercentUsed, N'% used')
    FROM dbo.vw_Firewalls WHERE MemoryPercentUsed >= 80
    UNION ALL
    SELECT Device, CASE WHEN DiskPercentUsed >= 90 THEN 1 ELSE 2 END, N'Disk', CONCAT(N'Disk ', DiskPercentUsed, N'% used')
    FROM dbo.vw_Firewalls WHERE DiskPercentUsed >= 80
    UNION ALL
    SELECT Device, 1, N'Status', CONCAT(N'Not answering since ', FORMAT(LastSeen, N'dd/MM/yyyy HH:mm'))
    FROM dbo.vw_Firewalls WHERE IsOnline = 0
) AS c (Device, SevOrder, Area, Issue)
CROSS APPLY (SELECT CASE SevOrder WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END AS Severity) AS s
WHERE Device IN (@Device)
ORDER BY Device, SevOrder, Area, Issue;
"@

# One query per list on the report; @Category picks which firewall items it shows
$sqlFirewallItems = @"
SELECT Device, Category, SortOrder, Name, Status, ExpiryDate, DaysLeft, Detail
FROM dbo.vw_FirewallItems
WHERE Device IN (@Device) AND Category IN ({0})
ORDER BY Device, CASE Category WHEN N'VPN tunnel' THEN 1 WHEN N'VPN policy' THEN 2 WHEN N'Hardware' THEN 3 ELSE 4 END, SortOrder;
"@

#endregion

#region ---------------------------------------------------------------- Database helpers

$connString = "Server=$SqlServer;Database=$Database;Integrated Security=True;TrustServerCertificate=True"

function New-TestCommand($Connection, [string]$Sql, [hashtable]$Params) {
    $cmd = $Connection.CreateCommand()
    $cmd.CommandText = $Sql
    foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue("@$k", $Params[$k]) }
    return $cmd
}

# Column names of a query, read without running it
function Get-QueryFields([string]$Sql, [hashtable]$Params) {
    $c = New-Object System.Data.SqlClient.SqlConnection $connString; $c.Open()
    try {
        $r = (New-TestCommand $c $Sql $Params).ExecuteReader([System.Data.CommandBehavior]::SchemaOnly)
        $names = @(for ($i = 0; $i -lt $r.FieldCount; $i++) { $r.GetName($i) })
        $r.Close()
        return ,$names
    } finally { $c.Close() }
}

function Get-QueryRowCount([string]$Sql, [hashtable]$Params) {
    $c = New-Object System.Data.SqlClient.SqlConnection $connString; $c.Open()
    try {
        $t = New-Object System.Data.DataTable
        $r = (New-TestCommand $c $Sql $Params).ExecuteReader(); $t.Load($r); $r.Close()
        return ,$t
    } finally { $c.Close() }
}

#endregion

#region ---------------------------------------------------------------- RDL builders

function X([string]$s) { [System.Security.SecurityElement]::Escape($s) }
$script:boxNo = 0

# A textbox. Options: Name Size Bold Color Bg Format Align Top Left Height Width Header NoBorder
function New-Box([string]$Value, [hashtable]$o = @{}) {
    $script:boxNo++
    $name   = if ($o.Name) { $o.Name } else { "Box$($script:boxNo)" }
    $size   = if ($o.Size) { $o.Size } else { '7.5pt' }
    $weight = if ($o.Bold) { '<FontWeight>Bold</FontWeight>' } else { '' }
    $color  = if ($o.Color) { "<Color>$(X $o.Color)</Color>" } else { '<Color>#24292F</Color>' }
    $fmt    = if ($o.Format) { "<Format>$(X $o.Format)</Format>" } else { '' }
    $align  = if ($o.Align) { "<TextAlign>$($o.Align)</TextAlign>" } else { '' }
    $bg     = if ($o.Bg) { "<BackgroundColor>$(X $o.Bg)</BackgroundColor>" } else { '' }
    $border = if ($o.NoBorder) { '<Border><Style>None</Style></Border>' }
              else { '<Border><Style>None</Style></Border><BottomBorder><Color>#D0D7DE</Color><Style>Solid</Style><Width>0.5pt</Width></BottomBorder>' }
    $pos    = if ($o.Top) { "<Top>$($o.Top)</Top><Left>$($o.Left)</Left><Height>$($o.Height)</Height><Width>$($o.Width)</Width>" } else { '' }
@"
<Textbox Name="$name">
  <CanGrow>true</CanGrow>
  <KeepTogether>true</KeepTogether>
  <Paragraphs><Paragraph><TextRuns><TextRun><Value>$(X $Value)</Value><Style><FontFamily>Segoe UI</FontFamily><FontSize>$size</FontSize>$weight$color$fmt</Style></TextRun></TextRuns><Style>$align</Style></Paragraph></Paragraphs>
  $pos
  <Style>$border$bg<VerticalAlign>Top</VerticalAlign><PaddingLeft>3pt</PaddingLeft><PaddingRight>3pt</PaddingRight><PaddingTop>2pt</PaddingTop><PaddingBottom>2pt</PaddingBottom></Style>
</Textbox>
"@
}

# A table. $Columns: @{ H = 'Header'; V = '=expression'; W = width in inches; Color; Format; Align; Bold }
# With -GroupBy, rows are grouped (e.g. by device) under a full-width group header row.
function New-Table([string]$Name, [string]$DataSet, [object[]]$Columns, [double]$Top, [string]$NoRows,
                   [string]$GroupBy, [string]$GroupHeader, [double]$Left = 0) {
    $n = $Columns.Count
    $width = ($Columns | ForEach-Object { [double]$_.W } | Measure-Object -Sum).Sum
    $cols = ($Columns | ForEach-Object { "<TablixColumn><Width>$($_.W)in</Width></TablixColumn>" }) -join ''

    $headerCells = ($Columns | ForEach-Object {
        "<TablixCell><CellContents>$(New-Box $_.H @{ Bold = $true; Color = '#FFFFFF'; Bg = '#1F3A5F'; NoBorder = $true })</CellContents></TablixCell>"
    }) -join ''
    $detailCells = ($Columns | ForEach-Object {
        $o = @{}
        foreach ($k in 'Color', 'Format', 'Align', 'Bold') { if ($_.$k) { $o[$k] = $_.$k } }
        "<TablixCell><CellContents>$(New-Box $_.V $o)</CellContents></TablixCell>"
    }) -join ''

    $rows = "<TablixRow><Height>0.25in</Height><TablixCells>$headerCells</TablixCells></TablixRow>"
    if ($GroupBy) {
        $groupCell = "<TablixCell><CellContents>$(New-Box $GroupHeader @{ Bold = $true; Size = '9pt'; Bg = '#E7EDF3'; Color = '#1F3A5F' })<ColSpan>$n</ColSpan></CellContents></TablixCell>" +
                     ('<TablixCell />' * ($n - 1))
        $rows += "<TablixRow><Height>0.27in</Height><TablixCells>$groupCell</TablixCells></TablixRow>"
    }
    $rows += "<TablixRow><Height>0.22in</Height><TablixCells>$detailCells</TablixCells></TablixRow>"

    $colMembers = '<TablixMember />' * $n
    $headerMember = '<TablixMember><KeepWithGroup>After</KeepWithGroup><RepeatOnNewPage>true</RepeatOnNewPage></TablixMember>'
    if ($GroupBy) {
        $rowMembers = $headerMember + @"
<TablixMember>
  <Group Name="${Name}_Group"><GroupExpressions><GroupExpression>$(X $GroupBy)</GroupExpression></GroupExpressions></Group>
  <SortExpressions><SortExpression><Value>$(X $GroupBy)</Value></SortExpression></SortExpressions>
  <TablixMembers>
    <TablixMember><KeepWithGroup>After</KeepWithGroup><RepeatOnNewPage>true</RepeatOnNewPage></TablixMember>
    <TablixMember><Group Name="${Name}_Details" /></TablixMember>
  </TablixMembers>
</TablixMember>
"@
    } else {
        $rowMembers = $headerMember + "<TablixMember><Group Name=`"${Name}_Details`" /></TablixMember>"
    }

@"
<Tablix Name="$Name">
  <TablixBody><TablixColumns>$cols</TablixColumns><TablixRows>$rows</TablixRows></TablixBody>
  <TablixColumnHierarchy><TablixMembers>$colMembers</TablixMembers></TablixColumnHierarchy>
  <TablixRowHierarchy><TablixMembers>$rowMembers</TablixMembers></TablixRowHierarchy>
  <RepeatColumnHeaders>true</RepeatColumnHeaders>
  <NoRowsMessage>$(X $NoRows)</NoRowsMessage>
  <DataSetName>$DataSet</DataSetName>
  <Top>$($Top)in</Top><Left>$($Left)in</Left><Height>0.75in</Height><Width>$($width)in</Width>
  <Style><Border><Style>None</Style></Border><FontFamily>Segoe UI</FontFamily><FontSize>8pt</FontSize></Style>
</Tablix>
"@
}

function New-DataSet([string]$Name, [string]$Sql, [hashtable]$TestParams, [string[]]$ReportParams) {
    $fields = Get-QueryFields $Sql $TestParams
    $qp = ($ReportParams | ForEach-Object { "<QueryParameter Name=`"@$_`"><Value>=Parameters!$_.Value</Value></QueryParameter>" }) -join ''
    $qpXml = if ($qp) { "<QueryParameters>$qp</QueryParameters>" } else { '' }
    $f = ($fields | ForEach-Object { "<Field Name=`"$_`"><DataField>$_</DataField></Field>" }) -join ''
@"
<DataSet Name="$Name">
  <Query><DataSourceName>AssetInventory</DataSourceName>$qpXml<CommandText>$(X $Sql)</CommandText></Query>
  <Fields>$f</Fields>
</DataSet>
"@
}

function New-Param([string]$Name, [string]$Type, [string]$Prompt, [hashtable]$o = @{}) {
    $xml = "<ReportParameter Name=`"$Name`"><DataType>$Type</DataType>"
    if ($o.Nullable)  { $xml += '<Nullable>true</Nullable>' }
    if ($o.AllowBlank) { $xml += '<AllowBlank>true</AllowBlank>' }
    if ($o.Default)   { $xml += "<DefaultValue><Values><Value>$(X $o.Default)</Value></Values></DefaultValue>" }
    if ($o.Defaults)  { $xml += "<DefaultValue><Values>$(($o.Defaults | ForEach-Object { "<Value>$(X $_)</Value>" }) -join '')</Values></DefaultValue>" }
    if ($o.DefaultFromDataSet) {
        $xml += "<DefaultValue><DataSetReference><DataSetName>$($o.DefaultFromDataSet)</DataSetName><ValueField>$($o.ValueField)</ValueField></DataSetReference></DefaultValue>"
    }
    $xml += "<Prompt>$(X $Prompt)</Prompt>"
    if ($o.ValuesFromDataSet) {
        $xml += "<ValidValues><DataSetReference><DataSetName>$($o.ValuesFromDataSet)</DataSetName><ValueField>$($o.ValueField)</ValueField><LabelField>$($o.ValueField)</LabelField></DataSetReference></ValidValues>"
    }
    if ($o.Choices) {
        $vals = ($o.Choices | ForEach-Object { "<ParameterValue><Value>$(X $_)</Value><Label>$(X $_)</Label></ParameterValue>" }) -join ''
        $xml += "<ValidValues><ParameterValues>$vals</ParameterValues></ValidValues>"
    }
    if ($o.MultiValue) { $xml += '<MultiValue>true</MultiValue>' }
    $xml += '</ReportParameter>'
    return $xml
}

function New-Report([string]$Path, [string]$Title, [string]$Subtitle, [string]$DataSets, [string]$Params, [string]$Items, [double]$BodyHeight) {
    $titleBox = New-Box ('=' + '"' + $Title + '"') @{ Size = '15pt'; Bold = $true; Color = '#1F3A5F'; NoBorder = $true; Top = '0in'; Left = '0in'; Height = '0.35in'; Width = '7in' }
    $subBox   = New-Box $Subtitle @{ Size = '8pt'; Color = '#57606A'; NoBorder = $true; Top = '0.36in'; Left = '0in'; Height = '0.22in'; Width = '11in' }
    $footer   = New-Box '="Asset Audit  |  " & Globals!ReportName & "  |  Page " & Globals!PageNumber & " of " & Globals!TotalPages' @{ Size = '7pt'; Color = '#57606A'; NoBorder = $true; Top = '0.03in'; Left = '0in'; Height = '0.2in'; Width = '11in'; Align = 'Right' }
@"
<?xml version="1.0" encoding="utf-8"?>
<Report xmlns="http://schemas.microsoft.com/sqlserver/reporting/2016/01/reportdefinition" xmlns:rd="http://schemas.microsoft.com/SQLServer/reporting/reportdesigner">
  <AutoRefresh>0</AutoRefresh>
  <ConsumeContainerWhitespace>true</ConsumeContainerWhitespace>
  <DataSources>
    <DataSource Name="AssetInventory">
      <DataSourceReference>AssetInventory</DataSourceReference>
      <rd:DataSourceID>$([guid]::NewGuid())</rd:DataSourceID>
    </DataSource>
  </DataSources>
  <DataSets>$DataSets</DataSets>
  <ReportSections>
    <ReportSection>
      <Body>
        <ReportItems>$titleBox$subBox$Items</ReportItems>
        <Height>$($BodyHeight)in</Height>
        <Style />
      </Body>
      <Width>11in</Width>
      <Page>
        <PageFooter><Height>0.25in</Height><PrintOnFirstPage>true</PrintOnFirstPage><PrintOnLastPage>true</PrintOnLastPage><ReportItems>$footer</ReportItems><Style /></PageFooter>
        <PageHeight>8.27in</PageHeight>
        <PageWidth>11.69in</PageWidth>
        <LeftMargin>0.3in</LeftMargin>
        <RightMargin>0.3in</RightMargin>
        <TopMargin>0.25in</TopMargin>
        <BottomMargin>0.2in</BottomMargin>
        <Style />
      </Page>
    </ReportSection>
  </ReportSections>
  <ReportParameters>$Params</ReportParameters>
  <Language>en-GB</Language>
  <rd:ReportUnitType>Inch</rd:ReportUnitType>
  <rd:ReportID>$([guid]::NewGuid())</rd:ReportID>
</Report>
"@ | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Host "Written $Path" -ForegroundColor Green
}

# Formats a date field, or shows a dash when empty
function D([string]$Field) { "IIf(IsNothing(Fields!$Field.Value), `"-`", Format(Fields!$Field.Value, `"dd/MM/yyyy HH:mm`"))" }

#endregion

#region ---------------------------------------------------------------- 1. Device Hardware

$generated = '="Generated " & Format(Globals!ExecutionTime, "dd/MM/yyyy HH:mm")'

$ds  = New-DataSet 'DeviceTypes' $sqlDeviceTypes @{} @()
$ds += New-DataSet 'Hardware' $sqlHardware @{ DeviceType = 'Laptop'; Status = 'All'; Search = '' } @('DeviceType', 'Status', 'Search')

$params  = New-Param 'DeviceType' 'String' 'Device type' @{ MultiValue = $true; ValuesFromDataSet = 'DeviceTypes'; DefaultFromDataSet = 'DeviceTypes'; ValueField = 'DeviceType' }
$params += New-Param 'Status' 'String' 'Status' @{ Choices = @('All', 'Online', 'Offline'); Default = 'All' }
$params += New-Param 'Search' 'String' 'Name, IP, serial, model or user contains' @{ Nullable = $true; AllowBlank = $true; Default = '=""' }

$columns = @(
    @{ H = 'Device';            W = 1.05; Bold = $true; V = '=Fields!Device.Value & vbCrLf & Fields!IPAddress.Value & vbCrLf & Fields!DeviceType.Value' }
    @{ H = 'Make / model';      W = 1.2;  V = '=Fields!Manufacturer.Value & IIf(IsNothing(Fields!Model.Value), "", vbCrLf & Fields!Model.Value) & IIf(IsNothing(Fields!SerialNumber.Value), "", vbCrLf & "SN " & Fields!SerialNumber.Value)' }
    @{ H = 'Operating system';  W = 0.95; V = '=Fields!OperatingSystem.Value & IIf(IsNothing(Fields!OSVersion.Value), "", vbCrLf & Fields!OSVersion.Value)' }
    @{ H = 'CPU';               W = 1.0;  V = '=Fields!CPU.Value & IIf(IsNothing(Fields!CPUCores.Value), "", vbCrLf & Fields!CPUCores.Value & " cores")' }
    @{ H = 'RAM';               W = 0.6;  V = '=IIf(IsNothing(Fields!RAMGB.Value), "", Format(Fields!RAMGB.Value, "0.#") & " GB") & IIf(IsNothing(Fields!MemorySlotsTotal.Value), "", vbCrLf & Fields!MemorySlotsUsed.Value & " of " & Fields!MemorySlotsTotal.Value & " slots")' }
    @{ H = 'Memory modules';    W = 1.15; V = '=Fields!Memory.Value' }
    @{ H = 'Hard drives';       W = 1.15; V = '=Fields!Disks.Value' }
    @{ H = 'Drive space';       W = 1.2;  V = '=Fields!Drives.Value' }
    @{ H = 'Monitors';          W = 1.2;  V = '=Fields!Monitors.Value' }
    @{ H = 'User';              W = 0.85; V = '=Fields!UserName.Value & IIf(IsNothing(Fields!UserState.Value), "", vbCrLf & "(" & Fields!UserState.Value & ")")' }
    @{ H = 'Status';            W = 0.65; V = ('=Fields!Status.Value & vbCrLf & ' + (D 'LastSeen')); Color = '=IIf(Fields!Status.Value = "Online", "#1A7F37", "#B42318")' }
)
$table = New-Table 'HardwareTable' 'Hardware' $columns 0.7 'No devices match the filters.'
New-Report (Join-Path $here 'Device Hardware.rdl') 'Device Hardware' "$generated & `"  |  Every device with its hardware, drive space and monitors`"" $ds $params $table 1.6

#endregion

#region ---------------------------------------------------------------- 2. Installed Software

$ds  = New-DataSet 'Devices' $sqlSoftwareDevices @{} @()
$ds += New-DataSet 'Software' $sqlSoftware @{ Device = 'LYRANTH'; Software = '' } @('Device', 'Software')

$params  = New-Param 'Device' 'String' 'Device name' @{ MultiValue = $true; ValuesFromDataSet = 'Devices'; DefaultFromDataSet = 'Devices'; ValueField = 'Device' }
$params += New-Param 'Software' 'String' 'Software or publisher contains' @{ Nullable = $true; AllowBlank = $true; Default = '=""' }

$columns = @(
    @{ H = 'Software';     W = 4.0; V = '=Fields!Software.Value'; Bold = $true }
    @{ H = 'Version';      W = 1.5; V = '=Fields!Version.Value' }
    @{ H = 'Publisher';    W = 2.8; V = '=Fields!Publisher.Value' }
    @{ H = 'Installed';    W = 0.9; V = '=IIf(IsNothing(Fields!InstallDate.Value), "", Format(Fields!InstallDate.Value, "dd/MM/yyyy"))' }
    @{ H = '32/64-bit';    W = 0.7; V = '=Fields!Architecture.Value' }
    @{ H = 'First seen';   W = 1.1; V = '=Format(Fields!FirstSeen.Value, "dd/MM/yyyy")' }
)
$groupHeader = '=Fields!Device.Value & "     " & Fields!IPAddress.Value & IIf(IsNothing(Fields!UserName.Value), "", "     " & Fields!UserName.Value) & IIf(IsNothing(Fields!OperatingSystem.Value), "", "     " & Fields!OperatingSystem.Value) & "     (" & CountRows("SoftwareTable_Group") & " programs)"'
$table = New-Table 'SoftwareTable' 'Software' $columns 0.7 'No software matches the filters.' '=Fields!Device.Value' $groupHeader
New-Report (Join-Path $here 'Installed Software.rdl') 'Installed Software' "$generated & `"  |  Programs installed on each device (from Programs and Features)`"" $ds $params $table 1.6

#endregion

#region ---------------------------------------------------------------- 3. Uptime and Activity

$ds  = New-DataSet 'Devices' $sqlUptimeDevices @{} @()
$ds += New-DataSet 'Summary' $sqlUptimeSummary @{ Device = 'LYRANTH' } @('Device')
$ds += New-DataSet 'Events' $sqlUptimeEvents @{ Device = 'LYRANTH'; DateFrom = (Get-Date).AddDays(-7).Date; DateTo = (Get-Date).Date; IncludeStandby = $false } @('Device', 'DateFrom', 'DateTo', 'IncludeStandby')

$params  = New-Param 'Device' 'String' 'Device name' @{ MultiValue = $true; ValuesFromDataSet = 'Devices'; DefaultFromDataSet = 'Devices'; ValueField = 'Device' }
$params += New-Param 'DateFrom' 'DateTime' 'Activity from' @{ Default = '=DateAdd("d", -7, Today())' }
$params += New-Param 'DateTo' 'DateTime' 'Activity to' @{ Default = '=Today()' }
$params += New-Param 'IncludeStandby' 'Boolean' 'Include standby events (screen off / lid closed on modern laptops)' @{ Default = 'false' }

$summaryCols = @(
    @{ H = 'Device';                   W = 1.1;  Bold = $true; V = '=Fields!Device.Value & vbCrLf & Fields!IPAddress.Value & vbCrLf & Fields!Status.Value' }
    @{ H = 'User';                     W = 1.1;  V = '=IIf(IsNothing(Fields!LoggedOnUser.Value), IIf(IsNothing(Fields!LastLoggedOnUser.Value), "-", Fields!LastLoggedOnUser.Value & vbCrLf & "(last user)"), Fields!LoggedOnUser.Value & vbCrLf & "(logged on now)")' }
    @{ H = 'Uptime / last restart';    W = 1.25; V = ('=IIf(IsNothing(Fields!Uptime.Value), "Off / unknown", "Up " & Fields!Uptime.Value) & vbCrLf & "Restarted " & ' + (D 'LastBootTime') + ' & IIf(IsNothing(Fields!UptimeAsOf.Value), "", vbCrLf & "as of " & Format(Fields!UptimeAsOf.Value, "dd/MM HH:mm"))') }
    @{ H = 'Last switched on';         W = 1.1;  V = ('=' + (D 'LastPowerOn') + ' & IIf(IsNothing(Fields!LastPowerOnType.Value), "", vbCrLf & Fields!LastPowerOnType.Value)') }
    @{ H = 'Last shutdown / restart request'; W = 1.35; V = ('=' + (D 'LastShutdownRequested') + ' & IIf(IsNothing(Fields!ShutdownRequestType.Value), "", vbCrLf & Fields!ShutdownRequestType.Value & " by " & Fields!ShutdownRequestedBy.Value)') }
    @{ H = 'Last shut down';           W = 0.9;  V = ('=' + (D 'LastShutdown') + ' & IIf(IsNothing(Fields!LastUnexpectedShutdown.Value), "", vbCrLf & "Unexpected: " & Format(Fields!LastUnexpectedShutdown.Value, "dd/MM/yyyy HH:mm"))') }
    @{ H = 'Last sleep / lid closed';  W = 0.9;  V = ('=' + (D 'LastSleep')) }
    @{ H = 'Last wake';                W = 0.9;  V = ('=' + (D 'LastWake')) }
    @{ H = 'Last logon';               W = 1.2;  V = ('=' + (D 'LastLogon') + ' & IIf(IsNothing(Fields!LastLogonUser.Value), "", vbCrLf & Fields!LastLogonUser.Value)') }
    @{ H = 'Last logoff';              W = 1.2;  V = ('=' + (D 'LastLogoff') + ' & IIf(IsNothing(Fields!LastLogoffUser.Value), "", vbCrLf & Fields!LastLogoffUser.Value)') }
)
$summary = New-Table 'SummaryTable' 'Summary' $summaryCols 0.7 'No devices selected.'

$heading = New-Box '="Activity " & Format(Parameters!DateFrom.Value, "dd/MM/yyyy") & " to " & Format(Parameters!DateTo.Value, "dd/MM/yyyy") & " (newest first)"' @{ Size = '11pt'; Bold = $true; Color = '#1F3A5F'; NoBorder = $true; Top = '1.65in'; Left = '0in'; Height = '0.3in'; Width = '11in' }

$eventCols = @(
    @{ H = 'Date / time'; W = 1.2; V = '=Format(Fields!EventTime.Value, "ddd dd/MM/yyyy HH:mm")' }
    @{ H = 'Activity';    W = 2.4; V = '=Fields!Activity.Value'; Bold = $true; Color = '=Switch(Fields!Category.Value = "Problem", "#B42318", Fields!Category.Value = "User", "#0969DA", True, "#24292F")' }
    @{ H = 'User';        W = 1.9; V = '=Fields!UserName.Value' }
    @{ H = 'Detail';      W = 5.5; V = '=Fields!Detail.Value' }
)
$events = New-Table 'EventsTable' 'Events' $eventCols 2.0 'No activity in this date range.' '=Fields!Device.Value' '=Fields!Device.Value & "     " & Fields!IPAddress.Value & "     (" & CountRows("EventsTable_Group") & " events)"'

New-Report (Join-Path $here 'Uptime and Activity.rdl') 'Uptime and Activity' "$generated & `"  |  Current uptime, restarts, shutdowns, sleep and user logons per device`"" $ds $params ($summary + $heading + $events) 3.0

#endregion

#region ---------------------------------------------------------------- 4. Firewall

$sqlFwLicences = $sqlFirewallItems -f "N'Licence'"
# Services: one row per status, listing the services in it (problems first)
$sqlFwServices = @"
SELECT Device, ISNULL(Status, N'Unknown') AS Status, COUNT(*) AS ServiceCount,
       STRING_AGG(CONVERT(NVARCHAR(MAX), Name), N', ') WITHIN GROUP (ORDER BY SortOrder) AS Services
FROM dbo.vw_FirewallItems
WHERE Device IN (@Device) AND Category = N'Service'
GROUP BY Device, ISNULL(Status, N'Unknown')
ORDER BY Device, CASE ISNULL(Status, N'Unknown') WHEN N'Running' THEN 2 WHEN N'Not used' THEN 3 ELSE 1 END;
"@
$sqlFwVpn      = $sqlFirewallItems -f "N'VPN tunnel', N'VPN policy'"
$sqlFwHardware = $sqlFirewallItems -f "N'Hardware', N'Access point'"
$fwTest = @{ Device = 'Portal' }

$ds  = New-DataSet 'Firewalls' $sqlFirewallDevices @{} @()
$ds += New-DataSet 'Overview'  $sqlFirewallOverview $fwTest @('Device')
$ds += New-DataSet 'Checks'    $sqlFirewallChecks   $fwTest @('Device')
$ds += New-DataSet 'Licences'  $sqlFwLicences       $fwTest @('Device')
$ds += New-DataSet 'Services'  $sqlFwServices       $fwTest @('Device')
$ds += New-DataSet 'Vpn'       $sqlFwVpn            $fwTest @('Device')
$ds += New-DataSet 'Hardware'  $sqlFwHardware       $fwTest @('Device')

$params = New-Param 'Device' 'String' 'Firewall' @{ MultiValue = $true; ValuesFromDataSet = 'Firewalls'; DefaultFromDataSet = 'Firewalls'; ValueField = 'Device' }

# Colour for any status word: green = good, amber = attention, grey = not in use, red = problem
$statusColour = '=Switch(InStr("|Running|Subscribed|OK|Up|Active|Connected|Enabled|", "|" & Fields!Status.Value & "|") > 0, "#1A7F37", ' +
                'InStr("|Weak encryption|Evaluating|Partly active|Starting|Stopping|", "|" & Fields!Status.Value & "|") > 0, "#9A6700", ' +
                'InStr("|Not used|Not subscribed|None|Disabled|Inactive|Not activated|Disconnected|", "|" & Fields!Status.Value & "|") > 0, "#57606A", ' +
                'True, "#B42318")'
$deg = 'ChrW(176) & "C"'
$pct = { param($f, $cap) "=IIf(IsNothing(Fields!$f.Value), `"-`", Fields!$f.Value & `"% used`" & IIf(IsNothing(Fields!$cap.Value), `"`", vbCrLf & `"of `" & Format(Fields!$cap.Value / 1024, `"0.0`") & `" GB`"))" }
$pctColour = { param($f) "=IIf(Fields!$f.Value >= 90, `"#B42318`", IIf(Fields!$f.Value >= 80, `"#9A6700`", `"#24292F`"))" }

$overviewCols = @(
    @{ H = 'Firewall';          W = 1.35; Bold = $true; V = '=Fields!Device.Value & vbCrLf & Fields!IPAddress.Value & IIf(IsNothing(Fields!AdditionalIPs.Value), "", vbCrLf & Fields!AdditionalIPs.Value) & IIf(IsNothing(Fields!SnmpLocation.Value), "", vbCrLf & Fields!SnmpLocation.Value)' }
    @{ H = 'Model / serial';    W = 1.35; V = '=Fields!Model.Value & vbCrLf & Fields!ApplianceKey.Value' }
    @{ H = 'Firmware';          W = 1.35; V = '=Fields!FirmwareVersion.Value & IIf(IsNothing(Fields!IPSVersion.Value), "", vbCrLf & "IPS " & Fields!IPSVersion.Value) & IIf(IsNothing(Fields!WebcatVersion.Value), "", vbCrLf & "Webcat " & Fields!WebcatVersion.Value)' }
    @{ H = 'Uptime';            W = 1.2;  V = ('=IIf(IsNothing(Fields!Uptime.Value), "-", "Up " & Fields!Uptime.Value) & vbCrLf & "Restarted " & ' + (D 'BootTime')) }
    @{ H = 'Temperature';       W = 0.85; V = "=IIf(IsNothing(Fields!CPUTempC.Value), `"-`", `"CPU `" & Format(Fields!CPUTempC.Value, `"0.0`") & $deg) & IIf(IsNothing(Fields!NPUTempC.Value), `"`", vbCrLf & `"NPU `" & Format(Fields!NPUTempC.Value, `"0.0`") & $deg)"
       Color = '=IIf(Fields!CPUTempC.Value >= 80, "#B42318", IIf(Fields!CPUTempC.Value >= 70, "#9A6700", "#24292F"))' }
    @{ H = 'Memory';            W = 0.8;  V = (& $pct 'MemoryPercentUsed' 'MemoryCapacityMB'); Color = (& $pctColour 'MemoryPercentUsed') }
    @{ H = 'Disk';              W = 0.8;  V = (& $pct 'DiskPercentUsed' 'DiskCapacityMB');     Color = (& $pctColour 'DiskPercentUsed') }
    @{ H = 'Swap';              W = 0.8;  V = (& $pct 'SwapPercentUsed' 'SwapCapacityMB');     Color = (& $pctColour 'SwapPercentUsed') }
    @{ H = 'Live users';        W = 0.6;  V = '=Fields!LiveUsers.Value'; Align = 'Right' }
    @{ H = 'High availability'; W = 1.0;  V = '=Fields!HighAvailability.Value' }
    @{ H = 'Status';            W = 0.9;  V = ('=Fields!Status.Value & vbCrLf & "read " & ' + (D 'ReadAt')); Color = '=IIf(Fields!Status.Value = "Online", "#1A7F37", "#B42318")' }
)
$items  = New-Table 'OverviewTable' 'Overview' $overviewCols 0.7 'No firewalls found. Firewalls appear here after a scan reads them over SNMP.'

function New-Heading([string]$Text, [string]$Top, [string]$Left = '0in', [string]$Width = '5.4in') {
    New-Box $Text @{ Size = '11pt'; Bold = $true; Color = '#1F3A5F'; NoBorder = $true; Top = $Top; Left = $Left; Height = '0.3in'; Width = $Width }
}
$items += New-Heading 'Things to check' '1.6in'
$checkCols = @(
    @{ H = 'Firewall'; W = 1.35; V = '=Fields!Device.Value'; Bold = $true }
    @{ H = 'Priority'; W = 0.8;  V = '=Fields!Severity.Value'; Bold = $true; Color = '=Switch(Fields!Severity.Value = "High", "#B42318", Fields!Severity.Value = "Medium", "#9A6700", True, "#57606A")' }
    @{ H = 'Area';     W = 1.0;  V = '=Fields!Area.Value' }
    @{ H = 'Issue';    W = 7.85; V = '=Fields!Issue.Value' }
)
$items += New-Table 'ChecksTable' 'Checks' $checkCols 1.9 'Nothing needs attention.'

$items += New-Heading 'Licences' '2.75in'
$licCols = @(
    @{ H = 'Licence';   W = 2.1; V = '=Fields!Name.Value'; Bold = $true }
    @{ H = 'Status';    W = 1.2; V = '=Fields!Status.Value'; Color = $statusColour }
    @{ H = 'Expires';   W = 0.9; V = '=IIf(IsNothing(Fields!ExpiryDate.Value), IIf(IsNothing(Fields!Detail.Value), "-", Fields!Detail.Value), Format(Fields!ExpiryDate.Value, "dd/MM/yyyy"))' }
    @{ H = 'Days left'; W = 0.8; V = '=IIf(IsNothing(Fields!DaysLeft.Value), "", IIf(Fields!DaysLeft.Value > 3650, "10+ years", Fields!DaysLeft.Value))'; Align = 'Right'
       Color = '=IIf(IsNothing(Fields!DaysLeft.Value), "#24292F", IIf(Fields!DaysLeft.Value <= 30, "#B42318", IIf(Fields!DaysLeft.Value <= 90, "#9A6700", "#24292F")))' }
)
$items += New-Table 'LicenceTable' 'Licences' $licCols 3.05 'No licence information.' '=Fields!Device.Value' '=Fields!Device.Value'

$items += New-Heading 'Services' '2.75in' '5.6in'
$svcCols = @(
    @{ H = 'Status';   W = 1.3; V = '=Fields!Status.Value & " (" & Fields!ServiceCount.Value & ")"'; Bold = $true; Color = $statusColour }
    @{ H = 'Services'; W = 4.1; V = '=Fields!Services.Value' }
)
$items += New-Table 'ServiceTable' 'Services' $svcCols 3.05 'No service information.' '=Fields!Device.Value' '=Fields!Device.Value' 5.6

$items += New-Heading 'VPN tunnels and policies' '3.95in' '0in' '11in'
$vpnCols = @(
    @{ H = 'Type';    W = 1.0; V = '=Replace(Fields!Category.Value, "VPN ", "")' }
    @{ H = 'Name';    W = 2.3; V = '=Fields!Name.Value'; Bold = $true }
    @{ H = 'Status';  W = 1.3; V = '=Fields!Status.Value'; Color = $statusColour }
    @{ H = 'Detail';  W = 6.4; V = '=Fields!Detail.Value' }
)
$items += New-Table 'VpnTable' 'Vpn' $vpnCols 4.25 'No VPN tunnels or policies.' '=Fields!Device.Value' '=Fields!Device.Value'

$items += New-Heading 'Hardware and Wi-Fi access points' '5.15in' '0in' '11in'
$hwCols = @(
    @{ H = 'Item';   W = 3.3; V = '=Fields!Name.Value'; Bold = $true }
    @{ H = 'Status'; W = 1.3; V = '=Fields!Status.Value'; Color = $statusColour }
    @{ H = 'Detail'; W = 6.4; V = '=Fields!Detail.Value' }
)
$items += New-Table 'HardwareTable' 'Hardware' $hwCols 5.45 'No hardware readings.' '=Fields!Device.Value' '=Fields!Device.Value'

New-Report (Join-Path $here 'Firewall.rdl') 'Firewall' "$generated & `"  |  Sophos firewalls read over SNMP: health, licences, services, VPN and hardware`"" $ds $params $items 6.2

#endregion

#region ---------------------------------------------------------------- 5. Asset Inventory

$sqlInventory = @"
WITH Inv AS (
    SELECT
        ISNULL(a.Hostname, a.IPAddress)                 AS Device,
        a.DnsName                                       AS SubLine,
        ISNULL(a.DeviceType, N'Unknown')                AS DeviceType,
        COALESCE(a.Manufacturer, a.MacVendor)           AS Make,
        a.Model,
        a.SerialNumber,
        a.BiosVersion                                   AS Firmware,
        a.BiosReleaseDate                               AS FirmwareDate,
        CASE WHEN a.OperatingSystem LIKE N'Sophos Firewall OS %' THEN N'Sophos Firewall OS' ELSE a.OperatingSystem END AS OperatingSystem,
        CASE WHEN a.OperatingSystem LIKE N'Sophos Firewall OS %' THEN a.BiosVersion ELSE a.OSVersion END             AS OSVersion,
        a.OSArchitecture,
        a.IPAddress,
        a.AdditionalIPs,
        a.MACAddress,
        CASE WHEN a.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
        a.LastSeen
    FROM dbo.Asset AS a
    UNION ALL
    -- External monitors, each listed under the computer it is plugged into (built-in laptop screens are left out)
    SELECT
        N'On ' + ISNULL(a.Hostname, a.IPAddress),
        NULLIF(CONCAT_WS(N', ',
            CASE WHEN m.SizeInches IS NOT NULL THEN CONCAT(FORMAT(m.SizeInches, N'0.#'), N'"') END,
            m.ConnectionType,
            CASE WHEN m.ManufactureYear IS NOT NULL THEN CONCAT(N'made ', m.ManufactureYear) END), N''),
        N'Monitor',
        m.Manufacturer,
        m.Model,
        m.SerialNumber,
        NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL,
        CASE WHEN m.IsPresent = 1 THEN N'Connected' ELSE N'Not connected' END,
        m.LastSeen
    FROM dbo.AssetMonitor AS m
    JOIN dbo.Asset AS a ON a.AssetId = m.AssetId
    WHERE ISNULL(m.IsInternal, 0) = 0
)
SELECT * FROM Inv
WHERE DeviceType IN (@DeviceType)
  AND (@Status = N'All' OR (@Status = N'Online' AND Status IN (N'Online', N'Connected')) OR (@Status = N'Offline' AND Status IN (N'Offline', N'Not connected')))
  AND (ISNULL(@Search, N'') = N''
       OR Device LIKE N'%' + @Search + N'%' OR IPAddress LIKE @Search + N'%' OR AdditionalIPs LIKE N'%' + @Search + N'%'
       OR SerialNumber LIKE N'%' + @Search + N'%' OR Model LIKE N'%' + @Search + N'%'
       OR Make LIKE N'%' + @Search + N'%' OR MACAddress LIKE N'%' + @Search + N'%')
ORDER BY DeviceType, Device, Model;
"@

$sqlInventoryTypes = @"
SELECT DISTINCT ISNULL(DeviceType, N'Unknown') AS DeviceType FROM dbo.Asset
UNION SELECT N'Monitor' WHERE EXISTS (SELECT 1 FROM dbo.AssetMonitor WHERE ISNULL(IsInternal, 0) = 0)
ORDER BY DeviceType;
"@

$ds  = New-DataSet 'DeviceTypes' $sqlInventoryTypes @{} @()
$ds += New-DataSet 'Inventory' $sqlInventory @{ DeviceType = 'Switch'; Status = 'All'; Search = '' } @('DeviceType', 'Status', 'Search')

$params  = New-Param 'DeviceType' 'String' 'Device type' @{ MultiValue = $true; ValuesFromDataSet = 'DeviceTypes'; DefaultFromDataSet = 'DeviceTypes'; ValueField = 'DeviceType' }
$params += New-Param 'Status' 'String' 'Status' @{ Choices = @('All', 'Online', 'Offline'); Default = 'All' }
$params += New-Param 'Search' 'String' 'Name, IP, MAC, serial, make or model contains' @{ Nullable = $true; AllowBlank = $true; Default = '=""' }

$columns = @(
    @{ H = 'Device';           W = 1.4; Bold = $true; V = '=Fields!Device.Value & IIf(IsNothing(Fields!SubLine.Value), "", vbCrLf & Fields!SubLine.Value)' }
    @{ H = 'Make';             W = 1.2; V = '=Fields!Make.Value' }
    @{ H = 'Model';            W = 1.4; V = '=Fields!Model.Value' }
    @{ H = 'Serial number';    W = 1.3; V = '=Fields!SerialNumber.Value' }
    @{ H = 'Firmware / BIOS';  W = 1.3; V = '=Fields!Firmware.Value & IIf(IsNothing(Fields!FirmwareDate.Value), "", vbCrLf & "(" & Format(Fields!FirmwareDate.Value, "dd/MM/yyyy") & ")")' }
    @{ H = 'Operating system'; W = 1.8; V = '=Fields!OperatingSystem.Value & IIf(IsNothing(Fields!OSVersion.Value), "", vbCrLf & "Version " & Fields!OSVersion.Value) & IIf(IsNothing(Fields!OSArchitecture.Value), "", " (" & Fields!OSArchitecture.Value & ")")' }
    @{ H = 'IP addresses';     W = 1.5; V = '=Fields!IPAddress.Value & IIf(IsNothing(Fields!AdditionalIPs.Value), "", vbCrLf & Replace(Fields!AdditionalIPs.Value, ",", vbCrLf)) & IIf(IsNothing(Fields!MACAddress.Value), "", vbCrLf & "MAC " & Fields!MACAddress.Value)' }
    @{ H = 'Status';           W = 1.1; V = ('=Fields!Status.Value & vbCrLf & "Last seen " & ' + (D 'LastSeen')); Color = '=IIf(Fields!Status.Value = "Online" Or Fields!Status.Value = "Connected", "#1A7F37", "#B42318")' }
)
$table = New-Table 'InventoryTable' 'Inventory' $columns 0.7 'No devices match the filters.' '=Fields!DeviceType.Value' '=Fields!DeviceType.Value & " (" & CountRows("InventoryTable_Group") & ")"'
New-Report (Join-Path $here 'Asset Inventory.rdl') 'Asset Inventory' "$generated & `"  |  Every device: make, model, serial number, firmware, operating system and IP addresses`"" $ds $params $table 1.5

#endregion

#region ---------------------------------------------------------------- 6. Wi-Fi Access Points

$sqlWifiDevices = @"
SELECT Device FROM dbo.vw_WifiAccessPoints ORDER BY Device;
"@

$sqlWifiOverview = @"
SELECT
    w.Device, w.IPAddress, w.AdditionalIPs, w.SnmpLocation, w.MACAddress,
    CASE WHEN w.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
    CONCAT_WS(N' ', w.Manufacturer, w.Model) AS Model, w.SerialNumber, w.Firmware, w.OperatingSystem,
    w.Radios, w.RadiosUp, w.Networks, w.UplinkStatus, w.UplinkSpeedMbps,
    CASE WHEN w.UptimeSeconds IS NOT NULL THEN CONCAT(w.UptimeSeconds / 86400, N'd ', (w.UptimeSeconds % 86400) / 3600, N'h') END AS Uptime,
    w.BootTime, w.ReadAt, w.TrafficInMB, w.TrafficOutMB
FROM dbo.vw_WifiAccessPoints AS w
WHERE w.Device IN (@Device)
ORDER BY w.Device;
"@

$sqlWifiChecks = @"
SELECT Device, Severity, Area, Issue
FROM (
    SELECT Device, 1, N'Status', CONCAT(N'Not answering since ', FORMAT(LastSeen, N'dd/MM/yyyy HH:mm'))
    FROM dbo.vw_WifiAccessPoints WHERE IsOnline = 0
    UNION ALL
    SELECT Device, 1, N'Uplink', N'Wired uplink is down'
    FROM dbo.vw_WifiAccessPoints WHERE UplinkStatus = N'Down'
    UNION ALL
    SELECT Device, 3, N'Uplink', CONCAT(N'Wired uplink running at only ', UplinkSpeedMbps, N' Mb/s')
    FROM dbo.vw_WifiAccessPoints WHERE UplinkStatus = N'Up' AND UplinkSpeedMbps > 0 AND UplinkSpeedMbps < 1000
    UNION ALL
    SELECT Device, 2, N'Radio', CONCAT(Name, N' is down')
    FROM dbo.vw_WifiItems WHERE Category = N'Radio' AND Status <> N'Up'
    UNION ALL
    SELECT Device, 2, N'Radio', CONCAT(Name, N' is up but broadcasting no networks')
    FROM dbo.vw_WifiItems WHERE Category = N'Radio' AND Status = N'Up' AND ISNULL(Networks, 0) = 0
    UNION ALL
    SELECT w.Device, 3, N'Firmware', CONCAT(N'Firmware ', w.Firmware, N' differs from the other access points (most run ', m.Firmware, N')')
    FROM dbo.vw_WifiAccessPoints AS w
    CROSS JOIN (SELECT TOP 1 Firmware FROM dbo.vw_WifiAccessPoints WHERE Firmware IS NOT NULL GROUP BY Firmware ORDER BY COUNT(*) DESC, Firmware DESC) AS m
    WHERE w.Firmware IS NOT NULL AND w.Firmware <> m.Firmware
    UNION ALL
    SELECT Device, 2, N'Scan', CONCAT(N'Not read by a scan since ', FORMAT(ReadAt, N'dd/MM/yyyy HH:mm'))
    FROM dbo.vw_WifiAccessPoints WHERE ReadAt < DATEADD(DAY, -3, SYSDATETIME())
) AS c (Device, SevOrder, Area, Issue)
CROSS APPLY (SELECT CASE SevOrder WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END AS Severity) AS s
WHERE Device IN (@Device)
ORDER BY Device, SevOrder, Area, Issue;
"@

$sqlWifiItems = @"
SELECT Device, Category, SortOrder, Name, Status, Networks, InMB, OutMB, Detail
FROM dbo.vw_WifiItems
WHERE Device IN (@Device)
ORDER BY Device, CASE Category WHEN N'Radio' THEN 1 ELSE 2 END, SortOrder;
"@

$apTest = @{ Device = 'WAP-01' }
$ds  = New-DataSet 'AccessPoints' $sqlWifiDevices @{} @()
$ds += New-DataSet 'Overview' $sqlWifiOverview $apTest @('Device')
$ds += New-DataSet 'Checks'   $sqlWifiChecks   $apTest @('Device')
$ds += New-DataSet 'Items'    $sqlWifiItems    $apTest @('Device')
$params = New-Param 'Device' 'String' 'Access point' @{ MultiValue = $true; ValuesFromDataSet = 'AccessPoints'; DefaultFromDataSet = 'AccessPoints'; ValueField = 'Device' }

# MB -> "512 MB" / "2.9 GB"
$size = { param($f) "IIf(IsNothing(Fields!$f.Value), `"-`", IIf(Fields!$f.Value >= 1024, Format(Fields!$f.Value / 1024, `"0.0`") & `" GB`", Format(Fields!$f.Value, `"0`") & `" MB`"))" }

$apCols = @(
    @{ H = 'Access point';      W = 1.4; Bold = $true; V = '=Fields!Device.Value & vbCrLf & Fields!IPAddress.Value & IIf(IsNothing(Fields!AdditionalIPs.Value), "", vbCrLf & Fields!AdditionalIPs.Value) & IIf(IsNothing(Fields!SnmpLocation.Value) Or Fields!SnmpLocation.Value = "Unknown", "", vbCrLf & Fields!SnmpLocation.Value)' }
    @{ H = 'Make / model';      W = 1.3; V = '=Fields!Model.Value & IIf(IsNothing(Fields!SerialNumber.Value), "", vbCrLf & "SN " & Fields!SerialNumber.Value)' }
    @{ H = 'MAC address';       W = 1.25; V = '=Fields!MACAddress.Value' }
    @{ H = 'Firmware';          W = 1.15; V = '=Fields!Firmware.Value & IIf(IsNothing(Fields!OperatingSystem.Value), "", vbCrLf & Fields!OperatingSystem.Value)' }
    @{ H = 'Wired uplink';      W = 0.95; V = '=IIf(IsNothing(Fields!UplinkStatus.Value), "-", Fields!UplinkStatus.Value & IIf(Fields!UplinkStatus.Value = "Up" And Not IsNothing(Fields!UplinkSpeedMbps.Value), vbCrLf & IIf(Fields!UplinkSpeedMbps.Value >= 1000, (Fields!UplinkSpeedMbps.Value / 1000) & " Gb/s", Fields!UplinkSpeedMbps.Value & " Mb/s"), ""))'
       Color = '=IIf(Fields!UplinkStatus.Value = "Up", IIf(Fields!UplinkSpeedMbps.Value < 1000, "#9A6700", "#1A7F37"), "#B42318")' }
    @{ H = 'Radios';            W = 1.1; V = '=Fields!RadiosUp.Value & " of " & Fields!Radios.Value & " up" & vbCrLf & Fields!Networks.Value & " networks each"'
       Color = '=IIf(Fields!RadiosUp.Value < Fields!Radios.Value, "#B42318", "#24292F")' }
    @{ H = 'Traffic since restart'; W = 1.45; V = ('="From clients " & ' + (& $size 'TrafficInMB') + ' & vbCrLf & "To clients " & ' + (& $size 'TrafficOutMB')) }
    @{ H = 'Uptime';            W = 1.2; V = ('=IIf(IsNothing(Fields!Uptime.Value), "-", "Up " & Fields!Uptime.Value) & vbCrLf & "Restarted " & ' + (D 'BootTime')) }
    @{ H = 'Status';            W = 1.2; V = ('=Fields!Status.Value & vbCrLf & "read " & ' + (D 'ReadAt')); Color = '=IIf(Fields!Status.Value = "Online", "#1A7F37", "#B42318")' }
)
$items  = New-Table 'ApTable' 'Overview' $apCols 0.7 'No access points found. Access points appear here after a scan reads them over SNMP.'

$items += New-Heading 'Things to check' '1.6in'
$apCheckCols = @(
    @{ H = 'Access point'; W = 1.4; V = '=Fields!Device.Value'; Bold = $true }
    @{ H = 'Priority';     W = 0.8; V = '=Fields!Severity.Value'; Bold = $true; Color = '=Switch(Fields!Severity.Value = "High", "#B42318", Fields!Severity.Value = "Medium", "#9A6700", True, "#57606A")' }
    @{ H = 'Area';         W = 1.0; V = '=Fields!Area.Value' }
    @{ H = 'Issue';        W = 7.8; V = '=Fields!Issue.Value' }
)
$items += New-Table 'ApChecksTable' 'Checks' $apCheckCols 1.9 'Nothing needs attention.'

$items += New-Heading 'Radios and wired ports' '2.75in' '0in' '11in'
$radioCols = @(
    @{ H = 'Item';          W = 2.6; V = '=Fields!Name.Value'; Bold = $true }
    @{ H = 'Status';        W = 1.0; V = '=Fields!Status.Value'; Color = $statusColour }
    @{ H = 'Networks';      W = 1.0; V = '=IIf(Fields!Category.Value = "Radio", CStr(Fields!Networks.Value), "")'; Align = 'Right' }
    @{ H = 'From clients / received'; W = 1.7; V = ('=' + (& $size 'InMB')); Align = 'Right' }
    @{ H = 'To clients / sent';       W = 1.7; V = ('=' + (& $size 'OutMB')); Align = 'Right' }
    @{ H = 'Detail';        W = 3.0; V = '=Fields!Detail.Value' }
)
$items += New-Table 'RadioTable' 'Items' $radioCols 3.05 'No radio readings.' '=Fields!Device.Value' '=Fields!Device.Value'

New-Report (Join-Path $here 'Wi-Fi Access Points.rdl') 'Wi-Fi Access Points' "$generated & `"  |  Wi-Fi access points read over SNMP: model, firmware, radios, networks, uplink and traffic since each restart`"" $ds $params $items 4.2

#endregion
#region ---------------------------------------------------------------- 7. Unknown Devices

# Port numbers -> names, for the open-ports column
$portNames = "CASE p.value WHEN '21' THEN 'FTP' WHEN '22' THEN 'SSH' WHEN '23' THEN 'Telnet' WHEN '25' THEN 'SMTP' WHEN '53' THEN 'DNS' WHEN '80' THEN 'HTTP' " +
             "WHEN '135' THEN 'RPC' WHEN '139' THEN 'NetBIOS' WHEN '443' THEN 'HTTPS' WHEN '445' THEN 'SMB' WHEN '515' THEN 'LPD print' WHEN '554' THEN 'RTSP video' " +
             "WHEN '631' THEN 'IPP print' WHEN '3389' THEN 'RDP' WHEN '5985' THEN 'WinRM' WHEN '8000' THEN 'HTTP' WHEN '8080' THEN 'HTTP' WHEN '8443' THEN 'HTTPS' WHEN '8834' THEN 'Nessus' WHEN '9100' THEN 'Raw print' END"

$sqlUnknown = @"
SELECT
    u.AssetId, u.IPAddress, u.AdditionalIPs, u.MACAddress, u.MacVendor,
    COALESCE(u.Hostname, u.DnsName) AS Name, u.DnsName,
    u.GuessedType, u.DeviceTypeLocked, u.AccessState, u.WhyNotRead,
    (SELECT STRING_AGG(CONCAT(p.value, ISNULL(N' ' + $portNames, N'')), N', ') WITHIN GROUP (ORDER BY TRY_CONVERT(INT, p.value))
     FROM STRING_SPLIT(u.OpenPorts, ',') AS p WHERE p.value <> '') AS Ports,
    CASE WHEN u.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
    u.FirstSeen, u.LastSeen, DATEDIFF(DAY, u.FirstSeen, SYSDATETIME()) AS DaysKnown,
    u.ReviewStatus, u.ReviewNotes, u.ReviewedBy, u.ReviewedAt
FROM dbo.vw_UnknownDevices AS u
WHERE u.ReviewStatus IN (@ReviewStatus)
  AND u.AccessState IN (@AccessState)
  AND (@Status = N'All' OR (@Status = N'Online' AND u.IsOnline = 1) OR (@Status = N'Offline' AND u.IsOnline = 0))
ORDER BY CASE u.AccessState WHEN N'Never identified' THEN 1 ELSE 2 END,
         CASE u.ReviewStatus WHEN N'New' THEN 1 WHEN N'Investigating' THEN 2 ELSE 3 END,
         TRY_CONVERT(INT, PARSENAME(u.IPAddress, 4)), TRY_CONVERT(INT, PARSENAME(u.IPAddress, 3)),
         TRY_CONVERT(INT, PARSENAME(u.IPAddress, 2)), TRY_CONVERT(INT, PARSENAME(u.IPAddress, 1));
"@

$sqlUnknownSummary = @"
SELECT
    SUM(CASE WHEN AccessState = N'Never identified' AND ReviewStatus NOT IN (N'Approved', N'Removed') THEN 1 ELSE 0 END) AS OpenUnknown,
    SUM(CASE WHEN AccessState = N'Never identified' AND ReviewStatus = N'New' THEN 1 ELSE 0 END) AS NotReviewed,
    SUM(CASE WHEN ReviewStatus = N'Investigating' THEN 1 ELSE 0 END) AS Investigating,
    SUM(CASE WHEN ReviewStatus = N'Approved' THEN 1 ELSE 0 END) AS Approved,
    SUM(CASE WHEN ReviewStatus = N'Removed' THEN 1 ELSE 0 END) AS Removed,
    SUM(CASE WHEN AccessState = N'Access lost' AND ReviewStatus NOT IN (N'Approved', N'Removed') THEN 1 ELSE 0 END) AS AccessLost,
    SUM(CASE WHEN AccessState = N'Never identified' AND FirstSeen >= DATEADD(DAY, -7, SYSDATETIME()) THEN 1 ELSE 0 END) AS NewThisWeek
FROM dbo.vw_UnknownDevices;
"@

$unkTest = @{ ReviewStatus = 'New'; AccessState = 'Never identified'; Status = 'All' }
$ds  = New-DataSet 'Summary' $sqlUnknownSummary @{} @()
$ds += New-DataSet 'Unknown' $sqlUnknown $unkTest @('ReviewStatus', 'AccessState', 'Status')

$params  = New-Param 'ReviewStatus' 'String' 'Review status' @{ MultiValue = $true; Choices = @('New', 'Investigating', 'Approved', 'Removed'); Defaults = @('New', 'Investigating') }
$params += New-Param 'AccessState' 'String' 'Show' @{ MultiValue = $true; Choices = @('Never identified', 'Access lost'); Defaults = @('Never identified', 'Access lost') }
$params += New-Param 'Status' 'String' 'Online status' @{ Choices = @('All', 'Online', 'Offline'); Default = 'All' }

# Summary strip: one cell per count
$sumCols = @(
    @{ H = 'Unknown, open';         W = 1.55; V = '=Sum(Fields!OpenUnknown.Value)'; Align = 'Left';  Size = '14pt'; Bold = $true; Color = '=IIf(Sum(Fields!OpenUnknown.Value) > 0, "#B42318", "#1A7F37")' }
    @{ H = 'Not reviewed yet';      W = 1.55; V = '=Sum(Fields!NotReviewed.Value)'; Align = 'Left';  Bold = $true; Color = '=IIf(Sum(Fields!NotReviewed.Value) > 0, "#B42318", "#24292F")' }
    @{ H = 'Investigating';         W = 1.55; V = '=Sum(Fields!Investigating.Value)'; Align = 'Left'; Bold = $true; Color = '#9A6700' }
    @{ H = 'Approved';              W = 1.55; V = '=Sum(Fields!Approved.Value)'; Align = 'Left';     Bold = $true; Color = '#1A7F37' }
    @{ H = 'Removed';               W = 1.55; V = '=Sum(Fields!Removed.Value)'; Align = 'Left';      Bold = $true; Color = '#57606A' }
    @{ H = 'Known, access lost';    W = 1.55; V = '=Sum(Fields!AccessLost.Value)'; Align = 'Left';   Bold = $true; Color = '=IIf(Sum(Fields!AccessLost.Value) > 0, "#9A6700", "#24292F")' }
    @{ H = 'New in the last 7 days'; W = 1.7; V = '=Sum(Fields!NewThisWeek.Value)'; Align = 'Left';  Bold = $true }
)
$items = New-Table 'SummaryTable' 'Summary' $sumCols 0.7 'No data.'

$unkCols = @(
    @{ H = 'IP address / name';   W = 1.45; Bold = $true; V = '=Fields!IPAddress.Value & IIf(IsNothing(Fields!AdditionalIPs.Value), "", vbCrLf & Fields!AdditionalIPs.Value) & IIf(IsNothing(Fields!Name.Value), "", vbCrLf & Fields!Name.Value)' }
    @{ H = 'MAC address / maker'; W = 1.45; V = '=IIf(IsNothing(Fields!MACAddress.Value), "No MAC (other subnet)", Fields!MACAddress.Value) & IIf(IsNothing(Fields!MacVendor.Value), "", vbCrLf & Fields!MacVendor.Value)' }
    @{ H = 'Best guess';          W = 1.1;  V = '=Fields!GuessedType.Value & IIf(Fields!DeviceTypeLocked.Value, vbCrLf & "(set by review)", "")' }
    @{ H = 'Open ports';          W = 1.35; V = '=IIf(IsNothing(Fields!Ports.Value), "None (ping only)", Fields!Ports.Value)' }
    @{ H = 'Why it could not be read'; W = 2.0; V = '=Fields!WhyNotRead.Value'
       Color = '=IIf(Fields!AccessState.Value = "Access lost", "#9A6700", "#24292F")' }
    @{ H = 'Seen';                W = 1.25; V = ('=Fields!Status.Value & vbCrLf & "First " & ' + (D 'FirstSeen') + ' & vbCrLf & "Last " & ' + (D 'LastSeen'))
       Color = '=IIf(Fields!Status.Value = "Online", "#24292F", "#57606A")' }
    @{ H = 'Review';              W = 2.4;  V = '=Fields!ReviewStatus.Value & IIf(IsNothing(Fields!ReviewNotes.Value), "", vbCrLf & Fields!ReviewNotes.Value) & IIf(IsNothing(Fields!ReviewedBy.Value), "", vbCrLf & Fields!ReviewedBy.Value & ", " & Format(Fields!ReviewedAt.Value, "dd/MM/yyyy"))'
       Color = '=Switch(Fields!ReviewStatus.Value = "New", "#B42318", Fields!ReviewStatus.Value = "Investigating", "#9A6700", Fields!ReviewStatus.Value = "Approved", "#1A7F37", True, "#57606A")' }
)
$items += New-Table 'UnknownTable' 'Unknown' $unkCols 1.45 'No devices match the filters.' '=Fields!AccessState.Value' '=Fields!AccessState.Value & " (" & CountRows("UnknownTable_Group") & ")"'

$help = 'Unknown devices answer on the network but could not be read over WMI (Windows) or SNMP (network devices). To record what has been done, approve them on the web site (Device Edit), or run on ' + $env:COMPUTERNAME + ' from ' + (Split-Path -Parent $here) + ':  ' +
        '.\Set-DeviceReview.ps1 -IPAddress <ip> -Status Investigating | Approved | Removed -Notes "..."  (add -DeviceType "Printer" to name the type; -Status New clears it). ' +
        'Approved and Removed devices are hidden unless chosen in Review status.'
$items += New-Box ('="' + $help.Replace('"', '""') + '"') @{ Size = '7.5pt'; Color = '#57606A'; NoBorder = $true; Top = '2.35in'; Left = '0in'; Height = '0.4in'; Width = '11in' }

New-Report (Join-Path $here 'Unknown Devices.rdl') 'Unknown Devices' "$generated & `"  |  Devices that answer on the network but cannot be read over WMI or SNMP, and what has been done about them`"" $ds $params $items 2.8

#endregion
#region ---------------------------------------------------------------- Test

if ($Test) {
    Write-Host ''
    Write-Host 'Running each report query against the database:' -ForegroundColor Cyan
    $tests = @(
        @{ N = 'Device Hardware';             S = $sqlHardware;      P = @{ DeviceType = 'Laptop'; Status = 'All'; Search = '' } }
        @{ N = 'Device Hardware (search)';    S = $sqlHardware;      P = @{ DeviceType = 'Laptop'; Status = 'Online'; Search = 'Ian' } }
        @{ N = 'Installed Software';          S = $sqlSoftware;      P = @{ Device = 'LYRANTH'; Software = '' } }
        @{ N = 'Installed Software (filter)'; S = $sqlSoftware;      P = @{ Device = 'LYRANTH'; Software = 'Microsoft' } }
        @{ N = 'Uptime summary';              S = $sqlUptimeSummary; P = @{ Device = 'LYRANTH' } }
        @{ N = 'Activity (7 days)';           S = $sqlUptimeEvents;  P = @{ Device = 'LYRANTH'; DateFrom = (Get-Date).AddDays(-7).Date; DateTo = (Get-Date).Date; IncludeStandby = $false } }
        @{ N = 'Activity incl. standby';      S = $sqlUptimeEvents;  P = @{ Device = 'LYRANTH'; DateFrom = (Get-Date).AddDays(-7).Date; DateTo = (Get-Date).Date; IncludeStandby = $true } }
        @{ N = 'Inventory (switches)';        S = $sqlInventory;     P = @{ DeviceType = 'Switch'; Status = 'All'; Search = '' } }
        @{ N = 'Inventory (monitors)';        S = $sqlInventory;     P = @{ DeviceType = 'Monitor'; Status = 'All'; Search = '' } }
        @{ N = 'Inventory (search serial)';   S = $sqlInventory;     P = @{ DeviceType = 'Laptop'; Status = 'Online'; Search = '5P56' } }
        @{ N = 'Wi-Fi overview';              S = $sqlWifiOverview; P = @{ Device = 'WAP-01' } }
        @{ N = 'Wi-Fi things to check';       S = $sqlWifiChecks;   P = @{ Device = 'WAP-06' } }
        @{ N = 'Wi-Fi radios and ports';      S = $sqlWifiItems;    P = @{ Device = 'WAP-06' } }
        @{ N = 'Unknown devices';             S = $sqlUnknown;      P = @{ ReviewStatus = 'New'; AccessState = 'Never identified'; Status = 'All' } }
        @{ N = 'Unknown summary';             S = $sqlUnknownSummary; P = @{} }
        @{ N = 'Firewall overview';           S = $sqlFirewallOverview; P = $fwTest }
        @{ N = 'Firewall things to check';    S = $sqlFirewallChecks;   P = $fwTest }
        @{ N = 'Firewall licences';           S = $sqlFwLicences;       P = $fwTest }
        @{ N = 'Firewall services';           S = $sqlFwServices;       P = $fwTest }
        @{ N = 'Firewall VPN';                S = $sqlFwVpn;            P = $fwTest }
        @{ N = 'Firewall hardware';           S = $sqlFwHardware;       P = $fwTest }
    )
    foreach ($t in $tests) {
        $rows = Get-QueryRowCount $t.S $t.P
        '{0,-30} {1,5} rows' -f $t.N, $rows.Rows.Count
    }
}

#endregion
