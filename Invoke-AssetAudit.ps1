<#
.SYNOPSIS
    Agentless IT asset discovery and Windows inventory. Scans networks and stores what it finds in Microsoft SQL Server.

.DESCRIPTION
    For every address in the configured subnets/ranges the scanner:
      1. Checks if it is alive (ICMP ping plus a TCP probe of common ports, so hosts that block ping are still found)
      2. Resolves its DNS name
      3. Reads SNMP v2c (switches, routers, printers, UPS, NAS, firewalls...) - name, description, model, serial
      4. Reads Windows machines over WMI/CIM:
           - make, model, serial, BIOS, motherboard, OS, CPU, logged-on user
           - every memory module (slot, size, speed, part number, serial) and free slots
           - physical disks (model, serial, SSD/HDD, NVMe/SATA, health)
           - every drive letter: size, used and free space
           - monitors (make, model, serial, size, year)
           - installed software
           - last boot time / uptime
           - power history from the System event log: start-ups, shutdowns (and who requested them),
             unexpected shutdowns, sleep and wake
      5. Gets the MAC address from WMI or the ARP table and looks up the hardware vendor
      6. Classifies the device type
    Results are saved to SQL Server (see Database.sql). Existing assets are matched by MAC, serial or IP,
    changes are recorded in dbo.AssetChange and addresses that stop answering are marked offline.
    A CSV copy of every scan is also written to the Exports folder.

    Runs on Windows PowerShell 5.1 (built into Windows Server 2016/2019/2022/2025). No modules to install.

.EXAMPLE
    .\Invoke-AssetAudit.ps1
    Scans using the settings in config.json.

.EXAMPLE
    .\Invoke-AssetAudit.ps1 -Targets 192.168.1.23 -NoDatabase
    Test scan of one address; writes a CSV and a JSON file with all the detail, but nothing to the database.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string[]]$Targets,
    [string]$SqlServer,
    [string]$Database,
    [pscredential]$SqlCredential,
    [pscredential]$WmiCredential,
    [int]$Threads,
    [int]$MaxPerNetwork = -1,
    [switch]$NoDatabase,
    [switch]$DownloadOui
)

$ErrorActionPreference = 'Stop'
$scriptStart = Get-Date
if (-not $PSScriptRoot) { $PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ConfigPath)   { $ConfigPath = Join-Path $PSScriptRoot 'config.json' }

#region ---------------------------------------------------------------- Settings

$cfg = [pscustomobject]@{}
if (Test-Path -LiteralPath $ConfigPath) {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
}

function Get-Setting([string]$Name, $Default) {
    $prop = $cfg.PSObject.Properties[$Name]
    if ($prop -and $null -ne $prop.Value -and "$($prop.Value)" -ne '') { return $prop.Value }
    return $Default
}

function Resolve-LocalPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $PSScriptRoot $Path)
}

if (-not $Targets)   { $Targets   = @(Get-Setting 'Targets' @()) }
if (-not $SqlServer) { $SqlServer = Get-Setting 'SqlServer' 'localhost' }
if (-not $Database)  { $Database  = Get-Setting 'Database' 'AssetInventory' }
if (-not $Threads)   { $Threads   = [int](Get-Setting 'Threads' 128) }
if ($MaxPerNetwork -lt 0) { $MaxPerNetwork = [int](Get-Setting 'MaxPerNetwork' 10) }   # 0 = no per-network limit

$ExcludeTargets   = @(Get-Setting 'ExcludeTargets' @())
# Accept "a,b,c" as one string too (that is how a list arrives from powershell.exe -File or a scheduled task)
$Targets        = @($Targets        | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ })
$ExcludeTargets = @($ExcludeTargets | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ })
$PingTimeoutMs    = [int](Get-Setting 'PingTimeoutMs' 1000)
$TcpTimeoutMs     = [int](Get-Setting 'TcpTimeoutMs' 800)
$Ports            = @(Get-Setting 'TcpPorts' @(21,22,23,25,53,80,123,135,139,443,445,515,554,631,3389,5985,8000,8080,8443,8834,8883,9100)) | ForEach-Object { [int]$_ }
$EnableSnmp       = [bool](Get-Setting 'EnableSnmp' $true)
$SnmpCommunities  = @(Get-Setting 'SnmpCommunities' @('public'))
$SnmpTimeoutMs    = [int](Get-Setting 'SnmpTimeoutMs' 1500)
$EnableWmi        = [bool](Get-Setting 'EnableWmi' $true)
$WmiTimeoutSec    = [int](Get-Setting 'WmiTimeoutSec' 20)
$EnableSoftware   = [bool](Get-Setting 'EnableSoftware' $true)
$EnablePower      = [bool](Get-Setting 'EnablePowerEvents' $true)
$PowerEventDays   = [int](Get-Setting 'PowerEventDays' 30)
$EventTimeoutSec  = [int](Get-Setting 'EventTimeoutSec' 120)
$HostTimeoutSec   = [int](Get-Setting 'HostTimeoutSec' 900)
$KeepHistoryDays  = [int](Get-Setting 'KeepHistoryDays' 730)
$WmiCredFile      = Resolve-LocalPath (Get-Setting 'WmiCredentialFile' '')
$SqlCredFile      = Resolve-LocalPath (Get-Setting 'SqlCredentialFile' '')
$OuiFile          = Resolve-LocalPath (Get-Setting 'OuiFile' 'oui.csv')
$LogFolder        = Resolve-LocalPath (Get-Setting 'LogFolder' 'Logs')
$CsvFolder        = Resolve-LocalPath (Get-Setting 'CsvFolder' 'Exports')
# Routers / firewalls whose ARP table (read over SNMP) gives MAC addresses for subnets this server isn't on.
# Empty = this server's default gateway(s).
$ArpRouters       = @(@(Get-Setting 'ArpRouters' @()) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ })
# Names are looked up by asking DNS servers directly: this server's own DNS servers (primary, secondary...), then DnsServers.
$EnableDns        = [bool](Get-Setting 'EnableDns' $true)
$ConfigDns        = @(@(Get-Setting 'DnsServers' @()) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ })
$DnsTimeoutMs     = [int](Get-Setting 'DnsTimeoutMs' 1500)

if (-not $Targets -or $Targets.Count -eq 0) {
    throw "No targets to scan. Set 'Targets' in config.json or pass -Targets 192.168.1.0/24."
}

foreach ($folder in @($LogFolder, $CsvFolder)) {
    if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
}
$stamp   = $scriptStart.ToString('yyyyMMdd-HHmmss')
$LogFile = Join-Path $LogFolder "AssetAudit-$stamp.log"

function Write-Log([string]$Message, [string]$Level = 'INFO') {
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $LogFile -Value $line
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        default { Write-Host $line }
    }
}

function Import-SavedCredential([string]$Path, [string]$What) {
    try { return (Import-Clixml -LiteralPath $Path) }
    catch {
        $msg = "Could not read the saved $What credential in $Path. Saved credentials can only be read by the Windows account " +
               "that saved them, on this server. This script is running as $env:USERDOMAIN\$env:USERNAME. " +
               "Save it again as this account with:  .\Install.ps1 -SaveSqlCredential -SkipDatabase  (or -SaveWmiCredential)."
        Write-Log $msg 'ERROR'
        throw $msg
    }
}

if (-not $WmiCredential -and $WmiCredFile -and (Test-Path -LiteralPath $WmiCredFile)) {
    $WmiCredential = Import-SavedCredential $WmiCredFile 'WMI'
}
if (-not $NoDatabase -and -not $SqlCredential -and $SqlCredFile -and (Test-Path -LiteralPath $SqlCredFile)) {
    # The saved SQL login is encrypted for the account that saved it. Another account (e.g. the scheduled task's)
    # falls back to signing in to SQL Server with its own Windows account, which needs a login on the database.
    try { $SqlCredential = Import-Clixml -LiteralPath $SqlCredFile }
    catch {
        Write-Log ("The saved SQL login in $SqlCredFile can only be read by the account that saved it. " +
                   "Signing in to SQL Server as $env:USERDOMAIN\$env:USERNAME (Windows authentication) instead.") 'WARN'
        $SqlCredential = $null
    }
}

#endregion

#region ---------------------------------------------------------------- Address helpers

function ConvertTo-IPNumber([string]$IP) {
    $bytes = ([System.Net.IPAddress]::Parse($IP.Trim())).GetAddressBytes()
    if ($bytes.Length -ne 4) { throw "Only IPv4 is supported: $IP" }
    return ([int64]$bytes[0] -shl 24) + ([int64]$bytes[1] -shl 16) + ([int64]$bytes[2] -shl 8) + [int64]$bytes[3]
}

function ConvertFrom-IPNumber([int64]$Number) {
    return '{0}.{1}.{2}.{3}' -f (($Number -shr 24) -band 255), (($Number -shr 16) -band 255), (($Number -shr 8) -band 255), ($Number -band 255)
}

# Accepts 192.168.1.0/24, 192.168.1.10-192.168.1.50, 192.168.1.10-50 or a single 192.168.1.10
function Expand-Target([string]$Target) {
    $t = $Target.Trim()
    if ($t -eq '') { return @() }

    if ($t -match '^([\d\.]+)/(\d{1,2})$') {
        $base   = $Matches[1]
        $prefix = [int]$Matches[2]
        if ($prefix -lt 16 -or $prefix -gt 32) { throw "Prefix /$prefix in '$t' is not supported (use /16 to /32)." }
        $size  = [int64][math]::Pow(2, 32 - $prefix)
        $n     = ConvertTo-IPNumber $base
        $net   = $n - ($n % $size)
        if ($prefix -ge 31) { $first = $net; $last = $net + $size - 1 }
        else                { $first = $net + 1; $last = $net + $size - 2 }
    }
    elseif ($t -match '^([\d\.]+)\s*-\s*([\d\.]+)$') {
        $startPart = $Matches[1]
        $endPart   = $Matches[2]
        $first = ConvertTo-IPNumber $startPart
        if ($endPart -notmatch '\.') {
            $endPart = ($startPart.Split('.')[0..2] -join '.') + '.' + $endPart
        }
        $last = ConvertTo-IPNumber $endPart
        if ($last -lt $first) { throw "Range '$t' ends before it starts." }
    }
    else {
        $first = ConvertTo-IPNumber $t
        $last  = $first
    }

    $list = New-Object 'System.Collections.Generic.List[string]'
    for ($n = $first; $n -le $last; $n++) { $list.Add((ConvertFrom-IPNumber $n)) }
    return ,$list.ToArray()
}

function Format-Mac([string]$Mac) {
    if ([string]::IsNullOrWhiteSpace($Mac)) { return $null }
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($hex.Length -ne 12 -or $hex -eq '000000000000' -or $hex -eq 'FFFFFFFFFFFF') { return $null }
    return (($hex -split '(..)' | Where-Object { $_ }) -join ':')
}

#endregion

#region ---------------------------------------------------------------- Per-host scan (runs in parallel)

$HostScan = {
    param([string]$IP, [hashtable]$O)

    # ---------- Minimal SNMP v2c client (BER encoding), no external modules needed ----------
    function ConvertTo-BerLength([int]$Length) {
        if ($Length -lt 0x80)  { return ,[byte[]]@($Length) }
        if ($Length -le 0xFF)  { return ,[byte[]]@(0x81, $Length) }
        return ,[byte[]]@(0x82, (($Length -shr 8) -band 0xFF), ($Length -band 0xFF))
    }
    function New-BerTlv([int]$Tag, [byte[]]$Value) {
        if ($null -eq $Value) { $Value = [byte[]]@() }
        $l = New-Object 'System.Collections.Generic.List[byte]'
        $l.Add([byte]$Tag)
        $l.AddRange([byte[]](ConvertTo-BerLength $Value.Length))
        $l.AddRange($Value)
        return ,$l.ToArray()
    }
    function ConvertTo-BerInt([int]$Value) {
        $b = [BitConverter]::GetBytes([int32]$Value)
        [Array]::Reverse($b)
        $i = 0
        while ($i -lt 3 -and $b[$i] -eq 0 -and ($b[$i + 1] -band 0x80) -eq 0) { $i++ }
        return ,[byte[]]$b[$i..3]
    }
    function ConvertTo-BerOid([string]$Oid) {
        $parts = @($Oid.Trim('.').Split('.') | ForEach-Object { [int64]$_ })
        $l = New-Object 'System.Collections.Generic.List[byte]'
        $l.Add([byte](40 * $parts[0] + $parts[1]))
        for ($i = 2; $i -lt $parts.Count; $i++) {
            $v = $parts[$i]
            $chunk = New-Object 'System.Collections.Generic.List[byte]'
            $chunk.Insert(0, [byte]($v -band 0x7F))
            $v = $v -shr 7
            while ($v -gt 0) {
                $chunk.Insert(0, [byte](($v -band 0x7F) -bor 0x80))
                $v = $v -shr 7
            }
            $l.AddRange($chunk)
        }
        return ,$l.ToArray()
    }
    function Read-BerTlv([byte[]]$Bytes, [int]$Pos) {
        $tag = [int]$Bytes[$Pos]; $Pos++
        $len = [int]$Bytes[$Pos]; $Pos++
        if ($len -band 0x80) {
            $n = $len -band 0x7F; $len = 0
            for ($k = 0; $k -lt $n; $k++) { $len = ($len -shl 8) -bor [int]$Bytes[$Pos]; $Pos++ }
        }
        if ($len -gt 0) { $val = [byte[]]$Bytes[$Pos..($Pos + $len - 1)] } else { $val = [byte[]]@() }
        return [pscustomobject]@{ Tag = $tag; Value = $val; Next = $Pos + $len }
    }
    function Read-BerChildren([byte[]]$Bytes) {
        $out = @(); $pos = 0
        while ($pos -lt $Bytes.Length) {
            $t = Read-BerTlv $Bytes $pos
            $out += $t
            $pos = $t.Next
        }
        return ,$out
    }
    function ConvertFrom-BerOid([byte[]]$Bytes) {
        if ($Bytes.Length -eq 0) { return '' }
        $parts = New-Object 'System.Collections.Generic.List[string]'
        $parts.Add([string][math]::Floor($Bytes[0] / 40))
        $parts.Add([string]($Bytes[0] % 40))
        [int64]$v = 0
        for ($i = 1; $i -lt $Bytes.Length; $i++) {
            $v = ($v -shl 7) -bor ($Bytes[$i] -band 0x7F)
            if (($Bytes[$i] -band 0x80) -eq 0) { $parts.Add([string]$v); $v = 0 }
        }
        return ($parts -join '.')
    }
    function ConvertFrom-BerValue($Tlv, [switch]$Hex) {
        $b = $Tlv.Value
        switch ($Tlv.Tag) {
            0x04 {
                if ($b.Length -eq 0) { return $null }
                if ($Hex) { return (($b | ForEach-Object { $_.ToString('X2') }) -join ':') }
                $text = $true
                foreach ($x in $b) { if ($x -lt 32 -and $x -ne 9 -and $x -ne 10 -and $x -ne 13 -and $x -ne 0) { $text = $false; break } }
                if ($text) { return ([System.Text.Encoding]::UTF8.GetString($b)).Trim([char]0).Trim() }
                return (($b | ForEach-Object { $_.ToString('X2') }) -join ':')
            }
            0x06 { return (ConvertFrom-BerOid $b) }
            0x40 { if ($b.Length -eq 4) { return ($b -join '.') } else { return $null } }
            { $_ -in 0x02, 0x41, 0x42, 0x43, 0x46 } {
                [int64]$n = 0
                foreach ($x in $b) { $n = ($n -shl 8) -bor $x }
                return $n
            }
            default { return $null }   # NULL, noSuchObject, noSuchInstance, endOfMibView
        }
    }
    # GET (0xA0) or GETNEXT (0xA1). -KeepEmpty keeps empty values (needed to walk tables with blank cells).
    function Invoke-SnmpGet([string]$Address, [string]$Community, [string[]]$Oids, [int]$TimeoutMs, [int]$RequestType = 0xA0, [switch]$KeepEmpty, [switch]$Hex) {
        $vbl = New-Object 'System.Collections.Generic.List[byte]'
        foreach ($oid in $Oids) {
            $vb = New-Object 'System.Collections.Generic.List[byte]'
            $vb.AddRange([byte[]](New-BerTlv 0x06 (ConvertTo-BerOid $oid)))
            $vb.AddRange([byte[]]@(0x05, 0x00))
            $vbl.AddRange([byte[]](New-BerTlv 0x30 $vb.ToArray()))
        }
        $pdu = New-Object 'System.Collections.Generic.List[byte]'
        $pdu.AddRange([byte[]](New-BerTlv 0x02 (ConvertTo-BerInt (Get-Random -Minimum 1 -Maximum 2147483647))))
        $pdu.AddRange([byte[]]@(0x02, 0x01, 0x00, 0x02, 0x01, 0x00))
        $pdu.AddRange([byte[]](New-BerTlv 0x30 $vbl.ToArray()))
        $msg = New-Object 'System.Collections.Generic.List[byte]'
        $msg.AddRange([byte[]]@(0x02, 0x01, 0x01))   # version = v2c
        $msg.AddRange([byte[]](New-BerTlv 0x04 ([System.Text.Encoding]::ASCII.GetBytes($Community))))
        $msg.AddRange([byte[]](New-BerTlv $RequestType $pdu.ToArray()))   # GetRequest / GetNextRequest
        [byte[]]$packet = New-BerTlv 0x30 $msg.ToArray()

        $udp = New-Object System.Net.Sockets.UdpClient
        try {
            $udp.Client.ReceiveTimeout = $TimeoutMs
            $udp.Connect($Address, 161)
            [void]$udp.Send($packet, $packet.Length)
            $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any, 0)
            [byte[]]$resp = $udp.Receive([ref]$ep)
        }
        catch { return $null }
        finally { $udp.Close() }

        try {
            $top   = Read-BerTlv $resp 0
            $parts = Read-BerChildren $top.Value
            if ($parts.Count -lt 3 -or $parts[2].Tag -ne 0xA2) { return $null }
            $pduParts = Read-BerChildren $parts[2].Value
            if ((ConvertFrom-BerValue $pduParts[1]) -ne 0) { return $null }   # error-status
            $out = @{}
            foreach ($vb in (Read-BerChildren $pduParts[3].Value)) {
                $kv  = Read-BerChildren $vb.Value
                if ($kv[1].Tag -in 0x80, 0x81, 0x82) { continue }   # noSuchObject, noSuchInstance, endOfMibView
                $val = ConvertFrom-BerValue $kv[1] -Hex:$Hex
                if ($null -ne $val -and "$val" -ne '') { $out[(ConvertFrom-BerOid $kv[0].Value)] = $val }
                elseif ($KeepEmpty) { $out[(ConvertFrom-BerOid $kv[0].Value)] = '' }
            }
            return $out
        }
        catch { return $null }
    }

    # Walks a table: returns @{ '<column>.<index>' = value } for everything under $Root
    function Invoke-SnmpWalk([string]$Address, [string]$Community, [string]$Root, [int]$TimeoutMs, [int]$Max = 500, [switch]$Hex) {
        $out = [ordered]@{}; $cur = $Root
        for ($i = 0; $i -lt $Max; $i++) {
            $h = Invoke-SnmpGet $Address $Community @($cur) $TimeoutMs -RequestType 0xA1 -KeepEmpty -Hex:$Hex
            if (-not $h -or $h.Count -eq 0) { break }
            $next = @($h.Keys)[0]
            if (-not $next.StartsWith("$Root.") -or $next -eq $cur) { break }
            $out[$next.Substring($Root.Length + 1)] = $h[$next]
            $cur = $next
        }
        return $out
    }
    # Turns a walked table into rows: index -> @{ column -> value }
    function ConvertTo-SnmpRows($Walk) {
        $rows = [ordered]@{}
        foreach ($k in $Walk.Keys) {
            $dot = $k.IndexOf('.'); if ($dot -lt 1) { continue }
            $col = [int]$k.Substring(0, $dot); $idx = $k.Substring($dot + 1)
            if (-not $rows.Contains($idx)) { $rows[$idx] = @{} }
            $rows[$idx][$col] = $Walk[$k]
        }
        return $rows
    }

    # Printer makers named in a piece of text (SNMP description, FTP or web greeting). First match wins.
    $PrinterMakers = [ordered]@{
        'hewlett|\bHP\b' = 'HP'; 'fuji ?xerox' = 'Fuji Xerox'; 'xerox' = 'Xerox'; 'ricoh|aficio' = 'Ricoh'; 'lexmark' = 'Lexmark'
        'epson' = 'Epson'; 'kyocera|ecosys|taskalfa' = 'Kyocera'; 'canon|imagerunner' = 'Canon'; '\bOKI\b' = 'OKI'; 'sharp' = 'Sharp'
        'brother' = 'Brother'; 'konica|minolta|bizhub' = 'Konica Minolta'; 'samsung' = 'Samsung'; 'zebra' = 'Zebra'
        'toshiba|e-studio' = 'Toshiba'; 'argox' = 'Argox'; 'godex' = 'GoDEX'; '\bSATO\b' = 'SATO'; '\bTSC\b' = 'TSC'; 'dymo' = 'DYMO'
        'weidm\S{1,2}ller' = 'Weidmueller'; '\bcab\b' = 'cab'; 'brady' = 'Brady'; 'honeywell|intermec' = 'Honeywell'; 'datamax' = 'Datamax'
        'citizen' = 'Citizen'; 'panasonic' = 'Panasonic'; 'pantum' = 'Pantum'; '\bUTAX\b' = 'UTAX'; '\bdell\b' = 'Dell'
    }
    function Get-PrinterMake([string]$Text) {
        foreach ($k in $PrinterMakers.Keys) { if ($Text -match $k) { return $PrinterMakers[$k] } }
        return $null
    }

    # The <title> of a device's web page (port 80 = HTTP, 443 = HTTPS), following one redirect on the same device.
    # Done over a plain socket so it works with the self-signed certificates and older TLS that embedded devices use
    # (Invoke-WebRequest fails on many of them). Read-only: a GET of the home page, no login.
    function Get-WebTitle([string]$Address, [int]$Port, [string]$Path = '/', [int]$Hops = 1) {
        $t = $null
        try {
            $t = New-Object System.Net.Sockets.TcpClient
            if (-not $t.ConnectAsync($Address, $Port).Wait(3000)) { return $null }
            $stream = $t.GetStream(); $stream.ReadTimeout = 5000; $stream.WriteTimeout = 5000
            if ($Port -eq 443) {
                $ssl = New-Object System.Net.Security.SslStream($stream, $false, { $true })
                $ssl.ReadTimeout = 5000; $ssl.WriteTimeout = 5000
                $ssl.AuthenticateAsClient($Address); $stream = $ssl
            }
            $req = [System.Text.Encoding]::ASCII.GetBytes("GET $Path HTTP/1.1`r`nHost: $Address`r`nUser-Agent: Mozilla/5.0 (Asset Discovery)`r`nConnection: close`r`n`r`n")
            $stream.Write($req, 0, $req.Length); $stream.Flush()
            $ms = New-Object System.IO.MemoryStream; $buf = New-Object byte[] 16384
            try { while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n); if ($ms.Length -gt 262144) { break } } } catch { }
            $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
            $title = [regex]::Match($text, '<title[^>]*>(.*?)</title>', 'Singleline,IgnoreCase').Groups[1].Value
            $title = ([System.Net.WebUtility]::HtmlDecode($title) -replace '\s+', ' ').Trim()
            if ($title) { return $title }
            $loc = [regex]::Match($text, '(?im)^Location:\s*(\S+)').Groups[1].Value
            if (-not $loc) { $loc = [regex]::Match($text, '(?i)http-equiv=["'']?refresh["'']?[^>]*url=([^"''>\s]+)').Groups[1].Value }
            if ($loc -and $Hops -gt 0) {
                $u = New-Object System.Uri((New-Object System.Uri("http://$($Address):$Port/")), $loc)
                if ($u.Host -eq $Address) {
                    $np = if ($u.Scheme -eq 'https') { 443 } elseif ($u.IsDefaultPort) { 80 } else { $u.Port }
                    if ($np -in 80, 443) { return (Get-WebTitle $Address $np $u.PathAndQuery ($Hops - 1)) }
                }
            }
        } catch { }
        finally { if ($t) { $t.Close() } }
        return $null
    }

    # IP phones and meeting-room devices: make and model from the web page title, e.g. "Yealink MP58 Phone".
    $PhoneMakers = [ordered]@{
        'yealink' = 'Yealink'; 'polycom|\bpoly\b' = 'Poly'; 'grandstream' = 'Grandstream'; '\bsnom\b' = 'Snom'; 'fanvil' = 'Fanvil'
        'avaya' = 'Avaya'; 'mitel|aastra' = 'Mitel'; '\bhtek\b' = 'Htek'; 'audiocodes' = 'AudioCodes'; 'gigaset' = 'Gigaset'
        'cisco (unified )?ip phone|\bCP-\d{4}' = 'Cisco'; 'panasonic.*\bKX-' = 'Panasonic'
    }
    function Get-PhoneIdentity([string]$Address, $Ports) {
        foreach ($wp in 443, 80) {
            if (@($Ports) -notcontains $wp) { continue }
            $title = Get-WebTitle $Address $wp
            if (-not $title) { continue }
            $make = $null; $makeKey = $null
            foreach ($k in $PhoneMakers.Keys) { if ($title -match $k) { $make = $PhoneMakers[$k]; $makeKey = $k; break } }
            if (-not $make) { continue }
            # The same makers sell routers, access points, cameras and phone systems: only take phones and meeting devices
            if ($title -match '(?i)\bGWN|\bUCM\d|router|access point|switch|camera|gateway|\bPBX\b|IP Office') { return $null }
            $kind = if ($title -match '(?i)MeetingBar|MeetingBoard|MeetingEye|RoomCast|RoomPanel|\bVC\d{3}|\bUVC\d|Studio X|\bG7500\b|\bRally\b') { 'Video Conferencing' } else { 'IP Phone' }
            $model = $title -replace "(?i)$makeKey", '' -replace '(?i)\b(ip\s*)?phone\b|\bweb\b|\blogin\b|\bconfiguration\b|\bmanagement\b|\binterface\b|\bdevice\b|\bportal\b|\badministration\b|\bnetwork\b', ''
            $model = ($model -replace '^[\s\-:|,]+|[\s\-:|,.]+$', '' -replace '\s{2,}', ' ').Trim()
            if ($model -notmatch '\d') { $model = $null }   # only generic words left, no model number
            return @{ Make = $make; Model = $model; Kind = $kind; Title = $title }
        }
        return $null
    }

    # The security certificate a device's HTTPS port presents (read during the TLS handshake; nothing else is sent).
    function Get-TlsCertificate([string]$Address, [int]$Port) {
        $t = $null
        try {
            $t = New-Object System.Net.Sockets.TcpClient
            if (-not $t.ConnectAsync($Address, $Port).Wait(3000)) { return $null }
            $ns = $t.GetStream(); $ns.ReadTimeout = 5000; $ns.WriteTimeout = 5000
            $ssl = New-Object System.Net.Security.SslStream($ns, $false, { $true })
            $ssl.AuthenticateAsClient($Address)
            if (-not $ssl.RemoteCertificate) { return $null }
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate
            $dns = @(); $ips = @()
            $san = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
            if ($san) {
                foreach ($part in ($san.Format($false) -split ',\s*')) {
                    if ($part -match '^DNS Name=(.+)$') { $dns += $Matches[1].Trim() }
                    elseif ($part -match '^IP Address=(.+)$') { $ips += $Matches[1].Trim() }
                }
            }
            return @{
                Port = $Port; CN = $c.GetNameInfo('SimpleName', $false); DnsNames = $dns; IPs = $ips; NotAfter = $c.NotAfter
                Org = [regex]::Match($c.Subject, '(?:^|,\s*)O="?([^",]+)').Groups[1].Value
                IssuerOrg = [regex]::Match($c.Issuer, '(?:^|,\s*)O="?([^",]+)').Groups[1].Value
                IssuerCN = $c.GetNameInfo('SimpleName', $true)
            }
        } catch { return $null }
        finally { if ($t) { $t.Close() } }
    }

    # Appliances recognised from their certificate, and the device's own name when the certificate was made for it
    # (it lists this IP address). E.g. Tenable Core: "CN=scanner-01, O=Tenable, Inc.", issued by "Tenable Core CA".
    function Get-CertIdentity([string]$Address, $Ports) {
        foreach ($p in 443, 8834, 8443, 8000) {
            if (@($Ports) -notcontains $p) { continue }
            $c = Get-TlsCertificate $Address $p
            if (-not $c) { continue }
            $id = @{ Port = $p; Make = $null; Model = $null; Kind = $null; Name = $null; Cert = $c }
            if ("$($c.Org) $($c.IssuerOrg) $($c.IssuerCN)" -match '(?i)tenable') {
                $id.Make = 'Tenable'; $id.Kind = 'Security Appliance'
                $id.Model = if (@($Ports) -contains 8834) { 'Nessus (Tenable Core)' } else { 'Tenable Core' }
            }
            if (@($c.IPs) -contains $Address) {
                $n = @(@($c.DnsNames) + $c.CN) | Where-Object { $_ -and $_ -notmatch '^\d+(\.\d+){3}$|^\*|localhost|^www\.|\s' } | Select-Object -First 1
                if ($n) { $id.Name = $n.Split('.')[0] }
            }
            if ($id.Make -or $id.Name) { return $id }
        }
        return $null
    }

    # ---- DNS: queries sent straight to a DNS server over UDP 53 (PTR for names, A to check a name points back)
    function Read-DnsName([byte[]]$Buf, [int]$Pos) {
        $labels = @(); $end = -1; $hops = 0
        while ($Pos -lt $Buf.Length) {
            $len = $Buf[$Pos]
            if ($len -eq 0) { if ($end -lt 0) { $end = $Pos + 1 }; break }
            if (($len -band 0xC0) -eq 0xC0) {
                if ($end -lt 0) { $end = $Pos + 2 }
                $Pos = (([int]$len -band 0x3F) * 256) + [int]$Buf[$Pos + 1]
                if (++$hops -gt 20) { break }
                continue
            }
            $labels += [System.Text.Encoding]::ASCII.GetString($Buf, $Pos + 1, $len)
            $Pos += $len + 1
        }
        return @{ Name = ($labels -join '.'); End = $end }
    }

    # Returns @{ RCode; Answers = @(@{ Type; Value }) }, or $null if the server didn't answer in time
    function Invoke-DnsQuery([string]$Server, [string]$Name, [int]$Type, [int]$TimeoutMs) {
        $u = $null
        try {
            $q = New-Object 'System.Collections.Generic.List[byte]'
            $id = Get-Random -Minimum 1 -Maximum 65535
            $q.AddRange([byte[]]@(($id -shr 8), ($id -band 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
            foreach ($label in $Name.TrimEnd('.').Split('.')) { $b = [System.Text.Encoding]::ASCII.GetBytes($label); $q.Add([byte]$b.Length); $q.AddRange($b) }
            $q.AddRange([byte[]]@(0, 0, $Type, 0, 1))
            $u = New-Object System.Net.Sockets.UdpClient
            $u.Client.ReceiveTimeout = $TimeoutMs
            $u.Connect($Server, 53)
            [void]$u.Send($q.ToArray(), $q.Count)
            $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
            do {
                $buf = $u.Receive([ref]$ep)
                if ($buf.Length -ge 12 -and ([int]$buf[0] * 256 + [int]$buf[1]) -eq $id) { break }
                $buf = $null
            } while ((Get-Date) -lt $deadline)
            if (-not $buf) { return $null }
            $rcode = $buf[3] -band 0x0F
            $qd = [int]$buf[4] * 256 + [int]$buf[5]; $an = [int]$buf[6] * 256 + [int]$buf[7]
            $pos = 12
            for ($i = 0; $i -lt $qd; $i++) { $pos = (Read-DnsName $buf $pos).End + 4 }
            $answers = @()
            for ($i = 0; $i -lt $an -and $pos + 10 -le $buf.Length; $i++) {
                $pos = (Read-DnsName $buf $pos).End
                $t = [int]$buf[$pos] * 256 + [int]$buf[$pos + 1]
                $rdLen = [int]$buf[$pos + 8] * 256 + [int]$buf[$pos + 9]
                $rd = $pos + 10
                if ($t -eq 12) { $answers += @{ Type = 12; Value = (Read-DnsName $buf $rd).Name } }
                elseif ($t -eq 1 -and $rdLen -eq 4) { $answers += @{ Type = 1; Value = "$($buf[$rd]).$($buf[$rd+1]).$($buf[$rd+2]).$($buf[$rd+3])" } }
                elseif ($t -eq 5) { $answers += @{ Type = 5; Value = (Read-DnsName $buf $rd).Name } }
                $pos = $rd + $rdLen
            }
            return @{ RCode = $rcode; Answers = $answers }
        } catch { return $null }
        finally { if ($u) { $u.Close() } }
    }

    # The device's name from the first DNS server that has a PTR record for it
    function Resolve-DnsPtr([string]$IP, $Servers, [int]$TimeoutMs) {
        $o = $IP.Split('.'); $arpa = "$($o[3]).$($o[2]).$($o[1]).$($o[0]).in-addr.arpa"
        foreach ($s in @($Servers)) {
            $res = Invoke-DnsQuery $s $arpa 12 $TimeoutMs
            $ptr = @($res.Answers | Where-Object { $_.Type -eq 12 -and $_.Value }) | Select-Object -First 1
            if ($ptr) { return @{ Name = $ptr.Value.ToLower(); Server = $s } }
        }
        return $null
    }

    # The IPv4 addresses a name has, from every DNS server that knows it
    function Resolve-DnsA([string]$Name, $Servers, [int]$TimeoutMs) {
        $all = @()
        foreach ($s in @($Servers)) {
            $res = Invoke-DnsQuery $s $Name 1 $TimeoutMs
            $all += @($res.Answers | Where-Object { $_.Type -eq 1 } | ForEach-Object { $_.Value })
        }
        return @($all | Select-Object -Unique)
    }

    # Printers without SNMP: make and model from the FTP greeting or the web page title, when they name a printer maker
    # (e.g. "220-Weidmueller THM MultiMark FTP Server ready."). Read-only: nothing is sent except an HTTP GET of "/".
    function Get-PrinterBanner([string]$Address, $Ports, [int]$TimeoutMs) {
        $texts = @()
        if (@($Ports) -contains 21) {
            try {
                $t = New-Object System.Net.Sockets.TcpClient
                if ($t.ConnectAsync($Address, 21).Wait($TimeoutMs)) {
                    $st = $t.GetStream(); $st.ReadTimeout = 3000
                    $buf = New-Object byte[] 1024; $n = $st.Read($buf, 0, $buf.Length)
                    $lines = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n) -split "`r?`n" | Where-Object { $_ -match '^220' }
                    foreach ($l in $lines) { $texts += ($l -replace '^220[- ]', '') }
                }
                $t.Close()
            } catch { }
        }
        foreach ($wp in 80, 443) {
            if (@($Ports) -contains $wp) { $title = Get-WebTitle $Address $wp; if ($title) { $texts += $title } }
        }
        foreach ($text in $texts) {
            $make = Get-PrinterMake $text
            if (-not $make) { continue }
            # Model: what is left once the maker's name and the server wording are taken out
            $model = $text -replace '(?i)\b(ftp|http|web)?\s*server\b.*$', '' -replace '(?i)\b(welcome to|ready|home page|printer administration)\b', ''
            foreach ($k in $PrinterMakers.Keys) { if ($PrinterMakers[$k] -eq $make) { $model = $model -replace "(?i)$k", '' } }
            $model = ($model -replace '^[\s\-:|,]+|[\s\-:|,.]+$', '' -replace '\s{2,}', ' ').Trim()
            return @{ Make = $make; Model = $(if ($model) { $model } else { $null }); Text = $text }
        }
        return $null
    }

    # Printers from any maker: make, model, serial and MAC over SNMP. Returns $null if the device is not a printer.
    # Uses the standard Printer-MIB / HOST-RESOURCES-MIB first, then each maker's own serial-number object.
    function Get-PrinterIdentity([string]$Address, [string]$Community, [int]$TimeoutMs, $Snmp, $Ports) {
        $std = Invoke-SnmpGet $Address $Community @(
            '1.3.6.1.2.1.25.3.2.1.2.1',      # hrDeviceType (1.3.6.1.2.1.25.3.1.5 = printer)
            '1.3.6.1.2.1.43.5.1.1.17.1',     # prtGeneralSerialNumber
            '1.3.6.1.2.1.43.10.2.1.4.1.1'    # prtMarkerLifeCount (only printers have it)
        ) $TimeoutMs
        $text = "$($Snmp.SysDescr) $($Snmp.HrDescr)"
        $isPrinter = ($std -and ("$($std['1.3.6.1.2.1.25.3.2.1.2.1'])" -match '25\.3\.1\.5$' -or $std.ContainsKey('1.3.6.1.2.1.43.10.2.1.4.1.1'))) -or
                     $text -match 'printer|laserjet|officejet|pagewide|bizhub|imagerunner|e-studio|ecosys|taskalfa|aficio|versalink|altalink|workcentre' -or
                     @($Ports) -contains 9100
        if (-not $isPrinter) { return $null }

        # Make: from the SNMP vendor number, else from the description
        $makers = @{ '11' = 'HP'; '236' = 'Samsung'; '253' = 'Xerox'; '297' = 'Fuji Xerox'; '367' = 'Ricoh'; '641' = 'Lexmark'; '674' = 'Dell'
                     '1248' = 'Epson'; '1347' = 'Kyocera'; '1602' = 'Canon'; '2001' = 'OKI'; '2385' = 'Sharp'; '2435' = 'Brother'
                     '10642' = 'Zebra'; '18334' = 'Konica Minolta' }
        $make = $null
        if ("$($Snmp.SysObjectId)" -match '^\.?1\.3\.6\.1\.4\.1\.(\d+)' -and $makers.ContainsKey($Matches[1])) { $make = $makers[$Matches[1]] }
        if (-not $make) { $make = Get-PrinterMake $text }

        # Model: the device description, without the maker's name or anything after ';' (firmware, etc.)
        $model = $null
        foreach ($cand in @($Snmp.HrDescr, $Snmp.SysDescr)) {
            $m = "$cand".Split(';')[0].Trim()
            if (-not $m -or $m -match 'ETHERNET MULTI-ENVIRONMENT|^NC-\d|JETDIRECT') { continue }   # print-server cards, not the printer
            $m = ($m -replace '^(hewlett[- ]packard|hp|sharp|brother|kyocera|ricoh|xerox|lexmark|canon|epson|konica minolta|samsung|oki|toshiba|zebra|dell|argox)\s+', '').Trim()
            if ($m) { $model = $m; break }
        }

        # Serial: Printer-MIB, else the maker's own object (a wrong guess just returns nothing)
        $serial = if ($std) { "$($std['1.3.6.1.2.1.43.5.1.1.17.1'])".Trim() } else { '' }
        if (-not $serial -or $serial.Length -lt 4) {
            $vendorSerials = @(
                '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0',        # HP
                '1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.1.0',      # Brother
                '1.3.6.1.4.1.367.3.2.1.2.1.4.0',             # Ricoh
                '1.3.6.1.4.1.1347.43.5.1.1.28.1',            # Kyocera
                '1.3.6.1.4.1.641.2.1.2.1.6.1',               # Lexmark
                '1.3.6.1.4.1.253.8.53.3.2.1.3.1',            # Xerox
                '1.3.6.1.2.1.47.1.1.1.1.11.1'                # ENTITY-MIB
            )
            $vs = Invoke-SnmpGet $Address $Community $vendorSerials $TimeoutMs
            if ($vs) { foreach ($o in $vendorSerials) { if ($vs.ContainsKey($o) -and "$($vs[$o])".Trim().Length -ge 4) { $serial = "$($vs[$o])".Trim(); break } } }
        }

        # MAC: the first real hardware address on interfaces 1-4 (works across subnets, unlike ARP)
        $mac = $null
        $macOids = 1..4 | ForEach-Object { "1.3.6.1.2.1.2.2.1.6.$_" }
        $mh = Invoke-SnmpGet $Address $Community $macOids $TimeoutMs -Hex
        if ($mh) {
            foreach ($o in $macOids) {
                $v = "$($mh[$o])".ToUpper()
                if ($v -match '^([0-9A-F]{2}:){5}[0-9A-F]{2}$' -and $v -ne '00:00:00:00:00:00' -and $v -ne 'FF:FF:FF:FF:FF:FF') { $mac = $v; break }
            }
        }
        return @{ Make = $make; Model = $model; Serial = $(if ($serial) { $serial } else { $null }); Mac = $mac }
    }

    # Wi-Fi access points that only offer the standard IF-MIB (e.g. NETGEAR WAX): radios (wifi0, wifi1...), the networks
    # (virtual APs) each radio is broadcasting, wired uplinks, traffic since the AP restarted. Returns $null if no radios.
    function Get-WifiDetail([string]$Address, [string]$Community, [int]$TimeoutMs) {
        $names = Invoke-SnmpWalk $Address $Community '1.3.6.1.2.1.2.2.1.2' $TimeoutMs 400
        $radio = [ordered]@{}; $vap = @{}; $eth = [ordered]@{}
        foreach ($i in $names.Keys) {
            $nm = "$($names[$i])"
            if ($nm -match '^(wifi|wlan|radio)(\d+)$') { $radio[$i] = [int]$Matches[2] }
            elseif ($nm -match '^(wifi|wlan)(\d+)vap(\d+)$') { $vap[$i] = [int]$Matches[2] }
            elseif ($nm -match '^eth(\d+)$') { $eth[$i] = [int]$Matches[1] }
        }
        if ($radio.Count -eq 0) { return $null }

        $want = @($radio.Keys) + @($vap.Keys) + @($eth.Keys)
        $oids = @('1.3.6.1.2.1.1.3.0')
        foreach ($i in $want) { $oids += "1.3.6.1.2.1.2.2.1.8.$i" }
        foreach ($i in @($radio.Keys) + @($eth.Keys)) { $oids += "1.3.6.1.2.1.31.1.1.1.6.$i"; $oids += "1.3.6.1.2.1.31.1.1.1.10.$i"; $oids += "1.3.6.1.2.1.31.1.1.1.15.$i" }
        $v = @{}
        for ($k = 0; $k -lt $oids.Count; $k += 10) {
            $h = Invoke-SnmpGet $Address $Community $oids[$k..([math]::Min($k + 9, $oids.Count - 1))] $TimeoutMs
            if ($h) { foreach ($key in $h.Keys) { $v[$key] = $h[$key] } }
        }
        $macs = @{}
        if ($eth.Count) { $h = Invoke-SnmpGet $Address $Community @($eth.Keys | ForEach-Object { "1.3.6.1.2.1.2.2.1.6.$_" }) $TimeoutMs -Hex; if ($h) { $macs = $h } }

        $up  = { param($i) "$($v["1.3.6.1.2.1.2.2.1.8.$i"])" -eq '1' }
        $mb  = { param($o, $i) $x = $v["$o.$i"]; if ($null -ne $x) { [math]::Round([double]$x / 1MB, 1) } else { $null } }
        $items = New-Object System.Collections.ArrayList
        $totalIn = 0.0; $totalOut = 0.0; $radiosUp = 0; $maxNets = 0
        foreach ($i in $radio.Keys) {
            $no = $radio[$i]
            $nets = @($vap.Keys | Where-Object { $vap[$_] -eq $no -and (& $up $_) }).Count
            $in = & $mb '1.3.6.1.2.1.31.1.1.1.6' $i; $out = & $mb '1.3.6.1.2.1.31.1.1.1.10' $i
            if ($in) { $totalIn += $in }; if ($out) { $totalOut += $out }
            if (& $up $i) { $radiosUp++ }
            if ($nets -gt $maxNets) { $maxNets = $nets }
            [void]$items.Add([ordered]@{ Category = 'Radio'; SortOrder = $no; Name = "Radio $($no + 1) ($($names[$i]))"
                Status = $(if (& $up $i) { 'Up' } else { 'Down' }); Networks = $nets; InMB = $in; OutMB = $out })
        }
        $uplinkStatus = $null; $uplinkSpeed = $null; $mac = $null
        foreach ($i in $eth.Keys) {
            $isUp = & $up $i
            $speed = $v["1.3.6.1.2.1.31.1.1.1.15.$i"]
            $m = $macs["1.3.6.1.2.1.2.2.1.6.$i"]
            if ($m -notmatch '^([0-9A-F]{2}:){5}[0-9A-F]{2}$') { $m = $null }
            if (-not $mac -and $m) { $mac = $m }
            if ($isUp -and -not $uplinkStatus) { $uplinkStatus = 'Up'; $uplinkSpeed = $speed }
            [void]$items.Add([ordered]@{ Category = 'Uplink'; SortOrder = $eth[$i]; Name = "Ethernet $($eth[$i] + 1) ($($names[$i]))"
                Status = $(if ($isUp) { 'Up' } else { 'Disconnected' })
                Detail = $(@($(if ($isUp -and $speed) { if ($speed -ge 1000) { "$($speed / 1000) Gb/s" } else { "$speed Mb/s" } }), $(if ($m) { "MAC $m" })) | Where-Object { $_ }) -join ', '
                InMB = (& $mb '1.3.6.1.2.1.31.1.1.1.6' $i); OutMB = (& $mb '1.3.6.1.2.1.31.1.1.1.10' $i) })
        }
        if (-not $uplinkStatus -and $eth.Count) { $uplinkStatus = 'Down' }
        $ticks = $v['1.3.6.1.2.1.1.3.0']
        $uptime = if ($null -ne $ticks) { [int64]([double]$ticks / 100) } else { $null }
        return [ordered]@{
            Radios = $radio.Count; RadiosUp = $radiosUp; Networks = $maxNets
            UplinkStatus = $uplinkStatus; UplinkSpeedMbps = $uplinkSpeed; MACAddress = $mac
            UptimeSeconds = $uptime; BootTime = $(if ($null -ne $uptime) { (Get-Date).AddSeconds(-$uptime).ToString('s') } else { $null })
            TrafficInMB = [math]::Round($totalIn, 1); TrafficOutMB = [math]::Round($totalOut, 1)
            Items = $items
        }
    }

    # Everything in SOPHOS-XG-MIB (enterprises 2604.5.1): device info, resources, services, HA, licences, VPN, Wi-Fi, health
    function Get-SophosDetail([string]$Address, [string]$Community, [int]$TimeoutMs) {
        $base = '1.3.6.1.4.1.2604.5.1'
        $scalars = @('1.1.0','1.2.0','1.3.0','1.4.0','1.5.0','1.6.0','2.2.0','2.4.1.0','2.4.2.0','2.5.1.0','2.5.2.0','2.5.3.0','2.5.4.0',
                     '2.6.0','2.7.0','2.8.0','2.9.1.0','2.9.2.0','2.9.3.0') +
                   @(1..21 | ForEach-Object { "3.$_.0" }) + @(1..10 | ForEach-Object { "4.$_.0" }) + @('4.11.1.0','4.11.2.0') +
                   @(1..9 | ForEach-Object { "5.$_.1.0"; "5.$_.2.0" }) + @('9.1.0','9.2.0')
        $v = @{}
        for ($i = 0; $i -lt $scalars.Count; $i += 10) {
            $batch = @($scalars[$i..([math]::Min($i + 9, $scalars.Count - 1))] | ForEach-Object { "$base.$_" })
            $h = Invoke-SnmpGet $Address $Community $batch $TimeoutMs
            if ($h) { foreach ($k in $h.Keys) { $v[$k.Substring($base.Length + 1)] = $h[$k] } }
        }
        if ($v.Count -eq 0) { return $null }
        $s = { param($k) $x = Get-Text $v[$k] 128; if ($x -and $x -notmatch '^(Not Available|fail|0\.0\.0\.0)$') { $x } else { $null } }
        $n = { param($k) if ($null -ne $v[$k] -and "$($v[$k])" -match '^\d+$') { [int64]$v[$k] } else { $null } }
        $haStates  = @{ 0 = 'Not applicable'; 1 = 'Auxiliary'; 2 = 'Standalone'; 3 = 'Primary'; 4 = 'Faulty'; 5 = 'Ready' }
        $lbStates  = @{ 0 = 'Not applicable'; 1 = 'Off'; 2 = 'On' }
        $svcStates = @{ 0 = 'Not used'; 1 = 'Stopped'; 2 = 'Starting'; 3 = 'Running'; 4 = 'Stopping'; 5 = 'Dead'; 6 = 'Frozen'; 7 = 'Unregistered' }
        $licStates = @{ 0 = 'None'; 1 = 'Evaluating'; 2 = 'Not subscribed'; 3 = 'Subscribed'; 4 = 'Expired'; 5 = 'Deactivated' }

        $uptime = & $n '2.2.0'; if ($null -ne $uptime) { $uptime = [int64][math]::Floor($uptime / 100) }
        $temp = { param($k) $t = & $n $k; if ($null -ne $t -and $t -gt 0) { [math]::Round($t / 10.0, 1) } else { $null } }
        $ha = & $n '4.1.0'
        $model = & $s '1.2.0'
        $fw = [ordered]@{
            DeviceName = & $s '1.1.0'
            DeviceModel = if ($model -match '^(XGS|XG|SG|XF)[ _-]?(\d+[A-Za-z]?)') { "$($Matches[1]) $($Matches[2])" } else { $model }
            DeviceType = $model; FirmwareVersion = & $s '1.3.0'; ApplianceKey = & $s '1.4.0'
            WebcatVersion = & $s '1.5.0'; IPSVersion = & $s '1.6.0'
            UptimeSeconds = $uptime
            BootTime = if ($null -ne $uptime) { (Get-Date).AddSeconds(-$uptime).ToString('yyyy-MM-ddTHH:mm:ss') } else { $null }
            CPUTempC = & $temp '9.2.0'; NPUTempC = & $temp '9.1.0'
            MemoryCapacityMB = & $n '2.5.1.0'; MemoryPercentUsed = & $n '2.5.2.0'
            DiskCapacityMB = & $n '2.4.1.0'; DiskPercentUsed = & $n '2.4.2.0'
            SwapCapacityMB = & $n '2.5.3.0'; SwapPercentUsed = & $n '2.5.4.0'
            LiveUsers = & $n '2.6.0'
            HttpHits = & $n '2.7.0'; FtpHits = & $n '2.8.0'; Pop3Hits = & $n '2.9.1.0'; ImapHits = & $n '2.9.2.0'; SmtpHits = & $n '2.9.3.0'
            HAEnabled = if ($null -ne $ha) { [bool]($ha -eq 1) } else { $null }
            HAState = if ($null -ne (& $n '4.4.0')) { $haStates[[int](& $n '4.4.0')] } else { $null }
            HAPeerState = if ($null -ne (& $n '4.5.0')) { $haStates[[int](& $n '4.5.0')] } else { $null }
            HAConfigMode = & $s '4.6.0'
            HALoadBalancing = if ($null -ne (& $n '4.7.0')) { $lbStates[[int](& $n '4.7.0')] } else { $null }
            HAPort = & $s '4.8.0'; HACurrentIP = & $s '4.9.0'; HAPeerIP = & $s '4.10.0'; HAPeerApplianceKey = & $s '4.3.0'
            AuxAdminPort = & $s '4.11.1.0'; AuxAdminIP = & $s '4.11.2.0'
            Items = @()
        }
        $items = New-Object 'System.Collections.Generic.List[object]'

        $svcNames = 'POP3','IMAP4','SMTP','FTP','HTTP proxy','Antivirus','Anti-spam','DNS','High availability','IPS','Apache (web admin)','NTP',
                    'Tomcat','SSL VPN','IPsec VPN','Database','Network','Garner (logging)','Dynamic routing','SSH','Gateway monitor (DGD)'
        for ($i = 1; $i -le 21; $i++) {
            $st = & $n "3.$i.0"
            if ($null -ne $st) { $items.Add([ordered]@{ Category = 'Service'; SortOrder = $i; Name = $svcNames[$i - 1]; Status = $svcStates[[int]$st] }) }
        }

        $licNames = 'Base firewall','Network protection','Web protection','Email protection','Web server protection','Sandstorm (sandboxing)',
                    'Enhanced support','Enhanced Plus support','Central orchestration'
        for ($i = 1; $i -le 9; $i++) {
            $st = & $n "5.$i.1.0"
            if ($null -eq $st) { continue }
            $exp = & $s "5.$i.2.0"; $expDate = $null
            if ($exp) {
                $d = [datetime]::MinValue
                $clean = $exp -replace '\s+', ' '
                [string[]]$formats = 'MMM d yyyy', 'MMM dd yyyy', 'yyyy-MM-dd', 'dd/MM/yyyy'
                if ([datetime]::TryParseExact($clean, $formats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) {
                    $expDate = $d.ToString('yyyy-MM-dd')
                }
            }
            $items.Add([ordered]@{ Category = 'Licence'; SortOrder = $i; Name = $licNames[$i - 1]; Status = $licStates[[int]$st]; ExpiryDate = $expDate
                                   Detail = if ($exp -and -not $expDate) { $exp } else { $null } })
        }

        # IPsec tunnels and policies
        $connTypes = @{ 1 = 'Host-to-host'; 2 = 'Site-to-site'; 3 = 'Tunnel interface' }
        $connStat  = @{ 0 = 'Inactive'; 1 = 'Active'; 2 = 'Partly active' }
        $k = 0
        foreach ($row in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.6.1.1.1.1" $TimeoutMs)).Values) {
            $k++
            $status = if ("$($row[9])" -match '^\d+$') { $connStat[[int]$row[9]] } else { $null }
            if ("$($row[10])" -eq '0') { $status = 'Not activated' }
            $parts = @()
            if ("$($row[6])" -match '^\d+$') { $parts += $connTypes[[int]$row[6]] }
            if ($row[3]) { $parts += "$($row[3])" }
            if ($row[4]) { $parts += "policy $($row[4])" }
            if ($row[7]) { $parts += "gateway port $($row[7])" }
            $items.Add([ordered]@{ Category = 'VPN tunnel'; SortOrder = $k; Name = (Get-Text $row[2] 200); Status = $status; Detail = (Get-Text ($parts -join ', ') 500) })
        }
        $k = 0
        foreach ($row in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.6.1.2.1.1" $TimeoutMs)).Values) {
            $k++
            $algos = @(foreach ($p in @(5, 7, 9)) { if ($row[$p]) { "$($row[$p])/$($row[$p + 1])" } }) -join ', '
            $weak = ($algos -match '3des|\bdes\b|md5|sha1\b')
            $detail = @()
            if ($algos) { $detail += $algos }
            if ($row[11]) { $detail += "$($row[11])" }
            if ("$($row[3])" -match '^\d+$') { $detail += "key life $($row[3])s" }
            $items.Add([ordered]@{ Category = 'VPN policy'; SortOrder = $k; Name = (Get-Text $row[2] 200)
                                   Status = if ($weak) { 'Weak encryption' } else { 'OK' }; Detail = (Get-Text ($detail -join ', ') 500) })
        }

        # Wi-Fi access points managed by the firewall
        $k = 0
        foreach ($row in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.7.1.1" $TimeoutMs)).Values) {
            $k++
            $parts = @(); if ($row[2]) { $parts += "$($row[2])" }; if ($row[3]) { $parts += "$($row[3])" }; if ("$($row[6])" -match '^\d+$') { $parts += "$($row[6]) clients" }
            $items.Add([ordered]@{ Category = 'Access point'; SortOrder = $k; Name = (Get-Text $row[1] 200)
                                   Status = if ("$($row[5])" -eq '0') { 'Connected' } elseif ("$($row[5])" -eq '1') { 'Disconnected' } else { $null }
                                   Detail = (Get-Text ($parts -join ', ') 500) })
        }

        # Hardware health: fans, power supplies, PoE ports
        $k = 0
        foreach ($e in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.9.3.1" $TimeoutMs)).GetEnumerator()) {
            $k++; $rpm = "$($e.Value[2])"
            $items.Add([ordered]@{ Category = 'Hardware'; SortOrder = $k; Name = "Fan $($e.Key)"; Status = if ($rpm -match '^\d+$' -and [int64]$rpm -gt 0) { 'OK' } else { 'Stopped' }
                                   Detail = if ($rpm -match '^\d+$') { "$rpm RPM" } else { $null } })
        }
        foreach ($e in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.9.4.1" $TimeoutMs)).GetEnumerator()) {
            $k++
            $items.Add([ordered]@{ Category = 'Hardware'; SortOrder = $k; Name = "Power supply $($e.Key)"
                                   Status = switch ("$($e.Value[2])") { '1' { 'Up' } '2' { 'Down' } default { $null } } })
        }
        foreach ($e in (ConvertTo-SnmpRows (Invoke-SnmpWalk $Address $Community "$base.9.5.1" $TimeoutMs)).GetEnumerator()) {
            $k++; $row = $e.Value
            $watts = { param($mw) if ("$mw" -match '^\d+$') { '{0:0.#} W' -f ([int64]$mw / 1000.0) } else { '?' } }
            $detail = "Using $(& $watts $row[5]) of $(& $watts $row[4]) limit"
            if ("$($row[6])" -match '^\d+$' -and [int64]$row[6] -gt 0) { $detail += (', {0:0.0} V, {1} mA' -f ([int64]$row[6] / 1000.0), $row[7]) }
            $items.Add([ordered]@{ Category = 'Hardware'; SortOrder = $k; Name = "PoE port $(if ($row[2]) { $row[2] } else { $e.Key })"
                                   Status = switch ("$($row[3])") { '1' { 'Enabled' } '2' { 'Disabled' } default { $null } }; Detail = $detail })
        }

        $fw.Items = $items.ToArray()
        return $fw
    }

    # ---------- Small helpers ----------
    function Get-Text($Value, [int]$Max = 255) {
        if ($null -eq $Value) { return $null }
        $s = ("$Value" -replace '\p{Cf}', '' -replace '[\x00-\x1F]', ' ' -replace '\s+', ' ').Trim()
        if ($s -eq '') { return $null }
        if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
        return $s
    }
    # Like Get-Text, but drops the placeholder values firmware often reports (None, Not Specified, 00000000 ...)
    function Get-Value($Value, [int]$Max = 255) {
        $s = Get-Text $Value $Max
        if ($s -and $s -match '^(None|N/?A|Not Specified|Not Available|Unknown|Undefined|Default string|To be filled by O\.E\.M\.|0+|0x0+|SerNum\d*|PartNum\d*|Manufacturer\d*|Bank ?Label)$') { return $null }
        return $s
    }
    function Format-When($Value) {
        if ($null -eq $Value) { return $null }
        try { return ([datetime]$Value).ToString('yyyy-MM-ddTHH:mm:ss') } catch { return $null }
    }
    # Gives each item a unique ItemKey (used to recognise it on the next scan)
    function Set-ItemKey($Items, [scriptblock]$KeyOf) {
        $seen = @{}
        foreach ($i in $Items) {
            $k = Get-Text (& $KeyOf $i) 400
            if (-not $k) { $k = '(blank)' }
            $base = $k; $n = 2
            while ($seen.ContainsKey($k)) { $k = "$base #$n"; $n++ }
            $seen[$k] = $true
            $i.ItemKey = $k
        }
    }
    function Test-NotSupported($ErrorRecord) {
        return ("$($ErrorRecord.Exception.Message)" -match 'not supported|Invalid class|Invalid namespace|0x8004100C|0x80041010|0x8004100E')
    }

    # ---------- Windows detail: memory, disks, volumes, monitors, software, power events ----------
    function Get-MemoryModules($Q) {
        $types = @{ 20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR'; 28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
        $forms = @{ 8 = 'DIMM'; 12 = 'SODIMM'; 13 = 'SRIMM'; 9 = 'TSOP' }
        # Many machines report the maker as a JEDEC code (e.g. 00000000802C = Micron)
        $jedec = @{ '802C' = 'Micron'; '80CE' = 'Samsung'; '80AD' = 'SK Hynix'; '859B' = 'Crucial'; '0198' = 'Kingston'; '8198' = 'Kingston'
                    '04CB' = 'A-DATA'; '84CB' = 'A-DATA'; '830B' = 'Nanya'; '04CD' = 'G.Skill'; '029E' = 'Corsair';'017A' = 'Apacer'
                    '0194' = 'Smart Modular'; '8194' = 'Smart Modular'; '8551' = 'Qimonda'; '0443' = 'Ramaxel'; '8A45' = 'CXMT' }
        $list = @()
        foreach ($m in @(Get-CimInstance @Q -ClassName Win32_PhysicalMemory)) {
            $maker = Get-Value $m.Manufacturer 100
            if ($maker -match '^(0x)?0*([0-9A-Fa-f]{4})$' -and $jedec.ContainsKey($Matches[2].ToUpper())) { $maker = $jedec[$Matches[2].ToUpper()] }
            $t = $null
            if ($m.SMBIOSMemoryType -and $types.ContainsKey([int]$m.SMBIOSMemoryType)) { $t = $types[[int]$m.SMBIOSMemoryType] }
            $f = $null
            if ($m.FormFactor -and $forms.ContainsKey([int]$m.FormFactor)) { $f = $forms[[int]$m.FormFactor] }
            $list += [pscustomobject]@{
                ItemKey            = $null
                Bank               = Get-Value $m.BankLabel 100
                Slot               = Get-Value $m.DeviceLocator 100
                CapacityGB         = [math]::Round([double]$m.Capacity / 1GB, 2)
                SpeedMHz           = if ($m.Speed) { [int]$m.Speed } else { $null }
                ConfiguredSpeedMHz = if ($m.ConfiguredClockSpeed) { [int]$m.ConfiguredClockSpeed } else { $null }
                MemoryType         = $t
                FormFactor         = $f
                Manufacturer       = $maker
                PartNumber         = Get-Value $m.PartNumber 100
                SerialNumber       = Get-Value $m.SerialNumber 100
            }
        }
        Set-ItemKey $list { param($x) "$($x.Bank)|$($x.Slot)|$($x.SerialNumber)" }
        return ,$list
    }

    function Get-PhysicalDisks($Q, $Session) {
        $bus    = @{ 1 = 'SCSI'; 2 = 'ATAPI'; 3 = 'ATA'; 4 = '1394'; 5 = 'SSA'; 6 = 'Fibre Channel'; 7 = 'USB'; 8 = 'RAID'; 9 = 'iSCSI'; 10 = 'SAS'; 11 = 'SATA'; 12 = 'SD'; 13 = 'MMC'; 15 = 'Virtual (file)'; 16 = 'Storage Spaces'; 17 = 'NVMe' }
        $media  = @{ 3 = 'HDD'; 4 = 'SSD'; 5 = 'SCM' }
        $health = @{ 0 = 'Healthy'; 1 = 'Warning'; 2 = 'Unhealthy'; 5 = 'Unknown' }
        $list = @()
        $modern = $null
        try {
            $modern = @(Get-CimInstance @Q -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_PhysicalDisk)
        } catch { $modern = $null }   # Windows 7 / 2008 R2 - fall back below

        if ($null -ne $modern) {
            foreach ($d in $modern) {
                $list += [pscustomobject]@{
                    ItemKey      = $null
                    DiskNumber   = if ("$($d.DeviceId)" -match '^\d+$') { [int]$d.DeviceId } else { $null }
                    Model        = Get-Text $d.FriendlyName
                    SerialNumber = Get-Value $d.SerialNumber 128
                    BusType      = if ($bus.ContainsKey([int]$d.BusType)) { $bus[[int]$d.BusType] } else { $null }
                    MediaType    = if ($media.ContainsKey([int]$d.MediaType)) { $media[[int]$d.MediaType] } else { $null }
                    SizeGB       = [math]::Round([double]$d.Size / 1GB, 2)
                    HealthStatus = if ($health.ContainsKey([int]$d.HealthStatus)) { $health[[int]$d.HealthStatus] } else { $null }
                }
            }
        }
        else {
            foreach ($d in @(Get-CimInstance @Q -ClassName Win32_DiskDrive)) {
                $list += [pscustomobject]@{
                    ItemKey      = $null
                    DiskNumber   = [int]$d.Index
                    Model        = Get-Text $d.Model
                    SerialNumber = Get-Value $d.SerialNumber 128
                    BusType      = Get-Text $d.InterfaceType 30
                    MediaType    = $null
                    SizeGB       = [math]::Round([double]$d.Size / 1GB, 2)
                    HealthStatus = Get-Text $d.Status 30
                }
            }
        }
        Set-ItemKey $list { param($x) if ($x.SerialNumber) { "SN|$($x.SerialNumber)" } else { "$($x.DiskNumber)|$($x.Model)|$($x.SizeGB)" } }
        return ,$list
    }

    function Get-Volumes($Q) {
        $list = @()
        foreach ($v in @(Get-CimInstance @Q -ClassName Win32_LogicalDisk -Filter 'DriveType=3')) {
            if (-not $v.Size) { continue }
            $list += [pscustomobject]@{
                ItemKey     = $null
                DriveLetter = Get-Text $v.DeviceID 5
                Label       = Get-Text $v.VolumeName
                FileSystem  = Get-Text $v.FileSystem 20
                SizeGB      = [math]::Round([double]$v.Size / 1GB, 2)
                FreeGB      = [math]::Round([double]$v.FreeSpace / 1GB, 2)
            }
        }
        Set-ItemKey $list { param($x) $x.DriveLetter }
        return ,$list
    }

    function Get-Monitors($Q) {
        $vendors = @{
            ACI = 'ASUS'; ACR = 'Acer'; AOC = 'AOC'; APP = 'Apple'; AUO = 'AU Optronics'; AUS = 'ASUS'; BNQ = 'BenQ'; BOE = 'BOE'
            CMN = 'Innolux'; CMO = 'Chi Mei'; DEL = 'Dell'; EIZ = 'EIZO'; ENC = 'EIZO'; GSM = 'LG'; HKC = 'HKC'; HPN = 'HP'; HWP = 'HP'
            HSD = 'HannStar'; HSP = 'HannStar'; IVM = 'iiyama'; IVO = 'InfoVision'; LEN = 'Lenovo'; LGD = 'LG Display'; LPL = 'LG Philips'
            MSI = 'MSI'; NEC = 'NEC'; PHL = 'Philips'; SAM = 'Samsung'; SDC = 'Samsung Display'; SEC = 'Samsung'; SHP = 'Sharp'
            SNY = 'Sony'; TSB = 'Toshiba'; VSC = 'ViewSonic'; FUS = 'Fujitsu'; MEI = 'Panasonic'; GBT = 'Gigabyte'; XMI = 'Xiaomi'
        }
        $conn = @{ 0 = 'VGA'; 1 = 'S-Video'; 2 = 'Composite'; 3 = 'Component'; 4 = 'DVI'; 5 = 'HDMI'; 6 = 'LVDS (internal)'; 8 = 'D-Jpn'
                   9 = 'SDI'; 10 = 'DisplayPort'; 11 = 'DisplayPort (internal)'; 12 = 'UDI'; 13 = 'UDI (internal)'; 14 = 'SDTV dongle'; 15 = 'Miracast' }
        $decode = { param($a) if ($null -eq $a) { return $null }; $s = -join ([char[]]@($a | Where-Object { $_ -ne 0 })); Get-Text $s 100 }

        $ids = @()
        try { $ids = @(Get-CimInstance @Q -Namespace 'root/wmi' -ClassName WmiMonitorID) }
        catch { if (Test-NotSupported $_) { return ,@() } else { throw } }   # servers often have no monitor classes

        $sizes = @{}; $links = @{}
        try { foreach ($b in @(Get-CimInstance @Q -Namespace 'root/wmi' -ClassName WmiMonitorBasicDisplayParams)) { $sizes[$b.InstanceName] = $b } } catch { }
        try { foreach ($c in @(Get-CimInstance @Q -Namespace 'root/wmi' -ClassName WmiMonitorConnectionParams)) { $links[$c.InstanceName] = $c } } catch { }

        $list = @()
        foreach ($m in $ids) {
            if ($m.Active -eq $false) { continue }
            $code = & $decode $m.ManufacturerName
            # A virtual machine's display (Hyper-V "MSH" / HyperVMonitor, VMware, VirtualBox, QEMU, remote desktop) is not a monitor
            $friendly = & $decode $m.UserFriendlyName
            if ($code -in 'MSH', 'VMW', 'VBX', 'RHT' -or "$friendly" -match '(?i)hyper-?v|virtual|vmware|vbox|qemu|remote ?desktop') { continue }
            $size = $null
            $b = $sizes[$m.InstanceName]
            if ($b -and $b.MaxHorizontalImageSize -gt 0 -and $b.MaxVerticalImageSize -gt 0) {
                $size = [math]::Round([math]::Sqrt([math]::Pow($b.MaxHorizontalImageSize, 2) + [math]::Pow($b.MaxVerticalImageSize, 2)) / 2.54, 1)
            }
            $ctype = $null; $internal = $null
            $c = $links[$m.InstanceName]
            if ($c) {
                # Reported as an unsigned 32-bit number: 4294967295 (-1) means "other", 2147483648 means internal
                $vot = [int64]$c.VideoOutputTechnology
                if ($vot -eq 2147483648 -or $vot -eq -2147483648) { $ctype = 'Internal' }
                elseif ($vot -eq 4294967295 -or $vot -eq -1) { $ctype = 'Other' }
                elseif ($vot -ge 0 -and $vot -le 100 -and $conn.ContainsKey([int]$vot)) { $ctype = $conn[[int]$vot] }
                else { $ctype = "Other ($vot)" }
                $internal = ($ctype -match 'internal|^Internal$')
            }
            $list += [pscustomobject]@{
                ItemKey          = $null
                Manufacturer     = if ($code -and $vendors.ContainsKey($code)) { $vendors[$code] } else { $code }
                ManufacturerCode = Get-Text $code 10
                Model            = $friendly
                ProductCode      = Get-Text (& $decode $m.ProductCodeID) 20
                SerialNumber     = Get-Value (& $decode $m.SerialNumberID) 100
                SizeInches       = $size
                ConnectionType   = $ctype
                IsInternal       = $internal
                ManufactureYear  = if ($m.YearOfManufacture) { [int]$m.YearOfManufacture } else { $null }
                ManufactureWeek  = if ($m.WeekOfManufacture) { [int]$m.WeekOfManufacture } else { $null }
            }
        }
        Set-ItemKey $list { param($x) "$($x.ManufacturerCode)|$($x.ProductCode)|$($x.SerialNumber)" }
        return ,$list
    }

    # Everyone logged on now: the console user plus anyone on Remote Desktop (owners of explorer.exe).
    function Get-LoggedOnUsers($Q, $Session, $ConsoleUser) {
        $users = New-Object 'System.Collections.Generic.List[string]'
        if ($ConsoleUser) { $users.Add("$ConsoleUser") }
        foreach ($p in @(Get-CimInstance @Q -ClassName Win32_Process -Filter "Name='explorer.exe'")) {
            try {
                $o = Invoke-CimMethod -CimSession $Session -InputObject $p -MethodName GetOwner -ErrorAction Stop
                if ($o.ReturnValue -eq 0 -and $o.User) {
                    $u = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { "$($o.User)" }
                    if (-not ($users -contains $u)) { $users.Add($u) }
                }
            } catch { }
        }
        return ,$users.ToArray()
    }

    # The last user to log on, as Windows remembers it for the logon screen (works when nobody is logged on now).
    function Get-LastLogonUser($Session, [int]$TimeoutSec) {
        $rp = @{ CimSession = $Session; Namespace = 'root/default'; ClassName = 'StdRegProv'; ErrorAction = 'Stop'; OperationTimeoutSec = $TimeoutSec }
        foreach ($name in 'LastLoggedOnSAMUser', 'LastLoggedOnUser') {
            $r = Invoke-CimMethod @rp -MethodName GetStringValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI'; sValueName = $name }
            if ($r.ReturnValue -eq 0 -and $r.sValue) { return (Get-Text $r.sValue) }
        }
        return $null
    }

    # Reads the Uninstall registry keys through WMI's StdRegProv, so the Remote Registry service is not needed.
    function Get-Software($Session, [bool]$Is64, [int]$TimeoutSec) {
        $HKLM = [uint32]2147483650
        $rp = @{ CimSession = $Session; Namespace = 'root/default'; ClassName = 'StdRegProv'; ErrorAction = 'Stop'; OperationTimeoutSec = $TimeoutSec }
        $roots = @(@{ Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = $(if ($Is64) { '64-bit' } else { '32-bit' }) })
        if ($Is64) { $roots += @{ Key = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = '32-bit' } }

        $getStr = {
            param($Key, $Name)
            $r = Invoke-CimMethod @rp -MethodName GetStringValue -Arguments @{ hDefKey = $HKLM; sSubKeyName = $Key; sValueName = $Name }
            if ($r.ReturnValue -eq 0) { return $r.sValue } else { return $null }
        }

        $list = @()
        foreach ($root in $roots) {
            $keys = Invoke-CimMethod @rp -MethodName EnumKey -Arguments @{ hDefKey = $HKLM; sSubKeyName = $root.Key }
            if ($keys.ReturnValue -ne 0) { continue }
            foreach ($k in @($keys.sNames)) {
                if (-not $k) { continue }
                $path = "$($root.Key)\$k"
                $name = Get-Text (& $getStr $path 'DisplayName') 400
                if (-not $name) { continue }
                if ($name -match '^(Security Update|Update|Hotfix|Service Pack) for |\(KB\d{6,7}\)') { continue }
                $sys = Invoke-CimMethod @rp -MethodName GetDWORDValue -Arguments @{ hDefKey = $HKLM; sSubKeyName = $path; sValueName = 'SystemComponent' }
                if ($sys.ReturnValue -eq 0 -and $sys.uValue -eq 1) { continue }

                $date = & $getStr $path 'InstallDate'
                $installed = $null
                if ($date -match '^(\d{4})(\d{2})(\d{2})$') {
                    try { $installed = (Get-Date -Year ([int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3])).ToString('yyyy-MM-dd') } catch { }
                }
                $list += [pscustomobject]@{
                    ItemKey      = $null
                    Name         = $name
                    Version      = Get-Text (& $getStr $path 'DisplayVersion') 100
                    Publisher    = Get-Text (& $getStr $path 'Publisher')
                    InstallDate  = $installed
                    Architecture = $root.Arch
                }
            }
        }
        Set-ItemKey $list { param($x) "$($x.Architecture)|$($x.Name)" }
        return ,$list
    }

    # Start-ups, shutdowns, crashes, sleep and wake from the System event log (read over WMI).
    function Get-PowerEvents($Session, [int]$Days, [int]$TimeoutSec) {
        $types = @{
            'Microsoft-Windows-Kernel-General|12'      = 'Startup'
            'Microsoft-Windows-Kernel-General|13'      = 'Shutdown'
            'Microsoft-Windows-Kernel-Boot|27'         = 'Boot type'
            'Microsoft-Windows-Kernel-Power|41'        = 'Crash / power loss'
            'Microsoft-Windows-Kernel-Power|42'        = 'Sleep'
            'Microsoft-Windows-Kernel-Power|506'       = 'Modern Standby entered'
            'Microsoft-Windows-Kernel-Power|507'       = 'Modern Standby exited'
            'Microsoft-Windows-Power-Troubleshooter|1' = 'Wake'
            'User32|1074'                              = 'Shutdown requested'
            'EventLog|6008'                            = 'Unexpected shutdown'
            'Microsoft-Windows-Winlogon|7001'          = 'Logon'
            'Microsoft-Windows-Winlogon|7002'          = 'Logoff'
        }
        $codes = @(1, 12, 13, 27, 41, 42, 506, 507, 1074, 6008, 7001, 7002)
        $sidNames = @{}
        $since = (Get-Date).AddDays(-$Days).ToUniversalTime().ToString('yyyyMMddHHmmss') + '.000000+000'
        $wql = "SELECT EventCode, SourceName, TimeGenerated, RecordNumber, InsertionStrings, Message, User FROM Win32_NTLogEvent " +
               "WHERE Logfile = 'System' AND TimeGenerated >= '$since' AND (" + (($codes | ForEach-Object { "EventCode = $_" }) -join ' OR ') + ")"

        $list = @()
        foreach ($e in @(Get-CimInstance -CimSession $Session -Query $wql -ErrorAction Stop -OperationTimeoutSec $TimeoutSec)) {
            $key = "$($e.SourceName)|$($e.EventCode)"
            if (-not $types.ContainsKey($key)) { continue }
            $type = $types[$key]
            $ins  = @($e.InsertionStrings)
            $msg  = "$($e.Message)"
            $user = $null
            $lines = @($msg -split "`r?`n" | ForEach-Object { Get-Text $_ 500 } | Where-Object { $_ })
            $detail = if ($lines.Count -gt 0) { $lines[0] } else { Get-Text ($ins -join ' ') 1000 }

            switch ($type) {
                'Shutdown requested' {
                    # 0 process, 1 computer, 2 reason, 3 code, 4 type (restart / power off), 5 comment, 6 user
                    $user = Get-Text $ins[6]
                    $proc = if ($ins[0]) { Split-Path -Leaf ("$($ins[0])" -replace '\s*\(.*$', '') } else { '' }
                    $detail = Get-Text ("{0} by {1} via {2}. Reason: {3}{4}" -f $ins[4], $ins[6], $proc, $ins[2], $(if ($ins[5]) { ". Comment: $($ins[5])" } else { '' })) 1000
                }
                'Boot type' {
                    $raw = if ($ins.Count -gt 0) { "$($ins[0])" } else { '' }
                    if ($msg -match '0x([0-9A-Fa-f]+)') { $raw = [Convert]::ToInt32($Matches[1], 16) }
                    switch ("$raw") {
                        '0' { $detail = 'Full start (cold boot)' }
                        '1' { $detail = 'Fast Startup (hybrid boot)' }
                        '2' { $detail = 'Resume from hibernation' }
                        default { $detail = "Boot type $raw" }
                    }
                }
                { $_ -in 'Logon', 'Logoff' } {
                    # Data: 0 = session id, 1 = the user's SID. (The event itself is written by SYSTEM, so its User field is no use.)
                    $user = $null
                    $sid = if ($ins.Count -gt 1) { "$($ins[1])" } else { '' }
                    if ($sid -match '^S-1-') {
                        if (-not $sidNames.ContainsKey($sid)) {
                            try { $sidNames[$sid] = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value }
                            catch { $sidNames[$sid] = $sid }
                        }
                        $user = $sidNames[$sid]
                    }
                    $session = if ($ins.Count -gt 0) { "$($ins[0])" } else { '' }
                    $detail = if ($session -match '^\d+$') { if ([int]$session -eq 1) { "Session $session (usually console)" } else { "Session $session" } } else { $null }
                }
                'Startup'             { $detail = $null }   # the time is already in EventTime
                'Shutdown'            { $detail = $null }
                'Wake' {
                    # "Sleep Time: 2026-12-11T17:34:19.2001692Z", "Wake Time: ...", "Wake Source: ..." -> plain wording in local time
                    $st = $null; $wt = $null; $src = $null
                    foreach ($l in $lines) {
                        if ($l -match '^Sleep Time:\s*(.+)$') { $st = $Matches[1] }
                        elseif ($l -match '^Wake Time:\s*(.+)$') { $wt = $Matches[1] }
                        elseif ($l -match '^Wake Source:\s*(.+)$') { $src = $Matches[1] }
                    }
                    try {
                        $ci = [Globalization.CultureInfo]::InvariantCulture
                        $s1 = [datetime]::Parse(($st -replace '(\.\d{7})\d+', '$1'), $ci, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
                        $w1 = [datetime]::Parse(($wt -replace '(\.\d{7})\d+', '$1'), $ci, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
                        $span = $w1 - $s1
                        $detail = 'Asleep {0:dd/MM/yyyy HH:mm} to {1:dd/MM/yyyy HH:mm} ({2}h {3}m)' -f $s1, $w1, [int][math]::Floor($span.TotalHours), $span.Minutes
                        if ($src) { $detail += ". Wake source: $src" }
                    } catch { $detail = Get-Text ($lines -join '; ') 1000 }
                }
                'Sleep' {
                    $rest = @($lines | Select-Object -Skip 1)
                    $detail = if ($rest.Count -gt 0) { Get-Text ($rest -join '; ') 1000 } else { $detail }
                }
                'Unexpected shutdown' { $detail = Get-Text ($lines -join ' ') 1000 }
            }

            $list += [pscustomobject]@{
                EventTime    = Format-When $e.TimeGenerated
                EventType    = $type
                EventId      = [int]$e.EventCode
                Source       = "$($e.SourceName)"
                RecordNumber = [int64]$e.RecordNumber
                UserName     = $user
                Detail       = $detail
            }
        }
        return ,$list
    }

    # ---------- WMI / CIM inventory for Windows ----------
    function Get-WinInventory([string]$Target, [string]$Protocol, $Cred, [bool]$IsLocal, [hashtable]$Opt) {
        $TimeoutSec = $Opt.WmiTimeoutSec
        $p = @{ ErrorAction = 'Stop' }
        if (-not $IsLocal) {
            $p.ComputerName  = $Target
            $p.SessionOption = New-CimSessionOption -Protocol $Protocol
            $p.OperationTimeoutSec = $TimeoutSec
            if ($Cred) { $p.Credential = $Cred }
        }
        $s = New-CimSession @p
        $notes = @()
        $memory = $null; $memArray = $null; $disks = $null; $volumes = $null; $monitors = $null; $software = $null; $events = $null
        $users = @(); $lastUser = $null
        # Builds the result from whatever has been read so far (used for stage one below, and at the end)
        $build = {
            $nic = $nics | Where-Object { @($_.IPAddress) -contains $IP } | Select-Object -First 1
            if (-not $nic) { $nic = $nics | Where-Object { $_.MACAddress } | Select-Object -First 1 }

            $chassis   = @($enc | ForEach-Object { $_.ChassisTypes } | Where-Object { $null -ne $_ })
            $isVirtual = ("$($cs.Manufacturer) $($cs.Model)" -match 'virtual|vmware|kvm|qemu|xen|hvm|parallels|bochs|amazon ec2|google compute')
            $isLaptop  = [bool]($chassis | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 })
            switch ([int]$os.ProductType) {
                2       { $type = 'Server' }      # Domain controller
                3       { $type = 'Server' }
                default { if ($isLaptop) { $type = 'Laptop' } else { $type = 'Desktop' } }
            }
    
            $serial = "$($bios.SerialNumber)".Trim()
            if (-not $serial) { $serial = ($enc | Select-Object -First 1).SerialNumber }
    
            $diskTotal = $null; $diskFree = $null
            if ($volumes) {
                $diskTotal = [math]::Round((($volumes | Measure-Object -Property SizeGB -Sum).Sum), 2)
                $diskFree  = [math]::Round((($volumes | Measure-Object -Property FreeGB -Sum).Sum), 2)
            }
            $slotsTotal = $null; $maxGB = $null
            if ($memArray) {
                $slotsTotal = [int](($memArray | Measure-Object -Property MemoryDevices -Sum).Sum)
                $maxKB = [double](($memArray | Measure-Object -Property MaxCapacity -Sum).Sum)
                if ($maxKB -gt 0) { $maxGB = [math]::Round($maxKB / 1MB, 2) }
                if ($slotsTotal -le 0) { $slotsTotal = $null }
            }
            $biosDate = $null
            if ($bios.ReleaseDate) { try { $biosDate = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } catch { } }
    
            return @{
                Name                  = $cs.Name
                Domain                = $cs.Domain
                Manufacturer          = "$($cs.Manufacturer)".Trim()
                Model                 = "$($cs.Model)".Trim()
                Serial                = "$serial".Trim()
                SystemUUID            = if ($prod) { Get-Text $prod.UUID 64 } else { $null }
                OS                    = "$($os.Caption)".Trim()
                OSVersion             = $os.Version
                OSArchitecture        = Get-Text $os.OSArchitecture 20
                OSInstallDate         = Format-When $os.InstallDate
                LastBoot              = Format-When $os.LastBootUpTime
                User                  = if ($users.Count -gt 0) { Get-Text ($users -join '; ') } else { $null }
                LastUser              = $lastUser
                CPU                   = (($cpu | Select-Object -First 1).Name -replace '\s+', ' ').Trim()
                CPUCores              = [int](($cpu | Measure-Object -Property NumberOfCores -Sum).Sum)
                CPULogicalProcessors  = [int](($cpu | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)
                RAMGB                 = [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2)
                MemorySlotsTotal      = $slotsTotal
                MemorySlotsUsed       = if ($memory) { @($memory).Count } else { $null }
                MaxMemoryGB           = $maxGB
                DiskTotalGB           = $diskTotal
                DiskFreeGB            = $diskFree
                MonitorCount          = if ($null -ne $monitors) { @($monitors | Where-Object { -not $_.IsInternal }).Count } else { $null }
                BiosVersion           = Get-Text ("$($bios.SMBIOSBIOSVersion)", "$($bios.Name)" | Where-Object { $_ } | Select-Object -First 1)
                BiosReleaseDate       = $biosDate
                BaseBoardManufacturer = if ($board) { Get-Text $board.Manufacturer } else { $null }
                BaseBoardProduct      = if ($board) { Get-Text $board.Product } else { $null }
                BaseBoardSerial       = if ($board) { Get-Text $board.SerialNumber 128 } else { $null }
                MAC                   = if ($nic) { $nic.MACAddress } else { $null }
                OwnIPs                = @(foreach ($n in $nics) { @($n.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) })
                AllIPs                = $allIPs
                IsVirtual             = $isVirtual
                DeviceType            = $type
                Memory                = $memory
                Disks                 = $disks
                Volumes               = $volumes
                Monitors              = $monitors
                Software              = $software
                PowerEvents           = $events
                Notes                 = ($notes -join ' | ')
            }
        }
        try {
            $q  = @{ CimSession = $s; ErrorAction = 'Stop'; OperationTimeoutSec = $TimeoutSec }
            $qs = @{ CimSession = $s; ErrorAction = 'SilentlyContinue'; OperationTimeoutSec = $TimeoutSec }
            $cs    = Get-CimInstance @q -ClassName Win32_ComputerSystem
            $os    = Get-CimInstance @q -ClassName Win32_OperatingSystem
            $bios  = Get-CimInstance @q -ClassName Win32_BIOS
            $cpu   = @(Get-CimInstance @q -ClassName Win32_Processor)
            $enc   = @(Get-CimInstance @qs -ClassName Win32_SystemEnclosure)
            $board = Get-CimInstance @qs -ClassName Win32_BaseBoard | Select-Object -First 1
            $prod  = Get-CimInstance @qs -ClassName Win32_ComputerSystemProduct | Select-Object -First 1
            $nics  = @(Get-CimInstance @qs -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')

            # If DNS pointed us at a different machine, stop here so the caller can retry by IP
            $allIPs = @()
            foreach ($n in $nics) { $allIPs += @($n.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) }
            if (-not $IsLocal -and $allIPs.Count -gt 0 -and $allIPs -notcontains $IP) {
                return @{ WrongHost = $true; AllIPs = $allIPs }
            }

            # The read is in three phases. Phases 1 and 2 are handed to the main script as soon as they are read, and it
            # saves each to the database straight away; phase 3 comes back as this job's result. A machine that is
            # switched off or hangs part-way keeps whatever phases were already saved.
            $handOver = {
                param([int]$Phase)
                if (-not $Opt.Phases) { return }
                $snap = $r.Clone(); $snap.Wmi = (& $build); $snap.WmiError = $null; $snap.Methods = @($r.Methods) + 'WMI'
                $Opt.Phases[$IP] = @{ Phase = $Phase; R = $snap }
            }

            # Phase 1: core details (the queries above, now known to be this machine's) and who is logged on
            $users = @(); $lastUser = $null
            try { $users = Get-LoggedOnUsers $q $s $cs.UserName } catch { if ($cs.UserName) { $users = @("$($cs.UserName)") } }
            if ($users.Count -gt 0) { $lastUser = $users[0] }
            else { try { $lastUser = Get-LastLogonUser $s $TimeoutSec } catch { } }
            & $handOver 1

            # Phase 2: memory, disks, drives and monitors. Each is optional: if one fails, the rest still get saved.
            try { $memory   = Get-MemoryModules $q } catch { $notes += "memory: $($_.Exception.Message)" }
            try { $memArray = @(Get-CimInstance @q -ClassName Win32_PhysicalMemoryArray | Where-Object { $_.Use -eq 3 -or $null -eq $_.Use }) } catch { }
            try { $disks    = Get-PhysicalDisks $q $s } catch { $notes += "disks: $($_.Exception.Message)" }
            try { $volumes  = Get-Volumes $q } catch { $notes += "drives: $($_.Exception.Message)" }
            try { $monitors = Get-Monitors $q } catch { $notes += "monitors: $($_.Exception.Message)" }
            & $handOver 2

            # Phase 3 (the slow ones): installed software and the event log. Saved when the job returns.
            if ($Opt.EnableSoftware) {
                try { $software = Get-Software $s ("$($os.OSArchitecture)" -match '64') $TimeoutSec } catch { $notes += "software: $($_.Exception.Message)" }
            }
            if ($Opt.EnablePowerEvents) {
                try { $events = Get-PowerEvents $s $Opt.PowerEventDays $Opt.EventTimeoutSec } catch { $notes += "power events: $($_.Exception.Message)" }
            }
        }
        finally { Remove-CimSession -CimSession $s -ErrorAction SilentlyContinue }
        return (& $build)
    }

    # ---------- Scan this address ----------
    $r = @{
        IPAddress = $IP; Alive = $false; PingMs = $null; Ttl = $null; OpenPorts = @()
        DnsName = $null; Snmp = $null; Wmi = $null; WmiError = $null; Methods = @()
    }
    $isLocal = $O.LocalIPs -contains $IP

    # ICMP
    try {
        $ping  = New-Object System.Net.NetworkInformation.Ping
        $reply = $ping.Send($IP, $O.PingTimeoutMs)
        if ($reply.Status -eq 'Success') {
            $r.Alive = $true; $r.PingMs = [int]$reply.RoundtripTime
            if ($reply.Options) { $r.Ttl = [int]$reply.Options.Ttl }
            $r.Methods += 'ICMP'
        }
        $ping.Dispose()
    } catch { }

    # TCP ports, all probed at once
    $probes = foreach ($port in $O.Ports) {
        $c = New-Object System.Net.Sockets.TcpClient
        try { [pscustomobject]@{ Port = $port; Client = $c; Async = $c.BeginConnect($IP, $port, $null, $null) } }
        catch { $c.Close() }
    }
    $deadline = [DateTime]::UtcNow.AddMilliseconds($O.TcpTimeoutMs)
    foreach ($p in $probes) {
        $wait = [int][math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if ($p.Async.AsyncWaitHandle.WaitOne($wait)) {
            try { $p.Client.EndConnect($p.Async); $r.OpenPorts += $p.Port }
            catch {
                # A refused connection still proves something is there
                $inner = $_.Exception.InnerException
                if ($inner -and "$($inner.SocketErrorCode)" -eq 'ConnectionRefused') { $r.Alive = $true }
            }
        }
        $p.Client.Close()
    }
    if ($r.OpenPorts.Count -gt 0) { $r.Alive = $true; $r.Methods += 'TCP' }
    if ($isLocal) { $r.Alive = $true }

    if (-not $r.Alive) { return [pscustomobject]$r }

    # Reverse DNS: ask the DNS servers directly (this server's own, then config DnsServers), then Windows' own lookup
    if ($O.EnableDns -and @($O.DnsServers).Count -gt 0) {
        try { $p = Resolve-DnsPtr $IP $O.DnsServers $O.DnsTimeoutMs; if ($p) { $r.DnsName = $p.Name; $r.DnsServer = $p.Server; $r.Methods += 'DNS' } } catch { }
    }
    if (-not $r.DnsName) {
        try {
            $ar = [System.Net.Dns]::BeginGetHostEntry($IP, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne(2000)) {
                $name = [System.Net.Dns]::EndGetHostEntry($ar).HostName
                if ($name -and $name -ne $IP) { $r.DnsName = $name.ToLower(); $r.Methods += 'DNS' }
            }
        } catch { }
    }

    # SNMP
    if ($O.EnableSnmp) {
        $sysOids = @('1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.1.6.0')
        $extOids = @(
            '1.3.6.1.2.1.25.3.2.1.3.1',        # hrDeviceDescr (printer model)
            '1.3.6.1.2.1.43.5.1.1.17.1',       # prtGeneralSerialNumber
            '1.3.6.1.2.1.47.1.1.1.1.11.1',     # entPhysicalSerialNum
            '1.3.6.1.2.1.47.1.1.1.1.12.1',     # entPhysicalMfgName
            '1.3.6.1.2.1.47.1.1.1.1.13.1',     # entPhysicalModelName
            '1.3.6.1.2.1.47.1.1.1.1.9.1',      # entPhysicalFirmwareRev
            '1.3.6.1.2.1.47.1.1.1.1.10.1'      # entPhysicalSoftwareRev
        )
        foreach ($community in $O.SnmpCommunities) {
            $sys = Invoke-SnmpGet $IP $community $sysOids $O.SnmpTimeoutMs
            if ($sys -and $sys.Count -gt 0) {
                $ext = Invoke-SnmpGet $IP $community $extOids $O.SnmpTimeoutMs
                $get = { param($h, $k) if ($h -and $h.ContainsKey($k)) { "$($h[$k])" } else { $null } }
                $r.Snmp = @{
                    SysDescr    = & $get $sys '1.3.6.1.2.1.1.1.0'
                    SysObjectId = & $get $sys '1.3.6.1.2.1.1.2.0'
                    SysName     = & $get $sys '1.3.6.1.2.1.1.5.0'
                    Location    = & $get $sys '1.3.6.1.2.1.1.6.0'
                    HrDescr     = & $get $ext '1.3.6.1.2.1.25.3.2.1.3.1'
                    PrtSerial   = & $get $ext '1.3.6.1.2.1.43.5.1.1.17.1'
                    EntSerial   = & $get $ext '1.3.6.1.2.1.47.1.1.1.1.11.1'
                    EntMfg      = & $get $ext '1.3.6.1.2.1.47.1.1.1.1.12.1'
                    EntModel    = & $get $ext '1.3.6.1.2.1.47.1.1.1.1.13.1'
                    Firmware    = $(foreach ($fo in '1.3.6.1.2.1.47.1.1.1.1.10.1', '1.3.6.1.2.1.47.1.1.1.1.9.1') { $fv = & $get $ext $fo; if ($fv) { $fv; break } })
                    OS          = $null
                }
                # Sophos XG / SFOS firewalls (SOPHOS-XG-MIB, enterprises 2604). Some firmware reports the generic
                # net-snmp object ID (8072), so ask for these whenever the ID is either of those.
                if ("$($r.Snmp.SysObjectId)" -match '^(\.?1\.3\.6\.1\.4\.1\.)?(2604|8072)\b' -or "$($r.Snmp.SysDescr)" -match 'sophos|sfos') {
                    $sfos = Invoke-SnmpGet $IP $community @(
                        '1.3.6.1.4.1.2604.5.1.1.1.0',   # sfosDeviceName
                        '1.3.6.1.4.1.2604.5.1.1.2.0',   # sfosDeviceType (e.g. XG-210)
                        '1.3.6.1.4.1.2604.5.1.1.3.0',   # sfosDeviceFWVersion
                        '1.3.6.1.4.1.2604.5.1.1.4.0'    # sfosDeviceAppKey (appliance serial)
                    ) $O.SnmpTimeoutMs
                    $sfType = & $get $sfos '1.3.6.1.4.1.2604.5.1.1.2.0'
                    if ($sfType) {
                        $r.Snmp.EntMfg   = 'Sophos'
                        # "XGS126_XN01_SFOS" -> "XGS 126"
                        $r.Snmp.EntModel = if ($sfType -match '^(XGS|XG|SG|XF)[ _-]?(\d+[A-Za-z]?)') { "$($Matches[1]) $($Matches[2])" } else { $sfType }
                        $sfKey = & $get $sfos '1.3.6.1.4.1.2604.5.1.1.4.0'
                        if ($sfKey) { $r.Snmp.EntSerial = $sfKey }
                        $sfVer = & $get $sfos '1.3.6.1.4.1.2604.5.1.1.3.0'
                        if ($sfVer) { $r.Snmp.OS = "Sophos Firewall OS $sfVer"; $r.Snmp.Firmware = $sfVer }
                        $sfName = & $get $sfos '1.3.6.1.4.1.2604.5.1.1.1.0'
                        # The standard name/description fields are free text set in the firewall's SNMP agent
                        # settings (often the community or "SNMP"), so use the firewall's own hostname instead.
                        if ($sfName) { $r.Snmp.SysName = $sfName }
                        $r.Snmp.SysDescr = "Sophos $($r.Snmp.EntModel) firewall ($sfType)"
                        try { $r.Firewall = Get-SophosDetail $IP $community $O.SnmpTimeoutMs }
                        catch { $r.FirewallError = $_.Exception.Message }
                    }
                }
                # Wi-Fi access points: NETGEAR (enterprises 4526) or anything describing itself as an AP
                if (-not $r.Firewall -and ("$($r.Snmp.SysObjectId)" -match '^(\.?1\.3\.6\.1\.4\.1\.)?4526\b' -or "$($r.Snmp.SysDescr) $($r.Snmp.SysName)" -match 'access point|\bWAP\b|\bWAP-|\bWAX|\bWAC')) {
                    try { $r.Wifi = Get-WifiDetail $IP $community $O.SnmpTimeoutMs } catch { $r.WifiError = $_.Exception.Message }
                    if ($r.Wifi) {
                        if ("$($r.Snmp.SysObjectId)" -match '^(\.?1\.3\.6\.1\.4\.1\.)?4526\b') {
                            $r.Snmp.EntMfg = 'NETGEAR'
                            # Object ID 4526.100.7.35 is the WAX6xx family (the AP's own login page says only "WAX6xx")
                            if (-not $r.Snmp.EntModel -and "$($r.Snmp.SysObjectId)" -match '4526\.100\.7\.35$') { $r.Snmp.EntModel = 'WAX6xx series' }
                        }
                        # "Linux WAP-01 4.4.60 #5 SMP PREEMPT Fri Aug 22 20:37:34 UTC 2025 armv7l": the kernel build date is the firmware build
                        if ("$($r.Snmp.SysDescr)" -match '^Linux \S+ (\d+\.\d+\.\d+)\b.*?\b(\w{3}) (\w{3}) +(\d{1,2}) [\d:]+ \w+ (\d{4})') {
                            $r.Snmp.OS = "Linux $($Matches[1])"
                            if (-not $r.Snmp.Firmware) { $r.Snmp.Firmware = "Build $($Matches[4]) $($Matches[3]) $($Matches[5])" }
                        }
                        $r.Snmp.HrDescr = 'Wireless access point'
                    }
                }
                # Printers (any maker): make, model, serial, MAC
                if (-not $r.Firewall -and -not $r.Wifi) {
                    try {
                        $pr = Get-PrinterIdentity $IP $community $O.SnmpTimeoutMs $r.Snmp $r.OpenPorts
                        if ($pr) {
                            $r.Snmp.IsPrinter = $true
                            if ($pr.Make)   { $r.Snmp.EntMfg = $pr.Make }
                            if ($pr.Model)  { $r.Snmp.EntModel = $pr.Model }
                            if ($pr.Serial) { $r.Snmp.PrtSerial = $pr.Serial }
                            if ($pr.Mac)    { $r.Snmp.Mac = $pr.Mac }
                        }
                    } catch { }
                }
                $r.Methods += 'SNMP'
                break
            }
        }
    }

    # Printers that don't answer SNMP: try their FTP / web greeting for the make and model
    if (-not $r.Snmp -and (@($r.OpenPorts) | Where-Object { $_ -in 9100, 515, 631 })) {
        try { $b = Get-PrinterBanner $IP $r.OpenPorts ([math]::Max(1500, $O.TcpTimeoutMs)); if ($b) { $r.Banner = $b; $r.Methods += 'Banner' } } catch { }
    }

    # IP phones / meeting devices: no SNMP, not Windows, a web page whose title names a phone maker
    $winPorts = @($r.OpenPorts) | Where-Object { $_ -in 135, 445, 3389, 5985 }
    if (-not $r.Snmp -and -not $r.Banner -and -not $winPorts -and (@($r.OpenPorts) | Where-Object { $_ -in 80, 443 })) {
        try { $ph = Get-PhoneIdentity $IP $r.OpenPorts; if ($ph) { $r.Phone = $ph; $r.Methods += 'Web' } } catch { }
    }

    # Other devices with HTTPS and nothing else to go on: the security certificate (appliance make, the device's own name)
    if (-not $r.Snmp -and -not $r.Banner -and -not $r.Phone -and -not $winPorts -and (@($r.OpenPorts) | Where-Object { $_ -in 443, 8000, 8443, 8834 })) {
        try { $ci = Get-CertIdentity $IP $r.OpenPorts; if ($ci) { $r.Cert = $ci; $r.Methods += 'Certificate' } } catch { }
    }

    # Check the DNS name points back to this IP. Stale DHCP records are common, and connecting
    # by a stale name would read (or fail on) a different machine.
    $r.DnsMismatch = $null
    $nameOk = $false
    if ($r.DnsName) {
        $fwd = @()
        if ($O.EnableDns -and @($O.DnsServers).Count -gt 0) { try { $fwd = @(Resolve-DnsA $r.DnsName $O.DnsServers $O.DnsTimeoutMs) } catch { } }
        if ($fwd.Count -eq 0) {
            try {
                $fr = [System.Net.Dns]::BeginGetHostAddresses($r.DnsName, $null, $null)
                if ($fr.AsyncWaitHandle.WaitOne(2000)) { $fwd = @([System.Net.Dns]::EndGetHostAddresses($fr) | ForEach-Object { $_.IPAddressToString }) }
            } catch { }
        }
        if ($fwd -contains $IP) { $nameOk = $true }
        elseif ($fwd.Count -gt 0) { $r.DnsMismatch = "$($r.DnsName) resolves to $($fwd -join ', '), not $IP (stale DNS record?)" }
    }

    # WMI / CIM
    if ($O.EnableWmi -and ($isLocal -or $r.OpenPorts -contains 135 -or $r.OpenPorts -contains 5985)) {
        $target = if ($nameOk) { $r.DnsName } else { $IP }
        $protocols = @()
        # WinRM needs the real name for Kerberos; by IP only DCOM works without extra setup
        if ($r.OpenPorts -contains 5985 -and $nameOk) { $protocols += 'Wsman' }
        if ($r.OpenPorts -contains 135)  { $protocols += 'Dcom' }
        if ($r.OpenPorts -contains 5985 -and -not $nameOk) { $protocols += 'Wsman' }
        if ($isLocal) { $protocols = @('Local') }
        $errors = @()
        foreach ($proto in $protocols) {
            try {
                $inv = Get-WinInventory $target $proto $O.WmiCredential $isLocal $O
                if ($inv.WrongHost) {
                    # DNS pointed us at a different machine - retry by IP
                    $inv = Get-WinInventory $IP $proto $O.WmiCredential $false $O
                    if ($inv.WrongHost) { throw "The machine at $IP reports different IP addresses ($($inv.AllIPs -join ', '))." }
                }
                $r.Wmi = $inv
                $r.WmiError = $null
                $r.Methods += 'WMI'
                break
            }
            catch {
                $errors += "$proto`: $(("$($_.Exception.Message)" -split "`n")[0].Trim())"
                $r.WmiError = $errors -join ' | '
                if ($_.Exception.Message -match 'Access is denied|0x80070005') { break }
            }
        }
        if (-not $r.Wmi -and $r.DnsMismatch) { $r.WmiError = "$($r.WmiError) | $($r.DnsMismatch)" }
    }

    return [pscustomobject]$r
}

#endregion

#region ---------------------------------------------------------------- Classification

function Get-DeviceType($Result, [string]$Vendor) {
    if ($Result.Wmi) { return $Result.Wmi.DeviceType }
    if ($Result.Wifi) { return 'Wireless AP' }
    if (($Result.Snmp -and $Result.Snmp.IsPrinter) -or $Result.Banner) { return 'Printer' }
    if ($Result.Phone) { return $Result.Phone.Kind }
    if ($Result.Cert -and $Result.Cert.Kind) { return $Result.Cert.Kind }
    # A network card from a maker that only makes phones / meeting devices, on a device that isn't Windows or SNMP-managed
    # (Poly was Polycom; ViaVideo is an old Polycom prefix.)
    if (-not $Result.Snmp -and $Vendor -match '(?i)yealink|polycom|^poly\b|viavideo|\bsnom\b|fanvil|\bhtek\b|audiocodes|gigaset' -and
        -not (@($Result.OpenPorts) | Where-Object { $_ -in 135, 445, 3389, 5985 })) { return 'IP Phone' }

    $ports = @($Result.OpenPorts)
    $descr = ''
    if ($Result.Snmp) { $descr = "$($Result.Snmp.SysDescr) $($Result.Snmp.HrDescr) $($Result.Snmp.EntModel) $($Result.Snmp.EntMfg)" }
    $text  = "$descr $Vendor"

    if ($text -match 'printer|laserjet|officejet|pagewide|xerox|ricoh|kyocera|lexmark|konica|bizhub|brother|canon ir|imagerunner|epson|sharp mx|zebra|oki data' -or $ports -contains 9100) { return 'Printer' }
    if ($text -match 'Smart-UPS|\bUPS\b|APC Web|Network Management Card|Eaton|Powerware|CyberPower|Vertiv|Liebert') { return 'UPS / Power' }
    if ($text -match 'hikvision|dahua|\bAXIS\b|camera|\bNVR\b|\bDVR\b|hanwha|vivotek|mobotix|avigilon') { return 'IP Camera / NVR' }
    if ($text -match 'fortigate|fortinet|sonicwall|palo alto|pan-os|sophos|watchguard|pfsense|opnsense|check point|adaptive security appliance') { return 'Firewall' }
    if ($text -match 'access point|aironet|unifi ap|\bUAP\b|meraki mr|aruba ap|instant on ap|ruckus') { return 'Wireless AP' }
    if ($text -match 'vmware esx|esxi|proxmox|hyper-v server') { return 'Hypervisor' }
    if ($text -match 'synology|qnap|netapp|isilon|truenas|freenas|data domain|\bNAS\b|readynas|buffalo|terastation|powervault|nimble|pure storage') { return 'Storage / NAS' }
    if ($descr -match 'switch|catalyst|procurve|nexus|\bDGS-|\bDES-|\bDXS-|\bGS\d{3}|\bJL\d{3}[A-Z]\b|EdgeSwitch|USW-|CBS\d{3}|\bSG\d{3}') { return 'Switch' }
    if ($descr -match '\brouter\b|routeros|\bISR\d|\bEdgeRouter|\bER-\d|DrayTek|Vigor') { return 'Router' }
    if ($text -match 'cisco|juniper|junos|procurve|arubaos|aruba|comware|mikrotik|routeros|edgeswitch|edgeos|extreme|brocade|force10|dell emc networking|netgear|tp-link|d-link|ubiquiti|allied telesis|switch|router') { return 'Network Device' }
    if ($text -match 'windows') { return 'Windows Computer' }
    if ($ports -contains 3389 -or ($ports -contains 445 -and $ports -contains 135)) { return 'Windows Computer' }
    if ($text -match 'linux|ubuntu|debian|centos|red hat|rhel|suse|freebsd|unix|raspberry') { return 'Linux / Unix' }
    if ($Vendor -match 'apple') { return 'Apple Device' }
    if ($ports -contains 554) { return 'IP Camera / NVR' }
    if ($ports -contains 22 -and $Result.Ttl -and $Result.Ttl -le 64) { return 'Linux / Unix' }
    if ($Result.Ttl -and $Result.Ttl -gt 128) { return 'Network Device' }
    if ($ports -contains 80 -or $ports -contains 443 -or $ports -contains 8000 -or $ports -contains 8080 -or $ports -contains 8443) { return 'Embedded / Web Device' }
    return 'Unknown'
}

function Test-UsefulSerial([string]$Serial) {
    if ([string]::IsNullOrWhiteSpace($Serial) -or $Serial.Trim().Length -lt 4) { return $false }
    return ($Serial.Trim() -notmatch '^(To be filled by O\.E\.M\.|Default string|System Serial Number|0123456789|None|Not Specified|Not Available|N/A|0+)$')
}

# JSON for the detail procedure. $null = "not read this time"; an empty list = "read, none found".
function ConvertTo-DetailJson($Items) {
    if ($null -eq $Items) { return $null }
    return (ConvertTo-Json -InputObject @($Items) -Compress -Depth 3)
}

#endregion

#region ---------------------------------------------------------------- SQL helpers

function New-SqlConnection {
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $b['Data Source']     = $SqlServer
    $b['Initial Catalog'] = $Database
    $b['Application Name'] = 'Asset Discovery'
    $b['Connect Timeout']  = 15
    $b['TrustServerCertificate'] = $true
    if ($SqlCredential) {
        $b['User ID']  = $SqlCredential.UserName
        $b['Password'] = $SqlCredential.GetNetworkCredential().Password
    } else {
        $b['Integrated Security'] = $true
    }
    $conn = New-Object System.Data.SqlClient.SqlConnection $b.ConnectionString
    $conn.Open()
    return $conn
}

function Invoke-SqlProc($Connection, [string]$Procedure, [System.Collections.IDictionary]$Parameters) {
    $cmd = $Connection.CreateCommand()
    $cmd.CommandType = [System.Data.CommandType]::StoredProcedure
    $cmd.CommandText = $Procedure
    $cmd.CommandTimeout = 300
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($null -ne $value) { $value = $value.PSObject.BaseObject }   # SqlClient can't take PowerShell wrapper objects
        if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) { $value = [DBNull]::Value }
        if ($value -is [string] -and $value.Length -gt 4000) {
            $prm = $cmd.Parameters.Add("@$key", [System.Data.SqlDbType]::NVarChar, -1)
            $prm.Value = $value
        } else {
            [void]$cmd.Parameters.AddWithValue("@$key", $value)
        }
    }
    $table = New-Object System.Data.DataTable
    $reader = $cmd.ExecuteReader()
    try { $table.Load($reader) } finally { $reader.Close(); $cmd.Dispose() }
    return ,$table
}

#endregion

#region ---------------------------------------------------------------- Main

Write-Log "Asset Discovery starting on $env:COMPUTERNAME as $env:USERDOMAIN\$env:USERNAME"

# OUI vendor database (optional but recommended)
if ($DownloadOui -or -not (Test-Path -LiteralPath $OuiFile)) {
    if ($DownloadOui) {
        try {
            Write-Log 'Downloading the IEEE MAC vendor list...'
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri 'https://standards-oui.ieee.org/oui/oui.csv' -OutFile $OuiFile -UseBasicParsing `
                -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        } catch { Write-Log "Could not download the vendor list: $($_.Exception.Message)" 'WARN' }
    } else {
        Write-Log "No MAC vendor list found at $OuiFile. Run once with -DownloadOui to add hardware vendor names." 'WARN'
    }
}
$oui = @{}
if (Test-Path -LiteralPath $OuiFile) {
    foreach ($row in (Import-Csv -LiteralPath $OuiFile)) { $oui[$row.Assignment] = $row.'Organization Name' }
    Write-Log "Loaded $($oui.Count) MAC vendor prefixes."
}

# Build the address list, one queue per network (an address in two targets is scanned once, under the first)
$excluded = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($t in $ExcludeTargets) { foreach ($ip in (Expand-Target "$t")) { [void]$excluded.Add($ip) } }
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$networks = New-Object 'System.Collections.Generic.List[object]'
foreach ($t in $Targets) {
    $q = New-Object 'System.Collections.Generic.Queue[string]'
    foreach ($ip in (Expand-Target "$t")) {
        if (-not $excluded.Contains($ip) -and $seen.Add($ip)) { $q.Enqueue($ip) }
    }
    if ($q.Count -gt 0) { $networks.Add([pscustomobject]@{ Name = "$t"; Queue = $q; Total = $q.Count; Running = 0; Peak = 0 }) }
}
$addresses = @($seen)
if ($addresses.Count -eq 0) { throw 'The target list is empty after exclusions.' }

# This site's addresses: this run's targets plus the networks in config.json, so a rescan of one address still knows
# a machine's other addresses are on the network. Used to choose a machine's main address (see Add-LiveDevice).
$siteIPs = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($ip in $addresses) { [void]$siteIPs.Add($ip) }
foreach ($t in @(@(Get-Setting 'Targets' @()) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ })) {
    try { foreach ($ip in (Expand-Target $t)) { [void]$siteIPs.Add($ip) } } catch { }
}
$limitText = if ($MaxPerNetwork -gt 0) { "$MaxPerNetwork at a time per network, $Threads at most overall" } else { "$Threads at a time" }
Write-Log ("Scanning {0} addresses in: {1} ({2})" -f $addresses.Count, ($Targets -join ', '), $limitText)
if ($MaxPerNetwork -gt 0) {
    # Rough estimate: an empty address costs about one ping timeout plus one TCP timeout
    $perAddress = ($PingTimeoutMs + $TcpTimeoutMs) / 1000.0
    $longest = ($networks | ForEach-Object { $_.Total } | Measure-Object -Maximum).Maximum
    Write-Log ("Estimated time: about {0:N0} minutes for the largest network (mostly empty addresses), plus time to read each Windows machine." -f ($longest * $perAddress / $MaxPerNetwork / 60))
}

# DNS servers to ask for names: this server's own (primary, secondary... on connected adapters), then config DnsServers
$dnsServers = @()
if ($EnableDns) {
    $ownDns = @()
    try {
        $upIfs = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.ifIndex })
        $ownDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $upIfs -contains $_.InterfaceIndex } |
                    ForEach-Object { $_.ServerAddresses })
    } catch { }
    $ipv4 = '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$'
    foreach ($d in @($ownDns) + @($ConfigDns)) {
        if ("$d" -notmatch $ipv4) { if ($d) { Write-Log "DnsServers: '$d' is not an IPv4 address; ignored." 'WARN' }; continue }
        if ("$d" -like '127.*' -or $dnsServers -contains "$d") { continue }
        $dnsServers += "$d"
    }
    if ($dnsServers) { Write-Log ("Names will be looked up on DNS servers {0} (this server's own: {1}; from config.json: {2})." -f ($dnsServers -join ', '), $(if ($ownDns) { $ownDns -join ', ' } else { 'none' }), $(if ($ConfigDns) { $ConfigDns -join ', ' } else { 'none' })) }
    else { Write-Log 'No DNS servers found or configured; names will be looked up the normal Windows way.' 'WARN' }
}

$localIPs = @()
try { $localIPs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.IPAddress }) }
catch { $localIPs = @([System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.ToString() }) }

if ($EnableWmi -and -not $WmiCredential) {
    Write-Log "WMI will use the account running this script ($env:USERDOMAIN\$env:USERNAME). It needs local admin rights on the Windows machines."
}

$options = @{
    Ports = $Ports; PingTimeoutMs = $PingTimeoutMs; TcpTimeoutMs = $TcpTimeoutMs
    EnableDns = $EnableDns; DnsServers = $dnsServers; DnsTimeoutMs = $DnsTimeoutMs
    EnableSnmp = $EnableSnmp; SnmpCommunities = $SnmpCommunities; SnmpTimeoutMs = $SnmpTimeoutMs
    EnableWmi = $EnableWmi; WmiCredential = $WmiCredential; WmiTimeoutSec = $WmiTimeoutSec
    EnableSoftware = $EnableSoftware; EnablePowerEvents = $EnablePower; PowerEventDays = $PowerEventDays
    EventTimeoutSec = $EventTimeoutSec
    Phases = $(if ($NoDatabase) { $null } else { [hashtable]::Synchronized(@{}) })   # phases 1 and 2 of Windows machines still being read, by IP: saved as they arrive
    LocalIPs = $localIPs
}

# MAC addresses of this server's own adapters
$localMacs = @{}
try {
    foreach ($a in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)) {
        $adapter = Get-NetAdapter -InterfaceIndex $a.InterfaceIndex -ErrorAction SilentlyContinue
        if ($adapter) { $m = Format-Mac $adapter.MacAddress; if ($m) { $localMacs[$a.IPAddress] = $m } }
    }
} catch { }

# MAC from the ARP cache (only for subnets this server is directly attached to). Read when each live device is
# processed, because pinging it is what puts it in the cache. A MAC seen for more than two IPs during the scan is a
# router doing proxy ARP, so it is not trusted.
$arpIPsByMac = @{}
function Get-ArpMac([string]$IP) {
    if ($localMacs.ContainsKey($IP)) { return $localMacs[$IP] }
    $table = @{}
    try {
        foreach ($n in (Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
            if (@('Unreachable', 'Incomplete') -contains "$($n.State)") { continue }
            $m = Format-Mac $n.LinkLayerAddress; if ($m) { $table[$n.IPAddress] = $m }
        }
    } catch {
        foreach ($line in (arp -a)) {
            if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})\s') { $m = Format-Mac $Matches[2]; if ($m) { $table[$Matches[1]] = $m } }
        }
    }
    foreach ($k in $table.Keys) {
        $m = $table[$k]
        if (-not $arpIPsByMac.ContainsKey($m)) { $arpIPsByMac[$m] = New-Object 'System.Collections.Generic.HashSet[string]' }
        [void]$arpIPsByMac[$m].Add($k)
    }
    if (-not $table.ContainsKey($IP)) { return $null }
    $m = $table[$IP]
    if ($arpIPsByMac[$m].Count -gt 2) { return $null }
    return $m
}

# MACs for other subnets: a device on another subnet is never in this server's ARP cache, but it is in the ARP table of
# the router / firewall that serves its subnet, which is read over SNMP. The scan has just pinged the device, so the
# router has a fresh entry. The table is re-read when a device is missing from it, at most every 20 seconds.
# The SNMP functions live in the per-address scan block; define them here too.
$snmpFunctions = 'ConvertTo-BerLength', 'New-BerTlv', 'ConvertTo-BerInt', 'ConvertTo-BerOid', 'Read-BerTlv', 'Read-BerChildren',
                 'ConvertFrom-BerOid', 'ConvertFrom-BerValue', 'Invoke-SnmpGet', 'Invoke-SnmpWalk'
foreach ($fn in $HostScan.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $snmpFunctions -contains $n.Name }, $true)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
$routerArp = @{}; $routerArpReadAt = [datetime]::MinValue
$routerArpSources = New-Object 'System.Collections.Generic.List[object]'
if ($EnableSnmp) {
    $routerList = $ArpRouters
    if (-not $routerList) {
        try { $routerList = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | ForEach-Object { $_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' } | Select-Object -Unique) } catch { $routerList = @() }
    }
    foreach ($rt in $routerList) {
        $found = $null
        foreach ($community in $SnmpCommunities) {
            $t = Invoke-SnmpGet $rt $community @('1.3.6.1.2.1.1.3.0') $SnmpTimeoutMs
            if ($t -and $t.Count) { $found = $community; break }
        }
        if ($found) { $routerArpSources.Add([pscustomobject]@{ Address = $rt; Community = $found }) }
        else { Write-Log "Router $rt does not answer SNMP, so its ARP table can't be used for MAC addresses on other subnets." 'WARN' }
    }
    if ($routerArpSources.Count) { Write-Log ("MAC addresses for other subnets will be read from the ARP table of {0}." -f (($routerArpSources | ForEach-Object { $_.Address }) -join ', ')) }
}
function Get-RouterArpMac([string]$IP) {
    if ($routerArpSources.Count -eq 0) { return $null }
    if (-not $routerArp.ContainsKey($IP) -and ((Get-Date) - $script:routerArpReadAt).TotalSeconds -ge 20) {
        $script:routerArpReadAt = Get-Date
        $fresh = @{}
        foreach ($src in $routerArpSources) {
            try {
                $walk = Invoke-SnmpWalk $src.Address $src.Community '1.3.6.1.2.1.4.22.1.2' $SnmpTimeoutMs 20000 -Hex   # ipNetToMediaPhysAddress
                foreach ($k in $walk.Keys) {
                    if ($k -match '^\d+\.(\d+\.\d+\.\d+\.\d+)$') { $m = Format-Mac "$($walk[$k])"; if ($m -and $m -ne '00:00:00:00:00:00') { $fresh[$Matches[1]] = $m } }
                }
            } catch { }
        }
        # A MAC answering for more than two IPs is proxy ARP (e.g. VPN clients), not a device
        $counts = @{}; foreach ($m in $fresh.Values) { $counts[$m] = 1 + [int]$counts[$m] }
        foreach ($k in $fresh.Keys) { if ($counts[$fresh[$k]] -le 2) { $script:routerArp[$k] = $fresh[$k] } }
    }
    return $routerArp[$IP]
}

# Turn one raw scan result into an asset record plus its detail
function ConvertTo-Device($r) {
    $w = $r.Wmi; $s = $r.Snmp
    $methods = @($r.Methods)

    $mac = $null
    if ($w -and $w.MAC) { $mac = Format-Mac $w.MAC }
    if (-not $mac -and $r.Wifi -and $r.Wifi.MACAddress) { $mac = $r.Wifi.MACAddress; $methods += 'SNMP MAC' }
    if (-not $mac -and $s -and $s.Mac) { $mac = Format-Mac $s.Mac; if ($mac) { $methods += 'SNMP MAC' } }
    if (-not $mac) { $mac = Get-ArpMac $r.IPAddress; if ($mac) { $methods += 'ARP' } }
    if (-not $mac) { $mac = Get-RouterArpMac $r.IPAddress; if ($mac) { $methods += 'Router ARP' } }

    $vendor = $null
    if ($mac) {
        $prefix = ($mac -replace ':', '').Substring(0, 6)
        if ($oui.ContainsKey($prefix)) { $vendor = $oui[$prefix] }
        elseif ('26AE' -match $prefix.Substring(1, 1)) { $vendor = '(Randomized / private MAC)' }
    }

    $hostname = $null
    if ($w -and $w.Name) { $hostname = $w.Name }
    elseif ($s -and $s.SysName) { $hostname = $s.SysName }
    elseif ($r.DnsName) { $hostname = $r.DnsName.Split('.')[0] }
    elseif ($r.Cert -and $r.Cert.Name) { $hostname = $r.Cert.Name }   # from a certificate made for this IP address

    $manufacturer = $null; $model = $null; $serial = $null
    if ($w) { $manufacturer = $w.Manufacturer; $model = $w.Model; $serial = $w.Serial }
    elseif ($s) {
        $manufacturer = $s.EntMfg
        $model = if ($s.EntModel) { $s.EntModel } elseif ($s.HrDescr) { $s.HrDescr } else { $null }
        $serial = if ($s.PrtSerial) { $s.PrtSerial } else { $s.EntSerial }
    }
    elseif ($r.Banner) { $manufacturer = $r.Banner.Make; $model = $r.Banner.Model }   # printer without SNMP, named in its greeting
    elseif ($r.Phone)  { $manufacturer = $r.Phone.Make;  $model = $r.Phone.Model }    # IP phone / meeting device, from its web page
    elseif ($r.Cert -and $r.Cert.Make) { $manufacturer = $r.Cert.Make; $model = $r.Cert.Model }   # appliance, from its certificate
    # A printer or phone that doesn't name its maker: use the network card's registered maker, without "Co., Ltd." etc.
    $deviceType = Get-DeviceType $r $vendor
    $isPrinter = ($s -and $s.IsPrinter) -or $r.Banner -or (-not $w -and -not $s -and @($r.OpenPorts) -contains 9100)
    if (-not $manufacturer -and ($isPrinter -or $deviceType -in 'IP Phone', 'Video Conferencing') -and $vendor -and $vendor -notlike '(*') {
        $manufacturer = ($vendor -replace '\s*\(.*?\)', ' ' -replace '(?i)[,.]?\s+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|ltd\.?|limited|gmbh|s\.?a\.?|llc|information|network technology|technology)\b.*$', '' -replace '(?i)\s+&\s+co\b.*$', '').Trim()
        if ($manufacturer -ceq $manufacturer.ToUpper() -and $manufacturer.Length -gt 3) { $manufacturer = (Get-Culture).TextInfo.ToTitleCase($manufacturer.ToLower()) }   # "YEALINK" -> "Yealink"
    }
    if (-not (Test-UsefulSerial $serial)) { $serial = $null }

    $wmiStatus = $null
    if ($w) { $wmiStatus = if ($w.Notes) { "OK (partly: $($w.Notes))" } else { 'OK' } }
    elseif ($r.WmiError) { $wmiStatus = $r.WmiError }
    if ($wmiStatus -and $wmiStatus.Length -gt 400) { $wmiStatus = $wmiStatus.Substring(0, 400) }

    $asset = [pscustomobject][ordered]@{
        IPAddress             = $r.IPAddress
        AdditionalIPs         = $null
        MACAddress            = $mac
        Hostname              = $hostname
        DnsName               = $r.DnsName
        DeviceType            = $deviceType
        MacVendor             = $vendor
        Manufacturer          = $manufacturer
        Model                 = $model
        SerialNumber          = $serial
        SystemUUID            = if ($w) { $w.SystemUUID } else { $null }
        OperatingSystem       = if ($w) { $w.OS } elseif ($s -and $s.OS) { $s.OS } else { $null }
        OSVersion             = if ($w) { $w.OSVersion } else { $null }
        OSArchitecture        = if ($w) { $w.OSArchitecture } else { $null }
        OSInstallDate         = if ($w) { $w.OSInstallDate } else { $null }
        Domain                = if ($w) { $w.Domain } else { $null }
        LoggedOnUser          = if ($w) { $w.User } else { $null }
        LastLoggedOnUser      = if ($w) { $w.LastUser } else { $null }
        CPU                   = if ($w) { $w.CPU } else { $null }
        CPUCores              = if ($w) { $w.CPUCores } else { $null }
        CPULogicalProcessors  = if ($w) { $w.CPULogicalProcessors } else { $null }
        RAMGB                 = if ($w) { $w.RAMGB } else { $null }
        MemorySlotsTotal      = if ($w) { $w.MemorySlotsTotal } else { $null }
        MemorySlotsUsed       = if ($w) { $w.MemorySlotsUsed } else { $null }
        MaxMemoryGB           = if ($w) { $w.MaxMemoryGB } else { $null }
        DiskTotalGB           = if ($w) { $w.DiskTotalGB } else { $null }
        DiskFreeGB            = if ($w) { $w.DiskFreeGB } else { $null }
        MonitorCount          = if ($w) { $w.MonitorCount } else { $null }
        BiosVersion           = if ($w) { $w.BiosVersion } elseif ($s -and $s.Firmware) { "$($s.Firmware)".Trim() } else { $null }   # BIOS, or a network device's firmware
        BiosReleaseDate       = if ($w) { $w.BiosReleaseDate } else { $null }
        BaseBoardManufacturer = if ($w) { $w.BaseBoardManufacturer } else { $null }
        BaseBoardProduct      = if ($w) { $w.BaseBoardProduct } else { $null }
        BaseBoardSerial       = if ($w) { $w.BaseBoardSerial } else { $null }
        LastBootTime          = if ($w) { $w.LastBoot } else { $null }
        IsVirtual             = if ($w) { [bool]$w.IsVirtual } else { $null }
        SnmpSysName           = if ($s) { $s.SysName } else { $null }
        SnmpSysDescr          = if ($s) { $s.SysDescr } else { $null }
        SnmpSysObjectId       = if ($s) { $s.SysObjectId } else { $null }
        SnmpLocation          = if ($s) { $s.Location } else { $null }
        OpenPorts             = (@($r.OpenPorts) | Sort-Object) -join ','
        DiscoveryMethods      = ($methods | Select-Object -Unique) -join ','
        WmiStatus             = $wmiStatus
        InventoryCollected    = [bool]$w
        PingMs                = $r.PingMs
    }

    $d = $null
    if ($w) {
        $d = [ordered]@{
            Memory = $w.Memory; Disks = $w.Disks; Volumes = $w.Volumes; Monitors = $w.Monitors
            Software = $w.Software; PowerEvents = $w.PowerEvents
        }
    }
    if ($r.WifiError) { Write-Log "$($r.IPAddress): Wi-Fi details could not be read: $($r.WifiError)" 'WARN' }
    if ($r.FirewallError) { Write-Log "$($r.IPAddress): firewall details could not be read: $($r.FirewallError)" 'WARN' }
    return [pscustomobject]@{ Asset = $asset; Detail = $d; Firewall = $r.Firewall; Wifi = $r.Wifi }
}

# Database: the scan record is opened now and every device is saved as soon as it has been read, so a scan that is
# stopped part-way (restart, time limit) keeps everything it found up to that point.
$conn = $null; $scanId = $null; $dbFailed = $false
$newCount = 0; $saved = 0; $events = 0; $firewalls = 0; $aps = 0; $saveErrors = 0
function Get-Db {
    if ($script:conn -and $script:conn.State -eq [System.Data.ConnectionState]::Open) { return $script:conn }
    if ($script:conn) { try { $script:conn.Dispose() } catch { } }
    $script:conn = New-SqlConnection
    return $script:conn
}
# Runs a database call; if the connection has dropped during a long scan, reconnects once and tries again.
# The leading comma stops PowerShell turning the returned DataTable into separate rows.
function Invoke-Db([scriptblock]$Call) {
    try { return ,(& $Call) }
    catch {
        try { if ($script:conn) { $script:conn.Dispose() } } catch { }
        $script:conn = $null
        return ,(& $Call)
    }
}

function Save-Asset($Asset) {
    $p = [ordered]@{ ScanId = $script:scanId }
    foreach ($prop in $Asset.PSObject.Properties) { if ($prop.Name -ne 'PingMs') { $p[$prop.Name] = $prop.Value } }
    return (Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_UpsertAsset' $p }).Rows[0]
}

# Which detail lists each phase of a Windows machine's read saves (phase 1 is the main record only)
$PhaseLists = @{ 1 = @(); 2 = @('Memory', 'Disks', 'Volumes', 'Monitors'); 3 = @('Software', 'PowerEvents') }
function Get-PhaseLists([int]$From, [int]$To) { $l = @(); for ($p = [math]::Max(1, $From); $p -le $To; $p++) { $l += $PhaseLists[$p] }; return ,$l }
$AllLists = @('Memory', 'Disks', 'Volumes', 'Monitors', 'Software', 'PowerEvents')

# Saves a device: its main record, then the detail lists named in $Lists (others are left as they are in the database).
# -Update: a later phase of a device already saved in this scan, so it is not counted again.
function Save-Device($Dev, [string[]]$Lists = $AllLists, [switch]$Update) {
    $a = $Dev.Asset
    $row = Save-Asset $a
    $assetId = [int]$row.AssetId
    if (-not $Update) {
        if ([bool]$row.IsNew) { $script:newCount++ }
        $script:saved++
    }
    $d = $Dev.Detail
    if ($d -and $Lists.Count -gt 0) {
        $json = @{}
        foreach ($n in $AllLists) { $json[$n] = if ($Lists -contains $n) { ConvertTo-DetailJson $d[$n] } else { $null } }
        $res = Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_SaveAssetDetail' ([ordered]@{
            AssetId        = $assetId
            ScanId         = $script:scanId
            MemoryJson     = $json.Memory
            DiskJson       = $json.Disks
            VolumeJson     = $json.Volumes
            MonitorJson    = $json.Monitors
            SoftwareJson   = $json.Software
            PowerEventJson = $json.PowerEvents
        }) }
        $script:events += [int]$res.Rows[0][0]
    }
    if ($Update) { return }
    if ($Dev.Firewall) {
        $json = ConvertTo-Json -InputObject $Dev.Firewall -Depth 4 -Compress
        [void](Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_SaveFirewall' ([ordered]@{ AssetId = $assetId; ScanId = $script:scanId; Json = $json }) })
        $script:firewalls++
    }
    if ($Dev.Wifi) {
        $json = ConvertTo-Json -InputObject $Dev.Wifi -Depth 4 -Compress
        [void](Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_SaveWifi' ([ordered]@{ AssetId = $assetId; ScanId = $script:scanId; Json = $json }) })
        $script:aps++
    }
    [void](Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_ScanProgress' ([ordered]@{
        ScanId = $script:scanId; HostsFound = $script:final.Count; NewAssets = $script:newCount
        Inventoried = @($script:final | Where-Object { $_.InventoryCollected }).Count
    }) })
}

if (-not $NoDatabase) {
    try {
        [void](Get-Db)
        Write-Log "Connected to SQL Server $SqlServer, database $Database."
        $scanId = [int](Invoke-SqlProc (Get-Db) 'dbo.usp_StartScan' ([ordered]@{
            ScannedFrom = $env:COMPUTERNAME; Targets = ($Targets -join ', '); HostsProbed = $addresses.Count
        })).Rows[0][0]
        Write-Log "Scan ID $scanId. Each device is saved to the database as soon as it has been read."
    } catch {
        Write-Log "Database error: $($_.Exception.Message)" 'ERROR'
        Write-Log 'Carrying on without the database; the results will be in the CSV file.' 'WARN'
        $dbFailed = $true
    }
}

# Live devices: convert, merge (one Windows machine answering on several IPs is one asset) and save, one at a time
$alive = New-Object 'System.Collections.Generic.List[object]'
$final = New-Object 'System.Collections.Generic.List[object]'
$byMachine = @{}
$detailByIP = @{}
# Adds a live device found at one address (the first time it is seen in this scan) and saves it with the lists named.
# Returns the asset, and whether it was merged into a machine already seen at another address.
function Add-LiveDevice($r, [string[]]$Lists = $AllLists) {
    $script:alive.Add($r)
    $dev = ConvertTo-Device $r
    $a = $dev.Asset
    $key = if ($a.SerialNumber -and $a.OperatingSystem) { "$($a.SerialNumber)|$($a.Hostname)" } else { $null }
    if ($key -and $script:byMachine.ContainsKey($key)) {
        # The lowest IP is the main address, whichever answered first, so it doesn't change from scan to scan
        $keep = $script:byMachine[$key]
        $ips = @(@($keep.IPAddress) + @("$($keep.AdditionalIPs)" -split ',') + @($a.IPAddress) | Where-Object { $_ } |
                 Select-Object -Unique | Sort-Object { ConvertTo-IPNumber $_ })
        $keep.IPAddress = $ips[0]
        $keep.AdditionalIPs = if ($ips.Count -gt 1) { ($ips[1..($ips.Count - 1)]) -join ',' } else { $null }
        if ($script:scanId -and -not $script:dbFailed) {
            try { [void](Save-Asset $keep) } catch { $script:saveErrors++; Write-Log "Could not save $($keep.IPAddress) $($keep.Hostname): $($_.Exception.Message)" 'ERROR' }
        }
        return @{ Asset = $keep; Merged = $true }
    }
    # A Windows machine with several addresses on this site's networks gets its lowest one as the main address from the
    # very first save, whichever of its addresses answered first. Without this the main address flipped within a scan
    # (saved as the higher one, then corrected by the merge above), logging two false changes each time.
    if ($r.Wmi -and $r.Wmi.OwnIPs) {
        $own = @(@($r.Wmi.OwnIPs) + @($a.IPAddress) | Where-Object { $_ -and $script:siteIPs.Contains($_) } |
                 Select-Object -Unique | Sort-Object { ConvertTo-IPNumber $_ })
        if ($own.Count -gt 1) { $a.IPAddress = $own[0]; $a.AdditionalIPs = ($own[1..($own.Count - 1)]) -join ',' }
    }
    if ($key) { $script:byMachine[$key] = $a }
    $script:final.Add($a)
    if ($NoDatabase) { $script:detailByIP[$a.IPAddress] = $dev }
    if ($script:scanId -and -not $script:dbFailed) {
        try { Save-Device $dev $Lists } catch { $script:saveErrors++; Write-Log "Could not save $($a.IPAddress) $($a.Hostname): $($_.Exception.Message)" 'ERROR' }
    }
    return @{ Asset = $a; Merged = $false }
}

# A later phase of a device already added in this scan: replaces its record (keeping any addresses merged into it)
# and saves the main record plus the lists named.
function Update-LiveDevice($State, $r, [string[]]$Lists) {
    if ($State.Merged) { return }   # its details are saved under the machine's main address
    $dev = ConvertTo-Device $r
    $old = $State.Asset; $a = $dev.Asset
    $a.IPAddress = $old.IPAddress; $a.AdditionalIPs = $old.AdditionalIPs
    $i = $script:final.IndexOf($old); if ($i -ge 0) { $script:final[$i] = $a }
    foreach ($k in @($script:byMachine.Keys)) { if ([object]::ReferenceEquals($script:byMachine[$k], $old)) { $script:byMachine[$k] = $a } }
    $State.Asset = $a
    if ($script:scanId -and -not $script:dbFailed) {
        try { Save-Device $dev $Lists -Update } catch { $script:saveErrors++; Write-Log "Could not save $($a.IPAddress) $($a.Hostname): $($_.Exception.Message)" 'ERROR' }
    }
}

# Phases saved so far for each address still being read (Windows machines only): IP -> @{ Phase; Asset; Merged }
$phaseState = @{}
$phaseClosed = New-Object 'System.Collections.Generic.HashSet[string]'   # finished or timed out: later hand-overs are ignored

# Saves a phase handed over by a job (phase 1 or 2). If an earlier phase was missed, its lists are saved now too.
function Save-Phase([string]$IP, $Handover) {
    if ($script:phaseClosed.Contains($IP)) { return }
    $st = $script:phaseState[$IP]
    $done = if ($st) { $st.Phase } else { 0 }
    if ($Handover.Phase -le $done) { return }
    $lists = Get-PhaseLists ($done + 1) $Handover.Phase
    if (-not $st) {
        $res = Add-LiveDevice ([pscustomobject]$Handover.R) $lists
        $script:phaseState[$IP] = @{ Phase = $Handover.Phase; Asset = $res.Asset; Merged = $res.Merged }
    } else {
        Update-LiveDevice $st ([pscustomobject]$Handover.R) $lists
        $st.Phase = $Handover.Phase
    }
}

# Takes every hand-over waiting from the jobs and saves it
function Save-WaitingPhases {
    if (-not $options.Phases) { return }
    $waiting = @{}
    [System.Threading.Monitor]::Enter($options.Phases.SyncRoot)
    try { foreach ($k in @($options.Phases.Keys)) { $waiting[$k] = $options.Phases[$k] }; $options.Phases.Clear() }
    finally { [System.Threading.Monitor]::Exit($options.Phases.SyncRoot) }
    foreach ($ip in $waiting.Keys) {
        try { Save-Phase $ip $waiting[$ip] } catch { Write-Log "$($ip): could not save phase $($waiting[$ip].Phase): $($_.Exception.Message)" 'WARN' }
    }
}

# Parallel scan. At most $MaxPerNetwork addresses per network (and $Threads overall) are in flight at once,
# so no network is flooded and a /16 doesn't load 65,000 jobs into memory.
$perNetLimit = if ($MaxPerNetwork -gt 0) { $MaxPerNetwork } else { $Threads }
$poolSize = [math]::Min($Threads, $perNetLimit * $networks.Count)
$pool = [runspacefactory]::CreateRunspacePool(1, $poolSize)
$pool.Open()
$running  = New-Object 'System.Collections.Generic.List[object]'
$timedOut = New-Object 'System.Collections.Generic.HashSet[string]'
$completed = 0
$nextReport = [math]::Max(1000, [int]($addresses.Count / 10))
$reportAt = $nextReport

while (@($networks | Where-Object { $_.Queue.Count -gt 0 }).Count -gt 0 -or $running.Count -gt 0) {
    # Top up each network to its limit, taking turns so every network keeps moving
    $started = $true
    while ($started -and $running.Count -lt $poolSize) {
        $started = $false
        foreach ($net in $networks) {
            if ($net.Queue.Count -eq 0 -or $net.Running -ge $perNetLimit -or $running.Count -ge $poolSize) { continue }
            $ip = $net.Queue.Dequeue()
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($HostScan).AddArgument($ip).AddArgument($options)
            $running.Add([pscustomobject]@{ IP = $ip; Net = $net; PS = $ps; Handle = $ps.BeginInvoke(); Started = [DateTime]::UtcNow })
            $net.Running++
            if ($net.Running -gt $net.Peak) { $net.Peak = $net.Running }
            $started = $true
        }
    }

    # Phases 1 and 2 of Windows machines still being read go to the database as soon as they arrive
    Save-WaitingPhases

    $finished = @($running | Where-Object { $_.Handle.IsCompleted })
    foreach ($j in $finished) {
        $out = @()
        try {
            $out = @($j.PS.EndInvoke($j.Handle))
            foreach ($e in $j.PS.Streams.Error) { Write-Log "$($j.IP): $e" 'WARN' }
        } catch { Write-Log "$($j.IP): $($_.Exception.Message)" 'WARN' }
        finally { $j.PS.Dispose() }
        # The job's result has everything, so a hand-over still waiting for this address is not needed
        [void]$phaseClosed.Add($j.IP)
        if ($options.Phases) { $options.Phases.Remove($j.IP) }
        $st = $phaseState[$j.IP]; $phaseState.Remove($j.IP)
        [void]$running.Remove($j)
        $j.Net.Running--
        $completed++
        foreach ($o in $out) {
            if ($o -and $o.Alive) {
                try {
                    if ($st) { Update-LiveDevice $st $o (Get-PhaseLists ($st.Phase + 1) 3) }   # phase 3 (and any phase missed)
                    else { [void](Add-LiveDevice $o) }                                         # everything in one go
                } catch { Write-Log "$($j.IP): could not process the result: $($_.Exception.Message)" 'WARN' }
            }
        }
    }

    # Watchdog: a machine whose WMI hangs must not stall the whole scan
    $now = [DateTime]::UtcNow
    foreach ($j in @($running | Where-Object { ($now - $_.Started).TotalSeconds -gt $HostTimeoutSec })) {
        try { [void]$j.PS.BeginStop($null, $null) } catch { }
        [void]$timedOut.Add($j.IP)
        [void]$running.Remove($j)
        $j.Net.Running--
        $completed++
        # Save any phase handed over just before the limit, then note on the device how far its read got
        Save-WaitingPhases
        [void]$phaseClosed.Add($j.IP)
        $st = $phaseState[$j.IP]; $phaseState.Remove($j.IP)
        if ($st) {
            $what = if ($st.Phase -ge 2) { 'phases 1 and 2 (core details, memory, disks, drives, monitors)' } else { 'phase 1 (core details)' }
            Write-Log "$($j.IP): no answer after $HostTimeoutSec seconds - $what had already been saved; the rest is skipped this time." 'WARN'
            if (-not $st.Merged) {
                $a = $st.Asset
                $a.WmiStatus = "OK (partly: stopped after $HostTimeoutSec seconds, after phase $($st.Phase) of 3$(if ($a.WmiStatus -match '^OK \(partly: (.*)\)$') { ' | ' + $Matches[1] }))"
                if ($a.WmiStatus.Length -gt 400) { $a.WmiStatus = $a.WmiStatus.Substring(0, 400) }
                if ($scanId -and -not $dbFailed) { try { [void](Save-Asset $a) } catch { Write-Log "$($j.IP): could not save its status: $($_.Exception.Message)" 'WARN' } }
            }
        }
        else { Write-Log "$($j.IP): no answer after $HostTimeoutSec seconds - skipped this time." 'WARN' }
    }

    Write-Progress -Activity 'Scanning network' -Status "$completed of $($addresses.Count) addresses" -PercentComplete ([int](100 * $completed / $addresses.Count))
    if ($completed -ge $reportAt) {
        $savedText = if ($scanId -and -not $dbFailed) { ", $saved saved to the database" } else { '' }
        Write-Log ("Progress: {0} of {1} addresses checked, {2} live so far{3}." -f $completed, $addresses.Count, $alive.Count, $savedText)
        $reportAt += $nextReport
    }
    if ($finished.Count -eq 0) { Start-Sleep -Milliseconds 200 }
}
Write-Progress -Activity 'Scanning network' -Completed
try { $pool.Close(); $pool.Dispose() } catch { }

Write-Log ("Found {0} live devices. Scan took {1:N0} seconds." -f $alive.Count, ((Get-Date) - $scriptStart).TotalSeconds)
foreach ($net in $networks) { Write-Log ("  {0}: {1} addresses, at most {2} scanned at once." -f $net.Name, $net.Total, $net.Peak) }

$cutShort    = @($final | Where-Object { $_.InventoryCollected -and "$($_.WmiStatus)" -like '*stopped after*' }).Count
$inventoried = @($final | Where-Object { $_.InventoryCollected }).Count - $cutShort
$wmiFailures = @($final | Where-Object { -not $_.InventoryCollected -and $_.WmiStatus })
Write-Log "$inventoried Windows machines read in full over WMI."
if ($cutShort -gt 0) { Write-Log "$cutShort Windows machines timed out part-way: the phases already read were saved, the rest was skipped (see log)." 'WARN' }
if ($wmiFailures.Count -gt 0) {
    Write-Log "$($wmiFailures.Count) Windows-looking machines could not be read over WMI (see log for details)." 'WARN'
    foreach ($f in $wmiFailures) { Add-Content -LiteralPath $LogFile -Value "    WMI failed $($f.IPAddress) $($f.DnsName): $($f.WmiStatus)" }
}
$staleDns = @($alive | Where-Object { $_.DnsMismatch })
if ($staleDns.Count -gt 0) {
    Write-Log "$($staleDns.Count) devices have a DNS name that points to a different IP (stale DNS records - see log). They were read by IP instead." 'WARN'
    foreach ($s in $staleDns) { Add-Content -LiteralPath $LogFile -Value "    Stale DNS $($s.IPAddress): $($s.DnsMismatch)" }
}
$partial = @($final | Where-Object { $_.WmiStatus -like 'OK (partly*' })
foreach ($f in $partial) { Add-Content -LiteralPath $LogFile -Value "    Partial detail $($f.IPAddress) $($f.Hostname): $($f.WmiStatus)" }

# CSV copy (one row per device)
$csvPath = Join-Path $CsvFolder "AssetAudit-$stamp.csv"
$final | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
Write-Log "CSV written to $csvPath"

# Without a database, also write all the detail (memory, disks, monitors, software, power events) to JSON
if ($NoDatabase) {
    $jsonPath = Join-Path $CsvFolder "AssetAudit-Detail-$stamp.json"
    $dump = foreach ($a in $final) { $dv = $detailByIP[$a.IPAddress]; [ordered]@{ Asset = $a; Detail = $dv.Detail; Firewall = $dv.Firewall; Wifi = $dv.Wifi } }
    ConvertTo-Json -InputObject @($dump) -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Log "Detail written to $jsonPath"
}

# Close the scan record: mark addresses that did not answer as offline
$exitCode = 0
if ($dbFailed) { $exitCode = 1 }
elseif (-not $NoDatabase) {
    try {
        # Addresses whose scan timed out are left out, so they are not wrongly marked offline
        $probed = @($addresses | Where-Object { -not $timedOut.Contains($_) })
        [void](Invoke-Db { Invoke-SqlProc (Get-Db) 'dbo.usp_FinishScan' ([ordered]@{
            ScanId = $scanId; ProbedIPs = ($probed -join ','); HostsProbed = $addresses.Count
            HostsFound = $final.Count; NewAssets = $newCount; Inventoried = $inventoried
            KeepHistoryDays = $KeepHistoryDays; Status = $(if ($saveErrors) { 'Completed, errors' } else { 'Completed' })
        }) })
        if ($saveErrors) { Write-Log "$saveErrors devices could not be saved to the database (see the errors above)." 'ERROR'; $exitCode = 1 }
        Write-Log "Saved $saved assets to SQL ($newCount new, $events new power events, $firewalls firewalls and $aps Wi-Fi access points in detail). Scan ID $scanId."
        # Unknown devices: answered on the network but could not be read over WMI or SNMP
        try {
            $uq = (Get-Db).CreateCommand()
            $uq.CommandText = "SELECT AccessState, IPAddress, CASE WHEN ReviewStatus = N'New' THEN 1 ELSE 0 END AS IsNew FROM dbo.vw_UnknownDevices WHERE LastScanId = @ScanId AND ReviewStatus NOT IN (N'Approved', N'Removed') ORDER BY IPAddress"
            [void]$uq.Parameters.AddWithValue('@ScanId', $scanId)
            $ut = New-Object System.Data.DataTable; $ut.Load($uq.ExecuteReader())
            $never = @($ut.Rows | Where-Object { $_.AccessState -eq 'Never identified' })
            $lost  = @($ut.Rows | Where-Object { $_.AccessState -eq 'Access lost' })
            if ($never.Count) { Write-Log "$($never.Count) unknown devices (answer on the network, no WMI or SNMP access), $(@($never | Where-Object { $_.IsNew -eq 1 }).Count) not yet reviewed: $(($never | Select-Object -First 25 | ForEach-Object { $_.IPAddress }) -join ', ')$(if ($never.Count -gt 25) { ' ...' })" 'WARN' }
            if ($lost.Count)  { Write-Log "$($lost.Count) known devices could not be read this time: $(($lost | Select-Object -First 25 | ForEach-Object { $_.IPAddress }) -join ', ')" 'WARN' }
            if (-not $never.Count -and -not $lost.Count) { Write-Log 'No unknown devices in this scan.' }
        } catch { Write-Log "Could not list unknown devices: $($_.Exception.Message)" 'WARN' }
    }
    catch {
        Write-Log "Database error: $($_.Exception.Message)" 'ERROR'
        Write-Log 'The devices were saved as they were read; only the end-of-scan step (marking missing devices offline) failed.' 'WARN'
        $exitCode = 1
    }
    finally { if ($conn) { $conn.Close() } }
}

# Summary
Write-Host ''
Write-Host 'Devices found by type:' -ForegroundColor Cyan
$final | Group-Object DeviceType | Sort-Object Count -Descending |
    Format-Table @{ n = 'Device type'; e = { $_.Name } }, Count -AutoSize | Out-Host

# Old logs and exports are deleted by Invoke-Cleanup.ps1 (its own daily task), using KeepLogDays.

Write-Log ("Finished in {0:N0} seconds." -f ((Get-Date) - $scriptStart).TotalSeconds)
exit $exitCode

#endregion
