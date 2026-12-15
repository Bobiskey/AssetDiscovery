# Asset Discovery

Agentless network asset inventory for Windows networks. A daily scan finds every device on your networks and records it in SQL Server:

- **Windows PCs and servers** (over WMI): hardware, memory, disks, monitors, installed software, users, uptime, restarts and sleep.
- **Network devices** (over SNMP): switches, firewalls, Wi-Fi access points and printers.
- **Everything else** that answers: phones, cameras, appliances. These are identified by MAC address maker, web page, certificate and open ports, and listed as unknown devices for you to review.

You see it on a web site (Windows sign-in, with per-area permissions) and, optionally, in paginated reports on SQL Server Reporting Services or Power BI Report Server.

## Install

1. Copy this folder to the machine that will run it, anywhere you like, for example `D:\AssetDiscovery`. Everything runs from this folder.
2. Open **Windows PowerShell as administrator** (not PowerShell 7) and run:
   ```powershell
   cd D:\AssetDiscovery
   .\AssetDiscoveryInstall.ps1
   ```
3. Answer the questions, check the summary, and confirm.

The installer first checks what is needed. If anything required is missing, it stops and says what to install:

| Needed | Why | If missing |
|---|---|---|
| Windows Server 2016+ or Windows 10/11, Windows PowerShell 5.1, .NET Framework 4.8 | Runs the scan and the web site | Install .NET 4.8 |
| **IIS** with ASP.NET 4.8, Windows Authentication and the IIS management scripts | The web site | The installer prints the exact command to add them |
| **SQL Server 2017 or later**, on this machine or another | The database | **SQL Server Express** is free and is enough: https://www.microsoft.com/sql-server/sql-server-downloads |
| SQL Server Reporting Services or Power BI Report Server (optional) | The reports | Not needed; the installer only offers the reports when it finds one, or when you say one exists elsewhere |

You need to be sysadmin on the SQL Server; or, during setup, give a SQL login that is.

To only run the checks: `.\AssetDiscoveryInstall.ps1 -CheckOnly`

### What it asks

- **Networks to scan.** It suggests this machine's own networks.
- **SNMP community names** (read-only).
- **Extra DNS servers.** This machine's own DNS servers are always used as well.
- **SQL Server and database name.**
- **The account the daily scan runs as.** Use a domain service account that is a local administrator on your Windows machines, so they can be read in detail.
- **The time of the daily scan.** Daytime is best, when PCs are on.
- **The web site:** its name, port (default 8080), and the site administrator.
- **The report server URL and folder**, if you want the reports.

### What it sets up

- **Permissions on this folder:** only administrators, SYSTEM and the scan account can read it. The Web folder can also be read by signed-in users, which IIS needs.
- **The database**, with SQL logins:
  - The scan account can read and write.
  - The web site can read, and save edits and reviews. It uses its own IIS account, or this computer's account if SQL is on another server.
- **`config.json`** (the settings) and the web site's connection string.
- **The IIS site:** its own application pool, Windows Authentication only, and a Windows Firewall rule for the port.
- **Scheduled tasks:**
  - *Asset Discovery - Daily scan*
  - *Asset Discovery - MAC vendor list*, which updates the maker list every 4 weeks.
- **Optionally, the reports.** They read the database as the scan account.

No passwords are saved in the folder. The scan account's password is held by Windows for the scheduled tasks, and, if reports are added, by the report server.

Run the installer again at any time to change answers, or after moving the folder.

## Using it

- **Web site:** `http://<this machine>:<port>/`.
  - The site administrator sees every page and gives others access on the **Access** page.
  - Access is granted per area: Asset Inventory, Device Hardware, Activity and Uptime, Device Edit, Firewall, Wi-Fi, Unknown Devices and Manage access.
  - **Device Edit** lets people correct make, model, serial number, firmware and asset tag, and approve unknown devices.
- **Logs:** each scan writes a log to `Logs` and a CSV of every device to `Exports`.
- **Run a scan now:** start the *Asset Discovery - Daily scan* task, or run `.\Invoke-AssetAudit.ps1` in an administrator window.
- **Scan a single address or a small range:** `.\Invoke-AssetAudit.ps1 -Targets 192.168.1.20`
- **Review an unknown device from the command line:** `.\Set-DeviceReview.ps1 -IPAddress 192.168.1.23 -Status Approved -Notes "..."`
- **Example queries:** `Reports.sql` has queries to run in SQL Server Management Studio.

## Making devices readable

- **Windows machines:** the scan account must be a local administrator on them. Their firewall must allow WMI from this machine; the Group Policy rule "Windows Management Instrumentation (WMI-In)" is enough. If WinRM is enabled, it is used too.
- **Switches, firewalls, access points and printers:** enable SNMP (v2c, read-only) with one of the community names you gave, and allow this machine.
- **Other networks** (routed subnets): MAC addresses are read from the router's or firewall's ARP table over SNMP. By default that's this machine's default gateway; set `ArpRouters` in `config.json` for others.

## Settings (`config.json`)

Set by the installer:
- `Targets`
- `SnmpCommunities`
- `DnsServers`
- `SqlServer`
- `Database`

Other settings you can change:

| Setting | Meaning |
|---|---|
| `TcpPorts` | Ports probed to find and classify devices |
| `MaxPerNetwork`, `Threads` | How many addresses are scanned at once, per network and overall |
| `PingTimeoutMs`, `TcpTimeoutMs`, `SnmpTimeoutMs`, `DnsTimeoutMs`, `WmiTimeoutSec` | Timeouts |
| `EnableSnmp`, `EnableWmi`, `EnableDns`, `EnableSoftware`, `EnablePowerEvents` | Turn parts of the scan on or off |
| `ExcludeTargets` | Addresses or ranges never to scan |
| `ArpRouters` | Routers or firewalls to read MAC addresses from |
| `KeepHistoryDays`, `KeepLogDays` | How long history and logs are kept |
