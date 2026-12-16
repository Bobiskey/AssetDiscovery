# Asset Discovery

Agentless network asset inventory for Windows networks. A daily scan finds every device on your networks and records it in SQL Server:

- **Windows PCs and servers** (over WMI): hardware, memory, disks, monitors, installed software, users, uptime, restarts and sleep.
- **Network devices** (over SNMP): switches, firewalls, Wi-Fi access points and printers.
- **Everything else** that answers: phones, cameras, appliances. These are identified by MAC address maker, web page, certificate and open ports, and listed as unknown devices for you to review.

You see it on a web site (Windows sign-in, with per-area permissions) and, optionally, in paginated reports on SQL Server Reporting Services or Power BI Report Server.

## Screenshots

These show the web site with made-up example data.

| | |
|---|---|
| ![Dashboard](images/1-home.png) Dashboard | ![Asset Inventory](images/2-asset-inventory.png) Asset Inventory |
| ![Device Hardware](images/3-device-hardware.png) Device Hardware | ![Activity and Uptime](images/4-activity-uptime.png) Activity and Uptime |
| ![Installed Software](images/5-installed-software.png) Installed Software | ![Firewall](images/6-firewall.png) Firewall |
| ![Wi-Fi Access Points](images/7-wifi.png) Wi-Fi Access Points | ![Unknown Devices](images/8-unknown-devices.png) Unknown Devices |
| ![Manage Access](images/9-manage-access.png) Manage Access | ![Scan Settings](images/10-scan-settings.png) Scan Settings |
| ![Unseen Devices](images/11-unseen-devices.png) Unseen Devices | |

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
- **How many days to keep log files and CSV exports** (default 7). Older ones are deleted every day; 0 keeps everything.
- **How many days a device can go unseen** before it is listed on the Unseen Devices page (default 90).
- **How many days to keep database backups** (default 7). Only asked when SQL Server is on this machine.
- **The web site:** its name, port (default 8080), and the site administrator.
- **The report server URL and folder**, if you want the reports.

### What it sets up

- **Permissions on this folder:** only administrators, SYSTEM and the scan account can read it. The Web folder can also be read by signed-in users, which IIS needs.
- **The database**, with SQL logins:
  - The scan account can read, write and back up the database.
  - The web site can read, save edits and reviews, queue rescans and delete devices, only through procedures made for each. It uses its own IIS account, or this computer's account if SQL is on another server.
- **`config.json`** (the settings) and the web site's connection string.
- **The IIS site:** its own application pool, Windows Authentication only, and a Windows Firewall rule for the port.
- **Scheduled tasks:**
  - *Asset Discovery - Daily scan*
  - *Asset Discovery - MAC vendor list*, which updates the maker list every 4 weeks.
  - *Asset Discovery - Rescan requests*, which runs every minute and scans any device someone has asked to rescan on the web site. It ends at once when nothing is queued.
  - *Asset Discovery - Clean up*, which runs daily at 06:00 and deletes log files, CSV exports and database backups older than the number of days you chose. The newest backup is always kept.
  - *Asset Discovery - Database backup*, which backs the database up every day at 21:00 to the `dbBackups` folder. SQL Server Express has no SQL Server Agent to schedule backups, so this task does it. It is only set up when SQL Server is on this machine; with SQL on another server, back the database up there.
- **The `dbBackups` folder**, which SQL Server's service account may write to.
- **Optionally, the reports.** They read the database as the scan account.

No passwords are saved in the folder. The scan account's password is held by Windows for the scheduled tasks, and, if reports are added, by the report server.

Run the installer again at any time to change answers, or after moving the folder.

## Using it

- **Web site:** `http://<this machine>:<port>/`.
  - The site administrator sees every page and gives others access on the **Access** page.
  - Access is granted per area: Asset Inventory, Device Hardware, Activity and Uptime, Device Edit, Firewall, Wi-Fi, Unknown Devices and Manage access.
  - **Device Edit** lets people:
    - correct make, model, serial number, firmware and asset tag on Asset Inventory;
    - **delete** a device that has gone for good, or a monitor no longer used, with the bin at the end of its row. They are asked first. Its history goes with it, and the deletion is recorded in `dbo.AssetDeleted` with who did it. A device still on the network comes back as new at the next scan;
    - see **Unseen Devices**: the devices and monitors the scan has not seen for `UnseenDays` days (default 90), with the same pen, save and bin as Asset Inventory, to tidy up what has gone. Nothing is deleted automatically;
    - approve unknown devices;
    - **Rescan** a device on Unknown Devices, for example after you enable SNMP or WMI on it. The scan of that device alone starts within a minute, as the scan account, and its result shows under the device.
  - **Manage access** lets people give others access, on the Access page, and change the scan settings (`config.json`) on the Scan Settings page.
- **Logs:** each scan writes a log to `Logs` and a CSV of every device to `Exports`. They are kept for `KeepLogDays` days (set during setup), then deleted by the clean-up task. Run `.\Invoke-Cleanup.ps1 -WhatIf` to see what it would delete, and check `Logs\Cleanup-yyyyMMdd.log` (one per day, deleted with the other old logs) for what it has deleted.
- **Database backups:** one a day, `dbBackups\<database>-yyyyMMdd-HHmmss.bak`. Each is a full `COPY_ONLY` backup with checksums, so it doesn't change what any other backup software takes next. Each run is logged in `Logs\DbBackup-yyyyMMdd.log`. To back up now, start the *Asset Discovery - Database backup* task or run `.\Invoke-DbBackup.ps1`. To restore, use SQL Server Management Studio (*Restore Database* > *Device*), or `RESTORE DATABASE ... FROM DISK = '...' WITH REPLACE`. Copy the backups off this machine too if it isn't otherwise backed up.
- **Run a scan now:** start the *Asset Discovery - Daily scan* task, or run `.\Invoke-AssetAudit.ps1` in an administrator window.
- **Scan a single address or a small range:** `.\Invoke-AssetAudit.ps1 -Targets 192.168.1.20`
- **Review an unknown device from the command line:** `.\Set-DeviceReview.ps1 -IPAddress 192.168.1.23 -Status Approved -Notes "..."`
- **Example queries:** `Reports.sql` has queries to run in SQL Server Management Studio.

## Building a new install folder

`Build-Package.ps1` makes a clean copy of Asset Discovery in a folder you choose, ready to copy to another machine and install there with `AssetDiscoveryInstall.ps1`:

```powershell
.\Build-Package.ps1 -Path D:\Packages\AssetDiscovery
```

You can run it from any copy, including one that is installed and in use. The new folder gets everything needed to run, and nothing specific to the copy it came from:

- **Settings:** `config.json` keeps the tuning (ports, timeouts, what to scan), but has no networks, DNS servers, saved logins or ARP routers, and only the `public` SNMP community.
- **Web site:** the connection string goes back to the default.
- **Database:** the web site administrator becomes a placeholder that the installer fills in.
- **Left out:** logs, exports, database backups, saved logins (`*.cred.xml`) and built reports.
- **Copied as they are:** the screenshots in `images`.

It then searches every file it copied. The build fails, saying which file, if any of these turn up:

- the SNMP community names or DNS servers from this copy's settings
- this computer's name or Windows domain, or the folder the copy is in
- any line of an optional `sanitize-terms.txt` next to the script, for your own names and addresses (this file is never copied)

| Parameter | Meaning |
|---|---|
| `-Path` | The folder to build in. It is created if needed, and must be outside the folder you run from. |
| `-Force` | Build even if the folder holds other files, or has been installed from (it has a `Logs` folder). |

A folder that already holds a package is refreshed without `-Force`.

## Making devices readable

- **Windows machines:** the scan account must be a local administrator on them. Their firewall must allow WMI from this machine; the Group Policy rule "Windows Management Instrumentation (WMI-In)" is enough. If WinRM is enabled, it is used too.
- **Switches, firewalls, access points and printers:** enable SNMP (v2c, read-only) with one of the community names you gave, and allow this machine.
- **Other networks** (routed subnets): MAC addresses are read from the router's or firewall's ARP table over SNMP. By default that's this machine's default gateway; set `ArpRouters` in `config.json` for others.

## Settings (`config.json`)

Most settings can be changed on the web site's **Scan Settings** page (Manage access only):
- Each value is checked before saving, and each change is logged with who made it.
- SNMP community names are shown and can be edited; the change log records only how many there are.
- File, folder and database settings are shown but only changed on the server.

Set by the installer:
- `Targets`
- `SnmpCommunities`
- `DnsServers`
- `SqlServer`
- `Database`
- `KeepLogDays`: days to keep log files and CSV / JSON exports (0 keeps everything)
- `KeepBackupDays`: days to keep database backups (0 keeps them all; the newest is always kept)
- `UnseenDays`: days without being seen before a device is listed on Unseen Devices (default 90)
- `BackupFolder`: where backups go (`dbBackups`)

Other settings you can change:

| Setting | Meaning |
|---|---|
| `TcpPorts` | Ports probed to find and classify devices |
| `MaxPerNetwork`, `Threads` | How many addresses are scanned at once, per network and overall |
| `PingTimeoutMs`, `TcpTimeoutMs`, `SnmpTimeoutMs`, `DnsTimeoutMs`, `WmiTimeoutSec` | Timeouts |
| `EnableSnmp`, `EnableWmi`, `EnableDns`, `EnableSoftware`, `EnablePowerEvents` | Turn parts of the scan on or off |
| `ExcludeTargets` | Addresses or ranges never to scan |
| `ArpRouters` | Routers or firewalls to read MAC addresses from |
| `KeepHistoryDays` | How long power events and drive-space history are kept in the database |
