/* Handy queries for the asset inventory. Run in SSMS against the AssetInventory database. */
USE [AssetInventory];
GO

/* ---------------------------------------------------------------- Inventory */

-- Everything, newest activity first
SELECT * FROM dbo.vw_AssetInventory ORDER BY LastSeen DESC;

-- How many of each device type
SELECT * FROM dbo.vw_AssetCountByType ORDER BY Total DESC;

-- New devices found in the last 7 days
SELECT * FROM dbo.vw_AssetInventory WHERE FirstSeen >= DATEADD(DAY, -7, SYSDATETIME()) ORDER BY FirstSeen DESC;

-- Devices not seen for 30+ days (retired, lost, or switched off)
SELECT * FROM dbo.vw_AssetInventory WHERE DaysSinceSeen >= 30 ORDER BY DaysSinceSeen DESC;

-- Windows machines that answer but can't be read over WMI, and why
SELECT Hostname, IPAddress, WmiStatus, LastSeen FROM dbo.vw_AssetInventory
WHERE WmiStatus IS NOT NULL AND WmiStatus NOT LIKE 'OK%' ORDER BY Hostname;

/* ---------------------------------------------------------------- Memory */

-- RAM per machine, with free slots (good for upgrade planning)
SELECT Hostname, IPAddress, RAMGB, MemorySlotsUsed, MemorySlotsTotal,
       MemorySlotsTotal - MemorySlotsUsed AS FreeSlots, MaxMemoryGB
FROM dbo.vw_AssetInventory WHERE RAMGB IS NOT NULL ORDER BY RAMGB;

-- Every memory module
SELECT * FROM dbo.vw_MemoryModules ORDER BY Hostname, Bank, Slot;

-- Machines with 8 GB or less
SELECT Hostname, IPAddress, Model, RAMGB, LoggedOnUser FROM dbo.vw_AssetInventory WHERE RAMGB <= 8 ORDER BY RAMGB;

/* ---------------------------------------------------------------- Disks and space */

-- Space on every drive, fullest first
SELECT * FROM dbo.vw_DiskSpace ORDER BY PercentFree;

-- Drives with less than 10% free
SELECT * FROM dbo.vw_DiskSpace WHERE SpaceStatus = 'Low' ORDER BY PercentFree;

-- Physical disks: SSD or HDD, NVMe or SATA, health
SELECT * FROM dbo.vw_PhysicalDisks ORDER BY Hostname, DiskNumber;

-- Machines still running on a spinning hard disk
SELECT DISTINCT Hostname, IPAddress, Model, SizeGB FROM dbo.vw_PhysicalDisks WHERE MediaType = 'HDD' ORDER BY Hostname;

-- Disks not reporting Healthy
SELECT * FROM dbo.vw_PhysicalDisks WHERE HealthStatus NOT IN ('Healthy') ORDER BY Hostname;

-- Free space on C: over the last 90 days for one machine (for a trend chart)
SELECT h.RecordedAt, h.DriveLetter, h.SizeGB, h.FreeGB
FROM dbo.AssetVolumeHistory AS h JOIN dbo.Asset AS a ON a.AssetId = h.AssetId
WHERE a.Hostname = N'PC-NAME-HERE' AND h.DriveLetter = 'C:' AND h.RecordedAt >= DATEADD(DAY, -90, SYSDATETIME())
ORDER BY h.RecordedAt;

/* ---------------------------------------------------------------- Monitors */

-- Every external monitor, by user
SELECT * FROM dbo.vw_Monitors WHERE ISNULL(IsInternal, 0) = 0 ORDER BY Hostname;

-- Count of monitors by make and model
SELECT Manufacturer, Model, COUNT(*) AS Monitors
FROM dbo.vw_Monitors WHERE ISNULL(IsInternal, 0) = 0
GROUP BY Manufacturer, Model ORDER BY Monitors DESC;

-- Monitors older than 6 years
SELECT * FROM dbo.vw_Monitors WHERE ManufactureYear <= YEAR(SYSDATETIME()) - 6 ORDER BY ManufactureYear;

/* ---------------------------------------------------------------- Uptime and power */

-- Uptime, last restart, last shutdown, sleep and wake per machine
SELECT * FROM dbo.vw_AssetPowerSummary WHERE LastBootTime IS NOT NULL ORDER BY UptimeDays DESC;

-- Machines not restarted for 30+ days (often missing Windows updates)
SELECT Hostname, IPAddress, LastBootTime, UptimeDays, LastStartup, LastStartupType
FROM dbo.vw_AssetPowerSummary WHERE UptimeDays >= 30 ORDER BY UptimeDays DESC;

-- Full power timeline for one machine
SELECT EventTime, EventType, UserName, Detail FROM dbo.vw_PowerEvents
WHERE Hostname = N'PC-NAME-HERE' ORDER BY EventTime DESC;

-- Who shut down or restarted machines in the last 7 days
SELECT EventTime, Hostname, UserName, Detail FROM dbo.vw_PowerEvents
WHERE EventType = N'Shutdown requested' AND EventTime >= DATEADD(DAY, -7, SYSDATETIME()) ORDER BY EventTime DESC;

-- Crashes and power losses in the last 30 days
SELECT EventTime, Hostname, EventType, Detail FROM dbo.vw_PowerEvents
WHERE EventType IN (N'Unexpected shutdown', N'Crash / power loss') AND EventTime >= DATEADD(DAY, -30, SYSDATETIME())
ORDER BY EventTime DESC;

-- Machines left on overnight last night (no sleep or shutdown between 20:00 and 06:00)
SELECT a.Hostname, a.IPAddress, a.LoggedOnUser
FROM dbo.Asset AS a
WHERE a.LastInventoryTime >= CAST(CAST(SYSDATETIME() AS DATE) AS DATETIME2(0))
  AND a.DeviceType IN (N'Desktop', N'Laptop')
  AND NOT EXISTS (SELECT 1 FROM dbo.AssetPowerEvent AS e
                  WHERE e.AssetId = a.AssetId
                    AND e.EventType IN (N'Shutdown', N'Sleep', N'Modern Standby entered')
                    AND e.EventTime BETWEEN DATEADD(HOUR, -4, CAST(CAST(SYSDATETIME() AS DATE) AS DATETIME2(0)))
                                        AND DATEADD(HOUR,  6, CAST(CAST(SYSDATETIME() AS DATE) AS DATETIME2(0))))
ORDER BY a.Hostname;

/* ---------------------------------------------------------------- Software */

-- Every install of a product
SELECT * FROM dbo.vw_InstalledSoftware WHERE Name LIKE N'%Chrome%' ORDER BY Hostname;

-- How many machines have each product
SELECT Name, COUNT(DISTINCT AssetId) AS Machines, COUNT(DISTINCT Version) AS Versions
FROM dbo.vw_InstalledSoftware GROUP BY Name ORDER BY Machines DESC;

/* ---------------------------------------------------------------- Changes and scans */

-- Hardware, OS, monitor and software changes in the last 30 days
SELECT * FROM dbo.vw_RecentChanges WHERE ChangedAt >= DATEADD(DAY, -30, SYSDATETIME()) ORDER BY ChangedAt DESC;

-- Windows versions in use
SELECT OperatingSystem, OSVersion, COUNT(*) AS Machines
FROM dbo.Asset WHERE OperatingSystem IS NOT NULL
GROUP BY OperatingSystem, OSVersion ORDER BY Machines DESC;

-- Scan history
SELECT TOP (30) * FROM dbo.ScanRun ORDER BY ScanId DESC;

/* ---------------------------------------------------------------- Your own details */

-- Fix a wrong device type by hand and stop the scanner changing it
-- UPDATE dbo.Asset SET DeviceType = N'Printer', DeviceTypeLocked = 1 WHERE AssetId = 123;

-- Record your own details (the scanner never overwrites these columns)
-- UPDATE dbo.Asset SET AssetTag = N'IT-00042', Location = N'Head office, 2nd floor', AssignedTo = N'J. Smith' WHERE AssetId = 123;
