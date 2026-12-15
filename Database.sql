/*
    Asset Audit - database schema
    Combines network discovery (every device on the network) with a full Windows inventory:
    memory modules, monitors, physical disks, drive space, installed software, uptime and
    power history (start-ups, shutdowns, crashes, sleep and wake).

    Requires SQL Server 2016 SP1 or later (uses OPENJSON and CREATE OR ALTER).
    Install.ps1 runs this script for you. You can also run it yourself in SSMS.
    To use a different database name, replace every [AssetInventory] and N'AssetInventory'.
    Safe to re-run: it only creates objects that are missing and refreshes the procedures/views.
*/

IF DB_ID(N'AssetInventory') IS NULL
    CREATE DATABASE [AssetInventory];
GO

USE [AssetInventory];
GO

/* ================================================================ Tables */

IF OBJECT_ID(N'dbo.ScanRun', N'U') IS NULL
CREATE TABLE dbo.ScanRun (
    ScanId       INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ScanRun PRIMARY KEY,
    StartedAt    DATETIME2(0)  NOT NULL CONSTRAINT DF_ScanRun_StartedAt DEFAULT SYSDATETIME(),
    FinishedAt   DATETIME2(0)  NULL,
    ScannedFrom  NVARCHAR(128) NULL,
    Targets      NVARCHAR(MAX) NULL,
    HostsProbed  INT           NULL,
    HostsFound   INT           NULL,
    NewAssets    INT           NULL,
    Inventoried  INT           NULL,   -- Windows machines read in full over WMI
    Status       NVARCHAR(20)  NOT NULL CONSTRAINT DF_ScanRun_Status DEFAULT N'Running'
);
GO

/* One row per device. */
IF OBJECT_ID(N'dbo.Asset', N'U') IS NULL
CREATE TABLE dbo.Asset (
    AssetId               INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Asset PRIMARY KEY,
    IPAddress             VARCHAR(45)    NOT NULL,
    AdditionalIPs         VARCHAR(400)   NULL,
    MACAddress            VARCHAR(17)    NULL,
    Hostname              NVARCHAR(255)  NULL,
    DnsName               NVARCHAR(255)  NULL,
    DeviceType            NVARCHAR(50)   NULL,
    DeviceTypeLocked      BIT            NOT NULL CONSTRAINT DF_Asset_DeviceTypeLocked DEFAULT 0,
    MacVendor             NVARCHAR(255)  NULL,
    Manufacturer          NVARCHAR(255)  NULL,
    Model                 NVARCHAR(255)  NULL,
    SerialNumber          NVARCHAR(128)  NULL,
    SystemUUID            VARCHAR(64)    NULL,
    OperatingSystem       NVARCHAR(255)  NULL,
    OSVersion             NVARCHAR(100)  NULL,
    OSArchitecture        NVARCHAR(20)   NULL,
    OSInstallDate         DATETIME2(0)   NULL,
    Domain                NVARCHAR(255)  NULL,
    LoggedOnUser          NVARCHAR(255)  NULL,   -- everyone logged on at the last scan (console and Remote Desktop)
    LastLoggedOnUser      NVARCHAR(255)  NULL,   -- most recent user, kept even when nobody is logged on
    CPU                   NVARCHAR(255)  NULL,
    CPUCores              INT            NULL,
    CPULogicalProcessors  INT            NULL,
    RAMGB                 DECIMAL(10,2)  NULL,
    MemorySlotsTotal      INT            NULL,
    MemorySlotsUsed       INT            NULL,
    MaxMemoryGB           DECIMAL(10,2)  NULL,
    DiskTotalGB           DECIMAL(12,2)  NULL,   -- all local fixed drives added together
    DiskFreeGB            DECIMAL(12,2)  NULL,
    DiskUsedGB            AS (DiskTotalGB - DiskFreeGB),
    MonitorCount          INT            NULL,   -- external monitors (not a laptop's own screen)
    BiosVersion           NVARCHAR(255)  NULL,
    BiosReleaseDate       DATE           NULL,
    BaseBoardManufacturer NVARCHAR(255)  NULL,
    BaseBoardProduct      NVARCHAR(255)  NULL,
    BaseBoardSerial       NVARCHAR(128)  NULL,
    LastBootTime          DATETIME2(0)   NULL,   -- as Windows reports it (see README about Fast Startup)
    IsVirtual             BIT            NULL,
    SnmpSysName           NVARCHAR(255)  NULL,
    SnmpSysDescr          NVARCHAR(1024) NULL,
    SnmpSysObjectId       VARCHAR(255)   NULL,
    SnmpLocation          NVARCHAR(255)  NULL,
    OpenPorts             VARCHAR(400)   NULL,
    DiscoveryMethods      VARCHAR(100)   NULL,
    WmiStatus             NVARCHAR(400)  NULL,   -- 'OK' or why the last WMI read failed
    IsOnline              BIT            NOT NULL CONSTRAINT DF_Asset_IsOnline  DEFAULT 1,
    FirstSeen             DATETIME2(0)   NOT NULL CONSTRAINT DF_Asset_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen              DATETIME2(0)   NOT NULL CONSTRAINT DF_Asset_LastSeen  DEFAULT SYSDATETIME(),
    LastInventoryTime     DATETIME2(0)   NULL,   -- last time full WMI detail was read
    LastScanId            INT            NULL,

    -- Your own fields. The scanner never writes to these.
    AssetTag         NVARCHAR(50)   NULL,
    Location         NVARCHAR(255)  NULL,
    AssignedTo       NVARCHAR(255)  NULL,
    PurchaseDate     DATE           NULL,
    WarrantyExpires  DATE           NULL,
    Notes            NVARCHAR(MAX)  NULL
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Asset_IPAddress' AND object_id = OBJECT_ID(N'dbo.Asset'))
    CREATE INDEX IX_Asset_IPAddress ON dbo.Asset (IPAddress);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Asset_MACAddress' AND object_id = OBJECT_ID(N'dbo.Asset'))
    CREATE INDEX IX_Asset_MACAddress ON dbo.Asset (MACAddress) WHERE MACAddress IS NOT NULL;
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Asset_SerialNumber' AND object_id = OBJECT_ID(N'dbo.Asset'))
    CREATE INDEX IX_Asset_SerialNumber ON dbo.Asset (SerialNumber) WHERE SerialNumber IS NOT NULL;
GO

/* Fields corrected by hand on the web site (Device Edit), as |Manufacturer|Model|SerialNumber|BiosVersion|.
   The scan never overwrites these; clearing the value on the web site hands the field back to the scan. */
IF COL_LENGTH(N'dbo.Asset', N'ManualFields') IS NULL
    ALTER TABLE dbo.Asset ADD ManualFields NVARCHAR(200) NULL;
GO

/* When a running scan last saved a device (devices are saved as they are read). */
IF COL_LENGTH(N'dbo.ScanRun', N'LastProgressAt') IS NULL
    ALTER TABLE dbo.ScanRun ADD LastProgressAt DATETIME2(0) NULL;
GO

/* Review of unknown devices (devices that answer on the network but cannot be read over WMI or SNMP).
   Your own fields: the scanner never writes to these. Set them with Set-DeviceReview.ps1 or dbo.usp_SetDeviceReview. */
IF COL_LENGTH(N'dbo.Asset', N'ReviewStatus') IS NULL
    ALTER TABLE dbo.Asset ADD ReviewStatus NVARCHAR(30)   NULL,   -- NULL = New, or Investigating / Approved / Removed
                              ReviewNotes  NVARCHAR(1000) NULL,
                              ReviewedBy   NVARCHAR(128)  NULL,
                              ReviewedAt   DATETIME2(0)   NULL;
GO
/* History of changes: key fields, plus memory / disks / monitors / drives / software added or removed. */
IF OBJECT_ID(N'dbo.AssetChange', N'U') IS NULL
CREATE TABLE dbo.AssetChange (
    ChangeId   BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetChange PRIMARY KEY,
    AssetId    INT            NOT NULL CONSTRAINT FK_AssetChange_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ScanId     INT            NULL,
    ChangedAt  DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetChange_ChangedAt DEFAULT SYSDATETIME(),
    FieldName  NVARCHAR(50)   NOT NULL,
    OldValue   NVARCHAR(1024) NULL,
    NewValue   NVARCHAR(1024) NULL
);
GO
/* Who made a change by hand on the web site (NULL = the scan). */
IF COL_LENGTH(N'dbo.AssetChange', N'ChangedBy') IS NULL
    ALTER TABLE dbo.AssetChange ADD ChangedBy NVARCHAR(256) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AssetChange_AssetId' AND object_id = OBJECT_ID(N'dbo.AssetChange'))
    CREATE INDEX IX_AssetChange_AssetId ON dbo.AssetChange (AssetId, ChangedAt);
GO

/*
    Component tables. Each row is one item on one asset. ItemKey identifies the item between scans.
    Items that disappear are kept with IsPresent = 0, so you can see what was removed and when.
*/
IF OBJECT_ID(N'dbo.AssetMemory', N'U') IS NULL
CREATE TABLE dbo.AssetMemory (
    MemoryId           INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetMemory PRIMARY KEY,
    AssetId            INT            NOT NULL CONSTRAINT FK_AssetMemory_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ItemKey            NVARCHAR(450)  NOT NULL,
    Bank               NVARCHAR(100)  NULL,
    Slot               NVARCHAR(100)  NULL,
    CapacityGB         DECIMAL(10,2)  NULL,
    SpeedMHz           INT            NULL,
    ConfiguredSpeedMHz INT            NULL,
    MemoryType         NVARCHAR(30)   NULL,
    FormFactor         NVARCHAR(30)   NULL,
    Manufacturer       NVARCHAR(100)  NULL,
    PartNumber         NVARCHAR(100)  NULL,
    SerialNumber       NVARCHAR(100)  NULL,
    IsPresent          BIT            NOT NULL CONSTRAINT DF_AssetMemory_IsPresent DEFAULT 1,
    FirstSeen          DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetMemory_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen           DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetMemory_LastSeen  DEFAULT SYSDATETIME(),
    LastScanId         INT            NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetMemory_Item' AND object_id = OBJECT_ID(N'dbo.AssetMemory'))
    CREATE UNIQUE INDEX UX_AssetMemory_Item ON dbo.AssetMemory (AssetId, ItemKey);
GO

IF OBJECT_ID(N'dbo.AssetDisk', N'U') IS NULL
CREATE TABLE dbo.AssetDisk (
    DiskId        INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetDisk PRIMARY KEY,
    AssetId       INT            NOT NULL CONSTRAINT FK_AssetDisk_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ItemKey       NVARCHAR(450)  NOT NULL,
    DiskNumber    INT            NULL,
    Model         NVARCHAR(255)  NULL,
    SerialNumber  NVARCHAR(128)  NULL,
    BusType       NVARCHAR(30)   NULL,   -- NVMe, SATA, SAS, USB, RAID ...
    MediaType     NVARCHAR(30)   NULL,   -- SSD, HDD
    SizeGB        DECIMAL(12,2)  NULL,
    HealthStatus  NVARCHAR(30)   NULL,
    IsPresent     BIT            NOT NULL CONSTRAINT DF_AssetDisk_IsPresent DEFAULT 1,
    FirstSeen     DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetDisk_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen      DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetDisk_LastSeen  DEFAULT SYSDATETIME(),
    LastScanId    INT            NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetDisk_Item' AND object_id = OBJECT_ID(N'dbo.AssetDisk'))
    CREATE UNIQUE INDEX UX_AssetDisk_Item ON dbo.AssetDisk (AssetId, ItemKey);
GO

/* Drive letters (C:, D: ...) with size, used and free space as of the last scan. */
IF OBJECT_ID(N'dbo.AssetVolume', N'U') IS NULL
CREATE TABLE dbo.AssetVolume (
    VolumeId     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetVolume PRIMARY KEY,
    AssetId      INT            NOT NULL CONSTRAINT FK_AssetVolume_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ItemKey      NVARCHAR(450)  NOT NULL,
    DriveLetter  VARCHAR(5)     NULL,
    Label        NVARCHAR(255)  NULL,
    FileSystem   NVARCHAR(20)   NULL,
    SizeGB       DECIMAL(12,2)  NULL,
    FreeGB       DECIMAL(12,2)  NULL,
    UsedGB       AS (SizeGB - FreeGB),
    PercentFree  AS (CAST(CASE WHEN SizeGB > 0 THEN 100.0 * FreeGB / SizeGB END AS DECIMAL(5,1))),
    IsPresent    BIT            NOT NULL CONSTRAINT DF_AssetVolume_IsPresent DEFAULT 1,
    FirstSeen    DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetVolume_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen     DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetVolume_LastSeen  DEFAULT SYSDATETIME(),
    LastScanId   INT            NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetVolume_Item' AND object_id = OBJECT_ID(N'dbo.AssetVolume'))
    CREATE UNIQUE INDEX UX_AssetVolume_Item ON dbo.AssetVolume (AssetId, ItemKey);
GO

/* One row per drive per scan, for disk-space trends. */
IF OBJECT_ID(N'dbo.AssetVolumeHistory', N'U') IS NULL
CREATE TABLE dbo.AssetVolumeHistory (
    HistoryId    BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetVolumeHistory PRIMARY KEY,
    AssetId      INT            NOT NULL CONSTRAINT FK_AssetVolumeHistory_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ScanId       INT            NULL,
    RecordedAt   DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetVolumeHistory_RecordedAt DEFAULT SYSDATETIME(),
    DriveLetter  VARCHAR(5)     NULL,
    SizeGB       DECIMAL(12,2)  NULL,
    FreeGB       DECIMAL(12,2)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AssetVolumeHistory_Asset' AND object_id = OBJECT_ID(N'dbo.AssetVolumeHistory'))
    CREATE INDEX IX_AssetVolumeHistory_Asset ON dbo.AssetVolumeHistory (AssetId, DriveLetter, RecordedAt);
GO

IF OBJECT_ID(N'dbo.AssetMonitor', N'U') IS NULL
CREATE TABLE dbo.AssetMonitor (
    MonitorId        INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetMonitor PRIMARY KEY,
    AssetId          INT            NOT NULL CONSTRAINT FK_AssetMonitor_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ItemKey          NVARCHAR(450)  NOT NULL,
    Manufacturer     NVARCHAR(100)  NULL,
    ManufacturerCode VARCHAR(10)    NULL,
    Model            NVARCHAR(100)  NULL,
    ProductCode      VARCHAR(20)    NULL,
    SerialNumber     NVARCHAR(100)  NULL,
    SizeInches       DECIMAL(5,1)   NULL,
    ConnectionType   NVARCHAR(30)   NULL,
    IsInternal       BIT            NULL,   -- a laptop's own screen
    ManufactureYear  INT            NULL,
    ManufactureWeek  INT            NULL,
    IsPresent        BIT            NOT NULL CONSTRAINT DF_AssetMonitor_IsPresent DEFAULT 1,
    FirstSeen        DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetMonitor_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen         DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetMonitor_LastSeen  DEFAULT SYSDATETIME(),
    LastScanId       INT            NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetMonitor_Item' AND object_id = OBJECT_ID(N'dbo.AssetMonitor'))
    CREATE UNIQUE INDEX UX_AssetMonitor_Item ON dbo.AssetMonitor (AssetId, ItemKey);
GO

IF OBJECT_ID(N'dbo.AssetSoftware', N'U') IS NULL
CREATE TABLE dbo.AssetSoftware (
    SoftwareId    INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetSoftware PRIMARY KEY,
    AssetId       INT            NOT NULL CONSTRAINT FK_AssetSoftware_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ItemKey       NVARCHAR(450)  NOT NULL,
    Name          NVARCHAR(400)  NULL,
    Version       NVARCHAR(100)  NULL,
    Publisher     NVARCHAR(255)  NULL,
    InstallDate   DATE           NULL,
    Architecture  VARCHAR(10)    NULL,
    IsPresent     BIT            NOT NULL CONSTRAINT DF_AssetSoftware_IsPresent DEFAULT 1,
    FirstSeen     DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetSoftware_FirstSeen DEFAULT SYSDATETIME(),
    LastSeen      DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetSoftware_LastSeen  DEFAULT SYSDATETIME(),
    LastScanId    INT            NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetSoftware_Item' AND object_id = OBJECT_ID(N'dbo.AssetSoftware'))
    CREATE UNIQUE INDEX UX_AssetSoftware_Item ON dbo.AssetSoftware (AssetId, ItemKey);
GO

/* Start-ups, shutdowns, crashes, sleep and wake, read from each Windows machine's System event log. */
IF OBJECT_ID(N'dbo.AssetPowerEvent', N'U') IS NULL
CREATE TABLE dbo.AssetPowerEvent (
    PowerEventId  BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetPowerEvent PRIMARY KEY,
    AssetId       INT            NOT NULL CONSTRAINT FK_AssetPowerEvent_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ScanId        INT            NULL,
    EventTime     DATETIME2(0)   NOT NULL,
    EventType     NVARCHAR(40)   NOT NULL,
    EventId       INT            NOT NULL,
    Source        NVARCHAR(100)  NULL,
    RecordNumber  BIGINT         NOT NULL,
    UserName      NVARCHAR(255)  NULL,
    Detail        NVARCHAR(1000) NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'UX_AssetPowerEvent' AND object_id = OBJECT_ID(N'dbo.AssetPowerEvent'))
    CREATE UNIQUE INDEX UX_AssetPowerEvent ON dbo.AssetPowerEvent (AssetId, EventTime, EventId, RecordNumber);
GO

/* Sophos firewalls (SOPHOS-XG-MIB): the latest readings, replaced on every scan. One row per firewall. */
IF OBJECT_ID(N'dbo.AssetFirewall', N'U') IS NULL
CREATE TABLE dbo.AssetFirewall (
    AssetId            INT            NOT NULL CONSTRAINT PK_AssetFirewall PRIMARY KEY
                                      CONSTRAINT FK_AssetFirewall_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ScanId             INT            NULL,
    ReadAt             DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetFirewall_ReadAt DEFAULT SYSDATETIME(),
    DeviceName         NVARCHAR(128)  NULL,
    DeviceModel        NVARCHAR(128)  NULL,
    DeviceType         NVARCHAR(128)  NULL,     -- as reported, e.g. XGS126_XN01_SFOS
    FirmwareVersion    NVARCHAR(128)  NULL,
    ApplianceKey       NVARCHAR(128)  NULL,
    WebcatVersion      NVARCHAR(128)  NULL,
    IPSVersion         NVARCHAR(128)  NULL,
    UptimeSeconds      BIGINT         NULL,
    BootTime           DATETIME2(0)   NULL,
    CPUTempC           DECIMAL(5,1)   NULL,
    NPUTempC           DECIMAL(5,1)   NULL,
    MemoryCapacityMB   INT            NULL,
    MemoryPercentUsed  INT            NULL,
    DiskCapacityMB     INT            NULL,
    DiskPercentUsed    INT            NULL,
    SwapCapacityMB     INT            NULL,
    SwapPercentUsed    INT            NULL,
    LiveUsers          INT            NULL,
    HttpHits           BIGINT         NULL,
    FtpHits            BIGINT         NULL,
    Pop3Hits           BIGINT         NULL,
    ImapHits           BIGINT         NULL,
    SmtpHits           BIGINT         NULL,
    HAEnabled          BIT            NULL,
    HAState            NVARCHAR(30)   NULL,
    HAPeerState        NVARCHAR(30)   NULL,
    HAConfigMode       NVARCHAR(128)  NULL,
    HALoadBalancing    NVARCHAR(30)   NULL,
    HAPort             NVARCHAR(128)  NULL,
    HACurrentIP        NVARCHAR(45)   NULL,
    HAPeerIP           NVARCHAR(45)   NULL,
    HAPeerApplianceKey NVARCHAR(128)  NULL,
    AuxAdminPort       NVARCHAR(128)  NULL,
    AuxAdminIP         NVARCHAR(45)   NULL
);
GO

/* Lists read from each firewall: licences, services, VPN tunnels and policies, access points, fans, power supplies, PoE ports. */
IF OBJECT_ID(N'dbo.AssetFirewallItem', N'U') IS NULL
CREATE TABLE dbo.AssetFirewallItem (
    ItemId      BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetFirewallItem PRIMARY KEY,
    AssetId     INT            NOT NULL CONSTRAINT FK_AssetFirewallItem_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    Category    NVARCHAR(30)   NOT NULL,
    SortOrder   INT            NOT NULL CONSTRAINT DF_AssetFirewallItem_Sort DEFAULT 0,
    Name        NVARCHAR(200)  NOT NULL,
    Status      NVARCHAR(50)   NULL,
    ExpiryDate  DATE           NULL,
    Detail      NVARCHAR(500)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AssetFirewallItem_Asset' AND object_id = OBJECT_ID(N'dbo.AssetFirewallItem'))
    CREATE INDEX IX_AssetFirewallItem_Asset ON dbo.AssetFirewallItem (AssetId, Category, SortOrder);
GO

/* Latest readings from each Wi-Fi access point (read over SNMP), replaced on every scan. */
IF OBJECT_ID(N'dbo.AssetWifi', N'U') IS NULL
CREATE TABLE dbo.AssetWifi (
    AssetId          INT            NOT NULL CONSTRAINT PK_AssetWifi PRIMARY KEY
                                    CONSTRAINT FK_AssetWifi_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    ScanId           INT            NULL,
    ReadAt           DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetWifi_ReadAt DEFAULT SYSDATETIME(),
    Radios           INT            NULL,
    RadiosUp         INT            NULL,
    Networks         INT            NULL,   -- networks (SSIDs) broadcast per radio
    UplinkStatus     NVARCHAR(10)   NULL,
    UplinkSpeedMbps  INT            NULL,
    MACAddress       VARCHAR(17)    NULL,
    UptimeSeconds    BIGINT         NULL,
    BootTime         DATETIME2(0)   NULL,
    TrafficInMB      DECIMAL(18,1)  NULL,   -- across all radios since the AP restarted
    TrafficOutMB     DECIMAL(18,1)  NULL
);
GO

/* Radios and wired uplinks of each access point. */
IF OBJECT_ID(N'dbo.AssetWifiItem', N'U') IS NULL
CREATE TABLE dbo.AssetWifiItem (
    ItemId      BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetWifiItem PRIMARY KEY,
    AssetId     INT            NOT NULL CONSTRAINT FK_AssetWifiItem_Asset REFERENCES dbo.Asset (AssetId) ON DELETE CASCADE,
    Category    NVARCHAR(30)   NOT NULL,
    SortOrder   INT            NOT NULL CONSTRAINT DF_AssetWifiItem_Sort DEFAULT 0,
    Name        NVARCHAR(200)  NOT NULL,
    Status      NVARCHAR(50)   NULL,
    Networks    INT            NULL,
    InMB        DECIMAL(18,1)  NULL,
    OutMB       DECIMAL(18,1)  NULL,
    Detail      NVARCHAR(500)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AssetWifiItem_Asset' AND object_id = OBJECT_ID(N'dbo.AssetWifiItem'))
    CREATE INDEX IX_AssetWifiItem_Asset ON dbo.AssetWifiItem (AssetId, Category, SortOrder);
GO

/* ================================================================ Procedures */

CREATE OR ALTER PROCEDURE dbo.usp_StartScan
    @ScannedFrom NVARCHAR(128),
    @Targets     NVARCHAR(MAX),
    @HostsProbed INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    -- A scan still 'Running' after 13 hours was stopped part-way (restart, task limit). Its devices were saved as
    -- they were read; it just never reached the end, so nothing was marked offline.
    UPDATE dbo.ScanRun SET Status = N'Interrupted', FinishedAt = COALESCE(LastProgressAt, StartedAt)
    WHERE Status = N'Running' AND StartedAt < DATEADD(HOUR, -13, SYSDATETIME());

    INSERT dbo.ScanRun (ScannedFrom, Targets, HostsProbed, HostsFound, NewAssets, Inventoried)
    OUTPUT inserted.ScanId
    VALUES (@ScannedFrom, @Targets, @HostsProbed, 0, 0, 0);
END;
GO

/* Running totals for a scan in progress (devices are saved as they are read). */
CREATE OR ALTER PROCEDURE dbo.usp_ScanProgress
    @ScanId      INT,
    @HostsFound  INT,
    @NewAssets   INT,
    @Inventoried INT
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.ScanRun SET HostsFound = @HostsFound, NewAssets = @NewAssets, Inventoried = @Inventoried,
                           LastProgressAt = SYSDATETIME()
    WHERE ScanId = @ScanId AND Status = N'Running';
END;
GO

/*
    Matches an incoming device to an existing asset by, in order:
      1. MAC address
      2. Serial number (ignoring placeholder values)
      3. IP address, when either side has no MAC
    Then inserts or updates it and records changes to key fields in dbo.AssetChange.
    Blank values never overwrite known values, so a device that fails WMI on one scan keeps its details.
*/
CREATE OR ALTER PROCEDURE dbo.usp_UpsertAsset
    @ScanId                INT,
    @IPAddress             VARCHAR(45),
    @AdditionalIPs         VARCHAR(400)   = NULL,
    @MACAddress            VARCHAR(17)    = NULL,
    @Hostname              NVARCHAR(255)  = NULL,
    @DnsName               NVARCHAR(255)  = NULL,
    @DeviceType            NVARCHAR(50)   = NULL,
    @MacVendor             NVARCHAR(255)  = NULL,
    @Manufacturer          NVARCHAR(255)  = NULL,
    @Model                 NVARCHAR(255)  = NULL,
    @SerialNumber          NVARCHAR(128)  = NULL,
    @SystemUUID            VARCHAR(64)    = NULL,
    @OperatingSystem       NVARCHAR(255)  = NULL,
    @OSVersion             NVARCHAR(100)  = NULL,
    @OSArchitecture        NVARCHAR(20)   = NULL,
    @OSInstallDate         DATETIME2(0)   = NULL,
    @Domain                NVARCHAR(255)  = NULL,
    @LoggedOnUser          NVARCHAR(255)  = NULL,
    @LastLoggedOnUser      NVARCHAR(255)  = NULL,
    @CPU                   NVARCHAR(255)  = NULL,
    @CPUCores              INT            = NULL,
    @CPULogicalProcessors  INT            = NULL,
    @RAMGB                 DECIMAL(10,2)  = NULL,
    @MemorySlotsTotal      INT            = NULL,
    @MemorySlotsUsed       INT            = NULL,
    @MaxMemoryGB           DECIMAL(10,2)  = NULL,
    @DiskTotalGB           DECIMAL(12,2)  = NULL,
    @DiskFreeGB            DECIMAL(12,2)  = NULL,
    @MonitorCount          INT            = NULL,
    @BiosVersion           NVARCHAR(255)  = NULL,
    @BiosReleaseDate       DATE           = NULL,
    @BaseBoardManufacturer NVARCHAR(255)  = NULL,
    @BaseBoardProduct      NVARCHAR(255)  = NULL,
    @BaseBoardSerial       NVARCHAR(128)  = NULL,
    @LastBootTime          DATETIME2(0)   = NULL,
    @IsVirtual             BIT            = NULL,
    @SnmpSysName           NVARCHAR(255)  = NULL,
    @SnmpSysDescr          NVARCHAR(1024) = NULL,
    @SnmpSysObjectId       VARCHAR(255)   = NULL,
    @SnmpLocation          NVARCHAR(255)  = NULL,
    @OpenPorts             VARCHAR(400)   = NULL,
    @DiscoveryMethods      VARCHAR(100)   = NULL,
    @WmiStatus             NVARCHAR(400)  = NULL,
    @InventoryCollected    BIT            = 0
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @AssetId INT, @IsNew BIT = 0, @OldType NVARCHAR(50), @TypeLocked BIT;

    IF @MACAddress IS NOT NULL
        SELECT TOP (1) @AssetId = AssetId FROM dbo.Asset
        WHERE MACAddress = @MACAddress ORDER BY LastSeen DESC;

    IF @AssetId IS NULL AND @SerialNumber IS NOT NULL AND LEN(@SerialNumber) >= 4
       AND @SerialNumber NOT IN (N'To be filled by O.E.M.', N'Default string', N'System Serial Number',
                                 N'0123456789', N'None', N'Not Specified', N'Not Available', N'N/A')
        SELECT TOP (1) @AssetId = AssetId FROM dbo.Asset
        WHERE SerialNumber = @SerialNumber ORDER BY LastSeen DESC;

    IF @AssetId IS NULL
        SELECT TOP (1) @AssetId = AssetId FROM dbo.Asset
        WHERE IPAddress = @IPAddress AND (MACAddress IS NULL OR @MACAddress IS NULL)
        ORDER BY LastSeen DESC;

    BEGIN TRANSACTION;

    IF @AssetId IS NULL
    BEGIN
        INSERT dbo.Asset (
            IPAddress, AdditionalIPs, MACAddress, Hostname, DnsName, DeviceType, MacVendor, Manufacturer, Model,
            SerialNumber, SystemUUID, OperatingSystem, OSVersion, OSArchitecture, OSInstallDate, Domain, LoggedOnUser,
            LastLoggedOnUser, CPU, CPUCores, CPULogicalProcessors, RAMGB, MemorySlotsTotal, MemorySlotsUsed, MaxMemoryGB,
            DiskTotalGB, DiskFreeGB, MonitorCount, BiosVersion, BiosReleaseDate, BaseBoardManufacturer,
            BaseBoardProduct, BaseBoardSerial, LastBootTime, IsVirtual, SnmpSysName, SnmpSysDescr, SnmpSysObjectId,
            SnmpLocation, OpenPorts, DiscoveryMethods, WmiStatus, IsOnline, LastInventoryTime, LastScanId)
        VALUES (
            @IPAddress, @AdditionalIPs, @MACAddress, @Hostname, @DnsName, @DeviceType, @MacVendor, @Manufacturer, @Model,
            @SerialNumber, @SystemUUID, @OperatingSystem, @OSVersion, @OSArchitecture, @OSInstallDate, @Domain, @LoggedOnUser,
            @LastLoggedOnUser, @CPU, @CPUCores, @CPULogicalProcessors, @RAMGB, @MemorySlotsTotal, @MemorySlotsUsed, @MaxMemoryGB,
            @DiskTotalGB, @DiskFreeGB, @MonitorCount, @BiosVersion, @BiosReleaseDate, @BaseBoardManufacturer,
            @BaseBoardProduct, @BaseBoardSerial, @LastBootTime, @IsVirtual, @SnmpSysName, @SnmpSysDescr, @SnmpSysObjectId,
            @SnmpLocation, @OpenPorts, @DiscoveryMethods, @WmiStatus, 1,
            CASE WHEN @InventoryCollected = 1 THEN SYSDATETIME() END, @ScanId);

        SET @AssetId = CAST(SCOPE_IDENTITY() AS INT);
        SET @IsNew = 1;
    END
    ELSE
    BEGIN
        DECLARE @Manual NVARCHAR(200);
        SELECT @OldType = DeviceType, @TypeLocked = DeviceTypeLocked, @Manual = ManualFields FROM dbo.Asset WHERE AssetId = @AssetId;

        -- Values corrected by hand on the web site are kept: ignore what the scan read for those fields.
        IF @Manual LIKE N'%|Manufacturer|%' SET @Manufacturer = NULL;
        IF @Manual LIKE N'%|Model|%'        SET @Model = NULL;
        IF @Manual LIKE N'%|SerialNumber|%' SET @SerialNumber = NULL;
        IF @Manual LIKE N'%|BiosVersion|%'  SET @BiosVersion = NULL;

        -- Don't let a generic guess (e.g. WMI failed this time) replace a better classification.
        IF @TypeLocked = 1
            SET @DeviceType = NULL;
        ELSE IF @DeviceType IN (N'Unknown', N'Windows Computer', N'Embedded / Web Device')
             AND @OldType IS NOT NULL AND @OldType <> N'Unknown'
            SET @DeviceType = NULL;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, v.FieldName, v.OldValue, v.NewValue
        FROM dbo.Asset AS a
        CROSS APPLY (VALUES
            (N'IPAddress',       CONVERT(NVARCHAR(1024), a.IPAddress),       CONVERT(NVARCHAR(1024), @IPAddress)),
            (N'MACAddress',      CONVERT(NVARCHAR(1024), a.MACAddress),      CONVERT(NVARCHAR(1024), @MACAddress)),
            (N'Hostname',        CONVERT(NVARCHAR(1024), a.Hostname),        CONVERT(NVARCHAR(1024), @Hostname)),
            (N'DeviceType',      CONVERT(NVARCHAR(1024), a.DeviceType),      CONVERT(NVARCHAR(1024), @DeviceType)),
            (N'Manufacturer',    CONVERT(NVARCHAR(1024), a.Manufacturer),    CONVERT(NVARCHAR(1024), @Manufacturer)),
            (N'Model',           CONVERT(NVARCHAR(1024), a.Model),           CONVERT(NVARCHAR(1024), @Model)),
            (N'SerialNumber',    CONVERT(NVARCHAR(1024), a.SerialNumber),    CONVERT(NVARCHAR(1024), @SerialNumber)),
            (N'OperatingSystem', CONVERT(NVARCHAR(1024), a.OperatingSystem), CONVERT(NVARCHAR(1024), @OperatingSystem)),
            (N'OSVersion',       CONVERT(NVARCHAR(1024), a.OSVersion),       CONVERT(NVARCHAR(1024), @OSVersion)),
            (N'CPU',             CONVERT(NVARCHAR(1024), a.CPU),             CONVERT(NVARCHAR(1024), @CPU)),
            (N'RAMGB',           CONVERT(NVARCHAR(1024), a.RAMGB),           CONVERT(NVARCHAR(1024), @RAMGB)),
            (N'DiskTotalGB',     CONVERT(NVARCHAR(1024), a.DiskTotalGB),     CONVERT(NVARCHAR(1024), @DiskTotalGB)),
            (N'BiosVersion',     CONVERT(NVARCHAR(1024), a.BiosVersion),     CONVERT(NVARCHAR(1024), @BiosVersion))
        ) AS v (FieldName, OldValue, NewValue)
        WHERE a.AssetId = @AssetId
          AND v.NewValue IS NOT NULL
          AND v.OldValue IS NOT NULL          -- filling in a blank is not a change
          AND v.OldValue <> v.NewValue;

        UPDATE dbo.Asset SET
            IPAddress             = @IPAddress,
            AdditionalIPs         = @AdditionalIPs,
            MACAddress            = COALESCE(@MACAddress,            MACAddress),
            Hostname              = COALESCE(@Hostname,              Hostname),
            DnsName               = COALESCE(@DnsName,               DnsName),
            DeviceType            = COALESCE(@DeviceType,            DeviceType),
            MacVendor             = COALESCE(@MacVendor,             MacVendor),
            Manufacturer          = COALESCE(@Manufacturer,          Manufacturer),
            Model                 = COALESCE(@Model,                 Model),
            SerialNumber          = COALESCE(@SerialNumber,          SerialNumber),
            SystemUUID            = COALESCE(@SystemUUID,            SystemUUID),
            OperatingSystem       = COALESCE(@OperatingSystem,       OperatingSystem),
            OSVersion             = COALESCE(@OSVersion,             OSVersion),
            OSArchitecture        = COALESCE(@OSArchitecture,        OSArchitecture),
            OSInstallDate         = COALESCE(@OSInstallDate,         OSInstallDate),
            Domain                = COALESCE(@Domain,                Domain),
            LoggedOnUser          = CASE WHEN @InventoryCollected = 1 THEN @LoggedOnUser ELSE LoggedOnUser END,
            LastLoggedOnUser      = COALESCE(@LastLoggedOnUser,      LastLoggedOnUser),
            CPU                   = COALESCE(@CPU,                   CPU),
            CPUCores              = COALESCE(@CPUCores,              CPUCores),
            CPULogicalProcessors  = COALESCE(@CPULogicalProcessors,  CPULogicalProcessors),
            RAMGB                 = COALESCE(@RAMGB,                 RAMGB),
            MemorySlotsTotal      = COALESCE(@MemorySlotsTotal,      MemorySlotsTotal),
            MemorySlotsUsed       = COALESCE(@MemorySlotsUsed,       MemorySlotsUsed),
            MaxMemoryGB           = COALESCE(@MaxMemoryGB,           MaxMemoryGB),
            DiskTotalGB           = COALESCE(@DiskTotalGB,           DiskTotalGB),
            DiskFreeGB            = COALESCE(@DiskFreeGB,            DiskFreeGB),
            MonitorCount          = COALESCE(@MonitorCount,          MonitorCount),
            BiosVersion           = COALESCE(@BiosVersion,           BiosVersion),
            BiosReleaseDate       = COALESCE(@BiosReleaseDate,       BiosReleaseDate),
            BaseBoardManufacturer = COALESCE(@BaseBoardManufacturer, BaseBoardManufacturer),
            BaseBoardProduct      = COALESCE(@BaseBoardProduct,      BaseBoardProduct),
            BaseBoardSerial       = COALESCE(@BaseBoardSerial,       BaseBoardSerial),
            LastBootTime          = COALESCE(@LastBootTime,          LastBootTime),
            IsVirtual             = COALESCE(@IsVirtual,             IsVirtual),
            SnmpSysName           = COALESCE(@SnmpSysName,           SnmpSysName),
            SnmpSysDescr          = COALESCE(@SnmpSysDescr,          SnmpSysDescr),
            SnmpSysObjectId       = COALESCE(@SnmpSysObjectId,       SnmpSysObjectId),
            SnmpLocation          = COALESCE(@SnmpLocation,          SnmpLocation),
            OpenPorts             = @OpenPorts,
            DiscoveryMethods      = @DiscoveryMethods,
            WmiStatus             = COALESCE(@WmiStatus,             WmiStatus),
            IsOnline              = 1,
            LastSeen              = SYSDATETIME(),
            LastInventoryTime     = CASE WHEN @InventoryCollected = 1 THEN SYSDATETIME() ELSE LastInventoryTime END,
            LastScanId            = @ScanId
        WHERE AssetId = @AssetId;
    END

    COMMIT TRANSACTION;

    SELECT @AssetId AS AssetId, @IsNew AS IsNew;
END;
GO

/*
    Saves the component detail for one asset. Each list is JSON.
      NULL     = not read this time (e.g. WMI timed out): existing rows are left alone.
      '[]'     = read, and there are none: existing rows are marked not present.
    Items that appear or disappear are written to dbo.AssetChange (except on the very first read of a machine).
*/
CREATE OR ALTER PROCEDURE dbo.usp_SaveAssetDetail
    @AssetId        INT,
    @ScanId         INT,
    @MemoryJson     NVARCHAR(MAX) = NULL,
    @DiskJson       NVARCHAR(MAX) = NULL,
    @VolumeJson     NVARCHAR(MAX) = NULL,
    @MonitorJson    NVARCHAR(MAX) = NULL,
    @SoftwareJson   NVARCHAR(MAX) = NULL,
    @PowerEventJson NVARCHAR(MAX) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @Now DATETIME2(0) = SYSDATETIME(), @HadRows BIT, @EventsAdded INT = 0;

    DECLARE @mem TABLE (ItemKey NVARCHAR(450), Bank NVARCHAR(100), Slot NVARCHAR(100), CapacityGB DECIMAL(10,2),
        SpeedMHz INT, ConfiguredSpeedMHz INT, MemoryType NVARCHAR(30), FormFactor NVARCHAR(30),
        Manufacturer NVARCHAR(100), PartNumber NVARCHAR(100), SerialNumber NVARCHAR(100));
    DECLARE @disk TABLE (ItemKey NVARCHAR(450), DiskNumber INT, Model NVARCHAR(255), SerialNumber NVARCHAR(128),
        BusType NVARCHAR(30), MediaType NVARCHAR(30), SizeGB DECIMAL(12,2), HealthStatus NVARCHAR(30));
    DECLARE @vol TABLE (ItemKey NVARCHAR(450), DriveLetter VARCHAR(5), Label NVARCHAR(255), FileSystem NVARCHAR(20),
        SizeGB DECIMAL(12,2), FreeGB DECIMAL(12,2));
    DECLARE @mon TABLE (ItemKey NVARCHAR(450), Manufacturer NVARCHAR(100), ManufacturerCode VARCHAR(10), Model NVARCHAR(100),
        ProductCode VARCHAR(20), SerialNumber NVARCHAR(100), SizeInches DECIMAL(5,1), ConnectionType NVARCHAR(30),
        IsInternal BIT, ManufactureYear INT, ManufactureWeek INT);
    DECLARE @sw TABLE (ItemKey NVARCHAR(450), Name NVARCHAR(400), Version NVARCHAR(100), Publisher NVARCHAR(255),
        InstallDate DATE, Architecture VARCHAR(10));

    /* ---- Read the JSON (duplicates of the same ItemKey are dropped) ---- */
    IF @MemoryJson IS NOT NULL
        INSERT @mem SELECT ItemKey, Bank, Slot, CapacityGB, SpeedMHz, ConfiguredSpeedMHz, MemoryType, FormFactor, Manufacturer, PartNumber, SerialNumber
        FROM (SELECT j.*, ROW_NUMBER() OVER (PARTITION BY j.ItemKey ORDER BY (SELECT 0)) AS rn
              FROM OPENJSON(@MemoryJson) WITH (ItemKey NVARCHAR(450), Bank NVARCHAR(100), Slot NVARCHAR(100), CapacityGB DECIMAL(10,2),
                  SpeedMHz INT, ConfiguredSpeedMHz INT, MemoryType NVARCHAR(30), FormFactor NVARCHAR(30),
                  Manufacturer NVARCHAR(100), PartNumber NVARCHAR(100), SerialNumber NVARCHAR(100)) AS j
              WHERE j.ItemKey IS NOT NULL) AS x
        WHERE rn = 1;

    IF @DiskJson IS NOT NULL
        INSERT @disk SELECT ItemKey, DiskNumber, Model, SerialNumber, BusType, MediaType, SizeGB, HealthStatus
        FROM (SELECT j.*, ROW_NUMBER() OVER (PARTITION BY j.ItemKey ORDER BY (SELECT 0)) AS rn
              FROM OPENJSON(@DiskJson) WITH (ItemKey NVARCHAR(450), DiskNumber INT, Model NVARCHAR(255), SerialNumber NVARCHAR(128),
                  BusType NVARCHAR(30), MediaType NVARCHAR(30), SizeGB DECIMAL(12,2), HealthStatus NVARCHAR(30)) AS j
              WHERE j.ItemKey IS NOT NULL) AS x
        WHERE rn = 1;

    IF @VolumeJson IS NOT NULL
        INSERT @vol SELECT ItemKey, DriveLetter, Label, FileSystem, SizeGB, FreeGB
        FROM (SELECT j.*, ROW_NUMBER() OVER (PARTITION BY j.ItemKey ORDER BY (SELECT 0)) AS rn
              FROM OPENJSON(@VolumeJson) WITH (ItemKey NVARCHAR(450), DriveLetter VARCHAR(5), Label NVARCHAR(255), FileSystem NVARCHAR(20),
                  SizeGB DECIMAL(12,2), FreeGB DECIMAL(12,2)) AS j
              WHERE j.ItemKey IS NOT NULL) AS x
        WHERE rn = 1;

    IF @MonitorJson IS NOT NULL
        INSERT @mon SELECT ItemKey, Manufacturer, ManufacturerCode, Model, ProductCode, SerialNumber, SizeInches, ConnectionType, IsInternal, ManufactureYear, ManufactureWeek
        FROM (SELECT j.*, ROW_NUMBER() OVER (PARTITION BY j.ItemKey ORDER BY (SELECT 0)) AS rn
              FROM OPENJSON(@MonitorJson) WITH (ItemKey NVARCHAR(450), Manufacturer NVARCHAR(100), ManufacturerCode VARCHAR(10), Model NVARCHAR(100),
                  ProductCode VARCHAR(20), SerialNumber NVARCHAR(100), SizeInches DECIMAL(5,1), ConnectionType NVARCHAR(30),
                  IsInternal BIT, ManufactureYear INT, ManufactureWeek INT) AS j
              WHERE j.ItemKey IS NOT NULL) AS x
        WHERE rn = 1;

    IF @SoftwareJson IS NOT NULL
        INSERT @sw SELECT ItemKey, Name, Version, Publisher, TRY_CONVERT(DATE, InstallDate), Architecture
        FROM (SELECT j.*, ROW_NUMBER() OVER (PARTITION BY j.ItemKey ORDER BY (SELECT 0)) AS rn
              FROM OPENJSON(@SoftwareJson) WITH (ItemKey NVARCHAR(450), Name NVARCHAR(400), Version NVARCHAR(100), Publisher NVARCHAR(255),
                  InstallDate NVARCHAR(30), Architecture VARCHAR(10)) AS j
              WHERE j.ItemKey IS NOT NULL) AS x
        WHERE rn = 1;

    BEGIN TRANSACTION;

    /* ---------------------------------------------------------------- Memory */
    IF @MemoryJson IS NOT NULL
    BEGIN
        SET @HadRows = CASE WHEN EXISTS (SELECT 1 FROM dbo.AssetMemory WHERE AssetId = @AssetId) THEN 1 ELSE 0 END;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Memory removed',
               LEFT(CONCAT(t.Bank, N' ', t.Slot, N': ', t.CapacityGB, N' GB ', t.Manufacturer, N' ', t.PartNumber, N' SN ', t.SerialNumber), 1024), NULL
        FROM dbo.AssetMemory AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @mem AS m WHERE m.ItemKey = t.ItemKey);

        UPDATE t SET IsPresent = 0
        FROM dbo.AssetMemory AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @mem AS m WHERE m.ItemKey = t.ItemKey);

        IF @HadRows = 1
            INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
            SELECT @AssetId, @ScanId, N'Memory added', NULL,
                   LEFT(CONCAT(m.Bank, N' ', m.Slot, N': ', m.CapacityGB, N' GB ', m.Manufacturer, N' ', m.PartNumber, N' SN ', m.SerialNumber), 1024)
            FROM @mem AS m
            WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetMemory AS t WHERE t.AssetId = @AssetId AND t.ItemKey = m.ItemKey AND t.IsPresent = 1);

        UPDATE t SET
            Bank = m.Bank, Slot = m.Slot, CapacityGB = m.CapacityGB, SpeedMHz = m.SpeedMHz, ConfiguredSpeedMHz = m.ConfiguredSpeedMHz,
            MemoryType = m.MemoryType, FormFactor = m.FormFactor, Manufacturer = m.Manufacturer, PartNumber = m.PartNumber,
            SerialNumber = m.SerialNumber, IsPresent = 1, LastSeen = @Now, LastScanId = @ScanId
        FROM dbo.AssetMemory AS t JOIN @mem AS m ON m.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId;

        INSERT dbo.AssetMemory (AssetId, ItemKey, Bank, Slot, CapacityGB, SpeedMHz, ConfiguredSpeedMHz, MemoryType, FormFactor,
                                Manufacturer, PartNumber, SerialNumber, LastScanId)
        SELECT @AssetId, m.ItemKey, m.Bank, m.Slot, m.CapacityGB, m.SpeedMHz, m.ConfiguredSpeedMHz, m.MemoryType, m.FormFactor,
               m.Manufacturer, m.PartNumber, m.SerialNumber, @ScanId
        FROM @mem AS m
        WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetMemory AS t WHERE t.AssetId = @AssetId AND t.ItemKey = m.ItemKey);
    END

    /* ---------------------------------------------------------------- Physical disks */
    IF @DiskJson IS NOT NULL
    BEGIN
        SET @HadRows = CASE WHEN EXISTS (SELECT 1 FROM dbo.AssetDisk WHERE AssetId = @AssetId) THEN 1 ELSE 0 END;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Disk removed',
               LEFT(CONCAT(t.Model, N' ', t.SizeGB, N' GB ', t.MediaType, N' SN ', t.SerialNumber), 1024), NULL
        FROM dbo.AssetDisk AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @disk AS d WHERE d.ItemKey = t.ItemKey);

        UPDATE t SET IsPresent = 0
        FROM dbo.AssetDisk AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @disk AS d WHERE d.ItemKey = t.ItemKey);

        IF @HadRows = 1
            INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
            SELECT @AssetId, @ScanId, N'Disk added', NULL,
                   LEFT(CONCAT(d.Model, N' ', d.SizeGB, N' GB ', d.MediaType, N' SN ', d.SerialNumber), 1024)
            FROM @disk AS d
            WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetDisk AS t WHERE t.AssetId = @AssetId AND t.ItemKey = d.ItemKey AND t.IsPresent = 1);

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Disk health', LEFT(CONCAT(t.Model, N': ', t.HealthStatus), 1024), LEFT(CONCAT(d.Model, N': ', d.HealthStatus), 1024)
        FROM dbo.AssetDisk AS t JOIN @disk AS d ON d.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND d.HealthStatus IS NOT NULL AND ISNULL(t.HealthStatus, N'') <> d.HealthStatus;

        UPDATE t SET
            DiskNumber = d.DiskNumber, Model = d.Model, SerialNumber = d.SerialNumber, BusType = d.BusType, MediaType = d.MediaType,
            SizeGB = d.SizeGB, HealthStatus = d.HealthStatus, IsPresent = 1, LastSeen = @Now, LastScanId = @ScanId
        FROM dbo.AssetDisk AS t JOIN @disk AS d ON d.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId;

        INSERT dbo.AssetDisk (AssetId, ItemKey, DiskNumber, Model, SerialNumber, BusType, MediaType, SizeGB, HealthStatus, LastScanId)
        SELECT @AssetId, d.ItemKey, d.DiskNumber, d.Model, d.SerialNumber, d.BusType, d.MediaType, d.SizeGB, d.HealthStatus, @ScanId
        FROM @disk AS d
        WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetDisk AS t WHERE t.AssetId = @AssetId AND t.ItemKey = d.ItemKey);
    END

    /* ---------------------------------------------------------------- Drive letters / free space */
    IF @VolumeJson IS NOT NULL
    BEGIN
        SET @HadRows = CASE WHEN EXISTS (SELECT 1 FROM dbo.AssetVolume WHERE AssetId = @AssetId) THEN 1 ELSE 0 END;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Drive removed', LEFT(CONCAT(t.DriveLetter, N' ', t.Label, N' (', t.SizeGB, N' GB)'), 1024), NULL
        FROM dbo.AssetVolume AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @vol AS v WHERE v.ItemKey = t.ItemKey);

        UPDATE t SET IsPresent = 0
        FROM dbo.AssetVolume AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @vol AS v WHERE v.ItemKey = t.ItemKey);

        IF @HadRows = 1
            INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
            SELECT @AssetId, @ScanId, N'Drive added', NULL, LEFT(CONCAT(v.DriveLetter, N' ', v.Label, N' (', v.SizeGB, N' GB)'), 1024)
            FROM @vol AS v
            WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetVolume AS t WHERE t.AssetId = @AssetId AND t.ItemKey = v.ItemKey AND t.IsPresent = 1);

        UPDATE t SET
            DriveLetter = v.DriveLetter, Label = v.Label, FileSystem = v.FileSystem, SizeGB = v.SizeGB, FreeGB = v.FreeGB,
            IsPresent = 1, LastSeen = @Now, LastScanId = @ScanId
        FROM dbo.AssetVolume AS t JOIN @vol AS v ON v.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId;

        INSERT dbo.AssetVolume (AssetId, ItemKey, DriveLetter, Label, FileSystem, SizeGB, FreeGB, LastScanId)
        SELECT @AssetId, v.ItemKey, v.DriveLetter, v.Label, v.FileSystem, v.SizeGB, v.FreeGB, @ScanId
        FROM @vol AS v
        WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetVolume AS t WHERE t.AssetId = @AssetId AND t.ItemKey = v.ItemKey);

        INSERT dbo.AssetVolumeHistory (AssetId, ScanId, DriveLetter, SizeGB, FreeGB)
        SELECT @AssetId, @ScanId, v.DriveLetter, v.SizeGB, v.FreeGB FROM @vol AS v;
    END

    /* ---------------------------------------------------------------- Monitors */
    IF @MonitorJson IS NOT NULL
    BEGIN
        SET @HadRows = CASE WHEN EXISTS (SELECT 1 FROM dbo.AssetMonitor WHERE AssetId = @AssetId) THEN 1 ELSE 0 END;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Monitor removed', LEFT(CONCAT(t.Manufacturer, N' ', t.Model, N' SN ', t.SerialNumber), 1024), NULL
        FROM dbo.AssetMonitor AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @mon AS m WHERE m.ItemKey = t.ItemKey);

        UPDATE t SET IsPresent = 0
        FROM dbo.AssetMonitor AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @mon AS m WHERE m.ItemKey = t.ItemKey);

        IF @HadRows = 1
            INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
            SELECT @AssetId, @ScanId, N'Monitor added', NULL, LEFT(CONCAT(m.Manufacturer, N' ', m.Model, N' SN ', m.SerialNumber), 1024)
            FROM @mon AS m
            WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetMonitor AS t WHERE t.AssetId = @AssetId AND t.ItemKey = m.ItemKey AND t.IsPresent = 1);

        UPDATE t SET
            Manufacturer = m.Manufacturer, ManufacturerCode = m.ManufacturerCode, Model = m.Model, ProductCode = m.ProductCode,
            SerialNumber = m.SerialNumber, SizeInches = m.SizeInches, ConnectionType = m.ConnectionType, IsInternal = m.IsInternal,
            ManufactureYear = m.ManufactureYear, ManufactureWeek = m.ManufactureWeek, IsPresent = 1, LastSeen = @Now, LastScanId = @ScanId
        FROM dbo.AssetMonitor AS t JOIN @mon AS m ON m.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId;

        INSERT dbo.AssetMonitor (AssetId, ItemKey, Manufacturer, ManufacturerCode, Model, ProductCode, SerialNumber, SizeInches,
                                 ConnectionType, IsInternal, ManufactureYear, ManufactureWeek, LastScanId)
        SELECT @AssetId, m.ItemKey, m.Manufacturer, m.ManufacturerCode, m.Model, m.ProductCode, m.SerialNumber, m.SizeInches,
               m.ConnectionType, m.IsInternal, m.ManufactureYear, m.ManufactureWeek, @ScanId
        FROM @mon AS m
        WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetMonitor AS t WHERE t.AssetId = @AssetId AND t.ItemKey = m.ItemKey);
    END

    /* ---------------------------------------------------------------- Installed software */
    IF @SoftwareJson IS NOT NULL
    BEGIN
        SET @HadRows = CASE WHEN EXISTS (SELECT 1 FROM dbo.AssetSoftware WHERE AssetId = @AssetId) THEN 1 ELSE 0 END;

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Software removed', LEFT(CONCAT(t.Name, N' ', t.Version), 1024), NULL
        FROM dbo.AssetSoftware AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @sw AS s WHERE s.ItemKey = t.ItemKey);

        UPDATE t SET IsPresent = 0
        FROM dbo.AssetSoftware AS t
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND NOT EXISTS (SELECT 1 FROM @sw AS s WHERE s.ItemKey = t.ItemKey);

        IF @HadRows = 1
            INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
            SELECT @AssetId, @ScanId, N'Software installed', NULL, LEFT(CONCAT(s.Name, N' ', s.Version), 1024)
            FROM @sw AS s
            WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetSoftware AS t WHERE t.AssetId = @AssetId AND t.ItemKey = s.ItemKey AND t.IsPresent = 1);

        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
        SELECT @AssetId, @ScanId, N'Software updated', LEFT(CONCAT(t.Name, N' ', t.Version), 1024), LEFT(CONCAT(s.Name, N' ', s.Version), 1024)
        FROM dbo.AssetSoftware AS t JOIN @sw AS s ON s.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId AND t.IsPresent = 1 AND ISNULL(t.Version, N'') <> ISNULL(s.Version, N'');

        UPDATE t SET
            Name = s.Name, Version = s.Version, Publisher = s.Publisher, InstallDate = s.InstallDate, Architecture = s.Architecture,
            IsPresent = 1, LastSeen = @Now, LastScanId = @ScanId
        FROM dbo.AssetSoftware AS t JOIN @sw AS s ON s.ItemKey = t.ItemKey
        WHERE t.AssetId = @AssetId;

        INSERT dbo.AssetSoftware (AssetId, ItemKey, Name, Version, Publisher, InstallDate, Architecture, LastScanId)
        SELECT @AssetId, s.ItemKey, s.Name, s.Version, s.Publisher, s.InstallDate, s.Architecture, @ScanId
        FROM @sw AS s
        WHERE NOT EXISTS (SELECT 1 FROM dbo.AssetSoftware AS t WHERE t.AssetId = @AssetId AND t.ItemKey = s.ItemKey);
    END

    /* ---------------------------------------------------------------- Power events (append new ones only) */
    IF @PowerEventJson IS NOT NULL
    BEGIN
        INSERT dbo.AssetPowerEvent (AssetId, ScanId, EventTime, EventType, EventId, Source, RecordNumber, UserName, Detail)
        SELECT @AssetId, @ScanId, e.EventTime, e.EventType, e.EventId, e.Source, e.RecordNumber, e.UserName, e.Detail
        FROM (
            SELECT TRY_CONVERT(DATETIME2(0), j.EventTime) AS EventTime, LEFT(j.EventType, 40) AS EventType, j.EventId,
                   LEFT(j.Source, 100) AS Source, j.RecordNumber, LEFT(j.UserName, 255) AS UserName, LEFT(j.Detail, 1000) AS Detail,
                   ROW_NUMBER() OVER (PARTITION BY j.EventTime, j.EventId, j.RecordNumber ORDER BY (SELECT 0)) AS rn
            FROM OPENJSON(@PowerEventJson) WITH (EventTime NVARCHAR(30), EventType NVARCHAR(100), EventId INT, Source NVARCHAR(200),
                 RecordNumber BIGINT, UserName NVARCHAR(400), Detail NVARCHAR(MAX)) AS j
        ) AS e
        WHERE e.rn = 1 AND e.EventTime IS NOT NULL AND e.EventId IS NOT NULL AND e.RecordNumber IS NOT NULL AND e.EventType IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM dbo.AssetPowerEvent AS p
                          WHERE p.AssetId = @AssetId AND p.EventTime = e.EventTime AND p.EventId = e.EventId AND p.RecordNumber = e.RecordNumber);
        SET @EventsAdded = @@ROWCOUNT;
    END

    COMMIT TRANSACTION;

    SELECT @EventsAdded AS PowerEventsAdded;
END;
GO

/* Marks every probed address that did not answer this scan as offline, trims old history, then closes the scan record. */
CREATE OR ALTER PROCEDURE dbo.usp_FinishScan
    @ScanId          INT,
    @ProbedIPs       NVARCHAR(MAX),
    @HostsProbed     INT,
    @HostsFound      INT,
    @NewAssets       INT,
    @Inventoried     INT = NULL,
    @KeepHistoryDays INT = 730,
    @Status          NVARCHAR(20) = N'Completed'
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE a SET IsOnline = 0
    FROM dbo.Asset AS a
    JOIN STRING_SPLIT(@ProbedIPs, N',') AS s ON s.value = a.IPAddress
    WHERE ISNULL(a.LastScanId, 0) <> @ScanId;

    IF @KeepHistoryDays > 0
    BEGIN
        DECLARE @Cutoff DATETIME2(0) = DATEADD(DAY, -@KeepHistoryDays, SYSDATETIME());
        DELETE FROM dbo.AssetPowerEvent    WHERE EventTime  < @Cutoff;
        DELETE FROM dbo.AssetVolumeHistory WHERE RecordedAt < @Cutoff;
    END

    UPDATE dbo.ScanRun SET
        FinishedAt  = SYSDATETIME(),
        HostsProbed = @HostsProbed,
        HostsFound  = @HostsFound,
        NewAssets   = @NewAssets,
        Inventoried = @Inventoried,
        Status      = @Status
    WHERE ScanId = @ScanId;
END;
GO

/* Saves one firewall's readings (JSON from the scanner). Replaces the previous readings; logs licence and
   firmware changes to AssetChange. */
CREATE OR ALTER PROCEDURE dbo.usp_SaveFirewall
    @AssetId INT,
    @ScanId  INT = NULL,
    @Json    NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @Json IS NULL OR ISJSON(@Json) = 0 RETURN;

    DECLARE @f TABLE (
        DeviceName NVARCHAR(128), DeviceModel NVARCHAR(128), DeviceType NVARCHAR(128), FirmwareVersion NVARCHAR(128),
        ApplianceKey NVARCHAR(128), WebcatVersion NVARCHAR(128), IPSVersion NVARCHAR(128), UptimeSeconds BIGINT,
        BootTime DATETIME2(0), CPUTempC DECIMAL(5,1), NPUTempC DECIMAL(5,1), MemoryCapacityMB INT, MemoryPercentUsed INT,
        DiskCapacityMB INT, DiskPercentUsed INT, SwapCapacityMB INT, SwapPercentUsed INT, LiveUsers INT,
        HttpHits BIGINT, FtpHits BIGINT, Pop3Hits BIGINT, ImapHits BIGINT, SmtpHits BIGINT,
        HAEnabled BIT, HAState NVARCHAR(30), HAPeerState NVARCHAR(30), HAConfigMode NVARCHAR(128), HALoadBalancing NVARCHAR(30),
        HAPort NVARCHAR(128), HACurrentIP NVARCHAR(45), HAPeerIP NVARCHAR(45), HAPeerApplianceKey NVARCHAR(128),
        AuxAdminPort NVARCHAR(128), AuxAdminIP NVARCHAR(45));
    INSERT @f
    SELECT * FROM OPENJSON(@Json) WITH (
        DeviceName NVARCHAR(128), DeviceModel NVARCHAR(128), DeviceType NVARCHAR(128), FirmwareVersion NVARCHAR(128),
        ApplianceKey NVARCHAR(128), WebcatVersion NVARCHAR(128), IPSVersion NVARCHAR(128), UptimeSeconds BIGINT,
        BootTime DATETIME2(0), CPUTempC DECIMAL(5,1), NPUTempC DECIMAL(5,1), MemoryCapacityMB INT, MemoryPercentUsed INT,
        DiskCapacityMB INT, DiskPercentUsed INT, SwapCapacityMB INT, SwapPercentUsed INT, LiveUsers INT,
        HttpHits BIGINT, FtpHits BIGINT, Pop3Hits BIGINT, ImapHits BIGINT, SmtpHits BIGINT,
        HAEnabled BIT, HAState NVARCHAR(30), HAPeerState NVARCHAR(30), HAConfigMode NVARCHAR(128), HALoadBalancing NVARCHAR(30),
        HAPort NVARCHAR(128), HACurrentIP NVARCHAR(45), HAPeerIP NVARCHAR(45), HAPeerApplianceKey NVARCHAR(128),
        AuxAdminPort NVARCHAR(128), AuxAdminIP NVARCHAR(45));

    DECLARE @items TABLE (Category NVARCHAR(30), SortOrder INT, Name NVARCHAR(200), Status NVARCHAR(50), ExpiryDate DATE, Detail NVARCHAR(500));
    INSERT @items
    SELECT Category, ISNULL(SortOrder, 0), LEFT(Name, 200), LEFT(Status, 50), TRY_CONVERT(DATE, ExpiryDate), LEFT(Detail, 500)
    FROM OPENJSON(@Json, N'$.Items') WITH (
        Category NVARCHAR(30), SortOrder INT, Name NVARCHAR(400), Status NVARCHAR(100), ExpiryDate NVARCHAR(30), Detail NVARCHAR(1000))
    WHERE Category IS NOT NULL AND Name IS NOT NULL;

    BEGIN TRAN;

    -- Change log: firmware, and licence status or expiry (only when there was an earlier reading)
    INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
    SELECT @AssetId, @ScanId, N'Firewall firmware', o.FirmwareVersion, n.FirmwareVersion
    FROM dbo.AssetFirewall AS o CROSS JOIN @f AS n
    WHERE o.AssetId = @AssetId AND o.FirmwareVersion IS NOT NULL AND n.FirmwareVersion IS NOT NULL AND o.FirmwareVersion <> n.FirmwareVersion;

    INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue)
    SELECT @AssetId, @ScanId, LEFT(N'Firewall licence: ' + n.Name, 50),
           CONCAT(o.Status, CASE WHEN o.ExpiryDate IS NOT NULL THEN N', expires ' + CONVERT(NVARCHAR(10), o.ExpiryDate, 103) END),
           CONCAT(n.Status, CASE WHEN n.ExpiryDate IS NOT NULL THEN N', expires ' + CONVERT(NVARCHAR(10), n.ExpiryDate, 103) END)
    FROM @items AS n
    JOIN dbo.AssetFirewallItem AS o ON o.AssetId = @AssetId AND o.Category = N'Licence' AND o.Name = n.Name
    WHERE n.Category = N'Licence'
      AND (ISNULL(o.Status, N'') <> ISNULL(n.Status, N'') OR ISNULL(o.ExpiryDate, '19000101') <> ISNULL(n.ExpiryDate, '19000101'));

    DELETE FROM dbo.AssetFirewall WHERE AssetId = @AssetId;
    INSERT dbo.AssetFirewall (AssetId, ScanId, ReadAt, DeviceName, DeviceModel, DeviceType, FirmwareVersion, ApplianceKey, WebcatVersion,
        IPSVersion, UptimeSeconds, BootTime, CPUTempC, NPUTempC, MemoryCapacityMB, MemoryPercentUsed, DiskCapacityMB, DiskPercentUsed,
        SwapCapacityMB, SwapPercentUsed, LiveUsers, HttpHits, FtpHits, Pop3Hits, ImapHits, SmtpHits, HAEnabled, HAState, HAPeerState,
        HAConfigMode, HALoadBalancing, HAPort, HACurrentIP, HAPeerIP, HAPeerApplianceKey, AuxAdminPort, AuxAdminIP)
    SELECT @AssetId, @ScanId, SYSDATETIME(), DeviceName, DeviceModel, DeviceType, FirmwareVersion, ApplianceKey, WebcatVersion,
        IPSVersion, UptimeSeconds, BootTime, CPUTempC, NPUTempC, MemoryCapacityMB, MemoryPercentUsed, DiskCapacityMB, DiskPercentUsed,
        SwapCapacityMB, SwapPercentUsed, LiveUsers, HttpHits, FtpHits, Pop3Hits, ImapHits, SmtpHits, HAEnabled, HAState, HAPeerState,
        HAConfigMode, HALoadBalancing, HAPort, HACurrentIP, HAPeerIP, HAPeerApplianceKey, AuxAdminPort, AuxAdminIP
    FROM @f;

    DELETE FROM dbo.AssetFirewallItem WHERE AssetId = @AssetId;
    INSERT dbo.AssetFirewallItem (AssetId, Category, SortOrder, Name, Status, ExpiryDate, Detail)
    SELECT @AssetId, Category, SortOrder, Name, Status, ExpiryDate, Detail FROM @items;

    -- The firewall's own uptime is the device's last boot
    UPDATE a SET LastBootTime = f.BootTime
    FROM dbo.Asset AS a CROSS JOIN @f AS f
    WHERE a.AssetId = @AssetId AND f.BootTime IS NOT NULL;

    COMMIT;
END;
GO

/* Saves one Wi-Fi access point's readings (JSON from the scanner), replacing the previous ones. */
CREATE OR ALTER PROCEDURE dbo.usp_SaveWifi
    @AssetId INT,
    @ScanId  INT = NULL,
    @Json    NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @Json IS NULL OR ISJSON(@Json) = 0 RETURN;

    BEGIN TRAN;
    DELETE FROM dbo.AssetWifi WHERE AssetId = @AssetId;
    INSERT dbo.AssetWifi (AssetId, ScanId, ReadAt, Radios, RadiosUp, Networks, UplinkStatus, UplinkSpeedMbps, MACAddress,
                          UptimeSeconds, BootTime, TrafficInMB, TrafficOutMB)
    SELECT @AssetId, @ScanId, SYSDATETIME(), Radios, RadiosUp, Networks, LEFT(UplinkStatus, 10), UplinkSpeedMbps, LEFT(MACAddress, 17),
           UptimeSeconds, TRY_CONVERT(DATETIME2(0), BootTime), TrafficInMB, TrafficOutMB
    FROM OPENJSON(@Json) WITH (
        Radios INT, RadiosUp INT, Networks INT, UplinkStatus NVARCHAR(50), UplinkSpeedMbps INT, MACAddress NVARCHAR(50),
        UptimeSeconds BIGINT, BootTime NVARCHAR(30), TrafficInMB DECIMAL(18,1), TrafficOutMB DECIMAL(18,1));

    DELETE FROM dbo.AssetWifiItem WHERE AssetId = @AssetId;
    INSERT dbo.AssetWifiItem (AssetId, Category, SortOrder, Name, Status, Networks, InMB, OutMB, Detail)
    SELECT @AssetId, Category, ISNULL(SortOrder, 0), LEFT(Name, 200), LEFT(Status, 50), Networks, InMB, OutMB, LEFT(Detail, 500)
    FROM OPENJSON(@Json, N'$.Items') WITH (
        Category NVARCHAR(30), SortOrder INT, Name NVARCHAR(400), Status NVARCHAR(100), Networks INT,
        InMB DECIMAL(18,1), OutMB DECIMAL(18,1), Detail NVARCHAR(1000))
    WHERE Category IS NOT NULL AND Name IS NOT NULL;

    -- The AP's uptime is the device's last boot
    UPDATE a SET LastBootTime = w.BootTime
    FROM dbo.Asset AS a JOIN dbo.AssetWifi AS w ON w.AssetId = a.AssetId
    WHERE a.AssetId = @AssetId AND w.BootTime IS NOT NULL;
    COMMIT;
END;
GO

/* Records what has been done about a device (normally an unknown one). Give @AssetId or @IPAddress.
   @Status: Investigating, Approved (known and allowed), Removed (taken off the network) or New (clears the review).
   @DeviceType, if given, is kept by future scans (e.g. 'Printer', 'IP Camera / NVR'). */
CREATE OR ALTER PROCEDURE dbo.usp_SetDeviceReview
    @AssetId    INT = NULL,
    @IPAddress  VARCHAR(45) = NULL,
    @Status     NVARCHAR(30),
    @Notes      NVARCHAR(1000) = NULL,
    @DeviceType NVARCHAR(50) = NULL,
    @ReviewedBy NVARCHAR(256) = NULL    -- the web site passes the signed-in user; otherwise your own login
AS
BEGIN
    SET NOCOUNT ON;
    SET @ReviewedBy = ISNULL(NULLIF(LTRIM(RTRIM(@ReviewedBy)), N''), ORIGINAL_LOGIN());
    SET @Notes = NULLIF(LTRIM(RTRIM(@Notes)), N'');
    IF @Status NOT IN (N'New', N'Investigating', N'Approved', N'Removed')
        THROW 50001, N'Status must be New, Investigating, Approved or Removed.', 1;
    IF @AssetId IS NULL
        SELECT TOP 1 @AssetId = AssetId FROM dbo.Asset
        WHERE IPAddress = @IPAddress OR CONCAT(N',', AdditionalIPs, N',') LIKE N'%,' + @IPAddress + N',%'
        ORDER BY LastSeen DESC;
    IF @AssetId IS NULL OR NOT EXISTS (SELECT 1 FROM dbo.Asset WHERE AssetId = @AssetId)
        THROW 50002, N'No device found with that AssetId or IP address.', 1;

    -- Keep a record of every review change, with who made it
    INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue, ChangedBy)
    SELECT AssetId, NULL, N'Review', ISNULL(ReviewStatus, N'New'),
           CONCAT(@Status, CASE WHEN @Notes IS NOT NULL AND @Status <> N'New' THEN N': ' + @Notes END), @ReviewedBy
    FROM dbo.Asset WHERE AssetId = @AssetId;

    UPDATE dbo.Asset
    SET ReviewStatus     = NULLIF(@Status, N'New'),
        ReviewNotes      = CASE WHEN @Status = N'New' THEN NULL ELSE ISNULL(@Notes, ReviewNotes) END,
        ReviewedBy       = CASE WHEN @Status = N'New' THEN NULL ELSE @ReviewedBy END,
        ReviewedAt       = CASE WHEN @Status = N'New' THEN NULL ELSE SYSDATETIME() END,
        DeviceType       = ISNULL(@DeviceType, DeviceType),
        DeviceTypeLocked = CASE WHEN @DeviceType IS NOT NULL THEN 1 ELSE DeviceTypeLocked END
    WHERE AssetId = @AssetId;

    IF @DeviceType IS NOT NULL
        INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue, ChangedBy)
        VALUES (@AssetId, NULL, N'Device type set by review', NULL, @DeviceType, @ReviewedBy);

    SELECT AssetId, IPAddress, DeviceType, ReviewStatus, ReviewNotes, ReviewedBy, ReviewedAt FROM dbo.Asset WHERE AssetId = @AssetId;
END;
GO

/* ================================================================ Views */

CREATE OR ALTER VIEW dbo.vw_AssetInventory
AS
SELECT
    AssetId, AssetTag, Hostname, IPAddress, MACAddress, DeviceType,
    COALESCE(Manufacturer, MacVendor) AS Manufacturer,
    Model, SerialNumber, OperatingSystem, OSVersion, OSArchitecture, Domain,
    CPU, CPUCores, CPULogicalProcessors, RAMGB, MemorySlotsUsed, MemorySlotsTotal, MaxMemoryGB,
    DiskTotalGB, DiskUsedGB, DiskFreeGB,
    CAST(CASE WHEN DiskTotalGB > 0 THEN 100.0 * DiskFreeGB / DiskTotalGB END AS DECIMAL(5,1)) AS DiskPercentFree,
    MonitorCount, IsVirtual, LoggedOnUser, LastLoggedOnUser,
    LastBootTime,
    CAST(CASE WHEN IsOnline = 1 AND LastBootTime IS NOT NULL AND LastInventoryTime IS NOT NULL
              THEN DATEDIFF(MINUTE, LastBootTime, LastInventoryTime) / 1440.0 END AS DECIMAL(8,1)) AS UptimeDays,
    BiosVersion, BiosReleaseDate,
    Location, AssignedTo, WarrantyExpires,
    CASE WHEN IsOnline = 1 THEN 'Online' ELSE 'Offline' END AS Status,
    WmiStatus, FirstSeen, LastSeen, LastInventoryTime,
    DATEDIFF(DAY, LastSeen, SYSDATETIME()) AS DaysSinceSeen
FROM dbo.Asset;
GO

CREATE OR ALTER VIEW dbo.vw_AssetCountByType
AS
SELECT
    ISNULL(DeviceType, N'Unknown')                AS DeviceType,
    COUNT(*)                                      AS Total,
    SUM(CASE WHEN IsOnline = 1 THEN 1 ELSE 0 END) AS OnlineNow
FROM dbo.Asset
GROUP BY ISNULL(DeviceType, N'Unknown');
GO

CREATE OR ALTER VIEW dbo.vw_RecentChanges
AS
SELECT c.ChangedAt, a.Hostname, a.IPAddress, c.FieldName, c.OldValue, c.NewValue, c.AssetId, c.ScanId
FROM dbo.AssetChange AS c
JOIN dbo.Asset AS a ON a.AssetId = c.AssetId;
GO

/* Uptime, last restart, last shutdown, last sleep / wake per machine. */
CREATE OR ALTER VIEW dbo.vw_AssetPowerSummary
AS
SELECT
    a.AssetId, a.Hostname, a.IPAddress, a.DeviceType, a.LoggedOnUser, a.LastLoggedOnUser,
    CASE WHEN a.IsOnline = 1 THEN 'Online' ELSE 'Offline' END AS Status,
    a.LastSeen,
    a.LastBootTime,
    CAST(CASE WHEN a.IsOnline = 1 AND a.LastBootTime IS NOT NULL AND a.LastInventoryTime IS NOT NULL
              THEN DATEDIFF(MINUTE, a.LastBootTime, a.LastInventoryTime) / 1440.0 END AS DECIMAL(8,1)) AS UptimeDays,
    p.LastStartup,
    lb.BootType                AS LastStartupType,
    p.LastPowerOn,             -- latest start of any kind, including resume from hibernation
    p.LastShutdown,
    sr.EventTime               AS LastShutdownRequested,
    sr.UserName                AS ShutdownRequestedBy,
    sr.Detail                  AS ShutdownRequestDetail,
    p.LastUnexpectedShutdown,
    p.LastSleep,
    p.LastWake,
    (SELECT MAX(v) FROM (VALUES (a.LastBootTime), (p.LastStartup), (p.LastPowerOn), (p.LastWake)) AS x (v)) AS AwakeSince,
    p.Startups30Days,
    p.Sleeps30Days,
    p.UnexpectedShutdowns30Days
FROM dbo.Asset AS a
OUTER APPLY (
    SELECT
        MAX(CASE WHEN e.EventType = N'Startup' THEN e.EventTime END)                                           AS LastStartup,
        MAX(CASE WHEN e.EventType = N'Boot type' THEN e.EventTime END)                                         AS LastPowerOn,
        MAX(CASE WHEN e.EventType = N'Shutdown' THEN e.EventTime END)                                          AS LastShutdown,
        MAX(CASE WHEN e.EventType IN (N'Unexpected shutdown', N'Crash / power loss') THEN e.EventTime END)     AS LastUnexpectedShutdown,
        MAX(CASE WHEN e.EventType IN (N'Sleep', N'Modern Standby entered') THEN e.EventTime END)              AS LastSleep,
        MAX(CASE WHEN e.EventType IN (N'Wake', N'Modern Standby exited') THEN e.EventTime END)                AS LastWake,
        SUM(CASE WHEN e.EventType = N'Startup' AND e.EventTime >= DATEADD(DAY, -30, SYSDATETIME()) THEN 1 ELSE 0 END) AS Startups30Days,
        SUM(CASE WHEN e.EventType IN (N'Sleep', N'Modern Standby entered') AND e.EventTime >= DATEADD(DAY, -30, SYSDATETIME()) THEN 1 ELSE 0 END) AS Sleeps30Days,
        SUM(CASE WHEN e.EventType = N'Unexpected shutdown' AND e.EventTime >= DATEADD(DAY, -30, SYSDATETIME()) THEN 1 ELSE 0 END) AS UnexpectedShutdowns30Days
    FROM dbo.AssetPowerEvent AS e
    WHERE e.AssetId = a.AssetId
) AS p
OUTER APPLY (
    SELECT TOP (1) e.EventTime, e.UserName, e.Detail
    FROM dbo.AssetPowerEvent AS e
    WHERE e.AssetId = a.AssetId AND e.EventType = N'Shutdown requested'
    ORDER BY e.EventTime DESC
) AS sr
OUTER APPLY (
    SELECT TOP (1) e.Detail AS BootType
    FROM dbo.AssetPowerEvent AS e
    WHERE e.AssetId = a.AssetId AND e.EventType = N'Boot type'
      AND e.EventTime BETWEEN DATEADD(MINUTE, -5, p.LastStartup) AND DATEADD(MINUTE, 5, p.LastStartup)
    ORDER BY e.EventTime DESC
) AS lb;
GO

/* Every power event, newest first when you ORDER BY EventTime DESC. */
CREATE OR ALTER VIEW dbo.vw_PowerEvents
AS
SELECT e.EventTime, a.Hostname, a.IPAddress, e.EventType, e.UserName, e.Detail, e.EventId, e.Source, e.AssetId
FROM dbo.AssetPowerEvent AS e
JOIN dbo.Asset AS a ON a.AssetId = e.AssetId;
GO

/* Current drive space per drive letter. */
CREATE OR ALTER VIEW dbo.vw_DiskSpace
AS
SELECT
    a.AssetId, a.Hostname, a.IPAddress, a.DeviceType,
    v.DriveLetter, v.Label, v.FileSystem, v.SizeGB, v.UsedGB, v.FreeGB, v.PercentFree,
    CASE WHEN v.PercentFree < 10 THEN 'Low' WHEN v.PercentFree < 20 THEN 'Warning' ELSE 'OK' END AS SpaceStatus,
    v.LastSeen AS CheckedAt
FROM dbo.AssetVolume AS v
JOIN dbo.Asset AS a ON a.AssetId = v.AssetId
WHERE v.IsPresent = 1;
GO

CREATE OR ALTER VIEW dbo.vw_PhysicalDisks
AS
SELECT a.AssetId, a.Hostname, a.IPAddress, d.DiskNumber, d.Model, d.SerialNumber, d.BusType, d.MediaType, d.SizeGB,
       d.HealthStatus, d.FirstSeen, d.LastSeen
FROM dbo.AssetDisk AS d
JOIN dbo.Asset AS a ON a.AssetId = d.AssetId
WHERE d.IsPresent = 1;
GO

CREATE OR ALTER VIEW dbo.vw_MemoryModules
AS
SELECT a.AssetId, a.Hostname, a.IPAddress, a.RAMGB AS TotalRAMGB, a.MemorySlotsUsed, a.MemorySlotsTotal, a.MaxMemoryGB,
       m.Bank, m.Slot, m.CapacityGB, m.MemoryType, m.FormFactor, m.SpeedMHz, m.ConfiguredSpeedMHz,
       m.Manufacturer, m.PartNumber, m.SerialNumber, m.FirstSeen, m.LastSeen
FROM dbo.AssetMemory AS m
JOIN dbo.Asset AS a ON a.AssetId = m.AssetId
WHERE m.IsPresent = 1;
GO

CREATE OR ALTER VIEW dbo.vw_Monitors
AS
SELECT a.AssetId, a.Hostname, a.IPAddress, a.LoggedOnUser, a.LastLoggedOnUser, m.Manufacturer, m.Model, m.SerialNumber, m.SizeInches,
       m.ConnectionType, m.IsInternal, m.ManufactureYear, m.FirstSeen, m.LastSeen
FROM dbo.AssetMonitor AS m
JOIN dbo.Asset AS a ON a.AssetId = m.AssetId
WHERE m.IsPresent = 1;
GO

CREATE OR ALTER VIEW dbo.vw_InstalledSoftware
AS
SELECT a.AssetId, a.Hostname, a.IPAddress, s.Name, s.Version, s.Publisher, s.InstallDate, s.Architecture, s.FirstSeen, s.LastSeen
FROM dbo.AssetSoftware AS s
JOIN dbo.Asset AS a ON a.AssetId = s.AssetId
WHERE s.IsPresent = 1;
GO

CREATE OR ALTER VIEW dbo.vw_Firewalls
AS
SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, a.IPAddress, a.AdditionalIPs, a.IsOnline, a.LastSeen, a.SnmpLocation,
       f.ReadAt, f.DeviceName, f.DeviceModel, f.DeviceType, f.FirmwareVersion, f.ApplianceKey, f.WebcatVersion, f.IPSVersion,
       f.UptimeSeconds, f.BootTime, f.CPUTempC, f.NPUTempC, f.MemoryCapacityMB, f.MemoryPercentUsed, f.DiskCapacityMB, f.DiskPercentUsed,
       f.SwapCapacityMB, f.SwapPercentUsed, f.LiveUsers, f.HttpHits, f.FtpHits, f.Pop3Hits, f.ImapHits, f.SmtpHits,
       f.HAEnabled, f.HAState, f.HAPeerState, f.HAConfigMode, f.HALoadBalancing, f.HAPort, f.HACurrentIP, f.HAPeerIP, f.HAPeerApplianceKey,
       f.AuxAdminPort, f.AuxAdminIP
FROM dbo.AssetFirewall AS f
JOIN dbo.Asset AS a ON a.AssetId = f.AssetId;
GO

CREATE OR ALTER VIEW dbo.vw_FirewallItems
AS
SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, i.Category, i.SortOrder, i.Name, i.Status, i.ExpiryDate,
       CASE WHEN i.ExpiryDate IS NOT NULL THEN DATEDIFF(DAY, CAST(SYSDATETIME() AS DATE), i.ExpiryDate) END AS DaysLeft, i.Detail
FROM dbo.AssetFirewallItem AS i
JOIN dbo.Asset AS a ON a.AssetId = i.AssetId;
GO

CREATE OR ALTER VIEW dbo.vw_WifiAccessPoints
AS
SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, a.IPAddress, a.AdditionalIPs, a.IsOnline, a.LastSeen, a.SnmpLocation,
       COALESCE(a.Manufacturer, a.MacVendor) AS Manufacturer, a.Model, a.SerialNumber, a.BiosVersion AS Firmware, a.OperatingSystem,
       ISNULL(w.MACAddress, a.MACAddress) AS MACAddress,
       w.ReadAt, w.Radios, w.RadiosUp, w.Networks, w.UplinkStatus, w.UplinkSpeedMbps, w.UptimeSeconds, w.BootTime, w.TrafficInMB, w.TrafficOutMB
FROM dbo.AssetWifi AS w
JOIN dbo.Asset AS a ON a.AssetId = w.AssetId;
GO

CREATE OR ALTER VIEW dbo.vw_WifiItems
AS
SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, i.Category, i.SortOrder, i.Name, i.Status, i.Networks, i.InMB, i.OutMB, i.Detail
FROM dbo.AssetWifiItem AS i
JOIN dbo.Asset AS a ON a.AssetId = i.AssetId;
GO

/* Devices that answer on the network but have never been read over WMI or SNMP ("Never identified"),
   plus devices that were read before but could not be read at the last scan ("Access lost"). */
CREATE OR ALTER VIEW dbo.vw_UnknownDevices
AS
SELECT
    a.AssetId, a.IPAddress, a.AdditionalIPs, a.MACAddress, a.MacVendor, a.Hostname, a.DnsName,
    a.DeviceType AS GuessedType, a.DeviceTypeLocked, a.OpenPorts, a.DiscoveryMethods, a.WmiStatus,
    a.IsOnline, a.FirstSeen, a.LastSeen, a.LastScanId,
    CASE WHEN a.LastInventoryTime IS NULL AND a.SnmpSysObjectId IS NULL AND a.SnmpSysDescr IS NULL
         THEN N'Never identified' ELSE N'Access lost' END AS AccessState,
    CONCAT_WS(N'; ',
        CASE WHEN a.WmiStatus IS NOT NULL AND a.WmiStatus <> N'OK' THEN N'WMI failed: ' + LEFT(a.WmiStatus, 200)
             WHEN CONCAT(N',', a.OpenPorts, N',') LIKE N'%,135,%' OR CONCAT(N',', a.OpenPorts, N',') LIKE N'%,5985,%' THEN N'WMI not answered'
             ELSE N'No Windows management ports open (135, 5985)' END,
        N'no SNMP reply with the configured communities') AS WhyNotRead,
    ISNULL(a.ReviewStatus, N'New') AS ReviewStatus, a.ReviewNotes, a.ReviewedBy, a.ReviewedAt,
    a.Location, a.Notes
FROM dbo.Asset AS a
WHERE ISNULL(a.DiscoveryMethods, N'') NOT LIKE N'%WMI%'
  AND ISNULL(a.DiscoveryMethods, N'') NOT LIKE N'%SNMP%';
GO

/* ================================================================ Web site access */

/* Who can see what on the Asset Audit web site. Account is DOMAIN\user or DOMAIN\group.
   Area: Inventory, Hardware (also gives Installed Software), Activity (Activity and Uptime, opened from Device Hardware),
   Firewall, Wifi, Unknown, Admin (manage access). */
IF OBJECT_ID(N'dbo.WebAccess', N'U') IS NULL
CREATE TABLE dbo.WebAccess (
    Account    NVARCHAR(256) NOT NULL,
    Area       NVARCHAR(30)  NOT NULL,
    GrantedBy  NVARCHAR(256) NULL,
    GrantedAt  DATETIME2(0)  NOT NULL CONSTRAINT DF_WebAccess_GrantedAt DEFAULT SYSDATETIME(),
    CONSTRAINT PK_WebAccess PRIMARY KEY (Account, Area),
    CONSTRAINT CK_WebAccess_Area CHECK (Area IN (N'Inventory', N'Hardware', N'Activity', N'Edit', N'Firewall', N'Wifi', N'Unknown', N'Admin'))
);
GO

/* Activity and Uptime became its own area (it used to come with Hardware). Widen the check on existing databases, and
   give it to accounts that already had every other area, so full-access accounts keep full access. */
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_WebAccess_Area' AND definition LIKE N'%Activity%')
BEGIN
    ALTER TABLE dbo.WebAccess DROP CONSTRAINT CK_WebAccess_Area;
    ALTER TABLE dbo.WebAccess ADD CONSTRAINT CK_WebAccess_Area
        CHECK (Area IN (N'Inventory', N'Hardware', N'Activity', N'Firewall', N'Wifi', N'Unknown', N'Admin'));

    DECLARE @full TABLE (Account NVARCHAR(256));
    INSERT @full SELECT Account FROM dbo.WebAccess GROUP BY Account HAVING COUNT(DISTINCT Area) = 6;
    INSERT dbo.WebAccess (Account, Area, GrantedBy) SELECT Account, N'Activity', N'Database.sql' FROM @full;
    INSERT dbo.WebAccessLog (ChangedBy, Account, Area, Action) SELECT N'Database.sql', Account, N'Activity', N'Granted' FROM @full;
END
GO

/* Every grant and removal made on the web site's Access page. */
IF OBJECT_ID(N'dbo.WebAccessLog', N'U') IS NULL
CREATE TABLE dbo.WebAccessLog (
    LogId      BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_WebAccessLog PRIMARY KEY,
    ChangedAt  DATETIME2(0)  NOT NULL CONSTRAINT DF_WebAccessLog_ChangedAt DEFAULT SYSDATETIME(),
    ChangedBy  NVARCHAR(256) NOT NULL,
    Account    NVARCHAR(256) NOT NULL,
    Area       NVARCHAR(30)  NOT NULL,
    Action     NVARCHAR(10)  NOT NULL   -- Granted / Removed
);
GO

/* Device Edit (correct make, model, serial, firmware and asset tag on the Asset Inventory page) became an area.
   Widen the check on existing databases, and give it to accounts that already had every other area. */
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_WebAccess_Area' AND definition LIKE N'%''Edit''%')
BEGIN
    ALTER TABLE dbo.WebAccess DROP CONSTRAINT CK_WebAccess_Area;
    ALTER TABLE dbo.WebAccess ADD CONSTRAINT CK_WebAccess_Area
        CHECK (Area IN (N'Inventory', N'Hardware', N'Activity', N'Edit', N'Firewall', N'Wifi', N'Unknown', N'Admin'));

    DECLARE @full TABLE (Account NVARCHAR(256));
    INSERT @full SELECT Account FROM dbo.WebAccess GROUP BY Account HAVING COUNT(DISTINCT Area) = 7;
    INSERT dbo.WebAccess (Account, Area, GrantedBy) SELECT Account, N'Edit', N'Database.sql' FROM @full;
    INSERT dbo.WebAccessLog (ChangedBy, Account, Area, Action) SELECT N'Database.sql', Account, N'Edit', N'Granted' FROM @full;
END
GO

/* Device Edit on the web site: saves make, model, serial, firmware/BIOS and asset tag typed in by hand.
   A value typed in is kept from then on (the scan won't overwrite it); a field left empty goes back to the scan.
   Every change is logged in dbo.AssetChange with who made it. Returns the fields changed. */
CREATE OR ALTER PROCEDURE dbo.usp_EditAsset
    @AssetId      INT,
    @Manufacturer NVARCHAR(255) = NULL,
    @Model        NVARCHAR(255) = NULL,
    @SerialNumber NVARCHAR(128) = NULL,
    @BiosVersion  NVARCHAR(255) = NULL,
    @AssetTag     NVARCHAR(50)  = NULL,
    @EditedBy     NVARCHAR(256)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    SET @Manufacturer = NULLIF(LTRIM(RTRIM(@Manufacturer)), N'');
    SET @Model        = NULLIF(LTRIM(RTRIM(@Model)), N'');
    SET @SerialNumber = NULLIF(LTRIM(RTRIM(@SerialNumber)), N'');
    SET @BiosVersion  = NULLIF(LTRIM(RTRIM(@BiosVersion)), N'');
    SET @AssetTag     = NULLIF(LTRIM(RTRIM(@AssetTag)), N'');

    IF NOT EXISTS (SELECT 1 FROM dbo.Asset WHERE AssetId = @AssetId)
        THROW 50001, N'That device was not found. It may have been removed.', 1;

    -- The scan matches devices by serial number, and asset tags identify a device, so both must be unique
    DECLARE @Other NVARCHAR(300);
    IF @SerialNumber IS NOT NULL
    BEGIN
        SELECT TOP (1) @Other = ISNULL(Hostname, IPAddress) FROM dbo.Asset WHERE SerialNumber = @SerialNumber AND AssetId <> @AssetId;
        IF @Other IS NOT NULL
        BEGIN
            DECLARE @m1 NVARCHAR(2048) = CONCAT(N'Serial number ', @SerialNumber, N' is already used by ', @Other, N'.');
            THROW 50002, @m1, 1;
        END
    END
    IF @AssetTag IS NOT NULL
    BEGIN
        SELECT TOP (1) @Other = ISNULL(Hostname, IPAddress) FROM dbo.Asset WHERE AssetTag = @AssetTag AND AssetId <> @AssetId;
        IF @Other IS NOT NULL
        BEGIN
            DECLARE @m2 NVARCHAR(2048) = CONCAT(N'Asset tag ', @AssetTag, N' is already used by ', @Other, N'.');
            THROW 50003, @m2, 1;
        END
    END

    BEGIN TRANSACTION;

    DECLARE @c TABLE (FieldName NVARCHAR(50), OldValue NVARCHAR(1024), NewValue NVARCHAR(1024));
    INSERT @c (FieldName, OldValue, NewValue)
    SELECT v.FieldName, v.OldValue, v.NewValue
    FROM dbo.Asset AS a WITH (UPDLOCK)
    CROSS APPLY (VALUES
        (N'Manufacturer', a.Manufacturer, @Manufacturer),
        (N'Model',        a.Model,        @Model),
        (N'SerialNumber', a.SerialNumber, @SerialNumber),
        (N'BiosVersion',  a.BiosVersion,  @BiosVersion),
        (N'AssetTag',     a.AssetTag,     @AssetTag)
    ) AS v (FieldName, OldValue, NewValue)
    WHERE a.AssetId = @AssetId
      AND (   (v.OldValue IS NULL AND v.NewValue IS NOT NULL)
           OR (v.OldValue IS NOT NULL AND v.NewValue IS NULL)
           OR CONVERT(VARBINARY(2048), v.OldValue) <> CONVERT(VARBINARY(2048), v.NewValue));   -- case changes count too

    -- Hand-entered fields: add the ones given a value, drop the ones cleared (asset tag is never scanned)
    DECLARE @manual NVARCHAR(200) = (SELECT ISNULL(ManualFields, N'|') FROM dbo.Asset WHERE AssetId = @AssetId);
    DECLARE @f NVARCHAR(50), @n NVARCHAR(1024);
    DECLARE fc CURSOR LOCAL FAST_FORWARD FOR SELECT FieldName, NewValue FROM @c WHERE FieldName <> N'AssetTag';
    OPEN fc; FETCH NEXT FROM fc INTO @f, @n;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @manual = REPLACE(@manual, N'|' + @f + N'|', N'|');
        IF @n IS NOT NULL SET @manual = @manual + @f + N'|';
        FETCH NEXT FROM fc INTO @f, @n;
    END
    CLOSE fc; DEALLOCATE fc;

    UPDATE dbo.Asset SET
        Manufacturer = @Manufacturer, Model = @Model, SerialNumber = @SerialNumber,
        BiosVersion = @BiosVersion, AssetTag = @AssetTag, ManualFields = NULLIF(@manual, N'|')
    WHERE AssetId = @AssetId AND EXISTS (SELECT 1 FROM @c);

    INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue, ChangedBy)
    SELECT @AssetId, NULL, FieldName, OldValue, NewValue, @EditedBy FROM @c;

    COMMIT TRANSACTION;
    SELECT FieldName FROM @c;
END;
GO

/* Rescan requests: the web site queues a device here ("Rescan" on Unknown Devices); Invoke-ScanQueue.ps1, run every
   minute by a scheduled task as the scan account, scans each queued address on its own and records the result. */
IF OBJECT_ID(N'dbo.ScanRequest', N'U') IS NULL
CREATE TABLE dbo.ScanRequest (
    RequestId    INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ScanRequest PRIMARY KEY,
    AssetId      INT            NOT NULL,
    IPAddress    VARCHAR(45)    NOT NULL,
    RequestedBy  NVARCHAR(256)  NOT NULL,
    RequestedAt  DATETIME2(0)   NOT NULL CONSTRAINT DF_ScanRequest_RequestedAt DEFAULT SYSDATETIME(),
    Status       NVARCHAR(20)   NOT NULL CONSTRAINT DF_ScanRequest_Status DEFAULT N'Queued',   -- Queued / Running / Done / Failed
    StartedAt    DATETIME2(0)   NULL,
    FinishedAt   DATETIME2(0)   NULL,
    ScanId       INT            NULL,
    Message      NVARCHAR(500)  NULL,
    CONSTRAINT CK_ScanRequest_Status CHECK (Status IN (N'Queued', N'Running', N'Done', N'Failed'))
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ScanRequest_Asset' AND object_id = OBJECT_ID(N'dbo.ScanRequest'))
    CREATE INDEX IX_ScanRequest_Asset ON dbo.ScanRequest (AssetId, RequestId DESC);
GO

/* Queues a rescan of one device (one request at a time per device). Returns the request. */
CREATE OR ALTER PROCEDURE dbo.usp_RequestRescan
    @AssetId     INT,
    @RequestedBy NVARCHAR(256) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET @RequestedBy = ISNULL(NULLIF(LTRIM(RTRIM(@RequestedBy)), N''), ORIGINAL_LOGIN());
    DECLARE @IP VARCHAR(45) = (SELECT IPAddress FROM dbo.Asset WHERE AssetId = @AssetId);
    IF @IP IS NULL THROW 50001, N'That device was not found.', 1;

    BEGIN TRANSACTION;
    DECLARE @Id INT = (SELECT TOP (1) RequestId FROM dbo.ScanRequest WITH (UPDLOCK, HOLDLOCK)
                       WHERE AssetId = @AssetId AND Status IN (N'Queued', N'Running') ORDER BY RequestId DESC);
    IF @Id IS NULL
    BEGIN
        INSERT dbo.ScanRequest (AssetId, IPAddress, RequestedBy) VALUES (@AssetId, @IP, @RequestedBy);
        SET @Id = SCOPE_IDENTITY();
    END
    COMMIT TRANSACTION;
    SELECT RequestId, Status, RequestedAt FROM dbo.ScanRequest WHERE RequestId = @Id;
END;
GO

/* For Invoke-ScanQueue.ps1: gives up on requests stuck running for 2 hours, then takes the queued ones. */
CREATE OR ALTER PROCEDURE dbo.usp_TakeScanRequests
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.ScanRequest SET Status = N'Failed', FinishedAt = SYSDATETIME(), Message = N'Did not finish within 2 hours'
    WHERE Status = N'Running' AND StartedAt < DATEADD(HOUR, -2, SYSDATETIME());

    UPDATE TOP (50) dbo.ScanRequest SET Status = N'Running', StartedAt = SYSDATETIME()
    OUTPUT inserted.RequestId, inserted.AssetId, inserted.IPAddress
    WHERE Status = N'Queued';
END;
GO

/* For Invoke-ScanQueue.ps1: records how the requests went. With a scan ID, says whether each device answered. */
CREATE OR ALTER PROCEDURE dbo.usp_FinishScanRequests
    @RequestIds NVARCHAR(MAX),
    @ScanId     INT = NULL,
    @Failed     NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE r SET
        FinishedAt = SYSDATETIME(),
        ScanId     = @ScanId,
        Status     = CASE WHEN @Failed IS NULL AND @ScanId IS NOT NULL THEN N'Done' ELSE N'Failed' END,
        Message    = CASE WHEN @Failed IS NOT NULL OR @ScanId IS NULL THEN LEFT(ISNULL(@Failed, N'The scan did not start'), 500)
                          WHEN a.LastScanId = @ScanId THEN N'Answered and was read again'
                          ELSE N'Did not answer' END
    FROM dbo.ScanRequest AS r
    JOIN STRING_SPLIT(@RequestIds, N',') AS s ON TRY_CONVERT(INT, s.value) = r.RequestId
    LEFT JOIN dbo.Asset AS a ON a.AssetId = r.AssetId;
END;
GO

/* Devices deleted from the inventory (Device Edit > delete on the Asset Inventory page): what was removed, by whom
   and when. The device's own history (changes, software, power events, drive space...) is deleted with it. */
IF OBJECT_ID(N'dbo.AssetDeleted', N'U') IS NULL
CREATE TABLE dbo.AssetDeleted (
    DeletedId     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetDeleted PRIMARY KEY,
    AssetId       INT            NOT NULL,
    Device        NVARCHAR(255)  NOT NULL,
    IPAddress     VARCHAR(45)    NULL,
    MACAddress    VARCHAR(17)    NULL,
    DeviceType    NVARCHAR(50)   NULL,
    Manufacturer  NVARCHAR(255)  NULL,
    Model         NVARCHAR(255)  NULL,
    SerialNumber  NVARCHAR(128)  NULL,
    AssetTag      NVARCHAR(50)   NULL,
    FirstSeen     DATETIME2(0)   NULL,
    LastSeen      DATETIME2(0)   NULL,
    WasOnline     BIT            NULL,
    DeletedBy     NVARCHAR(256)  NOT NULL,
    DeletedAt     DATETIME2(0)   NOT NULL CONSTRAINT DF_AssetDeleted_DeletedAt DEFAULT SYSDATETIME()
);
GO

/* Deletes one device and everything recorded about it, logging it in dbo.AssetDeleted.
   A device that is still on the network comes back, as a new device, at the next scan that finds it. */
CREATE OR ALTER PROCEDURE dbo.usp_DeleteAsset
    @AssetId   INT,
    @DeletedBy NVARCHAR(256) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    SET @DeletedBy = ISNULL(NULLIF(LTRIM(RTRIM(@DeletedBy)), N''), ORIGINAL_LOGIN());

    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM dbo.Asset WITH (UPDLOCK, HOLDLOCK) WHERE AssetId = @AssetId)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, N'That device was not found. It may already have been deleted.', 1;
    END

    INSERT dbo.AssetDeleted (AssetId, Device, IPAddress, MACAddress, DeviceType, Manufacturer, Model, SerialNumber, AssetTag,
                             FirstSeen, LastSeen, WasOnline, DeletedBy)
    SELECT AssetId, LEFT(ISNULL(Hostname, IPAddress), 255), IPAddress, MACAddress, DeviceType, COALESCE(Manufacturer, MacVendor), Model,
           SerialNumber, AssetTag, FirstSeen, LastSeen, IsOnline, @DeletedBy
    FROM dbo.Asset WHERE AssetId = @AssetId;
    DECLARE @DeletedId INT = SCOPE_IDENTITY();

    DELETE dbo.ScanRequest WHERE AssetId = @AssetId;   -- no foreign key; the other device tables cascade
    DELETE dbo.Asset WHERE AssetId = @AssetId;
    COMMIT TRANSACTION;

    SELECT DeletedId, Device, WasOnline FROM dbo.AssetDeleted WHERE DeletedId = @DeletedId;
END;
GO

/* Deleted monitors are logged in dbo.AssetDeleted too: AssetId is the computer, MonitorId the monitor. */
IF COL_LENGTH(N'dbo.AssetDeleted', N'MonitorId') IS NULL
    ALTER TABLE dbo.AssetDeleted ADD MonitorId INT NULL;
GO

/* Deletes one monitor from the inventory, logging it in dbo.AssetDeleted and in the computer's history (dbo.AssetChange).
   A monitor still plugged in is added back the next time its computer is scanned. */
CREATE OR ALTER PROCEDURE dbo.usp_DeleteMonitor
    @MonitorId INT,
    @DeletedBy NVARCHAR(256) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    SET @DeletedBy = ISNULL(NULLIF(LTRIM(RTRIM(@DeletedBy)), N''), ORIGINAL_LOGIN());

    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM dbo.AssetMonitor WITH (UPDLOCK, HOLDLOCK) WHERE MonitorId = @MonitorId)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, N'That monitor was not found. It may already have been deleted.', 1;
    END

    INSERT dbo.AssetDeleted (AssetId, MonitorId, Device, IPAddress, MACAddress, DeviceType, Manufacturer, Model, SerialNumber,
                             FirstSeen, LastSeen, WasOnline, DeletedBy)
    SELECT m.AssetId, m.MonitorId,
           LEFT(CONCAT(N'Monitor ', NULLIF(CONCAT_WS(N' ', m.Manufacturer, m.Model), N''), N' on ', ISNULL(a.Hostname, a.IPAddress)), 255),
           a.IPAddress, NULL, N'Monitor', m.Manufacturer, m.Model, m.SerialNumber, m.FirstSeen, m.LastSeen, m.IsPresent, @DeletedBy
    FROM dbo.AssetMonitor AS m JOIN dbo.Asset AS a ON a.AssetId = m.AssetId
    WHERE m.MonitorId = @MonitorId;
    DECLARE @DeletedId INT = SCOPE_IDENTITY();

    INSERT dbo.AssetChange (AssetId, ScanId, FieldName, OldValue, NewValue, ChangedBy)
    SELECT AssetId, NULL, N'Monitor', LEFT(CONCAT_WS(N' ', Manufacturer, Model, N'serial ' + SerialNumber), 1024), N'Deleted', @DeletedBy
    FROM dbo.AssetMonitor WHERE MonitorId = @MonitorId;

    DELETE dbo.AssetMonitor WHERE MonitorId = @MonitorId;
    COMMIT TRANSACTION;

    SELECT DeletedId, Device, WasOnline FROM dbo.AssetDeleted WHERE DeletedId = @DeletedId;
END;
GO

/* Changes made to config.json on the web site's Settings page, one row per setting changed.
   SNMP community names are never stored: only how many there were before and after. */
IF OBJECT_ID(N'dbo.ConfigChange', N'U') IS NULL
CREATE TABLE dbo.ConfigChange (
    ChangeId   BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ConfigChange PRIMARY KEY,
    ChangedAt  DATETIME2(0)   NOT NULL CONSTRAINT DF_ConfigChange_ChangedAt DEFAULT SYSDATETIME(),
    ChangedBy  NVARCHAR(256)  NOT NULL,
    Setting    NVARCHAR(100)  NOT NULL,
    OldValue   NVARCHAR(2000) NULL,
    NewValue   NVARCHAR(2000) NULL
);
GO

/* The web site's account may run the edit, review, rescan and delete procedures (it has no other write access to devices) */
IF USER_ID(N'IIS APPPOOL\AssetAuditWeb') IS NOT NULL
BEGIN
    GRANT INSERT ON dbo.ConfigChange TO [IIS APPPOOL\AssetAuditWeb];
    GRANT EXECUTE ON dbo.usp_EditAsset TO [IIS APPPOOL\AssetAuditWeb];
    IF OBJECT_ID(N'dbo.usp_SetDeviceReview', N'P') IS NOT NULL
        GRANT EXECUTE ON dbo.usp_SetDeviceReview TO [IIS APPPOOL\AssetAuditWeb];
    GRANT EXECUTE ON dbo.usp_RequestRescan TO [IIS APPPOOL\AssetAuditWeb];
    GRANT EXECUTE ON dbo.usp_DeleteAsset TO [IIS APPPOOL\AssetAuditWeb];
    GRANT EXECUTE ON dbo.usp_DeleteMonitor TO [IIS APPPOOL\AssetAuditWeb];
END
GO

/* The site owner has every area. */
INSERT dbo.WebAccess (Account, Area, GrantedBy)
SELECT N'__SITE_ADMIN__', v.Area, N'Database.sql'
FROM (VALUES (N'Inventory'), (N'Hardware'), (N'Activity'), (N'Edit'), (N'Firewall'), (N'Wifi'), (N'Unknown'), (N'Admin')) AS v (Area)
WHERE NOT EXISTS (SELECT 1 FROM dbo.WebAccess AS w WHERE w.Account = N'__SITE_ADMIN__' AND w.Area = v.Area);
GO