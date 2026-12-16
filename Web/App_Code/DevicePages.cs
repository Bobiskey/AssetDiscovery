// Dashboard, Asset Inventory, Device Hardware, Installed Software and Activity / Uptime pages.
using System;
using System.Collections.Generic;
using System.Data;
using System.Text;

namespace AssetWeb
{
    public class DashboardPage : AuditPage
    {
        protected override string PageTitle { get { return "Dashboard"; } }
        protected override string RequiredArea { get { return null; } }

        protected override void Build(StringBuilder h)
        {
            var types = Db.Query(@"
SELECT ISNULL(DeviceType, N'Unknown') AS DeviceType, COUNT(*) AS Total, SUM(CASE WHEN IsOnline = 1 THEN 1 ELSE 0 END) AS Online
FROM dbo.Asset GROUP BY ISNULL(DeviceType, N'Unknown')
UNION ALL
SELECT N'Monitor', COUNT(*), SUM(CASE WHEN m.IsPresent = 1 THEN 1 ELSE 0 END)
FROM dbo.AssetMonitor AS m WHERE ISNULL(m.IsInternal, 0) = 0
HAVING COUNT(*) > 0
ORDER BY Total DESC, DeviceType;");
            var totals = Db.Query(@"
SELECT COUNT(*) AS Devices, SUM(CASE WHEN IsOnline = 1 THEN 1 ELSE 0 END) AS Online,
       (SELECT COUNT(*) FROM dbo.vw_UnknownDevices WHERE AccessState = N'Never identified' AND ReviewStatus NOT IN (N'Approved', N'Removed')) AS Unknown,
       (SELECT COUNT(*) FROM dbo.vw_UnknownDevices WHERE AccessState = N'Never identified' AND ReviewStatus = N'New') AS NotReviewed
FROM dbo.Asset;").Rows[0];
            var scan = Db.Query("SELECT TOP (1) ScanId, StartedAt, FinishedAt, Status, HostsProbed, HostsFound FROM dbo.ScanRun ORDER BY ScanId DESC");

            h.Append("<div class=\"summary\">");
            h.Append(Stat(totals["Devices"], "devices on the network", Convert.ToString(totals["Online"]) + " online at the last scan", Can(Areas.Inventory) ? "Inventory.aspx" : null, ""));
            h.Append(Stat(totals["Unknown"], "unknown devices", Convert.ToString(totals["NotReviewed"]) + " not reviewed yet", Can(Areas.Unknown) ? "Unknown.aspx" : null,
                          Convert.ToInt32(totals["Unknown"]) > 0 ? "bad" : "good"));
            if (scan.Rows.Count > 0)
            {
                var s = scan.Rows[0];
                var running = Convert.ToString(s["Status"]) == "Running";
                h.Append(Stat(H.Date(s["FinishedAt"] == DBNull.Value ? s["StartedAt"] : s["FinishedAt"]), running ? "scan started" : "last scan",
                              running ? "Running, " + Convert.ToString(s["HostsFound"]) + " found so far (" + Convert.ToString(s["HostsProbed"]) + " addresses)"
                                      : Convert.ToString(s["Status"]) + ", " + Convert.ToString(s["HostsFound"]) + " found of " + Convert.ToString(s["HostsProbed"]) + " addresses",
                              null, running || Convert.ToString(s["Status"]) == "Completed" ? "small" : "small warn"));
            }
            h.Append("</div>");

            h.Append("<h2>Devices by type</h2><div class=\"tiles\">");
            foreach (DataRow r in types.Rows)
            {
                var type = (string)r["DeviceType"];
                string link = null;
                if (type == "Firewall" && Can(Areas.Firewall)) link = "Firewall.aspx";
                else if (type == "Wireless AP" && Can(Areas.Wifi)) link = "Wifi.aspx";
                else if (Can(Areas.Inventory)) link = "Inventory.aspx?type=" + H.Url(type);
                var online = Convert.ToInt32(r["Online"]);
                var total = Convert.ToInt32(r["Total"]);
                var sub = type == "Monitor" ? online + " connected" : online + " online" + (total - online > 0 ? ", " + (total - online) + " offline" : "");
                h.Append(link != null ? "<a class=\"tile\" href=\"" + H.Attr(link) + "\">" : "<div class=\"tile\">");
                h.Append("<span class=\"n\">" + total + "</span><span class=\"t\">" + H.Enc(type) + "</span><span class=\"s\">" + H.Enc(sub) + "</span>");
                h.Append(link != null ? "</a>" : "</div>");
            }
            if (types.Rows.Count == 0) h.Append("<p>No devices yet. They appear after the first scan.</p>");
            h.Append("</div>");

            h.Append("<h2>Your pages</h2><div class=\"cards\">");
            var pages = new[] { new[] { Areas.Inventory, "Inventory.aspx" }, new[] { Areas.Hardware, "Hardware.aspx" }, new[] { Areas.Firewall, "Firewall.aspx" },
                                new[] { Areas.Wifi, "Wifi.aspx" }, new[] { Areas.Unknown, "Unknown.aspx" }, new[] { Areas.Admin, "Access.aspx" } };
            foreach (var p in pages)
                if (Can(p[0])) h.Append("<a class=\"card\" href=\"" + p[1] + "\"><b>" + H.Enc(Areas.Label(p[0])) + "</b><span>" + H.Enc(Areas.Description(p[0])) + "</span></a>");
            if (Can(Areas.Edit))
            {
                var days = SettingsPage.UnseenDays();
                var n = Db.Scalar(@"SELECT (SELECT COUNT(*) FROM dbo.Asset WHERE LastSeen < @Before) +
       (SELECT COUNT(*) FROM dbo.AssetMonitor WHERE ISNULL(IsInternal, 0) = 0 AND LastSeen < @Before)", "@Before", DateTime.Today.AddDays(-days));
                h.Append("<a class=\"card\" href=\"Unseen.aspx\"><b>Unseen Devices</b><span>" + H.Enc(n) + " not seen by the scan for " + days + (days == 1 ? " day" : " days") + " or more: check them and delete any that have gone</span></a>");
            }
            if (Can(Areas.Admin)) h.Append("<a class=\"card\" href=\"Settings.aspx\"><b>Scan Settings</b><span>Networks, ports, timings and how long data is kept (config.json)</span></a>");
            h.Append("</div>");
        }

        static string Stat(object value, string label, string sub, string link, string cls)
        {
            var open = link != null ? "<a class=\"stat " + cls + "\" href=\"" + H.Attr(link) + "\">" : "<div class=\"stat " + cls + "\">";
            return open + "<span class=\"n\">" + H.Enc(value) + "</span><span class=\"t\">" + H.Enc(label) + "</span><span class=\"s\">" + H.Enc(sub) + "</span>" + (link != null ? "</a>" : "</div>");
        }
    }

    // Shared filter bar: device type, online status, search
    static class Filters
    {
        public static List<string> DeviceTypes(bool withMonitors)
        {
            var list = new List<string>();
            foreach (DataRow r in Db.Query("SELECT DISTINCT ISNULL(DeviceType, N'Unknown') AS T FROM dbo.Asset ORDER BY T").Rows) list.Add((string)r["T"]);
            if (withMonitors && Convert.ToInt32(Db.Scalar("SELECT COUNT(*) FROM dbo.AssetMonitor WHERE ISNULL(IsInternal, 0) = 0")) > 0)
            {
                list.Add("Monitor");
                list.Sort(StringComparer.OrdinalIgnoreCase);
            }
            return list;
        }

        public static string Bar(string action, List<string> types, string type, string status, string search, string extra, bool showStatus = true)
        {
            var h = new StringBuilder("<form class=\"filters\" method=\"get\" action=\"" + action + "\">");
            h.Append("<label>Type <select name=\"type\" class=\"auto\"><option value=\"\">All types</option>");
            foreach (var t in types) h.Append("<option" + (t == type ? " selected" : "") + ">" + H.Enc(t) + "</option>");
            h.Append("</select></label>");
            if (showStatus)
            {
                h.Append("<label>Status <select name=\"status\" class=\"auto\">");
                foreach (var s in new[] { "All", "Online", "Offline" }) h.Append("<option" + (s == status ? " selected" : "") + ">" + s + "</option>");
                h.Append("</select></label>");
            }
            h.Append("<label>Search <input type=\"search\" name=\"q\" value=\"" + H.Attr(search) + "\" placeholder=\"Name, IP, MAC, serial, model...\"></label>");
            h.Append("<button type=\"submit\">Show</button>" + extra + "</form>");
            return h.ToString();
        }

        public static string NormaliseStatus(string s) { return s == "Online" || s == "Offline" ? s : "All"; }
    }

    // Asset Inventory, and the base of Unseen Devices (the same list and buttons, only devices not seen for UnseenDays days)
    public class InventoryPage : AuditPage
    {
        protected override string PageTitle { get { return "Asset Inventory"; } }
        protected override string RequiredArea { get { return Areas.Inventory; } }
        protected virtual string Self { get { return "Inventory.aspx"; } }
        // Unseen Devices: only devices (and monitors) last seen this many days ago or more; 0 = everything
        protected virtual int UnseenDays { get { return 0; } }

        const string Sql = @"
WITH Inv AS (
    SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, a.DnsName AS SubLine, ISNULL(a.DeviceType, N'Unknown') AS DeviceType,
           COALESCE(a.Manufacturer, a.MacVendor) AS Make, a.Model, a.SerialNumber, a.BiosVersion AS Firmware, a.BiosReleaseDate AS FirmwareDate,
           CASE WHEN a.OperatingSystem LIKE N'Sophos Firewall OS %' THEN N'Sophos Firewall OS' ELSE a.OperatingSystem END AS OperatingSystem,
           CASE WHEN a.OperatingSystem LIKE N'Sophos Firewall OS %' THEN a.BiosVersion ELSE a.OSVersion END AS OSVersion,
           a.OSArchitecture, a.IPAddress, a.AdditionalIPs, a.MACAddress, a.AssetTag, a.Location, a.AssignedTo,
           COALESCE(a.LoggedOnUser, a.LastLoggedOnUser) AS UserName,
           CASE WHEN a.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status, a.FirstSeen, a.LastSeen,
           a.Manufacturer AS RawMake, a.MacVendor, a.ManualFields, CAST(NULL AS INT) AS MonitorId
    FROM dbo.Asset AS a
    UNION ALL
    SELECT a.AssetId, N'On ' + ISNULL(a.Hostname, a.IPAddress),
           NULLIF(CONCAT_WS(N', ', CASE WHEN m.SizeInches IS NOT NULL THEN CONCAT(FORMAT(m.SizeInches, N'0.#'), N'""') END, m.ConnectionType,
                  CASE WHEN m.ManufactureYear IS NOT NULL THEN CONCAT(N'made ', m.ManufactureYear) END), N''),
           N'Monitor', m.Manufacturer, m.Model, m.SerialNumber, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
           CASE WHEN m.IsPresent = 1 THEN N'Connected' ELSE N'Not connected' END, m.FirstSeen, m.LastSeen,
           NULL, NULL, NULL, m.MonitorId
    FROM dbo.AssetMonitor AS m JOIN dbo.Asset AS a ON a.AssetId = m.AssetId
    WHERE ISNULL(m.IsInternal, 0) = 0
)
SELECT * FROM Inv
WHERE (@Unseen = 0 OR LastSeen < @Before)
  AND (@Type = N'' OR DeviceType = @Type)
  AND (@Status = N'All' OR (@Status = N'Online' AND Status IN (N'Online', N'Connected')) OR (@Status = N'Offline' AND Status IN (N'Offline', N'Not connected')))
  AND (@Search = N'' OR Device LIKE N'%' + @Search + N'%' OR IPAddress LIKE @Search + N'%' OR AdditionalIPs LIKE N'%' + @Search + N'%'
       OR SerialNumber LIKE N'%' + @Search + N'%' OR Model LIKE N'%' + @Search + N'%' OR Make LIKE N'%' + @Search + N'%'
       OR MACAddress LIKE N'%' + @Search + N'%' OR AssetTag LIKE N'%' + @Search + N'%' OR UserName LIKE N'%' + @Search + N'%')
ORDER BY DeviceType, Device, Model;";

        // Fields a user with Device Edit may correct: form name, column, longest value allowed, label
        static readonly string[][] EditFields = {
            new[] { "Manufacturer", "Make", "255" }, new[] { "Model", "Model", "255" }, new[] { "SerialNumber", "Serial number", "128" },
            new[] { "BiosVersion", "Firmware / BIOS", "255" }, new[] { "AssetTag", "Asset tag", "50" } };

        const string PenIcon = "<svg viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M11.7 1.3a1 1 0 0 1 1.4 0l1.6 1.6a1 1 0 0 1 0 1.4L5.4 13.6 1.5 14.5l.9-3.9z M10.3 2.7l3 3\"/></svg>";
        const string SaveIcon = "<svg viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M2 1.5h9.5L14.5 4.5V14.5H1.5V1.5z M4.5 1.5v4h6v-4 M4 14.5v-5h8v5\"/></svg>";
        const string CancelIcon = "<svg viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M3.5 3.5l9 9 M12.5 3.5l-9 9\"/></svg>";
        const string BinIcon = "<svg viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M2 4h12 M6 4V2.5h4V4 M3.5 4l.8 10h7.4l.8-10 M6.5 6.5v5 M9.5 6.5v5\"/></svg>";

        // The filters to go back to after a change
        string BackTo()
        {
            return Self + "?type=" + H.Url(Request.Form["type"]) + "&status=" + H.Url(Filters.NormaliseStatus(Request.Form["status"] ?? "")) +
                   "&q=" + H.Url(Request.Form["q"]);
        }

        // Deletes a device (form field "delete") or a monitor ("deletemon"). Returns the address to go back to, or null with a message in error.
        string DeleteDevice(out string error)
        {
            error = null;
            int id;
            var monitor = Request.Form["deletemon"] != null;
            if (!int.TryParse(monitor ? Request.Form["deletemon"] : Request.Form["delete"], out id)) { error = "Nothing was chosen to delete."; return null; }
            try
            {
                var t = monitor
                    ? Db.Query("EXEC dbo.usp_DeleteMonitor @MonitorId = @Id, @DeletedBy = @By", "@Id", id, "@By", UserName)
                    : Db.Query("EXEC dbo.usp_DeleteAsset @AssetId = @Id, @DeletedBy = @By", "@Id", id, "@By", UserName);
                return BackTo() + "&deleted=" + t.Rows[0]["DeletedId"];
            }
            catch (System.Data.SqlClient.SqlException ex)
            {
                error = ex.Number >= 50000 ? ex.Message : "It could not be deleted (database error " + ex.Number + ").";
                return null;
            }
        }

        // Saves a Device Edit form. Returns the address to go back to, or null with a message for the user in error.
        string SaveEdit(out string error)
        {
            error = null;
            int id;
            if (!int.TryParse(Request.Form["id"], out id)) { error = "No device was chosen."; return null; }
            var args = new List<object> { "@AssetId", id, "@EditedBy", UserName };
            foreach (var f in EditFields)
            {
                var v = (Request.Form[f[0]] ?? "").Trim();
                if (v.Length > int.Parse(f[2])) { error = f[1] + " can be at most " + f[2] + " characters."; return null; }
                args.Add("@" + f[0]); args.Add(v);
            }
            try
            {
                var changed = Db.Query("EXEC dbo.usp_EditAsset @AssetId = @AssetId, @Manufacturer = @Manufacturer, @Model = @Model, @SerialNumber = @SerialNumber, " +
                                       "@BiosVersion = @BiosVersion, @AssetTag = @AssetTag, @EditedBy = @EditedBy", args.ToArray());
                return BackTo() + "&saved=" + id + "&n=" + changed.Rows.Count + "#a" + id;
            }
            catch (System.Data.SqlClient.SqlException ex)
            {
                error = ex.Number >= 50000 ? ex.Message : "The change could not be saved (database error " + ex.Number + ").";
                return null;
            }
        }

        protected override void Build(StringBuilder h)
        {
            var canEdit = Can(Areas.Edit);
            string editError = null;
            if (Request.HttpMethod == "POST")
            {
                var deleting = Request.Form["delete"] != null || Request.Form["deletemon"] != null;
                if (!canEdit) { Response.StatusCode = 403; editError = "Your account has not been given Device Edit, so " + (deleting ? "nothing was deleted." : "the change was not saved."); }
                else if (!FormTokenValid()) editError = "The form had expired, so " + (deleting ? "nothing was deleted." : "the change was not saved.") + " Please try again.";
                else
                {
                    var back = deleting ? DeleteDevice(out editError) : SaveEdit(out editError);
                    if (back != null)
                    {
                        Handled = true;
                        Response.Redirect(back, false);
                        Context.ApplicationInstance.CompleteRequest();
                        return;
                    }
                }
            }
            var unseen = UnseenDays;
            var before = DateTime.Today.AddDays(-unseen);   // not seen since before this day
            var type = Request.HttpMethod == "POST" ? (Request.Form["type"] ?? "") : Q("type");
            var status = unseen > 0 ? "All" : Filters.NormaliseStatus(Request.HttpMethod == "POST" ? (Request.Form["status"] ?? "") : Q("status"));
            var search = Request.HttpMethod == "POST" ? (Request.Form["q"] ?? "") : Q("q");
            var t = Db.Query(Sql, "@Unseen", unseen > 0 ? 1 : 0, "@Before", before, "@Type", type, "@Status", status, "@Search", search);
            if (Q("export") == "csv")
            {
                SendCsv(PageTitle + " " + DateTime.Now.ToString("yyyy-MM-dd") + ".csv", t, new[] {
                    "DeviceType", "Device", "SubLine", "Make", "Model", "SerialNumber", "Firmware", "FirmwareDate", "OperatingSystem", "OSVersion",
                    "IPAddress", "AdditionalIPs", "MACAddress", "UserName", "AssetTag", "Location", "AssignedTo", "Status", "FirstSeen", "LastSeen" });
                return;
            }
            if (unseen > 0)
                h.Append("<p>Devices and monitors the scan has not seen for " + unseen + (unseen == 1 ? " day" : " days") + " or more (last seen before " + H.Day(before) + "). " +
                         "Check each one: if it has gone for good, delete it with the bin; if it is still in use, it shows again here until a scan finds it. " +
                         "Nothing is deleted automatically. The number of days is <code>UnseenDays</code>" +
                         (Can(Areas.Admin) ? " on the <a href=\"Settings.aspx\">Scan Settings</a> page." : " in the scan settings.") + "</p>");
            var csvLink = Self + "?type=" + H.Url(type) + "&status=" + H.Url(status) + "&q=" + H.Url(search) + "&export=csv";
            h.Append(Filters.Bar(Self, Filters.DeviceTypes(true), type, status, search, "<a class=\"button\" href=\"" + H.Attr(csvLink) + "\">Download CSV</a>", unseen == 0));
            if (editError != null) h.Append("<p class=\"msg bad\">" + H.Enc(editError) + "</p>");
            int savedId;
            if (int.TryParse(Q("saved"), out savedId))
            {
                var name = Convert.ToString(Db.Scalar("SELECT ISNULL(Hostname, IPAddress) FROM dbo.Asset WHERE AssetId = @Id", "@Id", savedId));
                var n = QInt("n", 0);
                h.Append("<p class=\"msg good\">" + (n == 0 ? "No changes to save for " + H.Enc(name) + "." :
                         "Saved " + n + (n == 1 ? " change" : " changes") + " to " + H.Enc(name) + ".") + "</p>");
            }
            int deletedId;
            if (int.TryParse(Q("deleted"), out deletedId))
            {
                var d = Db.Query("SELECT Device, WasOnline, MonitorId FROM dbo.AssetDeleted WHERE DeletedId = @Id", "@Id", deletedId);
                if (d.Rows.Count == 1)
                {
                    var wasOn = !H.IsNull(d.Rows[0]["WasOnline"]) && Convert.ToBoolean(d.Rows[0]["WasOnline"]);
                    var isMon = !H.IsNull(d.Rows[0]["MonitorId"]);
                    h.Append("<p class=\"msg good\">Deleted " + H.Enc(d.Rows[0]["Device"]) + (isMon ? "." : " and everything recorded about it.") +
                             (!wasOn ? "" : isMon ? " It was connected at the last scan, so it comes back if it is still plugged in when that computer is next scanned."
                                                  : " It was online at the last scan, so it will come back as a new device if a scan finds it again.") + "</p>");
                }
            }
            h.Append("<p class=\"count\">" + t.Rows.Count + " items</p>");
            if (t.Rows.Count == 0)
            {
                h.Append(unseen > 0 && type == "" && search == "" ? "<p>Every device has been seen by the scan in the last " + (unseen == 1 ? "day" : unseen + " days") + ".</p>" : "<p>No devices match.</p>");
                return;
            }

            if (canEdit)
            {
                // One form for the whole table; the pen puts the row's text boxes in it (site.js)
                h.Append("<form id=\"fedit\" method=\"post\" action=\"" + Self + "\"><input type=\"hidden\" name=\"token\" value=\"" + FormToken() + "\">");
                h.Append("<input type=\"hidden\" name=\"id\" value=\"\"><input type=\"hidden\" name=\"type\" value=\"" + H.Attr(type) + "\">");
                h.Append("<input type=\"hidden\" name=\"status\" value=\"" + H.Attr(status) + "\"><input type=\"hidden\" name=\"q\" value=\"" + H.Attr(search) + "\"></form>");
                // Delete: each row's bin button sends this form with the device's ID (after a confirm, site.js)
                h.Append("<form id=\"fdel\" method=\"post\" action=\"" + Self + "\"><input type=\"hidden\" name=\"token\" value=\"" + FormToken() + "\">");
                h.Append("<input type=\"hidden\" name=\"type\" value=\"" + H.Attr(type) + "\"><input type=\"hidden\" name=\"status\" value=\"" + H.Attr(status) + "\">");
                h.Append("<input type=\"hidden\" name=\"q\" value=\"" + H.Attr(search) + "\"></form>");
            }
            var cols = canEdit ? 11 : 10;
            h.Append("<div class=\"scroll\"><table class=\"inv\"><thead><tr><th>Device</th><th>Make</th><th>Model</th><th>Serial number</th><th>Firmware / BIOS</th><th>Operating system</th>");
            h.Append("<th>IP addresses</th><th>User</th><th>Asset tag / location</th><th>Status</th>" + (canEdit ? "<th><span class=\"sr\">Edit</span></th>" : "") + "</tr></thead><tbody>");
            string group = null;
            foreach (DataRow r in t.Rows)
            {
                var g = (string)r["DeviceType"];
                if (g != group)
                {
                    group = g;
                    h.Append("<tr class=\"group\"><td colspan=\"" + cols + "\">" + H.Enc(g) + " <span>(" + t.Select("DeviceType = '" + g.Replace("'", "''") + "'").Length + ")</span></td></tr>");
                }
                var isDevice = g != "Monitor";
                var editable = canEdit && isDevice;
                var manual = Convert.ToString(r["ManualFields"]);
                var hasHardware = isDevice && Can(Areas.Hardware);
                h.Append("<tr" + (isDevice ? " id=\"a" + r["AssetId"] + "\"" : "") + (editable ? " data-id=\"" + r["AssetId"] + "\"" : "") + "><td><b>" +
                         (hasHardware ? "<a href=\"Hardware.aspx?id=" + r["AssetId"] + "\">" + H.Enc(r["Device"]) + "</a>" : H.Enc(r["Device"])) + "</b>");
                if (!H.IsNull(r["SubLine"]) && !string.Equals(Convert.ToString(r["SubLine"]), Convert.ToString(r["Device"]), StringComparison.OrdinalIgnoreCase))
                    h.Append("<br><small>" + H.Enc(r["SubLine"]) + "</small>");
                h.Append("</td>");
                // Make shows the MAC address maker when nothing better is known; the edit box starts with the real Manufacturer
                h.Append(EditCell(editable, manual, "Manufacturer", isDevice ? r["RawMake"] : r["Make"], H.Enc(r["Make"]), H.IsNull(r["RawMake"]) ? r["MacVendor"] : null, ""));
                h.Append(EditCell(editable, manual, "Model", r["Model"], H.Enc(r["Model"]), null, ""));
                h.Append(EditCell(editable, manual, "SerialNumber", r["SerialNumber"], H.Enc(r["SerialNumber"]), null, ""));
                h.Append(EditCell(editable, manual, "BiosVersion", r["Firmware"], H.Enc(r["Firmware"]), null,
                         H.IsNull(r["FirmwareDate"]) ? "" : "<br><small>" + H.Day(r["FirmwareDate"]) + "</small>"));
                h.Append("<td>" + H.Enc(r["OperatingSystem"]) + (H.IsNull(r["OSVersion"]) ? "" : "<br><small>Version " + H.Enc(r["OSVersion"]) +
                         (H.IsNull(r["OSArchitecture"]) ? "" : " (" + H.Enc(r["OSArchitecture"]) + ")") + "</small>") + "</td>");
                h.Append("<td>" + H.Enc(r["IPAddress"]));
                if (!H.IsNull(r["AdditionalIPs"])) h.Append("<br>" + H.Enc(r["AdditionalIPs"]).Replace(",", "<br>"));
                if (!H.IsNull(r["MACAddress"])) h.Append("<br><small>MAC " + H.Enc(r["MACAddress"]) + "</small>");
                h.Append("</td><td>" + H.Enc(r["UserName"]) + "</td>");
                h.Append(EditCell(editable, "", "AssetTag", r["AssetTag"], H.Enc(r["AssetTag"]), null,
                         (H.IsNull(r["Location"]) ? "" : "<br><small>" + H.Enc(r["Location"]) + "</small>") +
                         (H.IsNull(r["AssignedTo"]) ? "" : "<br><small>" + H.Enc(r["AssignedTo"]) + "</small>")));
                h.Append("<td>" + H.Status(r["Status"]) + "<br><small>Last seen " + H.Date(r["LastSeen"]) +
                         (unseen > 0 && !H.IsNull(r["LastSeen"]) ? " (" + (int)(DateTime.Today - ((DateTime)r["LastSeen"]).Date).TotalDays + " days ago)" : "") +
                         "<br>First seen " + H.Day(r["FirstSeen"]) + "</small></td>");
                if (canEdit)
                {
                    h.Append("<td class=\"act\">");
                    if (editable)
                    {
                        var label = H.Attr(r["Device"]);
                        h.Append("<button type=\"button\" class=\"icon pen\" title=\"Edit\" aria-label=\"Edit " + label + "\">" + PenIcon + "</button>");
                        h.Append("<button type=\"submit\" form=\"fedit\" class=\"icon save\" title=\"Save\" aria-label=\"Save " + label + "\" hidden>" + SaveIcon + "</button>");
                        h.Append("<button type=\"button\" class=\"icon cancel\" title=\"Cancel\" aria-label=\"Cancel editing " + label + "\" hidden>" + CancelIcon + "</button>");
                        var online = Convert.ToString(r["Status"]) == "Online";
                        var question = "Delete " + Convert.ToString(r["Device"]) + " (" + Convert.ToString(r["IPAddress"]) + ") from the system?\n\n" +
                                       "Its details and all its history (changes, software, activity, drive space, monitors) are deleted, and this can't be undone." +
                                       (online ? "\n\nIt was online at the last scan, so it will come back as a new device if a scan finds it again." : "");
                        h.Append("<button type=\"submit\" form=\"fdel\" name=\"delete\" value=\"" + r["AssetId"] + "\" class=\"icon del confirm\" title=\"Delete\" aria-label=\"Delete " + label +
                                 "\" data-confirm=\"" + H.Attr(question) + "\">" + BinIcon + "</button>");
                    }
                    else if (!isDevice && !H.IsNull(r["MonitorId"]))
                    {
                        // A monitor: just this record of it under its computer
                        var what = ("Monitor " + string.Join(" ", new[] { Convert.ToString(r["Make"]), Convert.ToString(r["Model"]) }).Trim()).Trim();
                        var host = Convert.ToString(r["Device"]); if (host.StartsWith("On ")) host = host.Substring(3);
                        var connected = Convert.ToString(r["Status"]) == "Connected";
                        var question = "Delete " + what + (H.IsNull(r["SerialNumber"]) ? "" : " (serial " + Convert.ToString(r["SerialNumber"]) + ")") + " on " + host + "?\n\n" +
                                       "It is removed from the inventory and the deletion is noted in " + host + "'s history." +
                                       (connected ? "\n\nIt was connected at the last scan, so if it is still plugged in it comes back when " + host + " is next scanned." : "");
                        h.Append("<button type=\"submit\" form=\"fdel\" name=\"deletemon\" value=\"" + r["MonitorId"] + "\" class=\"icon del confirm\" title=\"Delete\" aria-label=\"Delete " +
                                 H.Attr(what + " on " + host) + "\" data-confirm=\"" + H.Attr(question) + "\">" + BinIcon + "</button>");
                    }
                    h.Append("</td>");
                }
                h.Append("</tr>");
            }
            h.Append("</tbody></table></div>");
            if (canEdit)
                h.Append("<p class=\"note\">Click the pen at the end of a device to correct its make, model, serial number, firmware or asset tag, then the save button. " +
                         "Values typed in are kept: the daily scan won't change them. Empty a box and save to hand that field back to the scan. " +
                         "<span class=\"manual\">Underlined dotted</span> values were typed in by hand. " +
                         "The bin deletes a device that has gone for good, with all its history, or a monitor that is no longer used (you are asked first). " +
                         "A device still on the network, or a monitor still plugged in, comes back at the next scan.</p>");
        }

        // A table cell for one editable field. value = what the edit box starts with; shown = the cell's HTML; extra = HTML under the value.
        static string EditCell(bool editable, string manual, string field, object value, string shown, object placeholder, string extra)
        {
            var isManual = manual.Contains("|" + field + "|");
            var v = "<span class=\"v" + (isManual ? " manual\" title=\"Typed in by hand; the scan won't change it" : "") + "\">" + shown + "</span>";
            if (!editable) return "<td>" + v + extra + "</td>";
            string max = "255";
            foreach (var f in EditFields) if (f[0] == field) max = f[2];
            return "<td data-f=\"" + field + "\" data-v=\"" + H.Attr(value) + "\" data-max=\"" + max + "\"" +
                   (H.IsNull(placeholder) ? "" : " data-ph=\"" + H.Attr(placeholder) + "\"") + ">" + v + extra + "</td>";
        }
    }

    // Devices and monitors not seen by the scan for UnseenDays days (config.json): the Asset Inventory list and buttons, for Device Edit
    public class UnseenPage : InventoryPage
    {
        int days = -1;
        protected override string PageTitle { get { return "Unseen Devices"; } }
        protected override string RequiredArea { get { return Areas.Edit; } }
        protected override string Self { get { return "Unseen.aspx"; } }
        protected override int UnseenDays { get { if (days < 0) days = SettingsPage.UnseenDays(); return days; } }
    }

    public class HardwarePage : AuditPage
    {
        protected override string PageTitle { get { return "Device Hardware"; } }
        protected override string RequiredArea { get { return Areas.Hardware; } }

        const string Sql = @"
SELECT a.AssetId, ISNULL(a.Hostname, a.IPAddress) AS Device, a.IPAddress, a.MACAddress, ISNULL(a.DeviceType, N'Unknown') AS DeviceType,
       COALESCE(a.Manufacturer, a.MacVendor) AS Manufacturer, a.Model, a.SerialNumber, a.OperatingSystem, a.OSVersion,
       a.CPU, a.CPUCores, a.CPULogicalProcessors, a.RAMGB, a.MemorySlotsUsed, a.MemorySlotsTotal, mem.Memory, dsk.Disks, vol.Drives, mon.Monitors,
       COALESCE(a.LoggedOnUser, a.LastLoggedOnUser) AS UserName,
       CASE WHEN a.LoggedOnUser IS NOT NULL THEN N'logged on now' WHEN a.LastLoggedOnUser IS NOT NULL THEN N'last user' END AS UserState,
       CASE WHEN a.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status, a.LastSeen, a.LastInventoryTime,
       (SELECT COUNT(*) FROM dbo.AssetSoftware AS s WHERE s.AssetId = a.AssetId AND s.IsPresent = 1) AS SoftwareCount
FROM dbo.Asset AS a
OUTER APPLY (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(m.Slot, N': ', FORMAT(m.CapacityGB, N'0.##'), N' GB', N' ' + m.MemoryType, N' ' + m.Manufacturer)), CHAR(10))
             WITHIN GROUP (ORDER BY m.Bank, m.Slot) AS Memory FROM dbo.AssetMemory AS m WHERE m.AssetId = a.AssetId AND m.IsPresent = 1) AS mem
OUTER APPLY (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(d.Model, N' - ', FORMAT(d.SizeGB, N'0'), N' GB', N' ' + d.MediaType, N' ' + d.BusType,
                    CASE WHEN d.HealthStatus IS NOT NULL AND d.HealthStatus <> N'Healthy' THEN N' (' + d.HealthStatus + N')' END)), CHAR(10))
             WITHIN GROUP (ORDER BY d.DiskNumber) AS Disks FROM dbo.AssetDisk AS d WHERE d.AssetId = a.AssetId AND d.IsPresent = 1) AS dsk
OUTER APPLY (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(v.DriveLetter, N' ', FORMAT(v.UsedGB, N'0'), N' of ', FORMAT(v.SizeGB, N'0'), N' GB used, ',
                    FORMAT(v.FreeGB, N'0'), N' GB free (', v.PercentFree, N'%)')), CHAR(10))
             WITHIN GROUP (ORDER BY v.DriveLetter) AS Drives FROM dbo.AssetVolume AS v WHERE v.AssetId = a.AssetId AND v.IsPresent = 1) AS vol
OUTER APPLY (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), CONCAT(mo.Manufacturer, N' ' + mo.Model,
                    CASE WHEN mo.SizeInches IS NOT NULL THEN CONCAT(N' ', FORMAT(mo.SizeInches, N'0.#'), N'""') END, N', SN ' + mo.SerialNumber,
                    CASE WHEN mo.IsInternal = 1 THEN N' (built-in screen)' END)), CHAR(10))
             WITHIN GROUP (ORDER BY ISNULL(mo.IsInternal, 0), mo.Manufacturer) AS Monitors FROM dbo.AssetMonitor AS mo WHERE mo.AssetId = a.AssetId AND mo.IsPresent = 1) AS mon
WHERE (@Id = 0 OR a.AssetId = @Id)
  AND (@Type = N'' OR ISNULL(a.DeviceType, N'Unknown') = @Type)
  AND (@Status = N'All' OR (@Status = N'Online' AND a.IsOnline = 1) OR (@Status = N'Offline' AND a.IsOnline = 0))
  AND (@Search = N'' OR a.Hostname LIKE N'%' + @Search + N'%' OR a.IPAddress LIKE @Search + N'%' OR a.SerialNumber LIKE N'%' + @Search + N'%'
       OR a.Model LIKE N'%' + @Search + N'%' OR a.MACAddress LIKE N'%' + @Search + N'%'
       OR a.LoggedOnUser LIKE N'%' + @Search + N'%' OR a.LastLoggedOnUser LIKE N'%' + @Search + N'%')
ORDER BY DeviceType, Device;";

        protected override void Build(StringBuilder h)
        {
            var id = QInt("id", 0);
            var type = Q("type"); var status = Filters.NormaliseStatus(Q("status")); var search = Q("q");
            var t = Db.Query(Sql, "@Id", id, "@Type", type, "@Status", status, "@Search", search);
            h.Append(Filters.Bar("Hardware.aspx", Filters.DeviceTypes(false), type, status, search, id > 0 ? "<a class=\"button\" href=\"Hardware.aspx\">Show all devices</a>" : ""));
            var canActivity = Can(Areas.Activity);
            h.Append("<p class=\"count\">" + t.Rows.Count + " devices. Click a device for its installed software" + (canActivity ? ", or its MAC address for activity and uptime" : "") + ".</p>");
            if (t.Rows.Count == 0) { h.Append("<p>No devices match.</p>"); return; }

            h.Append("<div class=\"scroll\"><table class=\"hw\"><thead><tr><th>Device</th><th>Make / model</th><th>Operating system</th><th>CPU</th><th>RAM</th><th>Memory modules</th>");
            h.Append("<th>Hard drives</th><th>Drive space</th><th>Monitors</th><th>User</th><th>MAC address</th><th>Status</th></tr></thead><tbody>");
            foreach (DataRow r in t.Rows)
            {
                var aid = r["AssetId"];
                h.Append("<tr><td><b><a href=\"Software.aspx?id=" + aid + "\" title=\"Installed software\">" + H.Enc(r["Device"]) + "</a></b><br><small>" + H.Enc(r["IPAddress"]) + "<br>" + H.Enc(r["DeviceType"]));
                if (Convert.ToInt32(r["SoftwareCount"]) > 0) h.Append("<br>" + r["SoftwareCount"] + " programs");
                h.Append("</small></td>");
                h.Append("<td>" + H.Enc(r["Manufacturer"]) + "<br>" + H.Enc(r["Model"]) + (H.IsNull(r["SerialNumber"]) ? "" : "<br><small>SN " + H.Enc(r["SerialNumber"]) + "</small>") + "</td>");
                h.Append("<td>" + H.Enc(r["OperatingSystem"]) + (H.IsNull(r["OSVersion"]) ? "" : "<br><small>" + H.Enc(r["OSVersion"]) + "</small>") + "</td>");
                h.Append("<td>" + H.Enc(r["CPU"]) + (H.IsNull(r["CPUCores"]) ? "" : "<br><small>" + r["CPUCores"] + " cores" + (H.IsNull(r["CPULogicalProcessors"]) ? "" : ", " + r["CPULogicalProcessors"] + " threads") + "</small>") + "</td>");
                h.Append("<td>" + (H.IsNull(r["RAMGB"]) ? "" : H.Num(r["RAMGB"], "0.#") + " GB") + (H.IsNull(r["MemorySlotsTotal"]) ? "" : "<br><small>" + r["MemorySlotsUsed"] + " of " + r["MemorySlotsTotal"] + " slots</small>") + "</td>");
                h.Append("<td>" + H.Lines(r["Memory"]) + "</td><td>" + H.Lines(r["Disks"]) + "</td><td>" + H.Lines(r["Drives"]) + "</td><td>" + H.Lines(r["Monitors"]) + "</td>");
                h.Append("<td>" + H.Enc(r["UserName"]) + (H.IsNull(r["UserState"]) ? "" : "<br><small>" + H.Enc(r["UserState"]) + "</small>") + "</td>");
                if (canActivity)
                    h.Append("<td><a href=\"Activity.aspx?id=" + aid + "\" title=\"Activity and uptime\">" + (H.IsNull(r["MACAddress"]) ? "No MAC - activity" : H.Enc(r["MACAddress"])) + "</a></td>");
                else
                    h.Append("<td>" + H.Enc(r["MACAddress"]) + "</td>");
                h.Append("<td>" + H.Status(r["Status"]) + "<br><small>" + H.Date(r["LastSeen"]) + "</small></td></tr>");
            }
            h.Append("</tbody></table></div>");
        }
    }

    // Header block for the per-device pages
    static class DeviceHeader
    {
        public static DataRow Load(int id)
        {
            var t = Db.Query(@"SELECT AssetId, ISNULL(Hostname, IPAddress) AS Device, IPAddress, MACAddress, ISNULL(DeviceType, N'Unknown') AS DeviceType,
                COALESCE(Manufacturer, MacVendor) AS Manufacturer, Model, SerialNumber, OperatingSystem, COALESCE(LoggedOnUser, LastLoggedOnUser) AS UserName,
                CASE WHEN IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status, LastSeen, LastInventoryTime
                FROM dbo.Asset WHERE AssetId = @Id", "@Id", id);
            return t.Rows.Count == 0 ? null : t.Rows[0];
        }

        // Tabs are shown only for the pages this person may open
        public static string Html(DataRow d, string current, bool canHardware, bool canActivity)
        {
            var id = d["AssetId"];
            var sb = new StringBuilder("<div class=\"devhead\"><div><span class=\"big\">" + H.Enc(d["Device"]) + "</span> " + H.Status(d["Status"]) + "<br>");
            sb.Append(H.Enc(d["DeviceType"]) + " &middot; " + H.Enc(d["Manufacturer"]) + " " + H.Enc(d["Model"]) + (H.IsNull(d["SerialNumber"]) ? "" : " &middot; SN " + H.Enc(d["SerialNumber"])));
            sb.Append("<br>" + H.Enc(d["IPAddress"]) + (H.IsNull(d["MACAddress"]) ? "" : " &middot; MAC " + H.Enc(d["MACAddress"])) + (H.IsNull(d["OperatingSystem"]) ? "" : " &middot; " + H.Enc(d["OperatingSystem"])));
            sb.Append((H.IsNull(d["UserName"]) ? "" : " &middot; " + H.Enc(d["UserName"])) + "</div><div class=\"tabs\">");
            if (canHardware)
            {
                sb.Append("<a href=\"Hardware.aspx?id=" + id + "\">Hardware</a>");
                sb.Append("<a href=\"Software.aspx?id=" + id + "\"" + (current == "software" ? " class=\"on\"" : "") + ">Installed software</a>");
            }
            if (canActivity)
                sb.Append("<a href=\"Activity.aspx?id=" + id + "\"" + (current == "activity" ? " class=\"on\"" : "") + ">Activity and uptime</a>");
            sb.Append("</div></div>");
            return sb.ToString();
        }
    }

    public class SoftwarePage : AuditPage
    {
        protected override string PageTitle { get { return "Installed Software"; } }
        protected override string RequiredArea { get { return Areas.Hardware; } }

        protected override void Build(StringBuilder h)
        {
            var d = DeviceHeader.Load(QInt("id", 0));
            if (d == null) { h.Append("<p>Device not found. <a href=\"Hardware.aspx\">Back to Device Hardware</a></p>"); return; }
            var search = Q("q");
            var t = Db.Query(@"SELECT Name, Version, Publisher, InstallDate, Architecture, FirstSeen FROM dbo.AssetSoftware
                WHERE AssetId = @Id AND IsPresent = 1 AND (@Q = N'' OR Name LIKE N'%' + @Q + N'%' OR Publisher LIKE N'%' + @Q + N'%')
                ORDER BY Name, Version", "@Id", d["AssetId"], "@Q", search);
            if (Q("export") == "csv")
            {
                SendCsv("Software - " + Convert.ToString(d["Device"]) + ".csv", t, new[] { "Name", "Version", "Publisher", "InstallDate", "Architecture", "FirstSeen" });
                return;
            }
            h.Append(DeviceHeader.Html(d, "software", true, Can(Areas.Activity)));
            h.Append("<form class=\"filters\" method=\"get\" action=\"Software.aspx\"><input type=\"hidden\" name=\"id\" value=\"" + d["AssetId"] + "\">");
            h.Append("<label>Search <input type=\"search\" name=\"q\" value=\"" + H.Attr(search) + "\" placeholder=\"Program or publisher\"></label><button type=\"submit\">Show</button>");
            h.Append("<a class=\"button\" href=\"Software.aspx?id=" + d["AssetId"] + "&amp;q=" + H.Attr(H.Url(search)) + "&amp;export=csv\">Download CSV</a></form>");
            if (H.IsNull(d["LastInventoryTime"])) { h.Append("<p>This device has not been read over WMI, so its installed software is not known.</p>"); return; }
            h.Append("<p class=\"count\">" + t.Rows.Count + " programs, read " + H.Date(d["LastInventoryTime"]) + "</p>");
            if (t.Rows.Count == 0) return;
            h.Append("<div class=\"scroll\"><table><thead><tr><th>Program</th><th>Version</th><th>Publisher</th><th>Installed</th><th>Type</th><th>First seen by the scan</th></tr></thead><tbody>");
            foreach (DataRow r in t.Rows)
                h.Append("<tr><td><b>" + H.Enc(r["Name"]) + "</b></td><td>" + H.Enc(r["Version"]) + "</td><td>" + H.Enc(r["Publisher"]) + "</td><td>" + H.Day(r["InstallDate"]) +
                         "</td><td>" + H.Enc(r["Architecture"]) + "</td><td>" + H.Day(r["FirstSeen"]) + "</td></tr>");
            h.Append("</tbody></table></div>");
        }
    }

    public class ActivityPage : AuditPage
    {
        protected override string PageTitle { get { return "Activity and Uptime"; } }
        protected override string RequiredArea { get { return Areas.Activity; } }

        protected override void Build(StringBuilder h)
        {
            var d = DeviceHeader.Load(QInt("id", 0));
            if (d == null) { h.Append("<p>Device not found." + (Can(Areas.Hardware) ? " <a href=\"Hardware.aspx\">Back to Device Hardware</a>" : "") + "</p>"); return; }
            var days = QInt("days", 7); if (days != 1 && days != 7 && days != 30 && days != 90) days = 7;
            var standby = Q("standby") == "1";
            h.Append(DeviceHeader.Html(d, "activity", Can(Areas.Hardware), true));

            var s = Db.Query(@"
SELECT a.LoggedOnUser, a.LastLoggedOnUser, a.LastBootTime, a.LastInventoryTime,
       CASE WHEN a.IsOnline = 1 AND a.LastBootTime IS NOT NULL AND a.LastInventoryTime IS NOT NULL
            THEN CONCAT(DATEDIFF(MINUTE, a.LastBootTime, a.LastInventoryTime) / 1440, N' days ', (DATEDIFF(MINUTE, a.LastBootTime, a.LastInventoryTime) % 1440) / 60, N' hours') END AS Uptime,
       p.LastPowerOn, p.LastShutdownRequested, p.ShutdownRequestedBy, p.LastShutdown, p.LastUnexpectedShutdown, p.UnexpectedShutdowns30Days, p.LastSleep, p.LastWake,
       lo.EventTime AS LastLogon, lo.UserName AS LastLogonUser, lf.EventTime AS LastLogoff, lf.UserName AS LastLogoffUser, bt.Detail AS LastStartType
FROM dbo.Asset AS a
LEFT JOIN dbo.vw_AssetPowerSummary AS p ON p.AssetId = a.AssetId
OUTER APPLY (SELECT TOP (1) e.EventTime, e.UserName FROM dbo.AssetPowerEvent AS e WHERE e.AssetId = a.AssetId AND e.EventType = N'Logon' ORDER BY e.EventTime DESC) AS lo
OUTER APPLY (SELECT TOP (1) e.EventTime, e.UserName FROM dbo.AssetPowerEvent AS e WHERE e.AssetId = a.AssetId AND e.EventType = N'Logoff' ORDER BY e.EventTime DESC) AS lf
OUTER APPLY (SELECT TOP (1) e.Detail FROM dbo.AssetPowerEvent AS e WHERE e.AssetId = a.AssetId AND e.EventType = N'Boot type' ORDER BY e.EventTime DESC) AS bt
WHERE a.AssetId = @Id", "@Id", d["AssetId"]).Rows[0];

            h.Append("<div class=\"facts\">");
            h.Append(Fact("Up for", H.IsNull(s["Uptime"]) ? "-" : H.Enc(s["Uptime"]) + "<small>as of " + H.Date(s["LastInventoryTime"]) + "</small>"));
            h.Append(Fact("Last started", H.Date(s["LastBootTime"]) + (H.IsNull(s["LastStartType"]) ? "" : "<small>" + H.Enc(s["LastStartType"]) + "</small>")));
            h.Append(Fact("Last shut down", H.Date(s["LastShutdown"]) + (H.IsNull(s["ShutdownRequestedBy"]) ? "" : "<small>requested by " + H.Enc(s["ShutdownRequestedBy"]) + "</small>")));
            h.Append(Fact("Unexpected shutdowns (30 days)", H.Or(s["UnexpectedShutdowns30Days"], "0") + (H.IsNull(s["LastUnexpectedShutdown"]) ? "" : "<small>last " + H.Date(s["LastUnexpectedShutdown"]) + "</small>")));
            h.Append(Fact("Last sleep / wake", H.Date(s["LastSleep"]) + "<small>woke " + H.Date(s["LastWake"]) + "</small>"));
            h.Append(Fact("Logged on now", H.Or(s["LoggedOnUser"], "Nobody") + (H.IsNull(s["LastLoggedOnUser"]) ? "" : "<small>last user " + H.Enc(s["LastLoggedOnUser"]) + "</small>")));
            h.Append(Fact("Last logon", H.Date(s["LastLogon"]) + "<small>" + H.Enc(s["LastLogonUser"]) + "</small>"));
            h.Append(Fact("Last logoff", H.Date(s["LastLogoff"]) + "<small>" + H.Enc(s["LastLogoffUser"]) + "</small>"));
            h.Append("</div>");

            var from = DateTime.Today.AddDays(-(days - 1));
            var t = Db.Query(@"
SELECT e.EventTime,
       CASE e.EventType
           WHEN N'Logon' THEN N'Logged on' WHEN N'Logoff' THEN N'Logged off' WHEN N'Startup' THEN N'Switched on / started'
           WHEN N'Shutdown' THEN N'Shut down (Windows closed)'
           WHEN N'Shutdown requested' THEN CASE WHEN e.Detail LIKE N'restart%' THEN N'Restart requested' ELSE N'Shutdown requested' END
           WHEN N'Sleep' THEN N'Sleep / hibernate' WHEN N'Wake' THEN N'Woke from sleep'
           WHEN N'Modern Standby entered' THEN N'Standby (screen off / lid closed)' WHEN N'Modern Standby exited' THEN N'Resumed from standby'
           WHEN N'Unexpected shutdown' THEN N'Unexpected shutdown' WHEN N'Crash / power loss' THEN N'Crash or power loss'
           WHEN N'Boot type' THEN CONCAT(N'Start type: ', e.Detail) ELSE e.EventType END AS Activity,
       CASE WHEN e.EventType IN (N'Logon', N'Logoff') THEN N'User' WHEN e.EventType IN (N'Unexpected shutdown', N'Crash / power loss') THEN N'Problem' ELSE N'Power' END AS Category,
       e.UserName, CASE WHEN e.EventType IN (N'Startup', N'Shutdown', N'Boot type') THEN NULL ELSE e.Detail END AS Detail
FROM dbo.AssetPowerEvent AS e
WHERE e.AssetId = @Id AND e.EventTime >= @From
  AND (@Standby = 1 OR e.EventType NOT IN (N'Modern Standby entered', N'Modern Standby exited'))
ORDER BY e.EventTime DESC", "@Id", d["AssetId"], "@From", from, "@Standby", standby ? 1 : 0);

            h.Append("<h2>Events</h2><form class=\"filters\" method=\"get\" action=\"Activity.aspx\"><input type=\"hidden\" name=\"id\" value=\"" + d["AssetId"] + "\">");
            h.Append("<label>Period <select name=\"days\" class=\"auto\">");
            foreach (var n in new[] { 1, 7, 30, 90 }) h.Append("<option value=\"" + n + "\"" + (n == days ? " selected" : "") + ">" + (n == 1 ? "Today" : "Last " + n + " days") + "</option>");
            h.Append("</select></label><label class=\"check\"><input type=\"checkbox\" name=\"standby\" value=\"1\" class=\"auto\"" + (standby ? " checked" : "") + "> Include standby (screen off / lid closed)</label>");
            h.Append("<button type=\"submit\">Show</button></form>");
            h.Append("<p class=\"count\">" + t.Rows.Count + " events since " + H.Day(from) + "</p>");
            if (t.Rows.Count == 0) { h.Append("<p>No events in this period." + (H.IsNull(d["LastInventoryTime"]) ? " This device has not been read over WMI, so its event logs are not collected." : "") + "</p>"); return; }
            h.Append("<div class=\"scroll\"><table><thead><tr><th>When</th><th>What happened</th><th>User</th><th>Detail</th></tr></thead><tbody>");
            string day = null;
            foreach (DataRow r in t.Rows)
            {
                var dt = (DateTime)r["EventTime"];
                var dayText = dt.ToString("dddd d MMMM yyyy");
                if (dayText != day) { day = dayText; h.Append("<tr class=\"group\"><td colspan=\"4\">" + H.Enc(dayText) + "</td></tr>"); }
                var cls = (string)r["Category"] == "Problem" ? "bad" : (string)r["Category"] == "User" ? "user" : "";
                h.Append("<tr><td>" + dt.ToString("HH:mm:ss") + "</td><td class=\"" + cls + "\">" + H.Enc(r["Activity"]) + "</td><td>" + H.Enc(r["UserName"]) + "</td><td>" + H.Enc(r["Detail"]) + "</td></tr>");
            }
            h.Append("</tbody></table></div>");
        }

        static string Fact(string label, string valueHtml)
        {
            return "<div class=\"fact\"><span class=\"t\">" + H.Enc(label) + "</span><span class=\"v\">" + valueHtml + "</span></div>";
        }
    }
}
