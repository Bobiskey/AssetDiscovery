// Firewall, Wi-Fi, Unknown Devices and Manage Access pages.
using System;
using System.Collections.Generic;
using System.Data;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace AssetWeb
{
    static class Tables
    {
        // Things-to-check table shared by the Firewall and Wi-Fi pages
        public static void Checks(StringBuilder h, DataTable t, string deviceHeading)
        {
            h.Append("<h2>Things to check</h2>");
            if (t.Rows.Count == 0) { h.Append("<p class=\"ok\">Nothing needs attention.</p>"); return; }
            h.Append("<div class=\"scroll\"><table><thead><tr><th>" + deviceHeading + "</th><th>Priority</th><th>Area</th><th>Issue</th></tr></thead><tbody>");
            foreach (DataRow r in t.Rows)
            {
                var sev = (string)r["Severity"];
                h.Append("<tr><td><b>" + H.Enc(r["Device"]) + "</b></td><td><span class=\"st " + (sev == "High" ? "bad" : sev == "Medium" ? "warn" : "muted") + "\">" + H.Enc(sev) +
                         "</span></td><td>" + H.Enc(r["Area"]) + "</td><td>" + H.Enc(r["Issue"]) + "</td></tr>");
            }
            h.Append("</tbody></table></div>");
        }

        // Items grouped by device: Name / Status / extra columns
        public static void Items(StringBuilder h, DataTable t, string title, string[] headings, Func<DataRow, string[]> cells)
        {
            h.Append("<h2>" + H.Enc(title) + "</h2>");
            if (t.Rows.Count == 0) { h.Append("<p>None.</p>"); return; }
            h.Append("<div class=\"scroll\"><table><thead><tr>");
            foreach (var x in headings) h.Append("<th>" + H.Enc(x) + "</th>");
            h.Append("</tr></thead><tbody>");
            string device = null;
            foreach (DataRow r in t.Rows)
            {
                var d = Convert.ToString(r["Device"]);
                if (d != device) { device = d; h.Append("<tr class=\"group\"><td colspan=\"" + headings.Length + "\">" + H.Enc(d) + "</td></tr>"); }
                h.Append("<tr>");
                foreach (var c in cells(r)) h.Append("<td>" + c + "</td>");
                h.Append("</tr>");
            }
            h.Append("</tbody></table></div>");
        }
    }

    public class FirewallPage : AuditPage
    {
        protected override string PageTitle { get { return "Firewall"; } }
        protected override string RequiredArea { get { return Areas.Firewall; } }

        protected override void Build(StringBuilder h)
        {
            var fw = Db.Query(@"
SELECT f.AssetId, f.Device, f.IPAddress, f.AdditionalIPs, f.SnmpLocation, CASE WHEN f.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
       N'Sophos ' + f.DeviceModel AS Model, f.ApplianceKey, f.FirmwareVersion, f.IPSVersion, f.WebcatVersion,
       CASE WHEN f.UptimeSeconds IS NOT NULL THEN CONCAT(f.UptimeSeconds / 86400, N' days ', (f.UptimeSeconds % 86400) / 3600, N' hours') END AS Uptime,
       f.BootTime, f.ReadAt, f.CPUTempC, f.NPUTempC, f.MemoryCapacityMB, f.MemoryPercentUsed, f.DiskCapacityMB, f.DiskPercentUsed, f.SwapCapacityMB, f.SwapPercentUsed,
       f.LiveUsers, CASE WHEN f.HAEnabled = 1 THEN CONCAT(N'Enabled: ', f.HAState, N', peer ', f.HAPeerState, N' ' + f.HAPeerIP)
                         WHEN f.HAEnabled = 0 THEN N'Not configured' END AS HighAvailability
FROM dbo.vw_Firewalls AS f ORDER BY f.Device;");
            if (fw.Rows.Count == 0) { h.Append("<p>No firewalls found. Firewalls appear here after a scan reads them over SNMP.</p>"); return; }

            foreach (DataRow f in fw.Rows)
            {
                h.Append("<div class=\"panel\"><div class=\"devhead\"><div><span class=\"big\">" + H.Enc(f["Device"]) + "</span> " + H.Status(f["Status"]) + "<br>" + H.Enc(f["Model"]) +
                         " &middot; " + H.Enc(f["ApplianceKey"]) + " &middot; " + H.Enc(f["IPAddress"]) + (H.IsNull(f["AdditionalIPs"]) ? "" : ", " + H.Enc(f["AdditionalIPs"])) +
                         "<br><small>Read " + H.Date(f["ReadAt"]) + "</small></div></div><div class=\"facts\">");
                h.Append(Fact("Firmware", H.Enc(f["FirmwareVersion"]) + "<small>IPS " + H.Enc(f["IPSVersion"]) + (H.IsNull(f["WebcatVersion"]) ? "" : ", Webcat " + H.Enc(f["WebcatVersion"])) + "</small>", ""));
                h.Append(Fact("Uptime", H.Or(f["Uptime"], "-") + "<small>restarted " + H.Date(f["BootTime"]) + "</small>", ""));
                h.Append(Fact("Temperature", (H.IsNull(f["CPUTempC"]) ? "-" : "CPU " + H.Num(f["CPUTempC"], "0.0") + " &deg;C") + (H.IsNull(f["NPUTempC"]) ? "" : "<small>NPU " + H.Num(f["NPUTempC"], "0.0") + " &deg;C</small>"),
                              Level(f["CPUTempC"], 70, 80)));
                h.Append(Fact("Memory", Pct(f["MemoryPercentUsed"], f["MemoryCapacityMB"]), Level(f["MemoryPercentUsed"], 80, 90)));
                h.Append(Fact("Disk", Pct(f["DiskPercentUsed"], f["DiskCapacityMB"]), Level(f["DiskPercentUsed"], 80, 90)));
                h.Append(Fact("Swap", Pct(f["SwapPercentUsed"], f["SwapCapacityMB"]), ""));
                h.Append(Fact("Live users", H.Or(f["LiveUsers"], "-"), ""));
                h.Append(Fact("High availability", H.Or(f["HighAvailability"], "-"), ""));
                h.Append("</div></div>");
            }

            Tables.Checks(h, Db.Query(@"
SELECT Device, Severity, Area, Issue FROM (
    SELECT Device, CASE WHEN DaysLeft <= 30 THEN 1 ELSE 2 END, N'Licence', CONCAT(Name, N' expires ', CONVERT(NVARCHAR(10), ExpiryDate, 103), N' (', DaysLeft, N' days)')
    FROM dbo.vw_FirewallItems WHERE Category = N'Licence' AND Status = N'Subscribed' AND DaysLeft <= 90
    UNION ALL SELECT Device, 1, N'Licence', CONCAT(Name, N' licence is ', LOWER(Status)) FROM dbo.vw_FirewallItems WHERE Category = N'Licence' AND Status IN (N'Expired', N'Deactivated')
    UNION ALL SELECT Device, 1, N'Service', CONCAT(Name, N' service is ', LOWER(ISNULL(Status, N'unknown'))) FROM dbo.vw_FirewallItems WHERE Category = N'Service' AND ISNULL(Status, N'') NOT IN (N'Running', N'Not used')
    UNION ALL SELECT Device, 1, N'Hardware', CONCAT(Name, N' is ', LOWER(Status)) FROM dbo.vw_FirewallItems WHERE Category = N'Hardware' AND Status IN (N'Stopped', N'Down')
    UNION ALL SELECT Device, 1, N'VPN', CONCAT(N'VPN tunnel ', Name, N' is ', LOWER(Status)) FROM dbo.vw_FirewallItems WHERE Category = N'VPN tunnel' AND Status IN (N'Inactive', N'Partly active')
    UNION ALL SELECT Device, 3, N'VPN', CONCAT(N'VPN policy ', Name, N' allows weak encryption (', Detail, N')') FROM dbo.vw_FirewallItems WHERE Category = N'VPN policy' AND Status = N'Weak encryption'
    UNION ALL SELECT Device, CASE WHEN CPUTempC >= 80 THEN 1 ELSE 2 END, N'Temperature', CONCAT(N'CPU at ', FORMAT(CPUTempC, N'0.0'), NCHAR(176), N'C') FROM dbo.vw_Firewalls WHERE CPUTempC >= 70
    UNION ALL SELECT Device, CASE WHEN MemoryPercentUsed >= 90 THEN 1 ELSE 2 END, N'Memory', CONCAT(N'Memory ', MemoryPercentUsed, N'% used') FROM dbo.vw_Firewalls WHERE MemoryPercentUsed >= 80
    UNION ALL SELECT Device, CASE WHEN DiskPercentUsed >= 90 THEN 1 ELSE 2 END, N'Disk', CONCAT(N'Disk ', DiskPercentUsed, N'% used') FROM dbo.vw_Firewalls WHERE DiskPercentUsed >= 80
    UNION ALL SELECT Device, 1, N'Status', CONCAT(N'Not answering since ', FORMAT(LastSeen, N'dd/MM/yyyy HH:mm')) FROM dbo.vw_Firewalls WHERE IsOnline = 0
) AS c (Device, SevOrder, Area, Issue)
CROSS APPLY (SELECT CASE SevOrder WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END AS Severity) AS s
ORDER BY Device, SevOrder, Area, Issue;"), "Firewall");

            const string items = "SELECT Device, Category, Name, Status, ExpiryDate, DaysLeft, Detail FROM dbo.vw_FirewallItems WHERE Category IN ({0}) ORDER BY Device, Category DESC, SortOrder";
            Tables.Items(h, Db.Query(string.Format(items, "N'Licence'")), "Licences", new[] { "Licence", "Status", "Expires", "Days left" }, r => new[] {
                "<b>" + H.Enc(r["Name"]) + "</b>", H.Status(r["Status"]),
                H.IsNull(r["ExpiryDate"]) ? H.Or(r["Detail"], "-") : H.Day(r["ExpiryDate"]),
                H.IsNull(r["DaysLeft"]) ? "" : Convert.ToInt32(r["DaysLeft"]) > 3650 ? "10+ years" :
                    "<span class=\"" + (Convert.ToInt32(r["DaysLeft"]) <= 30 ? "bad" : Convert.ToInt32(r["DaysLeft"]) <= 90 ? "warn" : "") + "\">" + r["DaysLeft"] + "</span>" });
            Tables.Items(h, Db.Query(string.Format(items, "N'Service'")), "Services", new[] { "Service", "Status" }, r => new[] { "<b>" + H.Enc(r["Name"]) + "</b>", H.Status(r["Status"]) });
            Tables.Items(h, Db.Query(string.Format(items, "N'VPN tunnel', N'VPN policy'")), "VPN tunnels and policies", new[] { "Type", "Name", "Status", "Detail" }, r => new[] {
                H.Enc(Convert.ToString(r["Category"]).Replace("VPN ", "")), "<b>" + H.Enc(r["Name"]) + "</b>", H.Status(r["Status"]), H.Enc(r["Detail"]) });
            Tables.Items(h, Db.Query(string.Format(items, "N'Hardware', N'Access point'")), "Hardware", new[] { "Item", "Status", "Detail" }, r => new[] {
                "<b>" + H.Enc(r["Name"]) + "</b>", H.Status(r["Status"]), H.Enc(r["Detail"]) });
        }

        internal static string Fact(string label, string valueHtml, string cls)
        {
            return "<div class=\"fact " + cls + "\"><span class=\"t\">" + H.Enc(label) + "</span><span class=\"v\">" + valueHtml + "</span></div>";
        }

        static string Pct(object pct, object capMb)
        {
            if (H.IsNull(pct)) return "-";
            return Convert.ToString(pct) + "% used" + (H.IsNull(capMb) ? "" : "<small>of " + H.Size(capMb) + "</small>");
        }

        static string Level(object v, int warn, int bad)
        {
            if (H.IsNull(v)) return "";
            var d = Convert.ToDecimal(v);
            return d >= bad ? "bad" : d >= warn ? "warn" : "";
        }
    }

    public class WifiPage : AuditPage
    {
        protected override string PageTitle { get { return "Wi-Fi Access Points"; } }
        protected override string RequiredArea { get { return Areas.Wifi; } }

        protected override void Build(StringBuilder h)
        {
            var aps = Db.Query(@"
SELECT w.Device, w.IPAddress, w.AdditionalIPs, w.SnmpLocation, w.MACAddress, CASE WHEN w.IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status,
       CONCAT_WS(N' ', w.Manufacturer, w.Model) AS Model, w.SerialNumber, w.Firmware, w.OperatingSystem,
       w.Radios, w.RadiosUp, w.Networks, w.UplinkStatus, w.UplinkSpeedMbps,
       CASE WHEN w.UptimeSeconds IS NOT NULL THEN CONCAT(w.UptimeSeconds / 86400, N' days ', (w.UptimeSeconds % 86400) / 3600, N' hours') END AS Uptime,
       w.BootTime, w.ReadAt, w.TrafficInMB, w.TrafficOutMB
FROM dbo.vw_WifiAccessPoints AS w ORDER BY w.Device;");
            if (aps.Rows.Count == 0) { h.Append("<p>No access points found. Access points appear here after a scan reads them over SNMP.</p>"); return; }

            h.Append("<div class=\"scroll\"><table><thead><tr><th>Access point</th><th>Make / model</th><th>MAC address</th><th>Firmware</th><th>Wired uplink</th><th>Radios</th>");
            h.Append("<th>Traffic since restart</th><th>Uptime</th><th>Status</th></tr></thead><tbody>");
            foreach (DataRow r in aps.Rows)
            {
                var up = Convert.ToString(r["UplinkStatus"]);
                var speed = H.IsNull(r["UplinkSpeedMbps"]) ? 0 : Convert.ToInt32(r["UplinkSpeedMbps"]);
                var radiosOk = !H.IsNull(r["Radios"]) && Convert.ToInt32(r["RadiosUp"]) >= Convert.ToInt32(r["Radios"]);
                h.Append("<tr><td><b>" + H.Enc(r["Device"]) + "</b><br><small>" + H.Enc(r["IPAddress"]) + (H.IsNull(r["SnmpLocation"]) || Convert.ToString(r["SnmpLocation"]) == "Unknown" ? "" : "<br>" + H.Enc(r["SnmpLocation"])) + "</small></td>");
                h.Append("<td>" + H.Enc(r["Model"]) + (H.IsNull(r["SerialNumber"]) ? "" : "<br><small>SN " + H.Enc(r["SerialNumber"]) + "</small>") + "</td>");
                h.Append("<td>" + H.Enc(r["MACAddress"]) + "</td><td>" + H.Enc(r["Firmware"]) + "<br><small>" + H.Enc(r["OperatingSystem"]) + "</small></td>");
                h.Append("<td><span class=\"st " + (up == "Up" ? (speed > 0 && speed < 1000 ? "warn" : "good") : "bad") + "\">" + H.Or(up, "-") + "</span>" +
                         (up == "Up" && speed > 0 ? "<br><small>" + (speed >= 1000 ? (speed / 1000) + " Gb/s" : speed + " Mb/s") + "</small>" : "") + "</td>");
                h.Append("<td><span class=\"" + (radiosOk ? "" : "bad") + "\">" + H.Enc(r["RadiosUp"]) + " of " + H.Enc(r["Radios"]) + " up</span><br><small>" + H.Enc(r["Networks"]) + " networks each</small></td>");
                h.Append("<td>From clients " + H.Size(r["TrafficInMB"]) + "<br>To clients " + H.Size(r["TrafficOutMB"]) + "</td>");
                h.Append("<td>" + H.Or(r["Uptime"], "-") + "<br><small>restarted " + H.Date(r["BootTime"]) + "</small></td>");
                h.Append("<td>" + H.Status(r["Status"]) + "<br><small>read " + H.Date(r["ReadAt"]) + "</small></td></tr>");
            }
            h.Append("</tbody></table></div>");

            Tables.Checks(h, Db.Query(@"
SELECT Device, Severity, Area, Issue FROM (
    SELECT Device, 1, N'Status', CONCAT(N'Not answering since ', FORMAT(LastSeen, N'dd/MM/yyyy HH:mm')) FROM dbo.vw_WifiAccessPoints WHERE IsOnline = 0
    UNION ALL SELECT Device, 1, N'Uplink', N'Wired uplink is down' FROM dbo.vw_WifiAccessPoints WHERE UplinkStatus = N'Down'
    UNION ALL SELECT Device, 3, N'Uplink', CONCAT(N'Wired uplink running at only ', UplinkSpeedMbps, N' Mb/s') FROM dbo.vw_WifiAccessPoints WHERE UplinkStatus = N'Up' AND UplinkSpeedMbps > 0 AND UplinkSpeedMbps < 1000
    UNION ALL SELECT Device, 2, N'Radio', CONCAT(Name, N' is down') FROM dbo.vw_WifiItems WHERE Category = N'Radio' AND Status <> N'Up'
    UNION ALL SELECT Device, 2, N'Radio', CONCAT(Name, N' is up but broadcasting no networks') FROM dbo.vw_WifiItems WHERE Category = N'Radio' AND Status = N'Up' AND ISNULL(Networks, 0) = 0
    UNION ALL SELECT w.Device, 3, N'Firmware', CONCAT(N'Firmware ', w.Firmware, N' differs from the other access points (most run ', m.Firmware, N')')
        FROM dbo.vw_WifiAccessPoints AS w
        CROSS JOIN (SELECT TOP 1 Firmware FROM dbo.vw_WifiAccessPoints WHERE Firmware IS NOT NULL GROUP BY Firmware ORDER BY COUNT(*) DESC, Firmware DESC) AS m
        WHERE w.Firmware IS NOT NULL AND w.Firmware <> m.Firmware
    UNION ALL SELECT Device, 2, N'Scan', CONCAT(N'Not read by a scan since ', FORMAT(ReadAt, N'dd/MM/yyyy HH:mm')) FROM dbo.vw_WifiAccessPoints WHERE ReadAt < DATEADD(DAY, -3, SYSDATETIME())
) AS c (Device, SevOrder, Area, Issue)
CROSS APPLY (SELECT CASE SevOrder WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END AS Severity) AS s
ORDER BY Device, SevOrder, Area, Issue;"), "Access point");

            Tables.Items(h, Db.Query("SELECT Device, Category, Name, Status, Networks, InMB, OutMB, Detail FROM dbo.vw_WifiItems ORDER BY Device, CASE Category WHEN N'Radio' THEN 1 ELSE 2 END, SortOrder"),
                "Radios and wired ports", new[] { "Item", "Status", "Networks", "From clients / received", "To clients / sent", "Detail" }, r => new[] {
                    "<b>" + H.Enc(r["Name"]) + "</b>", H.Status(r["Status"]), Convert.ToString(r["Category"]) == "Radio" ? H.Enc(r["Networks"]) : "",
                    H.Size(r["InMB"]), H.Size(r["OutMB"]), H.Enc(r["Detail"]) });
        }
    }

    public class UnknownPage : AuditPage
    {
        protected override string PageTitle { get { return "Unknown Devices"; } }
        protected override string RequiredArea { get { return Areas.Unknown; } }

        static readonly Dictionary<string, string> PortNames = new Dictionary<string, string> {
            { "21", "FTP" }, { "22", "SSH" }, { "23", "Telnet" }, { "25", "SMTP" }, { "53", "DNS" }, { "80", "HTTP" }, { "135", "RPC" }, { "139", "NetBIOS" },
            { "443", "HTTPS" }, { "445", "SMB" }, { "515", "LPD print" }, { "554", "RTSP video" }, { "631", "IPP print" }, { "3389", "RDP" }, { "5985", "WinRM" },
            { "8000", "HTTP" }, { "8080", "HTTP" }, { "8443", "HTTPS" }, { "8834", "Nessus" }, { "9100", "Raw print" } };
        static readonly string[] Reviews = { "New", "Investigating", "Approved", "Removed" };

        // The page's own address with the chosen filters (used to come back after saving a review)
        static string ListUrl(List<string> chosen, bool lost)
        {
            var u = "Unknown.aspx?";
            foreach (var r in chosen) u += "review=" + H.Url(r) + "&";
            return u + "lost=" + (lost ? "1" : "0");
        }

        protected override void Build(StringBuilder h)
        {
            var post = Request.HttpMethod == "POST";
            var filters = post ? Request.Form.GetValues("review") : Request.QueryString.GetValues("review");
            var chosen = new List<string>();
            foreach (var r in Reviews) if (filters != null && Array.IndexOf(filters, r) >= 0) chosen.Add(r);
            if (chosen.Count == 0) { chosen.Add("New"); chosen.Add("Investigating"); }
            var lost = (post ? Request.Form["lost"] : Q("lost")) == "1";
            var canEdit = Can(Areas.Edit);
            var canRescan = Can(Areas.Edit);

            string error = null;
            // Rescan: queue a fresh scan of one device (Device Edit only). Invoke-ScanQueue.ps1 runs it within a minute.
            if (post && Request.Form["action"] == "rescan")
            {
                int id;
                if (!canRescan) { Response.StatusCode = 403; error = "Your account has not been given Device Edit, so the rescan was not started."; }
                else if (!FormTokenValid()) error = "The form had expired, so the rescan was not started. Please try again.";
                else if (!int.TryParse(Request.Form["id"], out id)) error = "No device was chosen.";
                else
                {
                    try
                    {
                        Db.Query("EXEC dbo.usp_RequestRescan @AssetId = @Id, @RequestedBy = @By", "@Id", id, "@By", UserName);
                        Handled = true;
                        Response.Redirect(ListUrl(chosen, lost) + "&rescan=" + id + "#d" + id, false);
                        Context.ApplicationInstance.CompleteRequest();
                        return;
                    }
                    catch (System.Data.SqlClient.SqlException ex)
                    {
                        error = ex.Number >= 50000 ? ex.Message : "The rescan could not be started (database error " + ex.Number + ").";
                    }
                }
                post = false;   // not a review
            }

            // Saving a review (Approve etc.): Device Edit only
            if (post)
            {
                int id; var status = Request.Form["status"] ?? ""; var notes = (Request.Form["notes"] ?? "").Trim();
                if (!canEdit) { Response.StatusCode = 403; error = "Your account has not been given Device Edit, so the review was not saved."; }
                else if (!FormTokenValid()) error = "The form had expired, so the review was not saved. Please try again.";
                else if (!int.TryParse(Request.Form["id"], out id)) error = "No device was chosen.";
                else if (Array.IndexOf(Reviews, status) < 0) error = "Choose Approved, Investigating, Removed or New.";
                else if (notes.Length > 1000) error = "The note can be at most 1000 characters.";
                else
                {
                    try
                    {
                        Db.Query("EXEC dbo.usp_SetDeviceReview @AssetId = @Id, @Status = @Status, @Notes = @Notes, @ReviewedBy = @By",
                                 "@Id", id, "@Status", status, "@Notes", notes.Length == 0 ? null : notes, "@By", UserName);
                        Handled = true;
                        Response.Redirect(ListUrl(chosen, lost) + "&saved=" + id + "&as=" + H.Url(status), false);
                        Context.ApplicationInstance.CompleteRequest();
                        return;
                    }
                    catch (System.Data.SqlClient.SqlException ex)
                    {
                        error = ex.Number >= 50000 ? ex.Message : "The review could not be saved (database error " + ex.Number + ").";
                    }
                }
            }
            if (error != null) h.Append("<p class=\"msg bad\">" + H.Enc(error) + "</p>");
            int savedId;
            if (int.TryParse(Q("saved"), out savedId))
            {
                var name = Convert.ToString(Db.Scalar("SELECT COALESCE(Hostname, IPAddress) FROM dbo.Asset WHERE AssetId = @Id", "@Id", savedId));
                var how = Array.IndexOf(Reviews, Q("as")) >= 0 ? Q("as") : "saved";
                h.Append("<p class=\"msg good\">" + H.Enc(name) + (how == "New" ? " is back to New (review cleared)." : " marked " + H.Enc(how) + ".") +
                         (how == "Approved" || how == "Removed" ? " It is hidden from this list unless you tick " + H.Enc(how) + " above." : "") + "</p>");
            }
            int rescanId;
            if (int.TryParse(Q("rescan"), out rescanId))
            {
                var name = Convert.ToString(Db.Scalar("SELECT COALESCE(Hostname, IPAddress) FROM dbo.Asset WHERE AssetId = @Id", "@Id", rescanId));
                h.Append("<p class=\"msg good\">Rescan of " + H.Enc(name) + " queued. It starts within a minute and usually takes one to three; reload this page to see the result.</p>");
            }
            var token = canEdit || canRescan ? FormToken() : null;

            var sum = Db.Query(@"SELECT
    SUM(CASE WHEN AccessState = N'Never identified' AND ReviewStatus NOT IN (N'Approved', N'Removed') THEN 1 ELSE 0 END) AS OpenUnknown,
    SUM(CASE WHEN AccessState = N'Never identified' AND ReviewStatus = N'New' THEN 1 ELSE 0 END) AS NotReviewed,
    SUM(CASE WHEN ReviewStatus = N'Investigating' THEN 1 ELSE 0 END) AS Investigating,
    SUM(CASE WHEN ReviewStatus = N'Approved' THEN 1 ELSE 0 END) AS Approved,
    SUM(CASE WHEN ReviewStatus = N'Removed' THEN 1 ELSE 0 END) AS Removed,
    SUM(CASE WHEN AccessState = N'Access lost' AND ReviewStatus NOT IN (N'Approved', N'Removed') THEN 1 ELSE 0 END) AS AccessLost
FROM dbo.vw_UnknownDevices").Rows[0];
            h.Append("<div class=\"summary\">");
            h.Append(Stat(sum["OpenUnknown"], "unknown, open", "bad")); h.Append(Stat(sum["NotReviewed"], "not reviewed yet", "bad"));
            h.Append(Stat(sum["Investigating"], "investigating", "warn")); h.Append(Stat(sum["Approved"], "approved", "good"));
            h.Append(Stat(sum["Removed"], "removed", "")); h.Append(Stat(sum["AccessLost"], "known, access lost", "warn"));
            h.Append("</div>");

            h.Append("<form class=\"filters\" method=\"get\" action=\"Unknown.aspx\"><span class=\"lbl\">Review status</span>");
            foreach (var r in Reviews) h.Append("<label class=\"check\"><input type=\"checkbox\" name=\"review\" value=\"" + r + "\" class=\"auto\"" + (chosen.Contains(r) ? " checked" : "") + "> " + r + "</label>");
            h.Append("<label class=\"check\"><input type=\"checkbox\" name=\"lost\" value=\"1\" class=\"auto\"" + (lost ? " checked" : "") + "> Include known devices that could not be read</label>");
            h.Append("<button type=\"submit\">Show</button></form>");

            var t = Db.Query(@"SELECT AssetId, IPAddress, AdditionalIPs, MACAddress, MacVendor, COALESCE(Hostname, DnsName) AS Name, GuessedType, DeviceTypeLocked,
                    OpenPorts, AccessState, WhyNotRead, CASE WHEN IsOnline = 1 THEN N'Online' ELSE N'Offline' END AS Status, FirstSeen, LastSeen,
                    ReviewStatus, ReviewNotes, ReviewedBy, ReviewedAt,
                    sr.Status AS RescanStatus, sr.RequestedAt AS RescanAt, sr.RequestedBy AS RescanBy, sr.FinishedAt AS RescanDone, sr.Message AS RescanMessage
                FROM dbo.vw_UnknownDevices AS u
                OUTER APPLY (SELECT TOP (1) r.Status, r.RequestedAt, r.RequestedBy, r.FinishedAt, r.Message FROM dbo.ScanRequest AS r
                             WHERE r.AssetId = u.AssetId ORDER BY r.RequestId DESC) AS sr
                WHERE ReviewStatus IN (SELECT value FROM STRING_SPLIT(@Reviews, N'|')) AND (@Lost = 1 OR AccessState = N'Never identified')
                ORDER BY CASE AccessState WHEN N'Never identified' THEN 1 ELSE 2 END, CASE ReviewStatus WHEN N'New' THEN 1 WHEN N'Investigating' THEN 2 ELSE 3 END,
                    TRY_CONVERT(INT, PARSENAME(IPAddress, 4)), TRY_CONVERT(INT, PARSENAME(IPAddress, 3)), TRY_CONVERT(INT, PARSENAME(IPAddress, 2)), TRY_CONVERT(INT, PARSENAME(IPAddress, 1))",
                "@Reviews", string.Join("|", chosen), "@Lost", lost ? 1 : 0);
            h.Append("<p class=\"count\">" + t.Rows.Count + " devices</p>");
            if (t.Rows.Count > 0)
            {
                h.Append("<div class=\"scroll\"><table><thead><tr><th>IP address / name</th><th>MAC address / maker</th><th>Best guess</th><th>Open ports</th><th>Why it could not be read</th><th>Seen</th><th>Review</th></tr></thead><tbody>");
                string group = null;
                foreach (DataRow r in t.Rows)
                {
                    var g = (string)r["AccessState"];
                    if (g != group) { group = g; h.Append("<tr class=\"group\"><td colspan=\"7\">" + H.Enc(g) + "</td></tr>"); }
                    h.Append("<tr id=\"d" + r["AssetId"] + "\"><td><b>" + H.Enc(r["IPAddress"]) + "</b>" + (H.IsNull(r["AdditionalIPs"]) ? "" : "<br>" + H.Enc(r["AdditionalIPs"])) + (H.IsNull(r["Name"]) ? "" : "<br><small>" + H.Enc(r["Name"]) + "</small>") + "</td>");
                    h.Append("<td>" + H.Or(r["MACAddress"], "No MAC (other subnet)") + (H.IsNull(r["MacVendor"]) ? "" : "<br><small>" + H.Enc(r["MacVendor"]) + "</small>") + "</td>");
                    h.Append("<td>" + H.Enc(r["GuessedType"]) + (Convert.ToBoolean(r["DeviceTypeLocked"]) ? "<br><small>(set by review)</small>" : "") + "</td>");
                    h.Append("<td>" + Ports(Convert.ToString(r["OpenPorts"])) + "</td><td>" + H.Enc(r["WhyNotRead"]) + "</td>");
                    h.Append("<td>" + H.Status(r["Status"]) + "<br><small>First " + H.Date(r["FirstSeen"]) + "<br>Last " + H.Date(r["LastSeen"]) + "</small>");
                    if (canRescan) h.Append(RescanCell(r, token, chosen, lost));
                    h.Append("</td>");
                    h.Append("<td>" + H.Status(r["ReviewStatus"]) + (H.IsNull(r["ReviewNotes"]) ? "" : "<br>" + H.Enc(r["ReviewNotes"])) +
                             (H.IsNull(r["ReviewedBy"]) ? "" : "<br><small>" + H.Enc(r["ReviewedBy"]) + ", " + H.Day(r["ReviewedAt"]) + "</small>"));
                    if (canEdit) h.Append(ReviewForm(r, token, chosen, lost));
                    h.Append("</td></tr>");
                }
                h.Append("</tbody></table></div>");
            }
            h.Append(canEdit
                ? "<p class=\"note\">Choose a status in a device's Review column, add a note if you like (what it is, where it is), and click Save. Approved means known and allowed; Removed means taken off the network. Both are then hidden from this list by default. New clears the review. Every review is recorded with who made it.</p>"
                : "<p class=\"note\">Devices are approved here by people with Device Edit, or on " + H.Enc(Environment.MachineName) + " from " +
                  H.Enc(System.IO.Path.GetDirectoryName(System.Web.HttpRuntime.AppDomainAppPath.TrimEnd('\\'))) + ": <code>.\\Set-DeviceReview.ps1 -IPAddress &lt;ip&gt; -Status Investigating|Approved|Removed -Notes \"...\"</code></p>");
            if (canRescan)
                h.Append("<p class=\"note\">Rescan scans just that device again, for example after enabling SNMP or WMI on it. It starts within a minute, runs as the daily scan's account, and the result shows under the device. A device that can now be read leaves this list and appears in Asset Inventory.</p>");
        }

        // Under a device's Seen column, for Device Edit: the last rescan and a Rescan button (none while one is waiting or running)
        static string RescanCell(DataRow r, string token, List<string> chosen, bool lost)
        {
            var sb = new StringBuilder();
            var st = Convert.ToString(r["RescanStatus"]);
            var busy = st == "Queued" || st == "Running";
            if (st == "Queued") sb.Append("<br><small class=\"rescan\">Rescan queued " + H.Date(r["RescanAt"]) + " by " + H.Enc(r["RescanBy"]) + "</small>");
            else if (st == "Running") sb.Append("<br><small class=\"rescan\">Rescanning now (asked " + H.Date(r["RescanAt"]) + ")</small>");
            else if (st == "Done" || st == "Failed")
                sb.Append("<br><small class=\"rescan\">" + (st == "Failed" ? "Rescan failed " : "Rescanned ") + H.Date(r["RescanDone"]) + ": " + H.Enc(r["RescanMessage"]) + "</small>");
            if (!busy)
            {
                sb.Append("<form class=\"rescan\" method=\"post\" action=\"Unknown.aspx\"><input type=\"hidden\" name=\"action\" value=\"rescan\">");
                sb.Append("<input type=\"hidden\" name=\"token\" value=\"" + token + "\"><input type=\"hidden\" name=\"id\" value=\"" + r["AssetId"] + "\">");
                foreach (var c in chosen) sb.Append("<input type=\"hidden\" name=\"review\" value=\"" + H.Attr(c) + "\">");
                sb.Append("<input type=\"hidden\" name=\"lost\" value=\"" + (lost ? "1" : "0") + "\">");
                sb.Append("<button type=\"submit\" class=\"secondary\" aria-label=\"Rescan " + H.Attr(r["IPAddress"]) + "\">Rescan</button></form>");
            }
            return sb.ToString();
        }

        // The review form in a device's Review cell: note, status (Approved first unless already approved), Save
        static string ReviewForm(DataRow r, string token, List<string> chosen, bool lost)
        {
            var current = Convert.ToString(r["ReviewStatus"]);
            var pick = current == "Approved" ? "Approved" : (current == "Removed" ? "Removed" : "Approved");
            var name = H.Attr(r["IPAddress"]);
            var sb = new StringBuilder("<form class=\"review\" method=\"post\" action=\"Unknown.aspx\">");
            sb.Append("<input type=\"hidden\" name=\"token\" value=\"" + token + "\"><input type=\"hidden\" name=\"id\" value=\"" + r["AssetId"] + "\">");
            foreach (var c in chosen) sb.Append("<input type=\"hidden\" name=\"review\" value=\"" + H.Attr(c) + "\">");
            sb.Append("<input type=\"hidden\" name=\"lost\" value=\"" + (lost ? "1" : "0") + "\">");
            sb.Append("<input type=\"text\" name=\"notes\" maxlength=\"1000\" placeholder=\"Note (optional): what it is, where\" aria-label=\"Note for " + name + "\" value=\"" + H.Attr(r["ReviewNotes"]) + "\">");
            sb.Append("<span><select name=\"status\" aria-label=\"Review status for " + name + "\">");
            foreach (var s in new[] { "Approved", "Investigating", "Removed", "New" })
                sb.Append("<option" + (s == pick ? " selected" : "") + ">" + s + "</option>");
            sb.Append("</select> <button type=\"submit\">Save</button></span></form>");
            return sb.ToString();
        }

        static string Ports(string open)
        {
            if (string.IsNullOrWhiteSpace(open)) return "None (ping only)";
            var parts = new List<string>();
            foreach (var p in open.Split(','))
            {
                var port = p.Trim(); if (port.Length == 0) continue;
                string name; parts.Add(H.Enc(port) + (PortNames.TryGetValue(port, out name) ? " " + H.Enc(name) : ""));
            }
            return string.Join(", ", parts);
        }

        static string Stat(object n, string label, string cls)
        {
            return "<div class=\"stat " + cls + "\"><span class=\"n\">" + H.Or(n, "0") + "</span><span class=\"t\">" + H.Enc(label) + "</span></div>";
        }
    }

    public class AccessPage : AuditPage
    {
        protected override string PageTitle { get { return "Manage Access"; } }

        // The signed-in person's domain, for the example account name
        string Domain { get { var i = (UserName ?? "").IndexOf('\\'); return i > 0 ? UserName.Substring(0, i) : "DOMAIN"; } }
        protected override string RequiredArea { get { return Areas.Admin; } }

        protected override void Build(StringBuilder h)
        {
            string message = null, error = null;
            if (Request.HttpMethod == "POST")
            {
                if (!FormTokenValid()) error = "The form had expired. Please try again.";
                else
                {
                    try { message = Save(); }
                    catch (Exception ex) { error = ex.Message; }
                }
            }
            var token = FormToken();
            if (message != null) h.Append("<p class=\"msg good\">" + H.Enc(message) + "</p>");
            if (error != null) h.Append("<p class=\"msg bad\">" + H.Enc(error) + "</p>");

            h.Append("<p>Give a Windows user or group (<code>DOMAIN\\name</code>) access to each area. Device Hardware also gives the Installed Software page. Activity and Uptime is opened from Device Hardware (by clicking a MAC address), so give it together with Device Hardware. Device Edit adds a pen to each device on the Asset Inventory page, to correct its make, model, serial number, firmware and asset tag; give it together with Asset Inventory. With Unknown Devices it also lets them approve devices on that page. ");
            h.Append("Manage access lets them use this page and the Scan Settings page. Device Edit lets them correct and delete devices on Asset Inventory, and review and rescan devices on Unknown Devices. Changes apply within a minute.</p>");

            var rows = Db.Query("SELECT Account, Area, GrantedBy, GrantedAt FROM dbo.WebAccess ORDER BY Account");
            var accounts = new SortedDictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (DataRow r in rows.Rows)
            {
                HashSet<string> set;
                if (!accounts.TryGetValue((string)r["Account"], out set)) { set = new HashSet<string>(); accounts[(string)r["Account"]] = set; }
                set.Add((string)r["Area"]);
            }

            h.Append("<div class=\"scroll\"><table class=\"access\"><thead><tr><th>User or group</th>");
            foreach (var a in Areas.All) h.Append("<th>" + H.Enc(Areas.Label(a)) + "</th>");
            h.Append("<th></th></tr></thead><tbody>");
            var n = 0;
            foreach (var kv in accounts)
            {
                var formId = "f" + (++n);
                h.Append("<tr><td><form id=\"" + formId + "\" method=\"post\" action=\"Access.aspx\"><input type=\"hidden\" name=\"token\" value=\"" + token + "\">");
                h.Append("<input type=\"hidden\" name=\"account\" value=\"" + H.Attr(kv.Key) + "\"></form><b>" + H.Enc(kv.Key) + "</b></td>");
                foreach (var a in Areas.All)
                    h.Append("<td class=\"c\"><input type=\"checkbox\" form=\"" + formId + "\" name=\"area\" value=\"" + a + "\"" + (kv.Value.Contains(a) ? " checked" : "") + " aria-label=\"" + H.Attr(Areas.Label(a)) + "\"></td>");
                h.Append("<td><button form=\"" + formId + "\" name=\"action\" value=\"save\">Save</button> <button form=\"" + formId + "\" name=\"action\" value=\"remove\" class=\"danger confirm\" data-confirm=\"Remove all access for " + H.Attr(kv.Key) + "?\">Remove</button></td></tr>");
            }
            h.Append("<tr class=\"add\"><td><form id=\"fnew\" method=\"post\" action=\"Access.aspx\"><input type=\"hidden\" name=\"token\" value=\"" + token + "\"></form>");
            h.Append("<input type=\"text\" form=\"fnew\" name=\"account\" placeholder=\"" + H.Attr(Domain) + "\\username\" required></td>");
            foreach (var a in Areas.All) h.Append("<td class=\"c\"><input type=\"checkbox\" form=\"fnew\" name=\"area\" value=\"" + a + "\"" + (Areas.DefaultOn(a) ? " checked" : "") + " aria-label=\"" + H.Attr(Areas.Label(a)) + "\"></td>");
            h.Append("<td><button form=\"fnew\" name=\"action\" value=\"save\">Add</button></td></tr></tbody></table></div>");

            var log = Db.Query("SELECT TOP (50) ChangedAt, ChangedBy, Account, Area, Action FROM dbo.WebAccessLog ORDER BY LogId DESC");
            h.Append("<h2>Recent changes</h2>");
            if (log.Rows.Count == 0) { h.Append("<p>No changes yet.</p>"); return; }
            h.Append("<div class=\"scroll\"><table><thead><tr><th>When</th><th>Changed by</th><th>User or group</th><th>Area</th><th>Change</th></tr></thead><tbody>");
            foreach (DataRow r in log.Rows)
                h.Append("<tr><td>" + H.Date(r["ChangedAt"]) + "</td><td>" + H.Enc(r["ChangedBy"]) + "</td><td>" + H.Enc(r["Account"]) + "</td><td>" + H.Enc(Areas.Label(Convert.ToString(r["Area"]))) +
                         "</td><td>" + H.Enc(r["Action"]) + "</td></tr>");
            h.Append("</tbody></table></div>");
        }

        string Save()
        {
            var account = (Request.Form["account"] ?? "").Trim();
            var action = Request.Form["action"];
            if (!Regex.IsMatch(account, @"^[A-Za-z0-9._-]{1,64}\\[^\\/:*?""<>|]{1,128}$")) throw new Exception("Enter the account as DOMAIN\\name, for example " + Domain + "\\jsmith.");

            // Check the user or group exists, and use its proper spelling
            try { account = ((NTAccount)new NTAccount(account).Translate(typeof(SecurityIdentifier)).Translate(typeof(NTAccount))).Value; }
            catch { throw new Exception("No Windows user or group called " + account + " was found."); }

            var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (action != "remove" && Request.Form.GetValues("area") != null)
                foreach (var a in Request.Form.GetValues("area")) if (Array.IndexOf(Areas.All, a) >= 0) wanted.Add(a);

            if (string.Equals(account, UserName, StringComparison.OrdinalIgnoreCase) && !wanted.Contains(Areas.Admin))
                throw new Exception("You cannot remove your own Manage access permission. Ask another administrator.");

            var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DataRow r in Db.Query("SELECT Area FROM dbo.WebAccess WHERE Account = @A", "@A", account).Rows) current.Add((string)r["Area"]);

            int changes = 0;
            foreach (var a in Areas.All)
            {
                if (wanted.Contains(a) && !current.Contains(a))
                {
                    Db.Execute("INSERT dbo.WebAccess (Account, Area, GrantedBy) VALUES (@A, @Area, @By); INSERT dbo.WebAccessLog (ChangedBy, Account, Area, Action) VALUES (@By, @A, @Area, N'Granted');",
                               "@A", account, "@Area", a, "@By", UserName);
                    changes++;
                }
                else if (!wanted.Contains(a) && current.Contains(a))
                {
                    Db.Execute("DELETE dbo.WebAccess WHERE Account = @A AND Area = @Area; INSERT dbo.WebAccessLog (ChangedBy, Account, Area, Action) VALUES (@By, @A, @Area, N'Removed');",
                               "@A", account, "@Area", a, "@By", UserName);
                    changes++;
                }
            }
            Access.ClearCache();
            if (changes == 0) return "No changes for " + account + ".";
            return wanted.Count == 0 ? "Removed all access for " + account + "." : "Saved access for " + account + ": " + string.Join(", ", Labels(wanted)) + ".";
        }

        static IEnumerable<string> Labels(HashSet<string> areas)
        {
            foreach (var a in Areas.All) if (areas.Contains(a)) yield return Areas.Label(a);
        }
    }
}
