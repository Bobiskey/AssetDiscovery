// Asset Audit web site - the Settings page: shows config.json (the scan settings) and saves changes to it. Needs Manage access.
// Compiled by IIS from App_Code with the .NET Framework 4.8 compiler (C# 5: no string interpolation or ?. operators).
using System;
using System.Collections;
using System.Collections.Generic;
using System.Data;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Web.Script.Serialization;

namespace AssetWeb
{
    public class SettingsPage : AuditPage
    {
        protected override string PageTitle { get { return "Scan Settings"; } }
        protected override string RequiredArea { get { return Areas.Admin; } }

        // config.json is in the install folder, the parent of the web site's folder
        static string ConfigPath { get { return Path.GetFullPath(Path.Combine(HttpRuntime.AppDomainAppPath, "..", "config.json")); } }

        // Kinds of setting
        const string KTargets = "targets", KIps = "ips", KPorts = "ports", KInt = "int", KBool = "bool", KSecret = "secret", KFixed = "fixed";

        class Setting
        {
            public string Key, Group, Kind, Help;
            public long Min, Max;
            public object Default;
            public Setting(string group, string key, string kind, string help) { Group = group; Key = key; Kind = kind; Help = help; }
            public Setting Range(long min, long max, long def) { Min = min; Max = max; Default = def; return this; }
            public Setting Def(object def) { Default = def; return this; }
        }

        static readonly Setting[] Known =
        {
            new Setting("Networks", "Targets", KTargets, "Networks to scan, one per line: a subnet (10.0.0.0/24, /16 to /32), a range (10.0.0.10-10.0.0.200 or 10.0.0.10-200) or one address. At least one."),
            new Setting("Networks", "ExcludeTargets", KTargets, "Addresses never scanned, in the same forms. Can be empty."),
            new Setting("Networks", "ArpRouters", KIps, "Routers or firewalls whose ARP table (read over SNMP) gives MAC addresses for networks this server is not on. Empty = this server's default gateway."),

            new Setting("Scan speed", "MaxPerNetwork", KInt, "Addresses scanned at once in each network. The networks are scanned side by side. 0 = no limit per network.").Range(0, 1024, 20),
            new Setting("Scan speed", "Threads", KInt, "Most addresses scanned at once across all networks.").Range(1, 1024, 128),
            new Setting("Scan speed", "PingTimeoutMs", KInt, "Milliseconds to wait for a ping reply.").Range(100, 60000, 1000),
            new Setting("Scan speed", "TcpTimeoutMs", KInt, "Milliseconds to wait when trying each port.").Range(100, 60000, 800),
            new Setting("Scan speed", "TcpPorts", KPorts, "Ports tried on each device, to detect and classify it. Separate with commas."),
            new Setting("Scan speed", "HostTimeoutSec", KInt, "Seconds before a device that is taking too long is stopped (it is not marked offline). A Windows machine keeps the parts already saved (core details, then memory, disks and monitors).").Range(30, 86400, 900),

            new Setting("Device names", "EnableDns", KBool, "Look names up by asking DNS servers directly. Off: only the normal Windows lookup.").Def(true),
            new Setting("Device names", "DnsServers", KIps, "DNS servers to ask, after this server's own DNS servers. One per line."),
            new Setting("Device names", "DnsTimeoutMs", KInt, "Milliseconds to wait for each DNS server.").Range(100, 60000, 1500),

            new Setting("SNMP", "EnableSnmp", KBool, "Read printers, switches, phones, firewalls and access points over SNMP.").Def(true),
            new Setting("SNMP", "SnmpCommunities", KSecret, "Read-only community names to try, one per line, in the order tried. At least one. The change list below records only how many there are, not the names."),
            new Setting("SNMP", "SnmpTimeoutMs", KInt, "Milliseconds to wait for an SNMP reply.").Range(100, 60000, 1500),

            new Setting("Windows computers", "EnableWmi", KBool, "Read hardware, users and more from Windows computers (WMI).").Def(true),
            new Setting("Windows computers", "WmiTimeoutSec", KInt, "Seconds allowed for each WMI query.").Range(5, 600, 20),
            new Setting("Windows computers", "EnableSoftware", KBool, "Collect installed software. Off makes the scan faster.").Def(true),
            new Setting("Windows computers", "EnablePowerEvents", KBool, "Read start-ups, shutdowns, sleeps and logons from the event log.").Def(true),
            new Setting("Windows computers", "PowerEventDays", KInt, "Days of event log read at each scan.").Range(1, 3650, 30),
            new Setting("Windows computers", "EventTimeoutSec", KInt, "Seconds allowed to read a computer's event log.").Range(10, 3600, 120),

            new Setting("Keeping data", "KeepHistoryDays", KInt, "Days of power events and drive-space history kept in the database.").Range(1, 36500, 730),
            new Setting("Keeping data", "KeepLogDays", KInt, "Days to keep log files and CSV exports. Older ones are deleted by the clean-up task at 06:00. 0 keeps everything.").Range(0, 3650, 7),
            new Setting("Keeping data", "KeepBackupDays", KInt, "Days to keep database backups. The newest is always kept. 0 keeps all.").Range(0, 3650, 7),
            new Setting("Keeping data", "UnseenDays", KInt, "Days without being seen by the scan before a device is listed on the Unseen Devices page, to check and delete if it has gone. Nothing is deleted automatically.").Range(1, 3650, 90),

            new Setting("Files and database", "SqlServer", KFixed, "SQL Server the scan saves to."),
            new Setting("Files and database", "Database", KFixed, "Database the scan saves to."),
            new Setting("Files and database", "SqlCredentialFile", KFixed, "Saved SQL login, if any."),
            new Setting("Files and database", "WmiCredentialFile", KFixed, "Saved Windows login for WMI, if any. Empty: the scheduled task's own account."),
            new Setting("Files and database", "OuiFile", KFixed, "List of MAC address makers."),
            new Setting("Files and database", "LogFolder", KFixed, "Where logs are written."),
            new Setting("Files and database", "CsvFolder", KFixed, "Where CSV exports are written."),
            new Setting("Files and database", "BackupFolder", KFixed, "Where database backups go."),
        };

        Dictionary<string, string> errors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool showPosted;   // re-show what was typed after a mistake

        protected override void Build(StringBuilder h)
        {
            string message = null, error = null;
            Dictionary<string, object> cfg = null;
            string version = null;
            try { cfg = ReadConfig(out version); }
            catch (Exception ex) { error = ex.Message; }

            if (cfg != null && Request.HttpMethod == "POST")
            {
                if (!FormTokenValid()) error = "The form had expired, so nothing was saved. Please try again.";
                else if (Request.Form["version"] != version) error = "config.json was changed while you had this page open (by someone else, or on the server), so nothing was saved. The page now shows the current settings: make your changes again.";
                else
                {
                    try
                    {
                        message = Save(cfg);
                        if (message == null) { showPosted = true; error = "Nothing was saved. Correct the settings marked below."; }
                        else cfg = ReadConfig(out version);
                    }
                    catch (Exception ex) { showPosted = true; error = ex.Message; }
                }
            }

            if (message != null) h.Append("<p class=\"msg good\">" + H.Enc(message) + "</p>");
            if (error != null) h.Append("<p class=\"msg bad\">" + H.Enc(error) + "</p>");
            if (cfg == null) return;

            h.Append("<p>These are the scan settings in <code>config.json</code>. Each job reads them when it starts: the daily scan, rescans (within a minute of being asked), the clean-up at 06:00 and the database backup. Saving does not start a scan.</p>");
            h.Append("<form method=\"post\" action=\"Settings.aspx\" class=\"settings\"><input type=\"hidden\" name=\"token\" value=\"" + FormToken() + "\"><input type=\"hidden\" name=\"version\" value=\"" + version + "\">");

            string group = null;
            foreach (var s in Known)
            {
                if (s.Group != group)
                {
                    if (group != null) h.Append("</tbody></table></div>");
                    group = s.Group;
                    h.Append("<h2>" + H.Enc(group) + "</h2>");
                    if (group == "Files and database")
                        h.Append("<p><small>These point at files and folders that the scheduled tasks read, write and delete in, so they can only be changed on the server (in <code>config.json</code>, or by running the installer again).</small></p>");
                    h.Append("<div class=\"scroll\"><table class=\"settings\"><tbody>");
                }
                h.Append("<tr><th><label for=\"s_" + s.Key + "\">" + H.Enc(s.Key) + "</label></th><td>" + Field(s, cfg));
                string err;
                if (errors.TryGetValue(s.Key, out err)) h.Append("<p class=\"msg bad\">" + H.Enc(err) + "</p>");
                h.Append("</td><td><small>" + H.Enc(s.Help) + "</small></td></tr>");
            }
            h.Append("</tbody></table></div>");

            var other = cfg.Keys.Where(k => !Known.Any(s => s.Key.Equals(k, StringComparison.OrdinalIgnoreCase))).ToList();
            if (other.Count > 0)
            {
                h.Append("<h2>Other settings</h2><p><small>In <code>config.json</code> but not changed on this page. They are kept as they are.</small></p><div class=\"scroll\"><table class=\"settings\"><tbody>");
                foreach (var k in other) h.Append("<tr><th>" + H.Enc(k) + "</th><td><code>" + H.Enc(Json.Write(cfg[k], 0).Replace("\n", " ")) + "</code></td><td></td></tr>");
                h.Append("</tbody></table></div>");
            }
            h.Append("<p class=\"actions\"><button type=\"submit\" name=\"action\" value=\"save\">Save settings</button> <a href=\"Settings.aspx\">Cancel changes</a></p></form>");

            var log = Db.Query("SELECT TOP (50) ChangedAt, ChangedBy, Setting, OldValue, NewValue FROM dbo.ConfigChange ORDER BY ChangeId DESC");
            h.Append("<h2>Recent changes</h2>");
            if (log.Rows.Count == 0) { h.Append("<p>No changes made on this page yet.</p>"); return; }
            h.Append("<div class=\"scroll\"><table><thead><tr><th>When</th><th>Changed by</th><th>Setting</th><th>Was</th><th>Now</th></tr></thead><tbody>");
            foreach (DataRow r in log.Rows)
                h.Append("<tr><td>" + H.Date(r["ChangedAt"]) + "</td><td>" + H.Enc(r["ChangedBy"]) + "</td><td>" + H.Enc(r["Setting"]) + "</td><td>" + H.Enc(r["OldValue"]) +
                         "</td><td>" + H.Enc(r["NewValue"]) + "</td></tr>");
            h.Append("</tbody></table></div>");
        }

        // ---------------------------------------------------------------- Showing

        string Field(Setting s, Dictionary<string, object> cfg)
        {
            object v;
            var has = cfg.TryGetValue(s.Key, out v);
            var id = "s_" + s.Key;
            var posted = showPosted ? Request.Form[id] : null;
            switch (s.Kind)
            {
                case KBool:
                    var on = showPosted ? posted != null : (has && v is bool ? (bool)v : (bool)s.Default);
                    return "<input type=\"checkbox\" id=\"" + id + "\" name=\"" + id + "\" value=\"1\"" + (on ? " checked" : "") + "> <label for=\"" + id + "\">On</label>";
                case KInt:
                    var n = posted ?? (has ? Convert.ToString(v, CultureInfo.InvariantCulture) : Convert.ToString(s.Default, CultureInfo.InvariantCulture));
                    return "<input type=\"number\" id=\"" + id + "\" name=\"" + id + "\" value=\"" + H.Attr(n) + "\" min=\"" + s.Min + "\" max=\"" + s.Max + "\" step=\"1\" required>" +
                           (has ? "" : " <small>(not set: the default)</small>");
                case KPorts:
                    var p = posted ?? string.Join(", ", ListOf(v));
                    return "<textarea id=\"" + id + "\" name=\"" + id + "\" rows=\"4\" spellcheck=\"false\">" + H.Enc(p) + "</textarea>";
                case KTargets:
                case KIps:
                    var items = ListOf(v);
                    var t = posted ?? string.Join("\n", items);
                    return "<textarea id=\"" + id + "\" name=\"" + id + "\" rows=\"" + Math.Min(Math.Max(items.Count + 1, 3), 12) + "\" spellcheck=\"false\">" + H.Enc(t) + "</textarea>";
                case KSecret:
                    var names = ListOf(v);
                    var shown = posted ?? string.Join("\n", names);
                    return "<textarea id=\"" + id + "\" name=\"" + id + "\" rows=\"" + Math.Min(Math.Max(names.Count + 1, 3), 12) + "\" spellcheck=\"false\" autocomplete=\"off\">" + H.Enc(shown) + "</textarea>";
                default:
                    var text = has ? Convert.ToString(v, CultureInfo.InvariantCulture) : "";
                    return text == "" ? "<small>(empty)</small>" : "<code>" + H.Enc(text) + "</code>";
            }
        }

        static List<string> ListOf(object v)
        {
            var list = new List<string>();
            if (v == null) return list;
            var e = v as IEnumerable;
            if (v is string || e == null) { foreach (var x in Regex.Split(Convert.ToString(v, CultureInfo.InvariantCulture), @"[,;\s]+")) if (x != "") list.Add(x); return list; }
            foreach (var x in e) if (x != null && Convert.ToString(x, CultureInfo.InvariantCulture).Trim() != "") list.Add(Convert.ToString(x, CultureInfo.InvariantCulture).Trim());
            return list;
        }

        // ---------------------------------------------------------------- Saving

        // Returns the message to show, or null when a setting was wrong (errors says which)
        string Save(Dictionary<string, object> cfg)
        {
            var changes = new List<string[]>();   // setting, was, now
            foreach (var s in Known)
            {
                if (s.Kind == KFixed) continue;
                object old;
                var has = cfg.TryGetValue(s.Key, out old);
                string raw = Request.Form["s_" + s.Key];
                object value;
                string err = null;

                switch (s.Kind)
                {
                    case KBool:
                        value = raw != null;
                        break;
                    case KInt:
                        long n;
                        if (!long.TryParse((raw ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) { err = "Enter a whole number."; value = null; }
                        else if (n < s.Min || n > s.Max) { err = "Enter a number from " + s.Min + " to " + s.Max + "."; value = null; }
                        else value = n;
                        break;
                    case KPorts:
                        value = Ports(raw, out err);
                        break;
                    case KTargets:
                        value = Targets(raw, s.Key == "Targets", out err);
                        break;
                    case KIps:
                        value = Addresses(raw, out err);
                        break;
                    case KSecret:
                        var names = Lines(raw);
                        if (names.Count == 0) err = "Enter at least one community name.";
                        foreach (var c in names) if (c.Length > 64 || Regex.IsMatch(c, @"[\x00-\x1F\x7F""\\]")) err = "Community names must be up to 64 characters, without quotes or backslashes.";
                        value = names.Distinct(StringComparer.Ordinal).ToArray();
                        break;
                    default:
                        continue;
                }
                if (err != null) { errors[s.Key] = err; continue; }

                var was = has ? Show(s, old) : null;
                var now = Show(s, value);
                if (s.Kind == KSecret)
                {
                    // Compare the names themselves, but record only the count
                    if (string.Join("\n", ListOf(old)) == string.Join("\n", ListOf(value))) continue;
                    if (was == now) now += " (names changed)";
                }
                else if (was == now) continue;
                // A setting not in the file that is set to what the scan would use anyway is left out
                if (!has && (now == "" || (s.Default != null && now == Show(s, s.Default)))) continue;
                cfg[s.Key] = value;
                changes.Add(new[] { s.Key, was ?? "(not set)", now == "" ? "(empty)" : now });
            }
            if (errors.Count > 0) return null;
            if (changes.Count == 0) return "No settings were changed.";

            var text = Json.Write(cfg, 0).Replace("\n", "\r\n") + "\r\n";
            new JavaScriptSerializer().DeserializeObject(text);   // must read back
            try { File.WriteAllText(ConfigPath, text, new UTF8Encoding(false)); }
            catch (UnauthorizedAccessException) { throw new Exception("The web site is not allowed to change config.json, so nothing was saved. Run Install-Web.ps1 on the server again to fix this."); }
            catch (IOException ex) { throw new Exception("config.json could not be saved (" + ex.Message + "). Nothing was changed. Please try again."); }

            try
            {
                foreach (var c in changes)
                    Db.Execute("INSERT dbo.ConfigChange (ChangedBy, Setting, OldValue, NewValue) VALUES (@By, @S, @O, @N)",
                               "@By", UserName, "@S", c[0], "@O", Cut(c[1]), "@N", Cut(c[2]));
            }
            catch (Exception) { return "Saved " + Names(changes) + ", but the change could not be added to the list below."; }
            return "Saved " + Names(changes) + ". The next scan uses the new settings.";
        }

        static string Names(List<string[]> changes) { return string.Join(", ", changes.Select(c => c[0]).ToArray()); }
        static string Cut(string s) { return s.Length > 2000 ? s.Substring(0, 1997) + "..." : s; }

        // How a value is written in the change list (community names are never written down)
        static string Show(Setting s, object v)
        {
            if (s.Kind == KSecret) { var n = ListOf(v).Count; return n + (n == 1 ? " name" : " names"); }
            if (v is bool) return (bool)v ? "On" : "Off";
            if (s.Kind == KInt) return Convert.ToString(v, CultureInfo.InvariantCulture);
            return string.Join(", ", ListOf(v));
        }

        static List<string> Lines(string raw)
        {
            var list = new List<string>();
            foreach (var x in Regex.Split(raw ?? "", @"\r?\n")) if (x.Trim() != "") list.Add(x.Trim());
            return list;
        }

        static List<string> Tokens(string raw)
        {
            var list = new List<string>();
            // Ranges may be typed with spaces round the dash: join them first
            foreach (var x in Regex.Split(Regex.Replace(raw ?? "", @"\s*-\s*", "-"), @"[,;\s]+")) if (x != "" && !list.Contains(x)) list.Add(x);
            return list;
        }

        static object Ports(string raw, out string err)
        {
            err = null;
            var ports = new List<long>();
            foreach (var t in Tokens(raw))
            {
                int p;
                if (!int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out p) || p < 1 || p > 65535) { err = "\"" + t + "\" is not a port number (1 to 65535)."; return null; }
                if (!ports.Contains(p)) ports.Add(p);
            }
            if (ports.Count == 0) err = "Enter at least one port.";
            return ports.ToArray();
        }

        static object Addresses(string raw, out string err)
        {
            err = null;
            var list = Tokens(raw);
            foreach (var t in list) if (IPv4(t) < 0) { err = "\"" + t + "\" is not an IPv4 address."; return null; }
            return list.ToArray();
        }

        static object Targets(string raw, bool required, out string err)
        {
            err = null;
            var list = Tokens(raw);
            foreach (var t in list)
            {
                var m = Regex.Match(t, @"^([\d.]+)/(\d{1,2})$");
                if (m.Success)
                {
                    var prefix = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                    if (IPv4(m.Groups[1].Value) < 0) { err = "\"" + t + "\" does not start with an IPv4 address."; return null; }
                    if (prefix < 16 || prefix > 32) { err = "\"" + t + "\": use a prefix from /16 to /32."; return null; }
                    continue;
                }
                m = Regex.Match(t, @"^([\d.]+)-([\d.]+)$");
                if (m.Success)
                {
                    long first = IPv4(m.Groups[1].Value), last;
                    var end = m.Groups[2].Value;
                    if (first < 0) { err = "\"" + t + "\" does not start with an IPv4 address."; return null; }
                    if (!end.Contains(".")) { int e; last = int.TryParse(end, out e) && e <= 255 ? (first & ~0xFFL) + e : -1; }
                    else last = IPv4(end);
                    if (last < 0) { err = "\"" + t + "\" does not end with an IPv4 address or a number up to 255."; return null; }
                    if (last < first) { err = "\"" + t + "\" ends before it starts."; return null; }
                    if (last - first >= 65536) { err = "\"" + t + "\" is more than 65,536 addresses. Split it up."; return null; }
                    continue;
                }
                if (IPv4(t) < 0) { err = "\"" + t + "\" is not a subnet, range or IPv4 address."; return null; }
            }
            if (required && list.Count == 0) err = "Enter at least one network to scan.";
            return list.ToArray();
        }

        // An IPv4 address as a number, or -1
        static long IPv4(string s)
        {
            var parts = (s ?? "").Split('.');
            if (parts.Length != 4) return -1;
            long n = 0;
            foreach (var p in parts)
            {
                int b;
                if (p.Length == 0 || p.Length > 3 || !int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out b) || b > 255) return -1;
                n = n * 256 + b;
            }
            return n;
        }

        // ---------------------------------------------------------------- config.json

        // UnseenDays from config.json, for the Unseen Devices page: 90 if it is missing, unreadable or out of range
        public static int UnseenDays()
        {
            try
            {
                string version;
                object v;
                long n;
                if (ReadConfig(out version).TryGetValue("UnseenDays", out v) && v != null &&
                    long.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out n) && n >= 1 && n <= 3650)
                    return (int)n;
            }
            catch { }
            return 90;
        }

        static Dictionary<string, object> ReadConfig(out string version)
        {
            string text;
            try { text = File.ReadAllText(ConfigPath); }
            catch (FileNotFoundException) { throw new Exception("config.json was not found in the install folder (" + ConfigPath + ")."); }
            catch (UnauthorizedAccessException) { throw new Exception("The web site is not allowed to read config.json. Run Install-Web.ps1 on the server again to fix this."); }
            using (var sha = SHA256.Create()) version = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLowerInvariant();
            var obj = new JavaScriptSerializer().DeserializeObject(text.TrimStart((char)0xFEFF)) as Dictionary<string, object>;
            if (obj == null) throw new Exception("config.json does not hold a list of settings. Fix it on the server.");
            // Keep the file's order, but match setting names without regard to case
            return new Dictionary<string, object>(obj, StringComparer.OrdinalIgnoreCase);
        }

        // Writes JSON laid out like PowerShell's ConvertTo-Json (two-space indents, one list item per line), ASCII only
        static class Json
        {
            public static string Write(object v, int indent)
            {
                var sb = new StringBuilder();
                Value(sb, v, indent);
                return sb.ToString();
            }

            static void Value(StringBuilder sb, object v, int indent)
            {
                var pad = new string(' ', indent * 2);
                var inner = new string(' ', (indent + 1) * 2);
                if (v == null) { sb.Append("null"); return; }
                if (v is bool) { sb.Append((bool)v ? "true" : "false"); return; }
                if (v is string) { Str(sb, (string)v); return; }
                if (v is int || v is long || v is decimal || v is double || v is float) { sb.Append(Convert.ToString(v, CultureInfo.InvariantCulture)); return; }
                var dict = v as IDictionary<string, object>;
                if (dict != null)
                {
                    if (dict.Count == 0) { sb.Append("{}"); return; }
                    sb.Append("{\n");
                    var i = 0;
                    foreach (var kv in dict)
                    {
                        sb.Append(inner); Str(sb, kv.Key); sb.Append(": "); Value(sb, kv.Value, indent + 1);
                        sb.Append(++i < dict.Count ? ",\n" : "\n");
                    }
                    sb.Append(pad + "}");
                    return;
                }
                var list = v as IEnumerable;
                if (list != null)
                {
                    var items = list.Cast<object>().ToList();
                    if (items.Count == 0) { sb.Append("[]"); return; }
                    sb.Append("[\n");
                    for (var i = 0; i < items.Count; i++)
                    {
                        sb.Append(inner); Value(sb, items[i], indent + 1);
                        sb.Append(i + 1 < items.Count ? ",\n" : "\n");
                    }
                    sb.Append(pad + "]");
                    return;
                }
                Str(sb, Convert.ToString(v, CultureInfo.InvariantCulture));
            }

            static void Str(StringBuilder sb, string s)
            {
                sb.Append('"');
                foreach (var c in s)
                {
                    if (c == '"') sb.Append("\\\"");
                    else if (c == '\\') sb.Append("\\\\");
                    else if (c < ' ' || c > '~') sb.Append("\\u" + ((int)c).ToString("x4"));
                    else sb.Append(c);
                }
                sb.Append('"');
            }
        }
    }
}
