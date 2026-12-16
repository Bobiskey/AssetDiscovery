// Asset Audit web site - shared code: database access, who can see what, page layout and HTML helpers.
// Compiled by IIS from App_Code with the .NET Framework 4.8 compiler (C# 5: no string interpolation or ?. operators).
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Data;
using System.Data.SqlClient;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Web.Caching;
using System.Web.UI;

namespace AssetWeb
{
    public static class Db
    {
        static string ConnectionString
        {
            get { return ConfigurationManager.ConnectionStrings["AssetInventory"].ConnectionString; }
        }

        static SqlCommand Command(SqlConnection conn, string sql, object[] args)
        {
            var cmd = new SqlCommand(sql, conn);
            cmd.CommandTimeout = 60;
            for (int i = 0; i + 1 < args.Length; i += 2)
                cmd.Parameters.AddWithValue((string)args[i], args[i + 1] ?? DBNull.Value);
            return cmd;
        }

        // Query("SELECT ... WHERE Id = @Id", "@Id", 5)
        public static DataTable Query(string sql, params object[] args)
        {
            using (var conn = new SqlConnection(ConnectionString))
            {
                conn.Open();
                var t = new DataTable();
                using (var r = Command(conn, sql, args).ExecuteReader()) t.Load(r);
                return t;
            }
        }

        public static object Scalar(string sql, params object[] args)
        {
            using (var conn = new SqlConnection(ConnectionString))
            {
                conn.Open();
                var v = Command(conn, sql, args).ExecuteScalar();
                return v == DBNull.Value ? null : v;
            }
        }

        public static int Execute(string sql, params object[] args)
        {
            using (var conn = new SqlConnection(ConnectionString))
            {
                conn.Open();
                return Command(conn, sql, args).ExecuteNonQuery();
            }
        }
    }

    // The areas of the site. Hardware also gives the Installed Software page. Activity (Activity and Uptime) is separate
    // and is opened from Device Hardware.
    public static class Areas
    {
        public const string Inventory = "Inventory", Hardware = "Hardware", Activity = "Activity", Edit = "Edit", Firewall = "Firewall", Wifi = "Wifi", Unknown = "Unknown", Admin = "Admin";
        public static readonly string[] All = { Inventory, Hardware, Activity, Edit, Firewall, Wifi, Unknown, Admin };

        // Areas ticked by default when adding someone on the Access page (the ones that change things, or are sensitive, are not)
        public static bool DefaultOn(string area) { return area != Admin && area != Activity && area != Edit; }

        public static string Label(string area)
        {
            switch (area)
            {
                case Inventory: return "Asset Inventory";
                case Hardware: return "Device Hardware";
                case Activity: return "Activity and Uptime";
                case Edit: return "Device Edit";
                case Firewall: return "Firewall";
                case Wifi: return "Wi-Fi";
                case Unknown: return "Unknown Devices";
                case Admin: return "Manage access";
                default: return area;
            }
        }

        public static string Description(string area)
        {
            switch (area)
            {
                case Inventory: return "Full asset register";
                case Hardware: return "Hardware and installed software";
                case Activity: return "When devices were on, off and logged on to";
                case Edit: return "Correct make, model, serial, firmware and asset tag; delete devices; list devices not seen for a long time; approve and rescan unknown devices";
                case Firewall: return "Firewall health, licences, services and VPN";
                case Wifi: return "Wi-Fi access points and radios";
                case Unknown: return "Devices that cannot be identified";
                case Admin: return "Give people access to this site, and change the scan settings";
                default: return "";
            }
        }
    }

    // Works out which areas the signed-in user has, from dbo.WebAccess (a row for the user or for any group they are in).
    public static class Access
    {
        const string CachePrefix = "access:";

        public static HashSet<string> For(IPrincipal user)
        {
            var name = user.Identity.Name ?? "";
            var key = CachePrefix + name.ToLowerInvariant();
            var cached = HttpRuntime.Cache[key] as HashSet<string>;
            if (cached != null) return cached;

            var areas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rows = Db.Query("SELECT Account, Area FROM dbo.WebAccess");
            var roleChecks = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (DataRow r in rows.Rows)
            {
                var account = (string)r["Account"];
                bool match;
                if (string.Equals(account, name, StringComparison.OrdinalIgnoreCase)) match = true;
                else if (!roleChecks.TryGetValue(account, out match))
                {
                    try { match = user.IsInRole(account); } catch { match = false; }
                    roleChecks[account] = match;
                }
                if (match) areas.Add((string)r["Area"]);
            }
            HttpRuntime.Cache.Insert(key, areas, null, DateTime.UtcNow.AddSeconds(60), Cache.NoSlidingExpiration);
            return areas;
        }

        public static void ClearCache()
        {
            var keys = new List<string>();
            var e = HttpRuntime.Cache.GetEnumerator();
            while (e.MoveNext()) { var k = e.Key as string; if (k != null && k.StartsWith(CachePrefix)) keys.Add(k); }
            foreach (var k in keys) HttpRuntime.Cache.Remove(k);
        }
    }

    // HTML helpers. Everything from the database goes through Enc().
    public static class H
    {
        static readonly CultureInfo UK = CultureInfo.GetCultureInfo("en-GB");

        public static string Enc(object v)
        {
            if (v == null || v == DBNull.Value) return "";
            return HttpUtility.HtmlEncode(Convert.ToString(v, UK));
        }

        // Multi-line text (CR/LF from the database) as <br>-separated, encoded
        public static string Lines(object v)
        {
            var s = Enc(v);
            return s.Replace("\r\n", "<br>").Replace("\n", "<br>");
        }

        public static string Or(object v, string fallback)
        {
            return IsNull(v) ? Enc(fallback) : Enc(v);
        }

        public static bool IsNull(object v)
        {
            return v == null || v == DBNull.Value || (v is string && ((string)v).Trim().Length == 0);
        }

        public static string Date(object v)
        {
            if (IsNull(v)) return "-";
            return ((DateTime)v).ToString("dd/MM/yyyy HH:mm", UK);
        }

        public static string Day(object v)
        {
            if (IsNull(v)) return "-";
            return ((DateTime)v).ToString("dd/MM/yyyy", UK);
        }

        public static string Num(object v, string format)
        {
            if (IsNull(v)) return "-";
            return Convert.ToDecimal(v).ToString(format, UK);
        }

        public static string Size(object mb)
        {
            if (IsNull(mb)) return "-";
            var v = Convert.ToDecimal(mb);
            return v >= 1024 ? (v / 1024).ToString("0.0", UK) + " GB" : v.ToString("0", UK) + " MB";
        }

        public static string Attr(string s) { return HttpUtility.HtmlAttributeEncode(s ?? ""); }
        public static string Attr(object v) { return Attr(IsNull(v) ? "" : Convert.ToString(v, CultureInfo.InvariantCulture)); }

        public static string Url(string s) { return HttpUtility.UrlEncode(s ?? ""); }

        // Colour class for a status word: good / warn / muted / bad
        public static string StatusClass(object status)
        {
            var s = IsNull(status) ? "" : status.ToString();
            switch (s)
            {
                case "Online": case "Running": case "Subscribed": case "OK": case "Up": case "Active": case "Connected": case "Enabled": case "Approved":
                    return "good";
                case "Weak encryption": case "Evaluating": case "Partly active": case "Starting": case "Stopping": case "Investigating": case "Medium": case "Access lost":
                    return "warn";
                case "Not used": case "Not subscribed": case "None": case "Disabled": case "Inactive": case "Disconnected": case "Not connected": case "Removed": case "Low": case "Unknown":
                    return "muted";
                default:
                    return "bad";
            }
        }

        public static string Status(object status)
        {
            return "<span class=\"st " + StatusClass(status) + "\">" + Enc(status) + "</span>";
        }

        public static string Csv(DataTable t, string[] columns)
        {
            var sb = new StringBuilder();
            sb.AppendLine(string.Join(",", Array.ConvertAll(columns, CsvCell)));
            foreach (DataRow r in t.Rows)
            {
                var cells = new string[columns.Length];
                for (int i = 0; i < columns.Length; i++)
                {
                    var v = r[columns[i]];
                    cells[i] = CsvCell(v is DateTime ? ((DateTime)v).ToString("yyyy-MM-dd HH:mm", UK) : Convert.ToString(v, UK));
                }
                sb.AppendLine(string.Join(",", cells));
            }
            return sb.ToString();
        }

        static string CsvCell(string s)
        {
            s = (s ?? "").Replace("\r\n", "; ").Replace("\n", "; ");
            if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0) s = "'" + s;   // stop spreadsheets treating text as a formula
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }
    }

    // Base class for every page: checks access, then wraps the page's HTML in the site layout.
    public abstract class AuditPage : Page
    {
        protected abstract string PageTitle { get; }
        // The area needed to open the page; null = anyone with access to any area
        protected abstract string RequiredArea { get; }
        protected abstract void Build(StringBuilder html);

        protected HashSet<string> UserAreas;
        protected string UserName;
        protected bool Handled;   // the page wrote its own response (CSV download, redirect)
        string body;

        protected bool Can(string area) { return UserAreas.Contains(area); }

        protected string Q(string name)
        {
            var v = Request.QueryString[name];
            return v == null ? "" : v.Trim();
        }

        protected int QInt(string name, int fallback)
        {
            int v;
            return int.TryParse(Q(name), out v) ? v : fallback;
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            Response.Cache.SetCacheability(HttpCacheability.NoCache);
            UserName = User.Identity.Name;
            UserAreas = Access.For(User);
            var sb = new StringBuilder();
            if (UserAreas.Count == 0 || (RequiredArea != null && !UserAreas.Contains(RequiredArea)))
            {
                Response.StatusCode = 403;
                sb.Append("<div class=\"panel\"><h2>No access</h2><p>Your account (<b>" + H.Enc(UserName) + "</b>) has not been given access to ");
                sb.Append(UserAreas.Count == 0 ? "this site" : "the " + H.Enc(Areas.Label(RequiredArea)) + " pages");
                sb.Append(". Ask the IT team to add you.</p></div>");
            }
            else
            {
                Build(sb);
            }
            body = sb.ToString();
        }

        protected override void Render(HtmlTextWriter writer)
        {
            if (Handled) return;
            var sb = new StringBuilder();
            sb.Append("<!DOCTYPE html><html lang=\"en-GB\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            sb.Append("<title>" + H.Enc(PageTitle) + " - Asset Audit</title><link rel=\"icon\" href=\"favicon.ico\" sizes=\"16x16 32x32 48x48\"><link rel=\"icon\" href=\"favicon.svg\" type=\"image/svg+xml\"><link rel=\"stylesheet\" href=\"site.css?v=6\"><script src=\"site.js?v=6\" defer></script></head><body>");
            sb.Append("<header><a class=\"brand\" href=\"Default.aspx\">Asset Audit</a><nav>");
            if (UserAreas != null && UserAreas.Count > 0)
            {
                sb.Append(NavLink("Default.aspx", "Dashboard", null));
                sb.Append(NavLink("Inventory.aspx", "Asset Inventory", Areas.Inventory));
                sb.Append(NavLink("Hardware.aspx", "Device Hardware", Areas.Hardware));
                sb.Append(NavLink("Firewall.aspx", "Firewall", Areas.Firewall));
                sb.Append(NavLink("Wifi.aspx", "Wi-Fi", Areas.Wifi));
                sb.Append(NavLink("Unknown.aspx", "Unknown Devices", Areas.Unknown));
                sb.Append(NavLink("Unseen.aspx", "Unseen Devices", Areas.Edit));
                sb.Append(NavLink("Access.aspx", "Access", Areas.Admin));
                sb.Append(NavLink("Settings.aspx", "Settings", Areas.Admin));
            }
            sb.Append("</nav><span class=\"who\">" + H.Enc(UserName) + "</span></header><main>");
            sb.Append("<h1>" + H.Enc(PageTitle) + "</h1>");
            sb.Append(body);
            sb.Append("</main><footer>Asset Audit &middot; data from the daily network scan &middot; " + DateTime.Now.ToString("dd/MM/yyyy HH:mm") + "</footer></body></html>");
            writer.Write(sb.ToString());
        }

        string NavLink(string href, string text, string area)
        {
            if (area != null && !UserAreas.Contains(area)) return "";
            var current = Request.Path.EndsWith("/" + href, StringComparison.OrdinalIgnoreCase) ||
                          (href == "Default.aspx" && Request.Path.EndsWith("/"));
            return "<a href=\"" + href + "\"" + (current ? " class=\"on\"" : "") + ">" + H.Enc(text) + "</a>";
        }

        // Sends a CSV file instead of the page
        protected void SendCsv(string fileName, DataTable t, string[] columns)
        {
            Handled = true;
            Response.Clear();
            Response.ContentType = "text/csv";
            Response.ContentEncoding = Encoding.UTF8;
            Response.AddHeader("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
            Response.BinaryWrite(Encoding.UTF8.GetPreamble());
            Response.Write(H.Csv(t, columns));
            Context.ApplicationInstance.CompleteRequest();
        }

        // Form protection for pages that change data: a random token in a SameSite cookie that must match the form
        protected string FormToken()
        {
            var c = Request.Cookies["aa_form"];
            if (c != null && Regex.IsMatch(c.Value ?? "", "^[0-9a-f]{64}$")) return c.Value;
            var bytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            var token = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
            var cookie = new HttpCookie("aa_form", token);
            cookie.HttpOnly = true;
            cookie.SameSite = SameSiteMode.Strict;
            cookie.Path = Request.ApplicationPath;
            Response.Cookies.Add(cookie);
            return token;
        }

        protected bool FormTokenValid()
        {
            var c = Request.Cookies["aa_form"];
            var f = Request.Form["token"];
            if (c == null || string.IsNullOrEmpty(f) || c.Value != f) return false;
            var referrer = Request.UrlReferrer;
            return referrer == null || string.Equals(referrer.Authority, Request.Url.Authority, StringComparison.OrdinalIgnoreCase);
        }
    }
}
