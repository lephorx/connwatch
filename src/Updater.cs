using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

namespace ConnWatch
{
    public class UpdateInfo
    {
        public Version Version;
        public string Tag, Notes, ExeUrl, ShaUrl, PageUrl;
    }

    /// <summary>Self-update from GitHub releases. A release must carry ConnWatch.exe and ConnWatch.exe.sha256.</summary>
    public static class Updater
    {
        public const string Repo = "lephorx/connwatch";

        public static Version Current
        {
            get { return Norm(Assembly.GetExecutingAssembly().GetName().Version); }
        }

        static Version Norm(Version v)
        {
            return new Version(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));
        }

        static WebClient Client()
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var w = new WebClient();
            w.Headers[HttpRequestHeader.UserAgent] = "ConnWatch-Updater/" + Current;
            return w;
        }

        public static UpdateInfo Check()
        {
            string json;
            using (var w = Client())
            {
                w.Headers[HttpRequestHeader.Accept] = "application/vnd.github+json";
                json = w.DownloadString("https://api.github.com/repos/" + Repo + "/releases/latest");
            }
            var d = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(json);
            var tag = d["tag_name"] as string ?? "";
            Version v;
            if (!Version.TryParse(tag.TrimStart('v', 'V'), out v)) return null;
            var info = new UpdateInfo { Version = Norm(v), Tag = tag, Notes = d.ContainsKey("body") ? d["body"] as string : "", PageUrl = d["html_url"] as string };
            var assets = d["assets"] as object[];
            if (assets != null)
                foreach (var a in assets)
                {
                    var ad = (Dictionary<string, object>)a;
                    var name = ad["name"] as string ?? "";
                    var url = ad["browser_download_url"] as string;
                    if (name.Equals("ConnWatch.exe", StringComparison.OrdinalIgnoreCase)) info.ExeUrl = url;
                    else if (name.Equals("ConnWatch.exe.sha256", StringComparison.OrdinalIgnoreCase)) info.ShaUrl = url;
                }
            return info;
        }

        public static bool IsNewer(UpdateInfo i)
        {
            return i != null && i.ExeUrl != null && i.ShaUrl != null && i.Version > Current;
        }

        /// <summary>Downloads, verifies and swaps in the new exe. The caller then restarts the app.</summary>
        public static void Install(UpdateInfo i)
        {
            var exe = Assembly.GetExecutingAssembly().Location;
            var dir = Path.GetDirectoryName(exe);
            var tmp = Path.Combine(dir, "ConnWatch.update-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".exe");
            string expected;
            using (var w = Client())
            {
                expected = w.DownloadString(i.ShaUrl).Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)[0].ToUpperInvariant();
                w.DownloadFile(i.ExeUrl, tmp);
            }
            string actual;
            using (var fs = File.OpenRead(tmp))
            using (var sha = SHA256.Create())
                actual = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
            if (actual != expected)
            {
                try { File.Delete(tmp); } catch { }
                throw new Exception("The download didn't match its published SHA-256 fingerprint, so the update was cancelled.");
            }
            var old = Path.Combine(dir, "ConnWatch.old-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".exe");
            File.Move(exe, old);          // allowed while running
            try { File.Move(tmp, exe); }
            catch { File.Move(old, exe); throw; }
        }

        public static void CleanupOld()
        {
            try
            {
                var dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                foreach (var pat in new[] { "ConnWatch.old-*.exe", "ConnWatch.update-*.exe" })
                    foreach (var f in Directory.GetFiles(dir, pat)) { try { File.Delete(f); } catch { } }
            }
            catch { }
        }
    }
}
