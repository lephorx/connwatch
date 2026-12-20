using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace ConnWatch
{
    // ------------------------------------------------------------------ persisted data
    public class Settings
    {
        public int Interval { get; set; }
        public int AlertScore { get; set; }
        public List<string> WatchPaths { get; set; }
        public bool Notify { get; set; }
        public bool MinimizeToTray { get; set; }
        public bool StartWithWindows { get; set; }
        public bool ShowSystemStartup { get; set; }
        public List<string> AllowPaths { get; set; }
        public List<string> BlockedPaths { get; set; }
        // "Always allow" rules: one program + one destination + one port, e.g. "C:\x\app.exe  →  api.github.com:443".
        public List<string> AllowRules { get; set; }
        public bool AskBeforeAllow { get; set; }
        public bool AutoUpdate { get; set; }

        public Settings()
        {
            Interval = 5; AlertScore = 5; Notify = true; MinimizeToTray = true; AskBeforeAllow = true; AutoUpdate = true;
            WatchPaths = new List<string> { @"C:\Games" };
            AllowPaths = new List<string>(); BlockedPaths = new List<string>(); AllowRules = new List<string>();
        }

        public const string RuleArrow = "  \u2192  ";

        public static string MakeRule(string path, string target, int port) { return path + RuleArrow + target + ":" + port; }

        public static bool ParseRule(string rule, out string path, out string target, out int port)
        {
            path = target = null; port = 0;
            if (rule == null) return false;
            int a = rule.IndexOf(RuleArrow, StringComparison.Ordinal);
            int c = rule.LastIndexOf(':');
            if (a <= 0 || c <= a) return false;
            path = rule.Substring(0, a);
            target = rule.Substring(a + RuleArrow.Length, c - a - RuleArrow.Length);
            return int.TryParse(rule.Substring(c + 1), out port) && target.Length > 0;
        }

        public void Normalize()
        {
            if (WatchPaths == null) WatchPaths = new List<string>();
            if (AllowPaths == null) AllowPaths = new List<string>();
            if (BlockedPaths == null) BlockedPaths = new List<string>();
            if (AllowRules == null) AllowRules = new List<string>();
            if (Interval < 2) Interval = 2;
            if (AlertScore < 2) AlertScore = 5;
        }
    }

    public class AlertRecord
    {
        public string Id { get; set; }
        public string When { get; set; }
        public string Kind { get; set; }      // connection | startup
        public string Title { get; set; }
        public string Detail { get; set; }
        public string Reasons { get; set; }
        public string Path { get; set; }
        public string Sha256 { get; set; }
        public int Score { get; set; }
    }

    public static class Store
    {
        public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetCommandLineArgs().Contains("--dev") ? "ConnWatch-dev" : "ConnWatch");

        static JavaScriptSerializer Json() { var j = new JavaScriptSerializer(); j.MaxJsonLength = int.MaxValue; return j; }

        public static T Load<T>(string file, T fallback)
        {
            try
            {
                var p = Path.Combine(Dir, file);
                if (File.Exists(p)) { var v = Json().Deserialize<T>(File.ReadAllText(p)); if (v != null) return v; }
            }
            catch { }
            return fallback;
        }

        public static void Save(string file, object o)
        {
            try
            {
                Directory.CreateDirectory(Dir);
                var p = Path.Combine(Dir, file);
                File.WriteAllText(p + ".tmp", Json().Serialize(o));
                if (File.Exists(p)) File.Delete(p);
                File.Move(p + ".tmp", p);
            }
            catch { }
        }

        public static void Append(string file, string text, string header)
        {
            try
            {
                Directory.CreateDirectory(Dir);
                var p = Path.Combine(Dir, file);
                if (header != null && !File.Exists(p)) File.AppendAllText(p, header + Environment.NewLine);
                File.AppendAllText(p, text + Environment.NewLine);
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------ scan results
    public class SigInfo { public string Status; public string Signer; }
    public class ProcInfo { public int Pid; public string Name; public string Path; public string CmdLine; public string LauncherName; public string LauncherPath; }

    public class Verdict
    {
        public int Score;
        public List<string> Reasons = new List<string>();
        public SigInfo Sig;
        public bool Watched;
        public bool Allowed;
        public bool Blocked;
        public void Add(int pts, string why) { Score += pts; Reasons.Add(why); }
    }

    public class ConnSnap
    {
        public string Key, Kind, Ip, State, Host;
        public string RuleTarget;   // what an "Always allow" rule for this connection would match: hostname, *.domain or IP
        public int Pid, Port, Count;
        public ProcInfo Proc;
        public Verdict V;
    }

    public class PersistEntry
    {
        public string Key, Kind, Name, Value, Old, Status, Flag;
        public bool IsSystem;
    }

    public class PersistState
    {
        public List<PersistEntry> Entries = new List<PersistEntry>();
        public List<PersistEntry> Fresh = new List<PersistEntry>();
    }

    // ------------------------------------------------------------------ hosted PowerShell
    public class PsHost
    {
        readonly Runspace rs;
        readonly object gate = new object();

        public PsHost()
        {
            var iss = InitialSessionState.CreateDefault();
            iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
            rs = RunspaceFactory.CreateRunspace(iss);
            rs.Open();
            string script;
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("scripts.ps1"))
            using (var r = new StreamReader(s)) script = r.ReadToEnd();
            Invoke(ps => ps.AddScript(script));
        }

        public List<PSObject> Invoke(Action<PowerShell> build)
        {
            lock (gate)
            {
                using (var ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    build(ps);
                    return ps.Invoke().Where(o => o != null).ToList();
                }
            }
        }

        public static string Str(PSObject o, string prop)
        {
            var p = o.Properties[prop];
            return p == null || p.Value == null ? "" : p.Value.ToString();
        }
    }

    // ------------------------------------------------------------------ the detection engine
    public class Engine
    {
        class PathRule { public string Prefix; public string Contains; public int Weight; public string Why; }

        static readonly HashSet<string> LolBins = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "powershell.exe","pwsh.exe","powershell_ise.exe","cmd.exe","rundll32.exe","regsvr32.exe","mshta.exe",
            "wscript.exe","cscript.exe","certutil.exe","bitsadmin.exe","msbuild.exe","installutil.exe","regasm.exe",
            "regsvcs.exe","wmic.exe","hh.exe","forfiles.exe","cmstp.exe","odbcconf.exe","mavinject.exe","msxsl.exe",
            "ieexec.exe","presentationhost.exe","csc.exe","vbc.exe","jsc.exe","finger.exe","ftp.exe","tftp.exe",
            "nc.exe","nc64.exe","ncat.exe","netcat.exe","socat.exe","plink.exe" };

        // Shell layers skipped when looking for who really started a script host.
        static readonly HashSet<string> ShellLayers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "cmd.exe","powershell.exe","pwsh.exe","conhost.exe","openconsole.exe","bash.exe","sh.exe","wsl.exe","git-bash.exe" };

        // Signed developer tools whose shells legitimately run scripts that talk to the internet.
        static readonly HashSet<string> DevLaunchers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "claude.exe","T3 Code (Beta).exe","T3 Code.exe","Code.exe","Code - Insiders.exe","Cursor.exe","Windsurf.exe",
            "WindowsTerminal.exe","devenv.exe","rider64.exe","idea64.exe","pycharm64.exe","webstorm64.exe","clion64.exe",
            "goland64.exe","Zed.exe","GitHubDesktop.exe","Fork.exe","sublime_text.exe" };

        static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "svchost.exe","lsass.exe","csrss.exe","services.exe","smss.exe","winlogon.exe","wininit.exe","explorer.exe",
            "spoolsv.exe","taskhostw.exe","dllhost.exe","conhost.exe","rundll32.exe","lsm.exe","sihost.exe","dwm.exe",
            "ctfmon.exe","searchindexer.exe","runtimebroker.exe","audiodg.exe","wuauclt.exe" };

        static readonly HashSet<string> Typosquats = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "scvhost.exe","svch0st.exe","svhost.exe","svchosts.exe","lsas.exe","lsasss.exe","isass.exe","csrs.exe",
            "expl0rer.exe","explorer32.exe","winlogin.exe","smss32.exe","taskhost32.exe","rundl32.exe","spoolsvc.exe",
            "servics.exe","dllhst.exe","conhost32.exe" };

        static readonly Dictionary<int, string> BadPorts = new Dictionary<int, string> {
            {4444,"Metasploit"},{4445,"Metasploit"},{1337,"backdoors"},{31337,"Back Orifice backdoors"},
            {6666,"IRC botnets"},{6667,"IRC botnets"},{6668,"IRC botnets"},{6669,"IRC botnets"},
            {9001,"Tor relays"},{9030,"Tor"},{9050,"Tor"},{9051,"Tor control"},{9150,"Tor Browser"},
            {3333,"crypto-mining pools"},{5555,"crypto-mining pools"},{7777,"crypto-mining pools"},
            {14433,"Monero mining pools"},{14444,"Monero mining pools"},{45560,"Monero mining pools"},{45700,"Monero mining pools"},
            {1604,"the DarkComet RAT"},{5552,"the njRAT trojan"},{1177,"the njRAT trojan"},{2404,"the Remcos RAT"},
            {4782,"the Quasar RAT"},{6606,"the AsyncRAT trojan"},{7707,"the AsyncRAT trojan"},{8808,"the AsyncRAT trojan"},
            {1080,"SOCKS proxies"},{3389,"remote desktop (outgoing)"},{5900,"VNC remote control"},{23,"Telnet"} };

        static readonly HashSet<int> CommonPorts = new HashSet<int> {
            80,443,53,853,123,22,21,25,110,143,465,587,993,995,5222,5223,5228,3478,3479,3480,3481,8080,8443,1935,5938,7680,1900,5353 };

        static readonly Regex SuspiciousCmd = new Regex(
            @"(\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|\biex\b|invoke-expression|invoke-webrequest|\s-w(indowstyle)?\s+h(idden)?\b|-ex(ecutionpolicy)?\s+bypass|net\.webclient|start-bitstransfer|\\\\[0-9.]+\\|https?://[0-9.]+[:/])",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static readonly bool IsAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

        public Settings Settings;
        readonly PsHost ps;
        readonly List<PathRule> rules;
        readonly int myPid = Process.GetCurrentProcess().Id;

        readonly Dictionary<int, ProcInfo> procs = new Dictionary<int, ProcInfo>();
        readonly Dictionary<string, SigInfo> sigs = new Dictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> dns = new Dictionary<string, string>();
        readonly HashSet<string> dnsTried = new HashSet<string>();
        readonly ConcurrentDictionary<string, string> rdns = new ConcurrentDictionary<string, string>();
        readonly Dictionary<string, List<DateTime>> beacon = new Dictionary<string, List<DateTime>>();
        readonly HashSet<string> beaconPorts = new HashSet<string>();
        readonly HashSet<string> alerted = new HashSet<string>();
        readonly HashSet<string> seen = new HashSet<string>();
        int scanNo;

        Dictionary<string, string> baseline, lastPersist;
        readonly HashSet<string> persistNotified = new HashSet<string>();

        public Engine(Settings s)
        {
            Settings = s;
            rules = BuildRules();
            ps = new PsHost();
        }

        static List<PathRule> BuildRules()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string pub = Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public";
            return new List<PathRule> {
                new PathRule { Contains = @"\$recycle.bin\", Weight = 5, Why = "Runs from the Recycle Bin" },
                new PathRule { Prefix = Path.Combine(local, "Temp"), Weight = 4, Why = "Runs from the Temp folder" },
                new PathRule { Prefix = Path.GetTempPath().TrimEnd('\\'), Weight = 4, Why = "Runs from the Temp folder" },
                new PathRule { Prefix = Path.Combine(win, "Temp"), Weight = 4, Why = @"Runs from Windows\Temp" },
                new PathRule { Prefix = roaming, Weight = 3, Why = @"Runs from AppData\Roaming" },
                new PathRule { Prefix = pub, Weight = 3, Why = @"Runs from C:\Users\Public" },
                new PathRule { Prefix = Path.Combine(user, "Downloads"), Weight = 2, Why = "Runs from Downloads" },
                new PathRule { Prefix = pd, Weight = 1, Why = "Runs from ProgramData" },
                new PathRule { Prefix = local, Weight = 1, Why = @"Runs from AppData\Local" },
            };
        }

        PathRule MatchRule(string path, bool anywhere)
        {
            if (string.IsNullOrEmpty(path)) return null;
            var lp = path.ToLowerInvariant();
            foreach (var r in rules)
            {
                if (r.Contains != null) { if (lp.Contains(r.Contains)) return r; continue; }
                var pre = r.Prefix.ToLowerInvariant() + "\\";
                if (anywhere ? lp.Contains(pre) : lp.StartsWith(pre)) return r;
            }
            return null;
        }

        static bool Wildcard(string text, string pattern)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(pattern)) return false;
            var rx = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            return Regex.IsMatch(text, rx, RegexOptions.IgnoreCase);
        }

        // -------------------------------------------------------------- one scan
        public List<ConnSnap> Scan(List<AlertRecord> newAlerts)
        {
            var now = DateTime.Now;
            scanNo++;
            if (scanNo % 2 == 1) RefreshDns();
            if (dnsTried.Count > 5000) dnsTried.Clear();

            var outs = new List<TcpEntry>();
            var listens = new List<TcpEntry>();
            foreach (var e in Native.GetTcpTable())
            {
                if (e.Pid == myPid) continue;
                if ((e.State == Native.Established || e.State == Native.SynSent) && !Native.IsLocal(e.RemoteIp)) outs.Add(e);
                else if (e.State == Native.Listen && e.Pid > 4 && (e.LocalIp == "0.0.0.0" || e.LocalIp == "::")) listens.Add(e);
            }

            // A brand-new server IP needs its hostname now, or an "Always allow" rule for that host would miss it.
            if (scanNo % 2 == 0 && outs.Any(o => !dns.ContainsKey(o.RemoteIp) && dnsTried.Add(o.RemoteIp))) RefreshDns();

            var pids = new HashSet<int>(outs.Select(o => o.Pid).Concat(listens.Select(l => l.Pid)));
            RefreshProcs(pids);

            var newPaths = pids.Select(p => procs[p].Path).Concat(pids.Select(p => procs[p].LauncherPath)).Where(p => p != null && !sigs.ContainsKey(p))
                               .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (newPaths.Length > 0) RefreshSigs(newPaths);

            var syn = new Dictionary<int, int>();
            foreach (var o in outs)
                if (o.State == Native.SynSent) { int c; syn.TryGetValue(o.Pid, out c); syn[o.Pid] = c + 1; }

            foreach (var o in outs)
            {
                var bk = (procs[o.Pid].Path ?? procs[o.Pid].Name) + "|" + o.RemoteIp + "|" + o.RemotePort;
                if (beaconPorts.Add(bk + "|" + o.LocalPort))
                {
                    List<DateTime> l;
                    if (!beacon.TryGetValue(bk, out l)) { l = new List<DateTime>(); beacon[bk] = l; }
                    l.Add(now);
                    if (l.Count > 12) l.RemoveAt(0);
                }
            }
            if (beaconPorts.Count > 50000) beaconPorts.Clear();

            var groups = new Dictionary<string, ConnSnap>();
            foreach (var o in outs)
            {
                var key = "OUT|" + o.Pid + "|" + o.RemoteIp + "|" + o.RemotePort;
                ConnSnap g;
                if (groups.TryGetValue(key, out g)) { g.Count++; if (o.State == Native.Established) g.State = "Connected"; continue; }
                groups[key] = new ConnSnap { Key = key, Kind = "OUT", Pid = o.Pid, Ip = o.RemoteIp, Port = o.RemotePort, Count = 1,
                    State = o.State == Native.Established ? "Connected" : "Connecting", Proc = procs[o.Pid] };
            }
            foreach (var l in listens)
            {
                var key = "LISTEN|" + l.Pid + "|" + l.LocalPort;
                if (groups.ContainsKey(key)) continue;
                groups[key] = new ConnSnap { Key = key, Kind = "LISTEN", Pid = l.Pid, Ip = "*", Port = l.LocalPort, Count = 1,
                    State = "Listening", Proc = procs[l.Pid] };
            }

            foreach (var g in groups.Values)
            {
                int s; syn.TryGetValue(g.Pid, out s);
                if (g.Kind == "OUT") { g.Host = HostFor(g.Ip); g.RuleTarget = RuleTargetFor(g.Ip); }
                g.V = Evaluate(g.Proc, g.Kind, g.Ip, g.Port, s, g.RuleTarget);   // looked-up name only, never reverse DNS (spoofable)

                if (seen.Add(g.Key))
                    Store.Append("connections.csv", string.Join(",", new[] {
                        now.ToString("s"), g.Kind, g.Proc.Name, g.Pid.ToString(), g.Ip, g.Port.ToString(), g.Host ?? "",
                        g.V.Score.ToString(), g.V.Sig != null ? g.V.Sig.Status : "", g.Proc.Path ?? "", string.Join("; ", g.V.Reasons) }
                        .Select(Csv)), "time,kind,process,pid,remote_ip,port,host,score,signature,path,reasons");

                if (!g.V.Allowed && g.V.Score >= Settings.AlertScore)
                {
                    var ak = (g.Proc.Path ?? g.Proc.Name) + "|" + g.Ip + "|" + g.Port + "|" + g.Kind;
                    if (alerted.Add(ak))
                    {
                        var where = g.Kind == "OUT" ? (g.Host ?? g.Ip) + ":" + g.Port : "incoming port " + g.Port;
                        newAlerts.Add(new AlertRecord {
                            Id = Guid.NewGuid().ToString("N"), When = now.ToString("o"), Kind = "connection", Score = g.V.Score,
                            Title = g.Proc.Name + (g.Kind == "OUT" ? " connected to " : " is listening on ") + where,
                            Detail = (g.Proc.Path ?? "(path hidden)") + "\nPID " + g.Pid + (string.IsNullOrEmpty(g.Proc.CmdLine) ? "" : "\n" + g.Proc.CmdLine),
                            Reasons = string.Join("\n", g.V.Reasons), Path = g.Proc.Path, Sha256 = Sha256(g.Proc.Path) });
                    }
                }
            }
            if (seen.Count > 50000) seen.Clear();
            return groups.Values.ToList();
        }

        // settings lists are edited on the UI thread; read a copy here
        static string[] Snap(List<string> l)
        {
            for (int i = 0; i < 3; i++) { try { return l.ToArray(); } catch { } }
            return new string[0];
        }

        static string Csv(string s)
        {
            if (s == null) return "";
            return s.IndexOfAny(new[] { ',', '"', '\n' }) >= 0 ? "\"" + s.Replace("\"", "\"\"").Replace("\n", " ") + "\"" : s;
        }

        Verdict Evaluate(ProcInfo p, string kind, string ip, int port, int synCount, string host)
        {
            var v = new Verdict();
            string name = p.Name ?? "?";
            string path = p.Path;
            SigInfo sig = null;
            if (path != null) sigs.TryGetValue(path, out sig);
            v.Sig = sig;
            if (path != null)
                foreach (var b in Snap(Settings.BlockedPaths))
                    if (string.Equals(b, path, StringComparison.OrdinalIgnoreCase)) v.Blocked = true;

            if (kind == "OUT" && path != null)
                foreach (var r in Snap(Settings.AllowRules))
                {
                    string rp, rt; int rport;
                    if (!Settings.ParseRule(r, out rp, out rt, out rport)) continue;
                    if (rport != port || !string.Equals(rp, path, StringComparison.OrdinalIgnoreCase)) continue;
                    if (TargetMatches(rt, ip, host))
                    {
                        v.Allowed = true;
                        v.Reasons.Add("You always allow " + name + " to reach " + rt + " on port " + port);
                        return v;
                    }
                }

            foreach (var a in Snap(Settings.AllowPaths))
                if (Wildcard(path, a)) { v.Allowed = true; v.Reasons.Add("You marked this program as trusted"); return v; }

            foreach (var w in Snap(Settings.WatchPaths))
                if (path != null && w.Length > 0 && path.StartsWith(w.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) v.Watched = true;
            if (v.Watched) v.Add(2, "Runs from a folder you are watching");

            if (sig != null)
            {
                switch (sig.Status)
                {
                    case "Valid": break;
                    case "NotSigned": v.Add(3, "Not digitally signed by its publisher"); break;
                    case "HashMismatch": v.Add(6, "Signature is BROKEN: the file was modified after it was signed"); break;
                    case "NotTrusted": v.Add(4, "Signed with an untrusted certificate"); break;
                    default: v.Add(2, "Signature could not be verified (" + sig.Status + ")"); break;
                }
                if (sig.Status != "Valid") { var r = MatchRule(path, false); if (r != null) v.Add(r.Weight, r.Why); }
            }

            if (SystemNames.Contains(name) && path != null &&
                !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase))
                v.Add(6, "Pretends to be a Windows process: the real " + name + " lives in C:\\Windows");
            if (Typosquats.Contains(name)) v.Add(6, "Name imitates a Windows system process");
            bool devLaunched = LolBins.Contains(name) && LaunchedByTrustedTool(p);
            if (devLaunched)
                v.Reasons.Add("Started by " + p.LauncherName + " (signed developer tool), so its scripts are not counted");
            else if (LolBins.Contains(name) && kind != "LISTEN") v.Add(4, name + " is a Windows scripting tool talking to the internet");

            bool scriptHost = (LolBins.Contains(name) && !devLaunched) || (sig != null && sig.Status != "Valid");
            if (scriptHost && !string.IsNullOrEmpty(p.CmdLine) && SuspiciousCmd.IsMatch(p.CmdLine))
                v.Add(4, "Suspicious command line (encoded, hidden or downloading code)");

            if (kind == "LISTEN")
            {
                if (sig != null && sig.Status != "Valid") v.Add(2, "Accepts incoming connections on port " + port);
            }
            else
            {
                string bad;
                if (BadPorts.TryGetValue(port, out bad)) v.Add(3, "Port " + port + " is typically used by " + bad);
                else if (!CommonPorts.Contains(port) && sig != null && sig.Status != "Valid") v.Add(1, "Uses unusual port " + port);
                if (synCount >= 5) v.Add(2, synCount + " connection attempts hanging at once (scanning, or a dead server)");

                List<DateTime> t;
                if (beacon.TryGetValue((path ?? name) + "|" + ip + "|" + port, out t) && t.Count >= 5)
                {
                    var gaps = new List<double>();
                    for (int i = 1; i < t.Count; i++) gaps.Add((t[i] - t[i - 1]).TotalSeconds);
                    var sorted = gaps.OrderBy(x => x).ToList();
                    double med = sorted[sorted.Count / 2];
                    if (med >= 4)
                    {
                        double tol = Math.Max(med * 0.25, Settings.Interval + 1.5);
                        int onBeat = gaps.Count(x => Math.Abs(x - med) <= tol || Math.Abs(x - 2 * med) <= tol);
                        if (onBeat >= gaps.Count * 0.8) v.Add(3, "Reconnects every ~" + Math.Round(med) + "s like clockwork (beaconing)");
                    }
                }
            }
            return v;
        }

        bool LaunchedByTrustedTool(ProcInfo p)
        {
            if (string.IsNullOrEmpty(p.LauncherPath)) return false;
            foreach (var a in Snap(Settings.AllowPaths))
                if (Wildcard(p.LauncherPath, a)) return true;
            if (!DevLaunchers.Contains(p.LauncherName ?? "")) return false;
            SigInfo s;
            return sigs.TryGetValue(p.LauncherPath, out s) && s.Status == "Valid";
        }

        static ManagementObject WmiProc(int pid, string fields)
        {
            using (var s = new ManagementObjectSearcher("SELECT " + fields + " FROM Win32_Process WHERE ProcessId=" + pid))
                return s.Get().Cast<ManagementObject>().FirstOrDefault();
        }

        // Walks up the parent chain past shell layers to find the program that really started a script host.
        // Each parent must be older than its child, so a recycled PID cannot pose as the launcher.
        static void FindLauncher(ProcInfo pi)
        {
            try
            {
                var cur = WmiProc(pi.Pid, "ParentProcessId, CreationDate");
                for (int depth = 0; depth < 6 && cur != null; depth++)
                {
                    int parent = Convert.ToInt32(cur["ParentProcessId"]);
                    DateTime childStart = ManagementDateTimeConverter.ToDateTime((string)cur["CreationDate"]);
                    if (parent <= 4) return;
                    var par = WmiProc(parent, "Name, ExecutablePath, ParentProcessId, CreationDate");
                    if (par == null || ManagementDateTimeConverter.ToDateTime((string)par["CreationDate"]) > childStart) return;
                    string name = (string)par["Name"];
                    if (!ShellLayers.Contains(name ?? ""))
                    {
                        pi.LauncherName = name;
                        pi.LauncherPath = Native.GetProcessPath(parent) ?? par["ExecutablePath"] as string;
                        return;
                    }
                    cur = par;
                }
            }
            catch { }
        }

        void RefreshProcs(HashSet<int> pids)
        {
            var missing = new List<int>();
            foreach (var pid in pids)
            {
                string path = pid > 4 ? Native.GetProcessPath(pid) : null;
                ProcInfo pi;
                if (procs.TryGetValue(pid, out pi) && (path == null || string.Equals(pi.Path, path, StringComparison.OrdinalIgnoreCase))) continue;
                pi = new ProcInfo { Pid = pid, Path = path, Name = path != null ? Path.GetFileName(path) : null };
                procs[pid] = pi;
                missing.Add(pid);
            }
            foreach (var dead in procs.Keys.Where(k => !pids.Contains(k)).ToList()) procs.Remove(dead);

            for (int i = 0; i < missing.Count; i += 40)
            {
                var chunk = missing.Skip(i).Take(40).ToList();
                try
                {
                    var q = "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process WHERE " +
                            string.Join(" OR ", chunk.Select(p => "ProcessId=" + p));
                    using (var searcher = new ManagementObjectSearcher(q))
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        int pid = Convert.ToInt32(mo["ProcessId"]);
                        ProcInfo pi;
                        if (!procs.TryGetValue(pid, out pi)) continue;
                        if (pi.Path == null && mo["ExecutablePath"] != null) pi.Path = (string)mo["ExecutablePath"];
                        pi.Name = (string)mo["Name"] ?? pi.Name;
                        pi.CmdLine = mo["CommandLine"] as string;
                    }
                }
                catch { }
            }
            foreach (var pid in missing)
            {
                var pi = procs[pid];
                if (pi.Name != null && LolBins.Contains(pi.Name)) FindLauncher(pi);
                if (pi.Name == null)
                {
                    if (pid == 4) pi.Name = "System";
                    else { try { pi.Name = Process.GetProcessById(pid).ProcessName + ".exe"; } catch { pi.Name = "PID " + pid; } }
                }
            }
        }

        void RefreshSigs(string[] paths)
        {
            try
            {
                foreach (var o in ps.Invoke(p => p.AddCommand("Get-CwSignatures").AddParameter("Paths", paths)))
                    sigs[PsHost.Str(o, "P")] = new SigInfo { Status = PsHost.Str(o, "S"), Signer = PsHost.Str(o, "C") };
            }
            catch { }
            foreach (var p in paths) if (!sigs.ContainsKey(p)) sigs[p] = new SigInfo { Status = "Unknown", Signer = "" };
        }

        void RefreshDns()
        {
            try { foreach (var o in ps.Invoke(p => p.AddCommand("Get-CwDns"))) dns[PsHost.Str(o, "D")] = PsHost.Str(o, "N"); }
            catch { }
        }

        static bool TargetMatches(string target, string ip, string host)
        {
            if (string.Equals(target, ip, StringComparison.OrdinalIgnoreCase)) return true;
            if (string.IsNullOrEmpty(host)) return false;
            if (string.Equals(target, host, StringComparison.OrdinalIgnoreCase)) return true;
            return target.StartsWith("*.") && host.EndsWith(target.Substring(1), StringComparison.OrdinalIgnoreCase);
        }

        // What an "Always allow" rule matches: the exact hostname the app looked up (from the DNS cache),
        // otherwise the exact IP. Reverse-DNS names are never used: they name the hosting provider
        // (e.g. *.amazonaws.com), and allowing those would let the app reach anyone on that provider.
        string RuleTargetFor(string ip)
        {
            string h;
            if (dns.TryGetValue(ip, out h) && !string.IsNullOrEmpty(h)) return h.TrimEnd('.');
            return ip;
        }

        string HostFor(string ip)
        {
            string h;
            if (dns.TryGetValue(ip, out h)) return h;
            if (rdns.TryGetValue(ip, out h)) return h.Length > 0 ? h : null;
            if (rdns.TryAdd(ip, ""))
                Task.Run(() =>
                {
                    try
                    {
                        var t = Dns.GetHostEntryAsync(ip);
                        if (t.Wait(2500) && t.Result.HostName != ip) rdns[ip] = t.Result.HostName;
                    }
                    catch { }
                });
            return null;
        }

        public string Sha256(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            lock (hashes) { string h; if (hashes.TryGetValue(path, out h)) return h; }
            string res = null;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sha = SHA256.Create())
                    res = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
            }
            catch { }
            lock (hashes) hashes[path] = res;
            return res;
        }

        // -------------------------------------------------------------- persistence
        public PersistState CheckPersistence()
        {
            var cur = new Dictionary<string, string>();
            foreach (var o in ps.Invoke(p => p.AddCommand("Get-CwPersistence"))) cur[PsHost.Str(o, "K")] = PsHost.Str(o, "V");
            if (cur.Count == 0) throw new Exception("persistence snapshot empty");
            lastPersist = cur;

            if (baseline == null)
            {
                baseline = Store.Load<Dictionary<string, string>>("persistence-baseline.json", null);
                if (baseline == null || baseline.Count == 0) { baseline = cur; SaveBaseline(); }
            }
            string flag;
            bool baselineAdmin = baseline.TryGetValue(AdminKey, out flag) && flag == "1";

            // An admin can see ~70 system tasks and service paths that a normal user can't.
            // When we first run elevated, quietly fold those into the baseline instead of alerting.
            if (IsAdmin && !baselineAdmin)
            {
                foreach (var kv in cur)
                {
                    string old;
                    if (!baseline.TryGetValue(kv.Key, out old) || string.IsNullOrEmpty(old)) baseline[kv.Key] = kv.Value;
                }
                SaveBaseline();
                baselineAdmin = true;
            }
            bool partialView = baselineAdmin && !IsAdmin;

            var st = new PersistState();
            var pendingNow = new HashSet<string>();
            foreach (var kv in cur)
            {
                string old; string status = "";
                if (!baseline.TryGetValue(kv.Key, out old)) status = "NEW";
                else if (old != kv.Value && !(partialView && string.IsNullOrEmpty(kv.Value))) status = "CHANGED";
                var e = MakeEntry(kv.Key, kv.Value, status, old);
                st.Entries.Add(e);
                if (status.Length == 0) continue;
                // only alert once a change has shown up in two snapshots in a row (filters flaky reads)
                var id = kv.Key + "\u0001" + kv.Value;
                pendingNow.Add(id);
                if (lastPending.Contains(id) && persistNotified.Add(id)) st.Fresh.Add(e);
            }
            lastPending = pendingNow;
            if (!partialView)
                foreach (var kv in baseline)
                    if (kv.Key != AdminKey && !cur.ContainsKey(kv.Key)) st.Entries.Add(MakeEntry(kv.Key, kv.Value, "REMOVED", null));
            return st;
        }

        const string AdminKey = "__baseline_taken_as_admin";
        HashSet<string> lastPending = new HashSet<string>();

        void SaveBaseline()
        {
            string f;
            if (IsAdmin || (baseline.TryGetValue(AdminKey, out f) && f == "1")) baseline[AdminKey] = "1";
            Store.Save("persistence-baseline.json", baseline);
        }

        public void AcceptBaseline()
        {
            if (lastPersist == null) return;
            string f;
            bool wasAdmin = baseline != null && baseline.TryGetValue(AdminKey, out f) && f == "1";
            var nb = new Dictionary<string, string>(lastPersist);
            // a non-admin review must not drop entries only an admin can see
            if (wasAdmin && !IsAdmin)
                foreach (var kv in baseline) if (!nb.ContainsKey(kv.Key)) nb[kv.Key] = kv.Value;
            baseline = nb;
            if (wasAdmin) baseline[AdminKey] = "1";
            SaveBaseline();
        }

        PersistEntry MakeEntry(string key, string value, string status, string old)
        {
            int i = key.IndexOf(" | ", StringComparison.Ordinal);
            var e = new PersistEntry { Key = key, Value = value ?? "", Status = status, Old = old };
            e.Kind = i > 0 ? key.Substring(0, i) : key;
            e.Name = i > 0 ? key.Substring(i + 3) : "";
            if (e.Kind == "Run key") { int j = e.Name.LastIndexOf(" | ", StringComparison.Ordinal); if (j > 0) e.Name = e.Name.Substring(j + 3) + "   (" + e.Name.Substring(0, j).Replace(":", "") + ")"; }
            e.IsSystem = e.Kind == "Service" || (e.Kind == "Scheduled task" && e.Name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase));

            var flags = new List<string>();
            var expanded = Environment.ExpandEnvironmentVariables(e.Value);
            var r = MatchRule(expanded, true);
            if (r != null && r.Weight >= 2) flags.Add(r.Why);
            var lower = expanded.ToLowerInvariant();
            foreach (var lb in new[] { "powershell", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin" })
                if (lower.Contains(lb)) { flags.Add("Launches " + lb); break; }
            if (SuspiciousCmd.IsMatch(expanded)) flags.Add("Suspicious command line");
            if (e.Kind == "IFEO debugger hijack") flags.Add("Hijacks another program's launch");
            e.Flag = string.Join(" · ", flags);
            return e;
        }

        // -------------------------------------------------------------- firewall
        public static string RuleName(string path) { return "ConnWatch block - " + Path.GetFileName(path); }

        public static bool RunNetsh(string commands)
        {
            try
            {
                var tmp = Path.Combine(Path.GetTempPath(), "connwatch-fw-" + Guid.NewGuid().ToString("N") + ".cmd");
                File.WriteAllText(tmp, "@echo off\r\n" + commands + "\r\n");
                var psi = new ProcessStartInfo("cmd.exe", "/c \"" + tmp + "\"") { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden };
                if (!IsAdmin) psi.Verb = "runas";
                var p = Process.Start(psi);
                p.WaitForExit();
                try { File.Delete(tmp); } catch { }
                return p.ExitCode == 0;
            }
            catch { return false; }
        }

        public static bool Block(string path)
        {
            var n = RuleName(path);
            return RunNetsh(
                "netsh advfirewall firewall add rule name=\"" + n + "\" dir=out action=block program=\"" + path + "\" enable=yes >nul\r\n" +
                "netsh advfirewall firewall add rule name=\"" + n + "\" dir=in action=block program=\"" + path + "\" enable=yes >nul");
        }

        public static bool Unblock(string path)
        {
            return RunNetsh("netsh advfirewall firewall delete rule name=\"" + RuleName(path) + "\" >nul");
        }
    }
}
