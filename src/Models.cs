using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ConnWatch
{
    public static class Pal
    {
        public static SolidColorBrush B(string hex)
        {
            var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
            b.Freeze();
            return b;
        }
        public static readonly SolidColorBrush Danger = B("#FF6B78"), DangerBg = B("#29FF5C6C");
        public static readonly SolidColorBrush Warn = B("#FFC061"), WarnBg = B("#26FFB547");
        public static readonly SolidColorBrush Info = B("#86A8FF"), InfoBg = B("#245B8CFF");
        public static readonly SolidColorBrush Ok = B("#4ADE9F"), OkBg = B("#1F34D399");
        public static readonly SolidColorBrush Muted = B("#8E98AC"), MutedBg = B("#1AFFFFFF");
        public static readonly SolidColorBrush Faint = B("#5E687B");

        public static string Ago(DateTime t)
        {
            var d = DateTime.Now - t;
            if (d.TotalSeconds < 60) return "just now";
            if (d.TotalMinutes < 60) return (int)d.TotalMinutes + " min ago";
            if (t.Date == DateTime.Today) return "today " + t.ToString("HH:mm");
            if (t.Date == DateTime.Today.AddDays(-1)) return "yesterday " + t.ToString("HH:mm");
            return t.ToString("d MMM, HH:mm");
        }
    }

    public static class IconCache
    {
        static readonly Dictionary<string, ImageSource> cache = new Dictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);
        public static ImageSource Get(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            ImageSource img;
            if (cache.TryGetValue(path, out img)) return img;
            try
            {
                using (var ic = System.Drawing.Icon.ExtractAssociatedIcon(path))
                {
                    var bs = Imaging.CreateBitmapSourceFromHIcon(ic.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                    bs.Freeze();
                    img = bs;
                }
            }
            catch { img = null; }
            cache[path] = img;
            return img;
        }
    }

    public abstract class Bindable : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;
        protected void Raise(string n) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(n)); }
    }

    // ------------------------------------------------------------------ a live connection
    public class ConnVM : Bindable
    {
        public string Key { get; private set; }
        public DateTime FirstSeen { get; private set; }
        public string Process { get; private set; }
        public int Pid { get; private set; }
        public string Path { get; private set; }
        public string Ip { get; private set; }
        public int Port { get; private set; }
        public string Kind { get; private set; }
        public string State { get; private set; }
        public int Count { get; private set; }
        public int Score { get; private set; }
        public int Level { get; private set; }
        public List<string> Reasons { get; private set; }
        public string Host { get; private set; }
        public string RuleTarget { get; private set; }
        public string CmdLine { get; private set; }
        public string SigStatus { get; private set; }
        public string Signer { get; private set; }
        public bool Watched { get; private set; }
        public bool Allowed { get; private set; }
        public bool Blocked { get; private set; }
        public ImageSource Icon { get; private set; }

        public void SetBlocked(bool b) { Blocked = b; Raise(null); }
        public string BlockGlyph { get { return Blocked ? "\uE785" : "\uE733"; } }
        public string BlockTip { get { return Blocked ? "Unblock " + Process : "Block " + Process + " from the internet"; } }
        public SolidColorBrush BlockFg { get { return Blocked ? Pal.Danger : Pal.Muted; } }
        public Visibility BlockVis { get { return Path != null ? Visibility.Visible : Visibility.Hidden; } }
        public string BlockButtonText { get { return Blocked ? "Unblock" : "Block internet"; } }
        string sha; bool shaDone;

        public ConnVM(string key) { Key = key; FirstSeen = DateTime.Now; Reasons = new List<string>(); }

        public bool Update(ConnSnap s, int threshold)
        {
            int oldScore = Score;
            Process = s.Proc.Name; Pid = s.Pid; Ip = s.Ip; Port = s.Port; Kind = s.Kind; State = s.State; Count = s.Count;
            if (Path != s.Proc.Path) { Path = s.Proc.Path; Icon = IconCache.Get(Path); }
            if (s.Host != null) Host = s.Host;
            if (s.RuleTarget != null) RuleTarget = s.RuleTarget;
            CmdLine = s.Proc.CmdLine;
            Score = s.V.Score; Reasons = s.V.Reasons; Watched = s.V.Watched; Allowed = s.V.Allowed; Blocked = s.V.Blocked;
            SigStatus = s.V.Sig != null ? s.V.Sig.Status : null;
            Signer = s.V.Sig != null ? s.V.Sig.Signer : null;
            Level = Allowed ? 0 : Score >= threshold ? 3 : Score >= 3 ? 2 : Score >= 1 ? 1 : 0;
            Raise(null);
            return oldScore != Score;
        }

        public string Sha { get { return sha; } set { sha = value; shaDone = true; Raise("Sha"); Raise("ShaDisplay"); } }
        public bool ShaDone { get { return shaDone; } }
        public string ShaDisplay { get { return shaDone ? (sha ?? "Unavailable (file can't be read)") : "Calculating…"; } }

        public bool IsOut { get { return Kind == "OUT"; } }
        public string RuleTargetText { get { return (RuleTarget ?? Ip) + ":" + Port; } }
        public string AlwaysHint { get { return "Always allow covers only " + RuleTargetText + ". Other servers still ask."; } }
        public string PidText { get { return "PID " + Pid; } }
        public string PathDisplay { get { return Path ?? "Location hidden. Restart ConnWatch as admin to see it."; } }
        public string HostDisplay { get { return Kind == "LISTEN" ? "Incoming connections" : (string.IsNullOrEmpty(Host) ? Ip : Host); } }
        public string RemoteText { get { return Kind == "LISTEN" ? "Listening on port " + Port : Ip + " : " + Port; } }
        public string KindLabel { get { return Kind == "LISTEN" ? "Listening" : "Outgoing"; } }
        public string StateText { get { return State + (Count > 1 ? "  ·  " + Count + " sockets" : ""); } }
        public string CountText { get { return "×" + Count; } }
        public Visibility CountVis { get { return Count > 1 ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility WatchedVis { get { return Watched ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility FallbackVis { get { return Icon == null ? Visibility.Visible : Visibility.Collapsed; } }
        public string FirstSeenText { get { return FirstSeen.ToString("HH:mm:ss") + "  (" + Pal.Ago(FirstSeen) + ")"; } }
        public string ScoreText { get { return "Risk score " + Score; } }

        public string LevelLabel { get { return Blocked ? "Blocked" : Allowed ? (Reasons.Count > 0 && Reasons[0].StartsWith("You always allow") ? "Allowed" : "Trusted") : new[] { "Safe", "Low", "Review", "Suspicious" }[Level]; } }
        public SolidColorBrush LevelFg { get { return Blocked ? Pal.Danger : new[] { Pal.Ok, Pal.Info, Pal.Warn, Pal.Danger }[Level]; } }
        public SolidColorBrush LevelBg { get { return Blocked ? Pal.DangerBg : new[] { Pal.OkBg, Pal.InfoBg, Pal.WarnBg, Pal.DangerBg }[Level]; } }
        public Visibility StripeVis { get { return Level >= 2 ? Visibility.Visible : Visibility.Hidden; } }
        public string Verdict
        {
            get
            {
                if (Allowed) return Reasons.Count > 0 ? Reasons[0] + "." : "You marked this program as trusted.";
                switch (Level)
                {
                    case 3: return "This looks suspicious. Check it before you trust it.";
                    case 2: return "Worth a look. A few things are unusual.";
                    case 1: return "Probably fine. One small thing stands out.";
                    default: return "Looks normal: a signed program using ordinary ports.";
                }
            }
        }

        public string SigLabel
        {
            get
            {
                switch (SigStatus)
                {
                    case "Valid": return "Signed";
                    case "NotSigned": return "Unsigned";
                    case "HashMismatch": return "Tampered";
                    case "NotTrusted": return "Untrusted";
                    case null: return "Hidden";
                    default: return "Unknown";
                }
            }
        }
        public SolidColorBrush SigFg { get { return SigStatus == "Valid" ? Pal.Ok : SigStatus == "NotSigned" ? Pal.Warn : (SigStatus == "HashMismatch" || SigStatus == "NotTrusted") ? Pal.Danger : Pal.Muted; } }
        public SolidColorBrush SigBg { get { return SigStatus == "Valid" ? Pal.OkBg : SigStatus == "NotSigned" ? Pal.WarnBg : (SigStatus == "HashMismatch" || SigStatus == "NotTrusted") ? Pal.DangerBg : Pal.MutedBg; } }
        public string SigGlyph { get { return SigStatus == "Valid" ? "\uE73E" : SigStatus == null ? "\uE9CE" : "\uE7BA"; } }
        public string SignerDisplay
        {
            get
            {
                if (SigStatus == null) return "Unknown (location hidden)";
                if (SigStatus == "Valid") return string.IsNullOrEmpty(Signer) ? "Signed" : Signer;
                if (SigStatus == "NotSigned") return "Not signed. The publisher can't be verified.";
                return (string.IsNullOrEmpty(Signer) ? "" : Signer + ": ") + "signature " + SigStatus;
            }
        }
        public string CmdDisplay { get { return string.IsNullOrEmpty(CmdLine) ? "(not available)" : CmdLine; } }
        public Visibility ReasonsVis { get { return Reasons.Count > 0 ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility NoReasonsVis { get { return Reasons.Count == 0 ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility HostRowVis { get { return Kind == "OUT" ? Visibility.Visible : Visibility.Collapsed; } }
    }

    // ------------------------------------------------------------------ alerts
    public class AlertVM : Bindable
    {
        public AlertRecord Rec { get; private set; }
        public DateTime Time { get; private set; }
        public AlertVM(AlertRecord r)
        {
            Rec = r;
            DateTime t;
            Time = DateTime.TryParse(r.When, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out t) ? t.ToLocalTime() : DateTime.Now;
        }
        public string Title { get { return Rec.Title; } }
        public string Detail { get { return Rec.Detail; } }
        public string Reasons { get { return Rec.Reasons; } }
        public string Sha { get { return Rec.Sha256; } }
        public Visibility ShaVis { get { return string.IsNullOrEmpty(Rec.Sha256) ? Visibility.Collapsed : Visibility.Visible; } }
        public Visibility FolderVis { get { return string.IsNullOrEmpty(Rec.Path) ? Visibility.Collapsed : Visibility.Visible; } }
        public string TimeText { get { return Pal.Ago(Time); } }
        public string KindText { get { return Rec.Kind == "startup" ? "STARTUP CHANGE" : "CONNECTION · RISK " + Rec.Score; } }
        public string Glyph { get { return Rec.Kind == "startup" ? "\uE945" : "\uE7BA"; } }
        public SolidColorBrush Fg { get { return Rec.Kind == "startup" ? Pal.Warn : Pal.Danger; } }
        public SolidColorBrush Bg { get { return Rec.Kind == "startup" ? Pal.WarnBg : Pal.DangerBg; } }
        public void Tick() { Raise("TimeText"); }
    }

    // ------------------------------------------------------------------ autostart entry
    public class PersistVM
    {
        public PersistEntry E { get; private set; }
        public PersistVM(PersistEntry e) { E = e; }
        public string Kind { get { return E.Kind; } }
        public string Name { get { return E.Name; } }
        public string Value { get { return string.IsNullOrEmpty(E.Value) ? "(empty)" : E.Value; } }
        public string Status { get { return E.Status; } }
        public string Old { get { return "Before: " + E.Old; } }
        public string Flag { get { return E.Flag; } }
        public bool IsSystem { get { return E.IsSystem; } }
        public bool Changed { get { return !string.IsNullOrEmpty(E.Status); } }
        public Visibility StatusVis { get { return Changed ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility OldVis { get { return E.Status == "CHANGED" ? Visibility.Visible : Visibility.Collapsed; } }
        public Visibility FlagVis { get { return string.IsNullOrEmpty(E.Flag) ? Visibility.Collapsed : Visibility.Visible; } }
        public SolidColorBrush StatusFg { get { return E.Status == "REMOVED" ? Pal.Muted : E.Status == "NEW" ? Pal.Danger : Pal.Warn; } }
        public SolidColorBrush StatusBg { get { return E.Status == "REMOVED" ? Pal.MutedBg : E.Status == "NEW" ? Pal.DangerBg : Pal.WarnBg; } }
        public string Glyph
        {
            get
            {
                switch (E.Kind)
                {
                    case "Run key": return "\uE7E8";
                    case "Service": return "\uE912";
                    case "Scheduled task": return "\uE823";
                    case "Startup folder": return "\uE8B7";
                    case "Winlogon": return "\uE72E";
                    default: return "\uE7BA";
                }
            }
        }
    }

    public class TalkerVM
    {
        public string Name { get; set; }
        public ImageSource Icon { get; set; }
        public int Count { get; set; }
        public double BarWidth { get; set; }
        public SolidColorBrush Fg { get; set; }
        public Visibility FallbackVis { get { return Icon == null ? Visibility.Visible : Visibility.Collapsed; } }
    }
}
