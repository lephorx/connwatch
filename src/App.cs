using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using WF = System.Windows.Forms;
using SD = System.Drawing;

[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]
[assembly: AssemblyTitle("ConnWatch")]
[assembly: AssemblyProduct("ConnWatch")]
[assembly: AssemblyDescription("Watches outgoing connections and startup items for signs of malware")]
[assembly: AssemblyVersion(ConnWatch.Program.Version)]
[assembly: AssemblyFileVersion(ConnWatch.Program.Version)]
[assembly: AssemblyInformationalVersion(ConnWatch.Program.Version)]

namespace ConnWatch
{
    public static class Program
    {
        public const string Version = "1.1.2";
        public static Mutex Instance;
        public static string[] Args = new string[0];

        public static void ReleaseInstance()
        {
            try { Instance.ReleaseMutex(); } catch { }
            try { Instance.Dispose(); } catch { }
        }

        [STAThread]
        public static void Main(string[] args)
        {
            Args = args;
            bool created;
            string suffix = args.Contains("--dev") ? ".dev" : "";   // --dev: second instance for development
            Instance = new Mutex(true, @"Local\ConnWatch.Instance" + suffix, out created);
            var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\ConnWatch.Show" + suffix);
            if (!created)
            {
                // right after an update the old process may still be shutting down; wait for it briefly
                if (args.Contains("--updated"))
                {
                    try { created = Instance.WaitOne(TimeSpan.FromSeconds(10)); }
                    catch (AbandonedMutexException) { created = true; }
                }
                if (!created) { showEvent.Set(); return; }
            }
            Updater.CleanupOld();

            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                Store.Append("error.log", DateTime.Now.ToString("s") + " fatal: " + e.ExceptionObject, null);
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            app.DispatcherUnhandledException += (s, e) =>
            {
                Store.Append("error.log", DateTime.Now.ToString("s") + " " + e.Exception, null);
                e.Handled = true;
            };
            var ui = new Ui(args.Any(a => a == "--tray"), showEvent);
            int pi = Array.IndexOf(args, "--page");
            if (pi >= 0 && pi + 1 < args.Length)
            {
                var page = args[pi + 1];
                app.Dispatcher.BeginInvoke(new Action(() => ui.Open(page)), DispatcherPriority.ApplicationIdle);
            }
            app.Run();
            GC.KeepAlive(ui);
        }
    }

    public class Ui
    {
        readonly Window win;
        readonly Settings settings;
        volatile Engine engine;
        readonly Dispatcher disp;
        WF.NotifyIcon tray;
        bool reallyExit, trayHintShown;
        volatile bool monitoring = true;
        volatile bool persistNow;
        readonly AutoResetEvent wake = new AutoResetEvent(false);

        readonly ObservableCollection<ConnVM> conns = new ObservableCollection<ConnVM>();
        readonly Dictionary<string, ConnVM> connMap = new Dictionary<string, ConnVM>();
        ListCollectionView connView;
        string connFilter = "all";
        readonly ObservableCollection<AlertVM> alerts = new ObservableCollection<AlertVM>();
        readonly ObservableCollection<AlertVM> recent = new ObservableCollection<AlertVM>();
        readonly ObservableCollection<PersistVM> startup = new ObservableCollection<PersistVM>();
        ListCollectionView startupView;
        readonly ObservableCollection<TalkerVM> talkers = new ObservableCollection<TalkerVM>();
        readonly ObservableCollection<string> watchItems = new ObservableCollection<string>();
        readonly ObservableCollection<string> allowItems = new ObservableCollection<string>();
        readonly ObservableCollection<string> blockItems = new ObservableCollection<string>();
        readonly ObservableCollection<string> ruleItems = new ObservableCollection<string>();
        readonly List<double> samples = new List<double>();
        DateTime lastScan = DateTime.MinValue;
        int flaggedNow, reviewNow, pendingStartup, unread, totalOut, appsOut;
        bool firstScanDone;
        Action dialogOk;
        string currentPage = "Overview";
        readonly Dictionary<string, FrameworkElement> pages = new Dictionary<string, FrameworkElement>();
        readonly Dictionary<string, RadioButton> navs = new Dictionary<string, RadioButton>();

        T F<T>(string name) where T : class { return (T)win.FindName(name); }

        public Ui(bool startHidden, EventWaitHandle showEvent)
        {
            settings = Store.Load<Settings>("settings.json", new Settings());
            settings.Normalize();
            foreach (var a in Store.Load<List<AlertRecord>>("alerts.json", new List<AlertRecord>())) alerts.Add(new AlertVM(a));

            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Theme.xaml"))
                Application.Current.Resources = (ResourceDictionary)XamlReader.Load(s);
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("MainWindow.xaml"))
                win = (Window)XamlReader.Load(s);
            disp = win.Dispatcher;

            SetupIcons();
            SetupChrome();
            SetupNavigation();
            SetupConnections();
            SetupAlerts();
            SetupStartup();
            SetupSettings();
            SetupTray();
            SetupDialog();
            SetupSnack();
            SetupUpdates();

            F<Border>("AdminCard").Visibility = Engine.IsAdmin ? Visibility.Collapsed : Visibility.Visible;
            F<Button>("BtnElevate").Click += (s, e) => Elevate();
            var mt = F<CheckBox>("MonitorToggle");
            mt.Checked += (s, e) => { monitoring = true; wake.Set(); UpdateStatus(); };
            mt.Unchecked += (s, e) => { monitoring = false; UpdateStatus(); };

            var ticker = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            ticker.Tick += (s, e) => Tick();
            ticker.Start();

            new Thread(() => { while (showEvent.WaitOne()) disp.BeginInvoke(new Action(ShowWindow)); }) { IsBackground = true }.Start();
            new Thread(Loop) { IsBackground = true, Name = "scanner" }.Start();

            RefreshAlertsUi();
            UpdateHero();
            if (!startHidden) win.Show();
        }

        // ============================================================ window chrome
        void SetupIcons()
        {
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("icon.ico"))
                {
                    var dec = new IconBitmapDecoder(s, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
                    var big = dec.Frames.OrderByDescending(f => f.PixelWidth).First();
                    win.Icon = big;
                    F<Image>("BrandIcon").Source = big;
                }
            }
            catch { }
        }

        void SetupChrome()
        {
            win.SourceInitialized += (s, e) =>
            {
                var hwnd = new WindowInteropHelper(win).Handle;
                int on = 1, round = 2, mica = 2;
                Native.DwmSetWindowAttribute(hwnd, 20, ref on, 4);
                Native.DwmSetWindowAttribute(hwnd, 33, ref round, 4);
                if (Native.DwmSetWindowAttribute(hwnd, 38, ref mica, 4) == 0)
                {
                    HwndSource.FromHwnd(hwnd).CompositionTarget.BackgroundColor = Colors.Transparent;
                    win.Background = Brushes.Transparent;
                    F<Grid>("Root").Background = Pal.B("#990A0D13");
                }
            };
            foreach (var cap in new[] { "BtnMin", "BtnMax", "BtnClose" })
                F<Button>(cap).Content = Geometry.Parse((string)F<Button>(cap).Content);
            F<Button>("BtnMin").Click += (s, e) => win.WindowState = WindowState.Minimized;
            F<Button>("BtnMax").Click += (s, e) => win.WindowState = win.WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
            F<Button>("BtnClose").Click += (s, e) => win.Close();
            win.StateChanged += (s, e) =>
            {
                bool max = win.WindowState == WindowState.Maximized;
                F<Grid>("Root").Margin = max ? new Thickness(7) : new Thickness(0);
                F<Button>("BtnMax").Content = Geometry.Parse(max ? "M2.5,2.5 V0.5 H9.5 V7.5 H7.5 M0.5,2.5 H7.5 V9.5 H0.5 Z" : "M0.5,0.5 H9.5 V9.5 H0.5 Z");
            };
            win.Closing += (s, e) =>
            {
                if (!reallyExit && settings.MinimizeToTray)
                {
                    e.Cancel = true;
                    win.Hide();
                    if (!trayHintShown && tray != null)
                    {
                        trayHintShown = true;
                        tray.ShowBalloonTip(5000, "ConnWatch is still watching", "It keeps running in the tray. Right-click the icon to exit.", WF.ToolTipIcon.Info);
                    }
                }
                else Exit();
            };
        }

        void ShowWindow()
        {
            win.Show();
            if (win.WindowState == WindowState.Minimized) win.WindowState = WindowState.Normal;
            win.Activate();
            win.Topmost = true; win.Topmost = false;
        }

        void Exit()
        {
            reallyExit = true;
            if (tray != null) { tray.Visible = false; tray.Dispose(); tray = null; }
            Application.Current.Shutdown();
        }

        void Elevate()
        {
            try
            {
                Program.ReleaseInstance();
                Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location) { Verb = "runas", UseShellExecute = true });
                Exit();
            }
            catch
            {
                bool c;
                Program.Instance = new Mutex(true, @"Local\ConnWatch.Instance", out c);
            }
        }

        // ============================================================ navigation
        void SetupNavigation()
        {
            foreach (var n in new[] { "Overview", "Connections", "Alerts", "Startup", "Settings" })
            {
                var name = n;
                pages[n] = F<FrameworkElement>("Page" + n);
                navs[n] = F<RadioButton>("Nav" + n);
                navs[n].Checked += (s, e) => ShowPage(name);
            }
            F<Button>("BtnAllAlerts").Click += (s, e) => ShowPage("Alerts");
            F<Canvas>("Chart").SizeChanged += (s, e) => DrawChart();
            F<ItemsControl>("TalkersList").ItemsSource = talkers;
            F<Button>("BtnHero").Click += (s, e) => ShowPage(pendingStartup > 0 && flaggedNow == 0 ? "Startup" : "Connections");
        }

        public void Open(string page) { if (navs.ContainsKey(page)) ShowPage(page); }

        void ShowPage(string name)
        {
            if (!navs[name].IsChecked.GetValueOrDefault()) { navs[name].IsChecked = true; return; }
            currentPage = name;
            foreach (var kv in pages) kv.Value.Visibility = kv.Key == name ? Visibility.Visible : Visibility.Collapsed;
            var el = pages[name];
            var tt = new TranslateTransform(0, 12);
            el.RenderTransform = tt;
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            el.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(240)) { EasingFunction = ease });
            tt.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(12, 0, TimeSpan.FromMilliseconds(320)) { EasingFunction = ease });
            if (name == "Overview") disp.BeginInvoke(new Action(DrawChart), DispatcherPriority.Loaded);
            if (name == "Alerts") { unread = 0; RefreshAlertsUi(); }
        }

        // ============================================================ scanning loop
        void Loop()
        {
            try { engine = new Engine(settings); }
            catch (Exception ex)
            {
                Store.Append("error.log", DateTime.Now.ToString("s") + " engine init: " + ex, null);
                disp.BeginInvoke(new Action(() => ShowMessage("ConnWatch couldn't start", ex.Message)));
                return;
            }
            DateTime lastPersist = DateTime.MinValue;
            while (true)
            {
                if (monitoring)
                {
                    try
                    {
                        var fresh = new List<AlertRecord>();
                        var snaps = engine.Scan(fresh);
                        disp.BeginInvoke(new Action(() => ApplyScan(snaps, fresh)));
                    }
                    catch (Exception ex) { Store.Append("error.log", DateTime.Now.ToString("s") + " scan: " + ex, null); }

                    if (persistNow || (DateTime.Now - lastPersist).TotalSeconds >= 30)
                    {
                        persistNow = false;
                        lastPersist = DateTime.Now;
                        try
                        {
                            var st = engine.CheckPersistence();
                            disp.BeginInvoke(new Action(() => ApplyPersist(st)));
                        }
                        catch (Exception ex) { Store.Append("error.log", DateTime.Now.ToString("s") + " persistence: " + ex, null); }
                    }
                }
                wake.WaitOne(TimeSpan.FromSeconds(Math.Max(2, settings.Interval)));
            }
        }

        void ApplyScan(List<ConnSnap> snaps, List<AlertRecord> fresh)
        {
            lastScan = DateTime.Now;
            firstScanDone = true;
            bool reorder = false;
            var keys = new HashSet<string>();
            foreach (var s in snaps)
            {
                keys.Add(s.Key);
                ConnVM vm;
                if (!connMap.TryGetValue(s.Key, out vm))
                {
                    vm = new ConnVM(s.Key);
                    connMap[s.Key] = vm;
                    conns.Add(vm);
                    reorder = true;
                }
                if (vm.Update(s, settings.AlertScore)) reorder = true;
            }
            foreach (var k in connMap.Keys.Where(k => !keys.Contains(k)).ToList())
            {
                conns.Remove(connMap[k]);
                connMap.Remove(k);
            }
            if (reorder) RefreshConnView();

            var outs = snaps.Where(s => s.Kind == "OUT").ToList();
            totalOut = outs.Sum(s => s.Count);
            appsOut = outs.Select(s => s.Pid).Distinct().Count();
            flaggedNow = conns.Count(c => c.Level == 3);
            reviewNow = conns.Count(c => c.Level == 2);
            samples.Add(totalOut);
            if (samples.Count > 60) samples.RemoveAt(0);

            talkers.Clear();
            var groups = outs.GroupBy(s => s.Proc.Name).Select(g => new { Name = g.Key, Count = g.Sum(x => x.Count), Path = g.First().Proc.Path })
                             .OrderByDescending(g => g.Count).Take(6).ToList();
            int max = groups.Count > 0 ? groups[0].Count : 1;
            foreach (var g in groups)
                talkers.Add(new TalkerVM { Name = g.Name, Count = g.Count, Icon = IconCache.Get(g.Path), BarWidth = Math.Max(4, 200.0 * g.Count / max) });

            F<TextBlock>("StatConns").Text = totalOut.ToString();
            F<TextBlock>("StatApps").Text = appsOut.ToString();
            F<TextBlock>("StatFlagged").Text = flaggedNow.ToString();
            F<TextBlock>("StatFlaggedSub").Text = reviewNow > 0 ? "Suspicious  ·  " + reviewNow + " to review" : "Suspicious";
            F<TextBlock>("ConnCountNav").Text = conns.Count.ToString();
            F<TextBlock>("ConnSub").Text = conns.Count + " endpoints from " + snaps.Select(s => s.Pid).Distinct().Count() +
                " programs. Click one for details and actions.";

            foreach (var a in fresh) AddAlert(a, "Suspicious connection: " + a.Title, a.Reasons.Replace("\n", " · "));
            DrawChart();
            UpdateHero();
            UpdateStatus();
            UpdateConnEmpty();
            CheckPrompts();
        }

        void ApplyPersist(PersistState st)
        {
            var selectedKey = startup.Count > 0 ? null : (string)null;
            startup.Clear();
            foreach (var e in st.Entries.OrderBy(e => e.Status == "" ? 1 : 0).ThenBy(e => e.Kind).ThenBy(e => e.Name)) startup.Add(new PersistVM(e));
            startupView.Refresh();
            pendingStartup = st.Entries.Count(e => e.Status != "");
            int visible = st.Entries.Count(e => !e.IsSystem && e.Status != "REMOVED");
            F<TextBlock>("StartupSub").Text = visible + " programs set to start automatically" +
                (pendingStartup > 0 ? "  ·  " + pendingStartup + " changed since you last reviewed" : "  ·  nothing changed since you last reviewed");
            F<Button>("BtnAccept").IsEnabled = pendingStartup > 0;
            F<TextBlock>("StatStartup").Text = pendingStartup.ToString();
            F<TextBlock>("StatStartupSub").Text = "Startup changes  ·  " + visible + " items";
            var badge = F<Border>("StartupBadge");
            badge.Visibility = pendingStartup > 0 ? Visibility.Visible : Visibility.Collapsed;
            F<TextBlock>("StartupBadgeText").Text = pendingStartup.ToString();

            foreach (var e in st.Fresh.Where(x => x.Status != "REMOVED"))
            {
                var rec = new AlertRecord
                {
                    Id = Guid.NewGuid().ToString("N"), When = DateTime.Now.ToString("o"), Kind = "startup", Score = 0,
                    Title = (e.Status == "NEW" ? "New " : "Changed ") + e.Kind.ToLowerInvariant() + ": " + e.Name,
                    Reasons = string.IsNullOrEmpty(e.Flag) ? "Something added itself to the programs that start with Windows." : e.Flag,
                    Detail = e.Value
                };
                AddAlert(rec, rec.Title, rec.Reasons);
            }
            UpdateHero();
        }

        // ============================================================ connections page
        void SetupConnections()
        {
            connView = (ListCollectionView)CollectionViewSource.GetDefaultView(conns);
            connView.CustomSort = Comparer<object>.Create((a, b) =>
            {
                var x = (ConnVM)a; var y = (ConnVM)b;
                int c = y.Score.CompareTo(x.Score);
                if (c != 0) return c;
                c = string.Compare(x.Process, y.Process, StringComparison.OrdinalIgnoreCase);
                return c != 0 ? c : string.Compare(x.Key, y.Key, StringComparison.Ordinal);
            });
            connView.Filter = o => ConnMatches((ConnVM)o);
            var list = F<ListBox>("ConnList");
            list.ItemsSource = connView;
            list.SelectionChanged += (s, e) => ShowDetail(list.SelectedItem as ConnVM);

            var search = F<TextBox>("SearchBox");
            search.TextChanged += (s, e) => RefreshConnView();
            foreach (var f in new[] { "All", "Flagged", "Out", "Listen", "Watched" })
            {
                var key = f.ToLowerInvariant();
                F<RadioButton>("Filter" + f).Checked += (s, e) => { connFilter = key; RefreshConnView(); };
            }

            F<Button>("BtnCloseDetail").Click += (s, e) => list.SelectedItem = null;
            F<Button>("BtnFolder").Click += (s, e) => { var c = Selected(); if (c != null) OpenFolder(c.Path); };
            F<Button>("BtnVt").Click += (s, e) => { var c = Selected(); if (c != null) VirusTotal(c); };
            F<Button>("BtnTrust").Click += (s, e) => ToggleTrust(Selected());
            F<Button>("BtnBlock").Click += (s, e) => QuickBlock(Selected());
            list.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button;
                if (b == null || (b.CommandParameter as string) != "block") return;
                QuickBlock(b.DataContext as ConnVM);
                e.Handled = true;
            }));
            F<Button>("BtnKill").Click += (s, e) => KillApp(Selected());
        }

        ConnVM Selected() { return F<ListBox>("ConnList").SelectedItem as ConnVM; }

        bool ConnMatches(ConnVM c)
        {
            switch (connFilter)
            {
                case "flagged": if (c.Level < 2) return false; break;
                case "out": if (c.Kind != "OUT") return false; break;
                case "listen": if (c.Kind != "LISTEN") return false; break;
                case "watched": if (!c.Watched) return false; break;
            }
            var q = F<TextBox>("SearchBox").Text.Trim();
            if (q.Length == 0) return true;
            foreach (var f in new[] { c.Process, c.Path, c.Host, c.Ip, c.Port.ToString(), c.Signer })
                if (f != null && f.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        void RefreshConnView()
        {
            var sel = Selected();
            connView.Refresh();
            if (sel != null && conns.Contains(sel)) F<ListBox>("ConnList").SelectedItem = sel;
            UpdateConnEmpty();
        }

        void UpdateConnEmpty()
        {
            bool empty = connView.Count == 0;
            F<StackPanel>("ConnEmpty").Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
            F<TextBlock>("ConnEmptyText").Text = !firstScanDone ? "Scanning your connections…" :
                connFilter == "flagged" ? "Nothing needs review right now." :
                connFilter == "watched" ? "Nothing from your watched folders is online right now." : "Nothing matches this filter.";
        }

        void ShowDetail(ConnVM c)
        {
            var panel = F<Border>("DetailPanel");
            var col = F<ColumnDefinition>("DetailCol");
            if (c == null) { panel.Visibility = Visibility.Collapsed; col.Width = new GridLength(0); return; }
            panel.DataContext = c;
            panel.Visibility = Visibility.Visible;
            col.Width = new GridLength(400);
            F<TextBlock>("BtnTrustText").Text = c.Allowed ? "Untrust app" : "Trust app";
            F<Button>("BtnFolder").IsEnabled = c.Path != null;
            F<Button>("BtnVt").IsEnabled = c.Path != null;
            F<Button>("BtnTrust").IsEnabled = c.Path != null;
            F<Button>("BtnBlock").IsEnabled = c.Path != null;
            if (!c.ShaDone && engine != null)
            {
                var eng = engine; var path = c.Path;
                Task.Run(() => eng.Sha256(path)).ContinueWith(t => disp.BeginInvoke(new Action(() => c.Sha = t.Result)));
            }
        }

        static void OpenFolder(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try { Process.Start("explorer.exe", "/select,\"" + path + "\""); } catch { }
        }

        void VirusTotal(ConnVM c)
        {
            var sha = c.Sha ?? (engine != null ? engine.Sha256(c.Path) : null);
            if (sha == null) { ShowMessage("Can't read the file", "ConnWatch couldn't read this file to compute its fingerprint. Try running as admin."); return; }
            try { Process.Start("https://www.virustotal.com/gui/file/" + sha); } catch { }
        }

        void ToggleTrust(ConnVM c)
        {
            if (c == null || c.Path == null) return;
            if (c.Allowed)
            {
                settings.AllowPaths.RemoveAll(p => string.Equals(p, c.Path, StringComparison.OrdinalIgnoreCase));
                SaveSettings(); SyncLists(); wake.Set();
                F<TextBlock>("BtnTrustText").Text = "Trust app";
                return;
            }
            Confirm("Trust " + c.Process + "?",
                "ConnWatch will stop raising alerts for this program:\n" + c.Path + "\n\nOnly do this if you know what it is.", "Trust", false, () =>
                {
                    settings.AllowPaths.Add(c.Path);
                    SaveSettings(); SyncLists(); wake.Set();
                    F<TextBlock>("BtnTrustText").Text = "Untrust app";
                });
        }

        // ============================================================ one-click block
        bool IsBlockedPath(string path) { return path != null && settings.BlockedPaths.Contains(path, StringComparer.OrdinalIgnoreCase); }

        void MarkBlocked(string path, bool blocked)
        {
            if (blocked) { if (!IsBlockedPath(path)) settings.BlockedPaths.Add(path); }
            else settings.BlockedPaths.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
            SaveSettings(); SyncLists();
            foreach (var c in conns) if (string.Equals(c.Path, path, StringComparison.OrdinalIgnoreCase)) c.SetBlocked(blocked);
        }

        /// <summary>Blocks (or unblocks) a program in Windows Firewall and cuts its live connections. No confirmation, with Undo.</summary>
        void SetBlock(string path, string name, bool block, bool showSnack, Action<bool> done)
        {
            if (path == null) return;
            MarkBlocked(path, block);
            var pids = conns.Where(c => string.Equals(c.Path, path, StringComparison.OrdinalIgnoreCase)).Select(c => c.Pid).Distinct().ToList();
            Task.Run(() =>
            {
                bool ok = block ? Engine.Block(path) : Engine.Unblock(path);
                if (ok && block && Engine.IsAdmin) foreach (var pid in pids) Native.KillConnections(pid);
                return ok;
            }).ContinueWith(t => disp.BeginInvoke(new Action(() =>
            {
                if (!t.Result)
                {
                    MarkBlocked(path, !block);
                    ShowSnack("Couldn't " + (block ? "block " : "unblock ") + name + ". The admin prompt was cancelled.", "\uE7BA", null);
                }
                else if (showSnack)
                    ShowSnack(block ? "Blocked " + name + " from the internet" : "Unblocked " + name, block ? "\uE733" : "\uE785",
                        () => SetBlock(path, name, !block, true, null));
                wake.Set();
                if (done != null) done(t.Result);
            })));
        }

        void QuickBlock(ConnVM c)
        {
            if (c == null || c.Path == null) return;
            SetBlock(c.Path, c.Process, !IsBlockedPath(c.Path), true, null);
        }

        // ============================================================ permission prompts
        readonly Queue<ConnVM> promptQueue = new Queue<ConnVM>();
        readonly HashSet<string> prompted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> sessionAllowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> holdState = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        ConnVM promptCurrent;
        Window promptWin;

        static string PromptKey(ConnVM c) { return c.Path + "|" + (c.RuleTarget ?? c.Ip) + "|" + c.Port; }

        void CheckPrompts()
        {
            if (!settings.AskBeforeAllow) return;
            foreach (var c in conns.Where(c => c.Level == 3 && c.Kind == "OUT" && c.Path != null && !c.Allowed && !c.Blocked).ToList())
            {
                // One prompt per program + destination + port: allowing GitHub doesn't allow anything else.
                string key = PromptKey(c);
                if (sessionAllowed.Contains(key) || !prompted.Add(key)) continue;
                bool windowsTool = c.Path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase);
                string st;
                if (holdState.TryGetValue(c.Path, out st) && (st == "held" || st == "holding") && !windowsTool) { }   // already paused for an earlier prompt
                else if (Engine.IsAdmin && windowsTool)
                {
                    // Never firewall a whole Windows tool (e.g. every PowerShell on the PC) without asking:
                    // only cut this one process's connections while the user decides.
                    holdState[c.Path] = Native.KillConnections(c.Pid) > 0 ? "held" : "noadmin";
                }
                else if (Engine.IsAdmin)
                {
                    holdState[c.Path] = "holding";
                    var path = c.Path;
                    SetBlock(path, c.Process, true, false, ok => { holdState[path] = ok ? "held" : "failed"; UpdatePromptHold(); });
                }
                else holdState[c.Path] = "noadmin";
                promptQueue.Enqueue(c);
            }
            ShowNextPrompt();
        }

        void ShowNextPrompt()
        {
            if (promptCurrent == null && promptQueue.Count > 0)
            {
                promptCurrent = promptQueue.Dequeue();
                if (promptWin == null) CreatePromptWin();
                promptWin.DataContext = promptCurrent;
                UpdatePromptHold();
                promptWin.Show();
                promptWin.UpdateLayout();
                var wa = SystemParameters.WorkArea;
                promptWin.Left = wa.Right - promptWin.ActualWidth;
                promptWin.Top = wa.Bottom - promptWin.ActualHeight;
                promptWin.Activate();
                System.Media.SystemSounds.Exclamation.Play();
            }
            if (promptWin != null)
                ((TextBlock)promptWin.FindName("PQueue")).Text = promptQueue.Count > 0 ? "+" + promptQueue.Count + " more waiting" : "";
        }

        void CreatePromptWin()
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Prompt.xaml"))
                promptWin = (Window)XamlReader.Load(s);
            promptWin.Icon = win.Icon;
            Func<string, Button> B = n => (Button)promptWin.FindName(n);
            ((FrameworkElement)promptWin.FindName("DragArea")).MouseLeftButtonDown += (s, e) => { try { promptWin.DragMove(); } catch { } };
            B("BtnPBlock").Click += (s, e) => Decide("block");
            B("BtnPOnce").Click += (s, e) => Decide("once");
            B("BtnPAlways").Click += (s, e) => Decide("always");
            B("BtnPClose").Click += (s, e) => Decide("later");
            B("BtnPDetails").Click += (s, e) =>
            {
                var c = promptCurrent;
                ShowWindow(); ShowPage("Connections");
                if (c != null && conns.Contains(c)) F<ListBox>("ConnList").SelectedItem = c;
            };
            B("BtnPVt").Click += (s, e) => { if (promptCurrent != null) VirusTotal(promptCurrent); };
            promptWin.Closing += (s, e) => { if (!reallyExit) { e.Cancel = true; Decide("later"); } };
        }

        void UpdatePromptHold()
        {
            if (promptWin == null || promptCurrent == null) return;
            string st; holdState.TryGetValue(promptCurrent.Path, out st);
            string text, glyph; SolidColorBrush fg, bg;
            switch (st)
            {
                case "held": text = "Paused. ConnWatch has cut this app off the internet until you decide."; glyph = "\uE769"; fg = Pal.Ok; bg = Pal.OkBg; break;
                case "holding": text = "Pausing this app's internet access…"; glyph = "\uE895"; fg = Pal.Info; bg = Pal.InfoBg; break;
                case "failed": text = "Couldn't pause it automatically. Press Block to cut it off."; glyph = "\uE7BA"; fg = Pal.Warn; bg = Pal.WarnBg; break;
                default: text = "Still connected. Run ConnWatch as admin to pause apps automatically. Press Block to cut it off now."; glyph = "\uE7BA"; fg = Pal.Warn; bg = Pal.WarnBg; break;
            }
            ((TextBlock)promptWin.FindName("PHoldText")).Text = text;
            ((TextBlock)promptWin.FindName("PHoldText")).Foreground = fg;
            ((TextBlock)promptWin.FindName("PHoldGlyph")).Text = glyph;
            ((TextBlock)promptWin.FindName("PHoldGlyph")).Foreground = fg;
            ((Border)promptWin.FindName("PHoldBox")).Background = bg;
        }

        void Decide(string action)
        {
            var c = promptCurrent;
            if (c == null) return;
            promptCurrent = null;
            promptWin.Hide();
            string st; holdState.TryGetValue(c.Path, out st);
            bool keepHold = false;
            switch (action)
            {
                case "block":
                    if (st != "held") SetBlock(c.Path, c.Process, true, false, null);
                    // The whole program is blocked now, so its other waiting prompts are answered too.
                    var rest = promptQueue.Where(q => !string.Equals(q.Path, c.Path, StringComparison.OrdinalIgnoreCase)).ToList();
                    promptQueue.Clear(); foreach (var q in rest) promptQueue.Enqueue(q);
                    ShowSnack("Blocked " + c.Process + " from the internet", "\uE733", () => SetBlock(c.Path, c.Process, false, true, null));
                    if (tray != null && !win.IsVisible) tray.ShowBalloonTip(4000, "Blocked " + c.Process, "It can no longer reach the internet. Undo in ConnWatch › Settings.", WF.ToolTipIcon.Info);
                    break;
                case "once":
                case "always":
                {
                    sessionAllowed.Add(PromptKey(c));
                    string rule = Settings.MakeRule(c.Path, c.RuleTarget ?? c.Ip, c.Port);
                    if (action == "always" && !settings.AllowRules.Contains(rule, StringComparer.OrdinalIgnoreCase))
                    {
                        settings.AllowRules.Add(rule); SaveSettings(); SyncLists();
                    }
                    // Keep the program paused if other destinations of it are still waiting for an answer.
                    bool morePending = promptQueue.Any(q => string.Equals(q.Path, c.Path, StringComparison.OrdinalIgnoreCase));
                    if (!morePending && (st == "held" || st == "holding" || IsBlockedPath(c.Path))) SetBlock(c.Path, c.Process, false, false, null);
                    keepHold = morePending;
                    if (morePending) ShowSnack("Allowed " + c.Process + " → " + c.RuleTargetText + ". Its other destinations are still waiting.", "\uE73E", null);
                    else ShowSnack((action == "always" ? "Always allowing " : "Allowed ") + c.Process + " → " + c.RuleTargetText + " only", "\uE73E",
                        action == "always" ? (Action)(() => { settings.AllowRules.Remove(rule); SaveSettings(); SyncLists(); wake.Set(); }) : null);
                    break;
                }
                default:   // later: leave it as it is (blocked if it was paused)
                    if (st == "held") ShowSnack(c.Process + " stays blocked until you unblock it", "\uE733", () => SetBlock(c.Path, c.Process, false, true, null));
                    break;
            }
            if (!keepHold) holdState.Remove(c.Path);
            wake.Set();
            ShowNextPrompt();
        }

        // ============================================================ snackbar
        DispatcherTimer snackTimer;
        Action snackUndo;

        void SetupSnack()
        {
            snackTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(7) };
            snackTimer.Tick += (s, e) => { snackTimer.Stop(); F<Border>("Snack").Visibility = Visibility.Collapsed; };
            F<Button>("SnackUndo").Click += (s, e) =>
            {
                snackTimer.Stop(); F<Border>("Snack").Visibility = Visibility.Collapsed;
                var u = snackUndo; snackUndo = null; if (u != null) u();
            };
        }

        void ShowSnack(string text, string glyph, Action undo)
        {
            snackUndo = undo;
            F<TextBlock>("SnackText").Text = text;
            F<TextBlock>("SnackGlyph").Text = glyph;
            F<Button>("SnackUndo").Visibility = undo != null ? Visibility.Visible : Visibility.Collapsed;
            var sn = F<Border>("Snack");
            sn.Visibility = Visibility.Visible;
            sn.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
            snackTimer.Stop(); snackTimer.Start();
        }

        // ============================================================ updates
        UpdateInfo pendingUpdate;
        DateTime lastUpdateCheck = DateTime.MinValue;
        bool updating;

        void SetupUpdates()
        {
            var auto = F<CheckBox>("AutoUpdateToggle");
            auto.IsChecked = settings.AutoUpdate;
            auto.Checked += (s, e) => { settings.AutoUpdate = true; SaveSettings(); if (pendingUpdate != null) InstallUpdate(); };
            auto.Unchecked += (s, e) => { settings.AutoUpdate = false; SaveSettings(); };
            F<Button>("BtnCheckUpdates").Click += (s, e) => CheckUpdates(true);
            F<Button>("BtnUpdateNow").Click += (s, e) => InstallUpdate();
            SetUpdateStatus("You're on version " + Program.Version + ".");

            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
            timer.Tick += (s, e) => { timer.Interval = TimeSpan.FromHours(6); CheckUpdates(false); };
            timer.Start();

            if (Program.Args.Contains("--updated") && tray != null)
                tray.ShowBalloonTip(5000, "ConnWatch updated", "Now running version " + Program.Version + ".", WF.ToolTipIcon.Info);
        }

        void SetUpdateStatus(string text) { F<TextBlock>("UpdateStatus").Text = text; }

        void CheckUpdates(bool manual)
        {
            if (updating) return;
            F<TextBlock>("BtnCheckUpdatesText").Text = "Checking…";
            Task.Run(() => Updater.Check()).ContinueWith(t => disp.BeginInvoke(new Action(() =>
            {
                F<TextBlock>("BtnCheckUpdatesText").Text = "Check for updates";
                lastUpdateCheck = DateTime.Now;
                if (t.IsFaulted)
                {
                    SetUpdateStatus("Version " + Program.Version + ". Couldn't reach GitHub to check for updates (" + t.Exception.GetBaseException().Message + ").");
                    return;
                }
                var info = t.Result;
                if (!Updater.IsNewer(info))
                {
                    SetUpdateStatus("Version " + Program.Version + ". You're up to date (checked " + DateTime.Now.ToString("HH:mm") + ").");
                    if (manual) ShowSnack("ConnWatch is up to date", "\uE73E", null);
                    return;
                }
                pendingUpdate = info;
                SetUpdateStatus("Version " + info.Version.ToString(3) + " is available. You have " + Program.Version + ".");
                F<TextBlock>("UpdateCardTitle").Text = "Update available";
                F<TextBlock>("UpdateCardText").Text = "Version " + info.Version.ToString(3) + " is ready to install.";
                F<Border>("UpdateCard").Visibility = Visibility.Visible;
                if (settings.AutoUpdate) InstallUpdate();
            })));
        }

        void InstallUpdate()
        {
            var info = pendingUpdate;
            if (info == null || updating) return;
            updating = true;
            F<TextBlock>("BtnUpdateNowText").Text = "Installing…";
            F<Button>("BtnUpdateNow").IsEnabled = false;
            SetUpdateStatus("Downloading version " + info.Version.ToString(3) + "…");
            Task.Run(() => Updater.Install(info)).ContinueWith(t => disp.BeginInvoke(new Action(() =>
            {
                if (t.IsFaulted)
                {
                    updating = false;
                    F<TextBlock>("BtnUpdateNowText").Text = "Try again";
                    F<Button>("BtnUpdateNow").IsEnabled = true;
                    SetUpdateStatus("Update failed: " + t.Exception.GetBaseException().Message);
                    return;
                }
                Program.ReleaseInstance();
                var args = "--updated" + (win.IsVisible ? "" : " --tray");
                Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, args) { UseShellExecute = false });
                Exit();
            })));
        }

        void KillApp(ConnVM c)
        {
            if (c == null) return;
            Confirm("End " + c.Process + "?", "This closes the program right away (PID " + c.Pid + "). Unsaved work in it will be lost.", "End process", true, () =>
            {
                try { Process.GetProcessById(c.Pid).Kill(); wake.Set(); }
                catch (Exception ex)
                {
                    ShowMessage("Couldn't end the process", ex.Message + (Engine.IsAdmin ? "" : "\n\nTry again after restarting ConnWatch as admin."));
                }
            });
        }

        // ============================================================ alerts
        void SetupAlerts()
        {
            var list = F<ItemsControl>("AlertsList");
            list.ItemsSource = alerts;
            F<ItemsControl>("RecentList").ItemsSource = recent;
            list.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button;
                if (b == null) return;
                var a = b.DataContext as AlertVM;
                if (a == null) return;
                switch (b.CommandParameter as string)
                {
                    case "dismiss": alerts.Remove(a); SaveAlerts(); RefreshAlertsUi(); break;
                    case "folder": OpenFolder(a.Rec.Path); break;
                    case "vt": try { Process.Start("https://www.virustotal.com/gui/file/" + a.Sha); } catch { } break;
                }
            }));
            F<Button>("BtnClearAlerts").Click += (s, e) =>
            {
                if (alerts.Count == 0) return;
                Confirm("Clear all alerts?", "This removes " + alerts.Count + " alert(s) from the list. The log files are kept.", "Clear", false, () =>
                {
                    alerts.Clear(); SaveAlerts(); RefreshAlertsUi();
                });
            };
            RoutedEventHandler openData = (s, e) => { Directory.CreateDirectory(Store.Dir); Process.Start("explorer.exe", "\"" + Store.Dir + "\""); };
            F<Button>("BtnOpenData").Click += openData;
            F<Button>("BtnOpenData2").Click += openData;
        }

        void AddAlert(AlertRecord rec, string notifyTitle, string notifyText)
        {
            alerts.Insert(0, new AlertVM(rec));
            while (alerts.Count > 300) alerts.RemoveAt(alerts.Count - 1);
            if (currentPage != "Alerts" || !win.IsVisible) unread++;
            SaveAlerts();
            RefreshAlertsUi();
            Store.Append("alerts.log", "[" + DateTime.Now.ToString("s") + "] " + rec.Title + "\r\n    " + (rec.Reasons ?? "").Replace("\n", "\r\n    ") +
                "\r\n    " + (rec.Detail ?? "").Replace("\n", "\r\n    ") + (rec.Sha256 != null ? "\r\n    SHA256 " + rec.Sha256 : ""), null);
            bool promptShown = settings.AskBeforeAllow && rec.Kind == "connection";   // the permission popup is the notification
            if (settings.Notify && tray != null && !promptShown)
            {
                var t = notifyTitle.Length > 60 ? notifyTitle.Substring(0, 60) + "…" : notifyTitle;
                var x = notifyText.Length > 200 ? notifyText.Substring(0, 200) + "…" : notifyText;
                tray.ShowBalloonTip(8000, t, x, WF.ToolTipIcon.Warning);
            }
        }

        void SaveAlerts() { Store.Save("alerts.json", alerts.Select(a => a.Rec).ToList()); }

        void RefreshAlertsUi()
        {
            recent.Clear();
            foreach (var a in alerts.Take(4)) recent.Add(a);
            F<StackPanel>("RecentEmpty").Visibility = alerts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            F<StackPanel>("AlertsEmpty").Visibility = alerts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            F<Border>("AlertBadge").Visibility = unread > 0 ? Visibility.Visible : Visibility.Collapsed;
            F<TextBlock>("AlertBadgeText").Text = unread > 99 ? "99+" : unread.ToString();
            if (tray != null) tray.Text = unread > 0 ? "ConnWatch: " + unread + " new alert(s)" : "ConnWatch: watching";
        }

        // ============================================================ startup page
        void SetupStartup()
        {
            startupView = (ListCollectionView)CollectionViewSource.GetDefaultView(startup);
            startupView.Filter = o =>
            {
                var p = (PersistVM)o;
                if (p.IsSystem && !p.Changed && !settings.ShowSystemStartup) return false;
                var q = F<TextBox>("StartupSearch").Text.Trim();
                if (q.Length == 0) return true;
                return (p.Name + " " + p.Value + " " + p.Kind).IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
            };
            F<ListBox>("StartupList").ItemsSource = startupView;
            F<TextBox>("StartupSearch").TextChanged += (s, e) => startupView.Refresh();
            var t = F<CheckBox>("ShowSystemToggle");
            t.IsChecked = settings.ShowSystemStartup;
            t.Checked += (s, e) => { settings.ShowSystemStartup = true; SaveSettings(); startupView.Refresh(); };
            t.Unchecked += (s, e) => { settings.ShowSystemStartup = false; SaveSettings(); startupView.Refresh(); };
            F<Button>("BtnAccept").Click += (s, e) =>
                Confirm("Mark all startup changes as reviewed?",
                    "The current " + pendingStartup + " changed item(s) become your new baseline. Only do this if you recognise them.", "Mark reviewed", false, () =>
                    {
                        var eng = engine;
                        if (eng == null) return;
                        Task.Run(() => { eng.AcceptBaseline(); persistNow = true; wake.Set(); });
                    });
        }

        // ============================================================ settings page
        void SetupSettings()
        {
            var iv = F<Slider>("IntervalSlider");
            var th = F<Slider>("ThresholdSlider");
            iv.Value = settings.Interval; th.Value = settings.AlertScore;
            F<TextBlock>("IntervalText").Text = settings.Interval + " s";
            F<TextBlock>("ThresholdText").Text = settings.AlertScore.ToString();
            iv.ValueChanged += (s, e) => { settings.Interval = (int)iv.Value; F<TextBlock>("IntervalText").Text = settings.Interval + " s"; SaveSettings(); UpdateStatus(); };
            th.ValueChanged += (s, e) => { settings.AlertScore = (int)th.Value; F<TextBlock>("ThresholdText").Text = settings.AlertScore.ToString(); SaveSettings(); };

            Bind("NotifyToggle", settings.Notify, v => settings.Notify = v);
            Bind("AskToggle", settings.AskBeforeAllow, v => { settings.AskBeforeAllow = v; if (v) CheckPrompts(); });
            F<Border>("AskAdminNote").Visibility = Engine.IsAdmin ? Visibility.Collapsed : Visibility.Visible;
            Bind("TrayToggle", settings.MinimizeToTray, v => settings.MinimizeToTray = v);
            Bind("AutostartToggle", settings.StartWithWindows, v => { settings.StartWithWindows = v; ApplyAutostart(); });
            ApplyAutostart();

            F<ItemsControl>("WatchList").ItemsSource = watchItems;
            F<ItemsControl>("AllowList").ItemsSource = allowItems;
            F<ItemsControl>("BlockList").ItemsSource = blockItems;
            F<ItemsControl>("RuleList").ItemsSource = ruleItems;
            SyncLists();
            F<ItemsControl>("RuleList").AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button; if (b == null) return;
                var rule = b.DataContext as string;
                settings.AllowRules.Remove(rule); SaveSettings(); SyncLists(); wake.Set();
                // Forget earlier answers for this destination so it asks again next time.
                string rp, rt; int rport;
                if (Settings.ParseRule(rule, out rp, out rt, out rport))
                {
                    string k = rp + "|" + rt + "|" + rport;
                    prompted.Remove(k); sessionAllowed.Remove(k);
                }
            }));

            F<ItemsControl>("WatchList").AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button; if (b == null) return;
                settings.WatchPaths.Remove(b.DataContext as string); SaveSettings(); SyncLists(); wake.Set();
            }));
            F<ItemsControl>("AllowList").AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button; if (b == null) return;
                settings.AllowPaths.Remove(b.DataContext as string); SaveSettings(); SyncLists(); wake.Set();
            }));
            F<ItemsControl>("BlockList").AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                var b = e.OriginalSource as Button; if (b == null) return;
                var path = b.DataContext as string;
                SetBlock(path, System.IO.Path.GetFileName(path), false, true, null);
            }));

            F<Button>("BtnAddWatch").Click += (s, e) =>
            {
                using (var dlg = new WF.FolderBrowserDialog { Description = "Choose a folder to watch closely", ShowNewFolderButton = false })
                {
                    if (dlg.ShowDialog() == WF.DialogResult.OK && !settings.WatchPaths.Contains(dlg.SelectedPath, StringComparer.OrdinalIgnoreCase))
                    {
                        settings.WatchPaths.Add(dlg.SelectedPath); SaveSettings(); SyncLists(); wake.Set();
                    }
                }
            };
            F<TextBlock>("AboutText").Text = "ConnWatch " + Program.Version + "  ·  " + (Engine.IsAdmin ? "running as administrator" : "running without admin rights") + "  ·  data in " + Store.Dir;
        }

        void Bind(string name, bool initial, Action<bool> set)
        {
            var cb = F<CheckBox>(name);
            cb.IsChecked = initial;
            cb.Checked += (s, e) => { set(true); SaveSettings(); };
            cb.Unchecked += (s, e) => { set(false); SaveSettings(); };
        }

        void SyncLists()
        {
            Sync(watchItems, settings.WatchPaths);
            Sync(allowItems, settings.AllowPaths);
            Sync(blockItems, settings.BlockedPaths);
            Sync(ruleItems, settings.AllowRules);
            F<TextBlock>("RuleEmpty").Visibility = ruleItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            F<TextBlock>("AllowEmpty").Visibility = allowItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            F<TextBlock>("BlockEmpty").Visibility = blockItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        static void Sync(ObservableCollection<string> col, List<string> src) { col.Clear(); foreach (var s in src) col.Add(s); }

        void SaveSettings() { Store.Save("settings.json", settings); }

        void ApplyAutostart()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (settings.StartWithWindows) k.SetValue("ConnWatch", "\"" + Assembly.GetExecutingAssembly().Location + "\" --tray");
                    else if (k.GetValue("ConnWatch") != null) k.DeleteValue("ConnWatch");
                }
            }
            catch { }
        }

        // ============================================================ tray
        void SetupTray()
        {
            try
            {
                SD.Icon icon;
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("icon.ico")) icon = new SD.Icon(s, 16, 16);
                tray = new WF.NotifyIcon { Icon = icon, Text = "ConnWatch: watching", Visible = true };
                var menu = new WF.ContextMenuStrip();
                menu.Items.Add("Open ConnWatch", null, (s, e) => disp.BeginInvoke(new Action(ShowWindow)));
                var pause = new WF.ToolStripMenuItem("Pause monitoring");
                pause.Click += (s, e) => disp.BeginInvoke(new Action(() => { F<CheckBox>("MonitorToggle").IsChecked = !monitoring; }));
                menu.Items.Add(pause);
                menu.Opening += (s, e) => pause.Text = monitoring ? "Pause monitoring" : "Resume monitoring";
                menu.Items.Add(new WF.ToolStripSeparator());
                menu.Items.Add("Exit", null, (s, e) => disp.BeginInvoke(new Action(Exit)));
                tray.ContextMenuStrip = menu;
                tray.DoubleClick += (s, e) => disp.BeginInvoke(new Action(ShowWindow));
                tray.BalloonTipClicked += (s, e) => disp.BeginInvoke(new Action(() => { ShowWindow(); ShowPage("Alerts"); }));
            }
            catch { tray = null; }
        }

        // ============================================================ dialog
        void SetupDialog()
        {
            F<Button>("DialogCancel").Click += (s, e) => F<Grid>("DialogOverlay").Visibility = Visibility.Collapsed;
            F<Button>("DialogOk").Click += (s, e) =>
            {
                F<Grid>("DialogOverlay").Visibility = Visibility.Collapsed;
                var a = dialogOk; dialogOk = null;
                if (a != null) a();
            };
        }

        void Confirm(string title, string text, string ok, bool danger, Action onOk)
        {
            F<TextBlock>("DialogTitle").Text = title;
            F<TextBlock>("DialogText").Text = text;
            var b = F<Button>("DialogOk");
            b.Content = ok;
            b.Style = (Style)win.FindResource(danger ? "BtnDanger" : "BtnPrimary");
            F<Button>("DialogCancel").Visibility = Visibility.Visible;
            dialogOk = onOk;
            var ov = F<Grid>("DialogOverlay");
            ov.Visibility = Visibility.Visible;
            ov.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160)));
        }

        void ShowMessage(string title, string text)
        {
            Confirm(title, text, "OK", false, null);
            F<Button>("DialogCancel").Visibility = Visibility.Collapsed;
        }

        // ============================================================ visuals
        void Tick()
        {
            UpdateStatus();
            foreach (var a in recent) a.Tick();
        }

        void UpdateStatus()
        {
            string text; SolidColorBrush fg, bg;
            if (!monitoring) { text = "Paused"; fg = Pal.Muted; bg = Pal.MutedBg; }
            else if (!firstScanDone) { text = "Starting up"; fg = Pal.Info; bg = Pal.InfoBg; }
            else if (flaggedNow > 0) { text = flaggedNow + " suspicious connection" + (flaggedNow == 1 ? "" : "s"); fg = Pal.Danger; bg = Pal.DangerBg; }
            else if (pendingStartup > 0) { text = "Startup changes to review"; fg = Pal.Warn; bg = Pal.WarnBg; }
            else { text = "Protected  ·  live"; fg = Pal.Ok; bg = Pal.OkBg; }
            F<TextBlock>("StatusText").Text = text;
            F<TextBlock>("StatusText").Foreground = fg;
            F<Ellipse>("StatusDot").Fill = fg;
            F<Ellipse>("StatusPulse").Fill = fg;
            F<Border>("StatusChip").Background = bg;
            var ago = lastScan == DateTime.MinValue ? "first scan…" : Math.Max(0, (int)(DateTime.Now - lastScan).TotalSeconds) + "s ago";
            F<TextBlock>("MonitorSub").Text = monitoring ? "Every " + settings.Interval + "s · " + ago : "Paused";
        }

        void UpdateHero()
        {
            string title, sub, glyph, btn = null; Color c;
            if (!monitoring) { c = Color.FromRgb(0x8E, 0x98, 0xAC); glyph = "\uE769"; title = "Monitoring is paused"; sub = "Turn live monitoring back on to keep watching your connections."; }
            else if (!firstScanDone) { c = Color.FromRgb(0x86, 0xA8, 0xFF); glyph = "\uE895"; title = "Starting up…"; sub = "Running the first scan of your network connections."; }
            else if (flaggedNow > 0)
            {
                c = Color.FromRgb(0xFF, 0x6B, 0x78); glyph = "\uE7BA"; btn = "Review now";
                title = flaggedNow + " suspicious connection" + (flaggedNow == 1 ? "" : "s");
                sub = "Something on this PC is acting like malware. Open it to see why and decide what to do.";
            }
            else if (pendingStartup > 0)
            {
                c = Color.FromRgb(0xFF, 0xC0, 0x61); glyph = "\uE945"; btn = "Review startup";
                title = pendingStartup + " startup change" + (pendingStartup == 1 ? "" : "s") + " to review";
                sub = "Something was added to or changed in the list of programs that start with Windows.";
            }
            else
            {
                c = Color.FromRgb(0x4A, 0xDE, 0x9F); glyph = "\uEA18"; title = "All clear";
                sub = "Watching " + totalOut + " connections from " + appsOut + " apps. Nothing suspicious right now." +
                      (reviewNow > 0 ? "  " + reviewNow + " minor item(s) worth a look." : "");
            }
            F<TextBlock>("HeroTitle").Text = title;
            F<TextBlock>("HeroSub").Text = sub;
            F<TextBlock>("HeroGlyph").Text = glyph;
            F<TextBlock>("HeroGlyph").Foreground = new SolidColorBrush(c);
            F<Ellipse>("HeroRing").Stroke = new SolidColorBrush(c);
            F<Border>("HeroCircle").Background = new SolidColorBrush(Color.FromArgb(0x2E, c.R, c.G, c.B));
            var g = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            g.GradientStops.Add(new GradientStop(Color.FromArgb(0x38, c.R, c.G, c.B), 0));
            g.GradientStops.Add(new GradientStop(Color.FromArgb(0x10, 0x14, 0x19, 0x22), 0.7));
            F<Border>("Hero").Background = g;
            var hb = F<Button>("BtnHero");
            hb.Visibility = btn == null ? Visibility.Collapsed : Visibility.Visible;
            if (btn != null) F<TextBlock>("BtnHeroText").Text = btn;
        }

        void DrawChart()
        {
            var canvas = F<Canvas>("Chart");
            double w = canvas.ActualWidth, h = canvas.ActualHeight;
            if (w < 20 || h < 20 || samples.Count == 0) return;
            double peak = samples.Max();
            double max = Math.Max(10, Math.Ceiling(peak * 1.25 / 10) * 10);
            const int n = 60;
            var pts = new PointCollection();
            for (int i = 0; i < samples.Count; i++)
            {
                double x = w * (i + n - samples.Count) / (double)(n - 1);
                double y = h - 4 - (samples[i] / max) * (h - 12);
                pts.Add(new Point(x, y));
            }
            if (pts.Count == 1) pts.Insert(0, new Point(0, pts[0].Y));
            F<Polyline>("ChartLine").Points = pts;
            var fill = new PointCollection(pts);
            fill.Add(new Point(pts[pts.Count - 1].X, h));
            fill.Add(new Point(pts[0].X, h));
            F<Polygon>("ChartFill").Points = fill;
            var dot = F<Ellipse>("ChartDot");
            dot.Visibility = Visibility.Visible;
            Canvas.SetLeft(dot, pts[pts.Count - 1].X - 5);
            Canvas.SetTop(dot, pts[pts.Count - 1].Y - 5);
            F<TextBlock>("ChartMax").Text = max.ToString("0");
            F<TextBlock>("ChartNow").Text = totalOut.ToString();
        }
    }
}
