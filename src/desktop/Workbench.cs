using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using Message = System.Collections.Generic.Dictionary<string, object>;

namespace Latchport
{
    internal static class Program
    {
        internal static object LoadXaml(string name)
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
                return XamlReader.Load(stream);
        }
        [STAThread]
        public static void Main()
        {
            try {
                var app = new Application();
                Appearance.Initialize(app);
                app.Resources.MergedDictionaries.Add((ResourceDictionary)LoadXaml("Theme.xaml"));
                var window = (Window)LoadXaml("Main.xaml");
                var workbench = new Workbench(window);
                Appearance.AttachTitle(window);
                app.Run(window);
                GC.KeepAlive(workbench);
            } catch (Exception e) {
                MessageBox.Show(e.GetBaseException().Message, "Latchport 启动失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    internal sealed partial class Workbench
    {
        private readonly Window window;
        private readonly ListView localFiles, remoteFiles, jobs;
        private readonly ObservableCollection<JobRow> queue = new ObservableCollection<JobRow>();
        private readonly Dictionary<string,JobRow> byId = new Dictionary<string,JobRow>();
        private EnginePipe engine;
        private bool connected, isAdmin, keyLogin, busy, signingIn, closing, refreshPending;
        private bool refreshing, refreshAgain, localRefreshPending, localRefreshAgain;
        private string account = "", folder = "", publicCa = "", endpoint = "";
        private int session;
        private T Get<T>(string name) where T : FrameworkElement { return (T)window.FindName(name); }
        private Button Button(string name) { return Get<Button>(name); }
        private void Click(string name, Action action) { Button(name).Click += delegate { action(); }; }
        private void Show(string name, bool show) { Get<FrameworkElement>(name).Visibility = show ? Visibility.Visible : Visibility.Collapsed; }
        private void Label(string name, string text) { Get<TextBlock>(name).Text = text; }

        public Workbench(Window window)
        {
            this.window = window;
            localFiles = Get<ListView>("LocalFiles"); remoteFiles = Get<ListView>("RemoteFiles"); jobs = Get<ListView>("Jobs");
            jobs.ItemsSource = queue;
            window.Width = Math.Min(window.Width, SystemParameters.WorkArea.Width-18);
            window.Height = Math.Min(window.Height, SystemParameters.WorkArea.Height-18);
            AttachBrowserEvents();
            Click("ThemeSwitch", delegate {
                try { Appearance.Toggle(); }
                catch (Exception e) { Notice("无法保存外观设置。" + e.Message, true); }
            });
            Appearance.Changed += UpdateThemeSwitch;
            UpdateThemeSwitch();
            Click("NewWindow", delegate { Process.Start(Assembly.GetExecutingAssembly().Location); });
            Click("Settings", delegate { Guard(ShowSettings); });
            Click("Rates", delegate { Guard(ShowRates); });
            Click("Identity", DeviceMenu);
            Click("Login", delegate { Guard(delegate { return Authenticate("login"); }); });
            Click("Register", delegate { Guard(delegate { return Authenticate("register"); }); });
            Click("KeyLogin", delegate { Guard(delegate { return Authenticate("keyLogin"); }); });
            Click("SessionButton", delegate { Guard(Connect); });
            Click("RefreshLocal", RefreshLocal);
            Click("RefreshRemote", delegate { Guard(RefreshRemote); });
            Click("Pause", delegate { JobAction("pause"); });
            Click("Resume", delegate { JobAction("resume"); });
            Click("CancelJob", delegate { JobAction("cancel"); });
            Click("ClearDone", delegate {
                foreach (JobRow row in queue.Where(j => j.State=="done" || j.State=="cancelled").ToList()) {
                    byId.Remove(row.Id); queue.Remove(row);
                }
                UpdateQueue();
            });
            jobs.SelectionChanged += delegate { UpdateButtons(); };
            Get<PasswordBox>("Password").KeyDown += delegate(object sender, KeyEventArgs e) {
                if (e.Key == Key.Enter) { e.Handled = true; Guard(delegate { return Authenticate("login"); }); }
            };
            window.Loaded += delegate {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                Browse(Directory.Exists(desktop) ? desktop : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
                Guard(Connect);
            };
            window.Closed += delegate {
                closing = true;
                CancelBrowsing();
                Appearance.Changed -= UpdateThemeSwitch;
                if (engine != null) engine.Dispose();
            };
            UpdateButtons();
        }

        private void UpdateThemeSwitch()
        {
            bool light = Appearance.IsLight;
            string action = light ? "切换到深色主题" : "切换到浅色主题";
            Label("ThemeGlyph", light ? "\uE708" : "\uE706");
            var button = Button("ThemeSwitch");
            button.ToolTip = action;
            System.Windows.Automation.AutomationProperties.SetName(button, action);
        }

        private void Notice(string text, bool error = false)
        {
            var notice = Get<TextBlock>("Notice"); notice.Text = text; notice.ToolTip = text;
            notice.SetResourceReference(TextBlock.ForegroundProperty, error ? "Error" : "Muted");
        }

        private async void Guard(Func<Task> action)
        {
            try { await action(); }
            catch (Exception e) { if (!closing) Notice(e.Message, true); }
        }

        private Task<object> Send(string op, object args = null)
        {
            if (engine == null) throw new IOException("传输引擎尚未启动，请重新连接");
            return engine.Send(op, args);
        }

        private void StartEngine()
        {
            if (engine != null) return;
            engine = new EnginePipe(window.Dispatcher);
            engine.Updated += OnUpdate;
            engine.Stopped += delegate(string reason) {
                engine = null;
                if (!closing) { ResetSession(); Notice(reason, true); }
            };
        }

        private void ResetSession()
        {
            session++; connected = isAdmin = keyLogin = refreshPending = refreshing = refreshAgain = false;
            account = publicCa = endpoint = "";
            queue.Clear(); byId.Clear(); remoteFiles.ItemsSource = null;
            Get<PasswordBox>("Password").Clear();
            Label("TlsLabel","未连接"); Label("Endpoint","未连接"); Label("RemoteCount","尚未登录");
            Label("SessionAccount","尚未登录");
            Get<System.Windows.Shapes.Ellipse>("ConnectionLight").SetResourceReference(System.Windows.Shapes.Shape.FillProperty, "ScrollThumb");
            UpdateQueue();
        }

        private async Task Connect()
        {
            if (busy) return;
            busy = true;
            ResetSession(); UpdateButtons();
            try {
                StartEngine(); Notice("正在验证服务器身份…");
                var reply = (Message)await Send("connect");
                connected = true; isAdmin = Convert.ToBoolean(reply["admin"]);
                endpoint = (string)reply["endpoint"]; publicCa = (string)reply["ca"];
                string mode = (string)reply["mode"];
                Label("Endpoint",endpoint); Get<TextBlock>("Endpoint").ToolTip = endpoint;
                Label("ModeLabel", mode=="lan" ? "局域网服务" : mode=="remote" ? "远端连接" : "本机服务");
                Label("TlsLabel","TLS 1.3  ·  已验证");
                Get<System.Windows.Shapes.Ellipse>("ConnectionLight").SetResourceReference(System.Windows.Shapes.Shape.FillProperty, "Accent");
                Notice("已验证服务器证书，请登录或注册账号。");
                Get<TextBox>("AccountName").Focus();
            } finally { busy = false; UpdateButtons(); }
        }

        private async Task Authenticate(string op)
        {
            if (busy || !connected || account.Length != 0) return;
            string name = Get<TextBox>("AccountName").Text.Trim();
            var password = Get<PasswordBox>("Password");
            if (name.Length == 0) { Notice("请输入账号。", true); Get<TextBox>("AccountName").Focus(); return; }
            busy = signingIn = true; UpdateButtons();
            try {
                Notice(op=="register" ? "正在注册账号…" : "正在验证身份…");
                var reply = (Message)await Send(op, new {name=name, password=op=="keyLogin" ? "" : password.Password});
                account = (string)reply["name"]; keyLogin = Convert.ToBoolean(reply["keyLogin"]);
                Label("SessionAccount",account);
                password.Clear();
                Label("RemotePath","私有空间   /   " + account);
                UpdateButtons();
                await RefreshRemote();
                Notice("已登录 " + account + (queue.Count>0 ? "，可在队列继续未完成的任务。" : "。"));
            } finally { busy = signingIn = false; UpdateButtons(); }
        }

        private async Task RefreshRemote()
        {
            if (account.Length == 0) return;
            if (refreshing) { refreshAgain = true; return; }
            int generation = session;
            refreshing = true;
            UpdateButtons();
            try {
                do {
                    refreshAgain = false;
                    var result = (IEnumerable)await Send("files");
                    if (generation != session || closing) return;
                    var rows = result.Cast<Message>().Select(m => new FileRow {
                        Name=(string)m["name"], Size=Convert.ToInt64(m["size"])
                    }).ToList();
                    UpdateFileList(remoteFiles, rows, true);
                    Show("RemoteEmpty",rows.Count == 0);
                    UpdateFileCounts();
                } while (refreshAgain);
            } finally {
                if (generation == session) { refreshing = false; UpdateButtons(); }
            }
        }

        private void OnUpdate(Message message)
        {
            if (closing) return;
            switch ((string)message["event"]) {
                case "job":
                    if (!signingIn && account.Length==0) break;
                    var values = (Message)message["data"]; JobRow row;
                    bool stateChanged;
                    if (byId.TryGetValue((string)values["id"],out row)) {
                        stateChanged = row.State != (string)values["state"];
                        row.Update(values);
                    } else {
                        row = new JobRow(values); byId[row.Id] = row; queue.Add(row);
                        stateChanged = true;
                    }
                    if (stateChanged) UpdateQueue();
                    if (row.State=="failed") Notice(row.Name + "  ·  " + row.StatusText, true);
                    break;
                case "filesChanged":
                    if ((string)message["direction"]=="download") {
                      if (browseCancellation != null) localRefreshAgain = true;
                      else if (!localRefreshPending) {
                        localRefreshPending = true;
                        string currentFolder = folder;
                        Guard(async delegate {
                            await Task.Delay(100);
                            localRefreshPending = false;
                            if (!closing && currentFolder == folder) RefreshLocal();
                        });
                      }
                    }
                    else if (!refreshPending && account.Length!=0) {
                        refreshPending=true;
                        Guard(async delegate {
                            int generation=session;
                            await Task.Delay(90);
                            if (generation!=session || closing) return;
                            refreshPending=false; await RefreshRemote();
                        });
                    }
                    break;
                case "offline":
                    ResetSession(); Notice("连接已断开。重新登录后可继续未完成的任务。",true);
                    break;
            }
        }

        private void UpdateQueue()
        {
            int active=queue.Count(j=>j.State=="running"), waiting=queue.Count(j=>j.State=="waiting");
            Label("QueueCount", active + " 项传输中   ·   " + waiting + " 项等待   ·   共 " + queue.Count + " 项");
            Get<TextBlock>("QueueCount").ToolTip = Get<TextBlock>("QueueCount").Text;
            Show("QueueEmpty", queue.Count==0);
            UpdateButtons();
        }

        private void UpdateButtons()
        {
            bool signedIn = account.Length>0;
            Show("LoginPanel",!signedIn); Show("RemotePanel",signedIn);
            Show("Rates",isAdmin); Show("Identity",signedIn);
            Button("SessionButton").Content = signedIn ? "退出登录" : "重新连接";
            Button("SessionButton").IsEnabled = !busy;
            foreach (var name in new[]{"Login","Register","KeyLogin"}) Button(name).IsEnabled = connected && !busy;
            Button("Settings").IsEnabled=!busy;
            Button("RefreshLocal").IsEnabled=folder.Length>0 && !navigating;
            Button("RefreshRemote").IsEnabled=signedIn && !busy && !refreshing;
            Button("RefreshRemote").Content=refreshing ? "读取中…" : "刷新";
            Button("Upload").IsEnabled=signedIn && !navigating && localFiles.SelectedItems.Cast<FileRow>().Any(r=>!r.Directory);
            Button("Download").IsEnabled=signedIn && !navigating && remoteFiles.SelectedItems.Count>0;
            var job=jobs.SelectedItem as JobRow;
            string state=job==null ? "" : job.State;
            Button("Pause").IsEnabled=state=="waiting" || state=="running";
            Button("Resume").IsEnabled=state=="paused" || state=="failed";
            Button("CancelJob").IsEnabled=state=="waiting" || state=="running" || state=="paused" || state=="failed";
            Button("ClearDone").IsEnabled=queue.Any(j=>j.State=="done" || j.State=="cancelled");
        }

        private void JobAction(string op)
        {
            var row=jobs.SelectedItem as JobRow;
            if (row != null) Guard(async delegate { await Send(op,new {id=row.Id}); });
        }
    }
}
