using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;

namespace Latchport
{
    internal static class Appearance
    {
        private static readonly string Profile = Path.Combine(
            Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Latchport");
        private const string Preference = "appearance.txt";
        public static bool IsLight { get; private set; }
        public static event Action Changed;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern bool MoveFileEx(string source, string destination, uint flags);

        private static bool Preferred()
        {
            try {
                string value = File.ReadAllText(Path.Combine(Profile, Preference)).Trim();
                if (value == "light" || value == "dark") return value == "light";
            } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return !Object.Equals(Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1), 0);
        }

        private static ResourceDictionary Palette(bool light)
        {
            return (ResourceDictionary)Program.LoadXaml(light ? "Light.xaml" : "Dark.xaml");
        }

        public static void Initialize(Application app)
        {
            IsLight = Preferred();
            app.Resources.MergedDictionaries.Add(Palette(IsLight));
            app.Activated += delegate { Apply(Preferred()); };
            Directory.CreateDirectory(Profile);
            var changes = new FileSystemWatcher(Profile, Preference);
            FileSystemEventHandler reload = delegate {
                if (!app.Dispatcher.HasShutdownStarted)
                    app.Dispatcher.BeginInvoke(new Action(delegate { Apply(Preferred()); }));
            };
            changes.Created += reload;
            changes.Changed += reload;
            changes.Renamed += delegate(object sender, RenamedEventArgs e) { reload(sender, e); };
            changes.EnableRaisingEvents = true;
            app.Exit += delegate { changes.Dispose(); };
        }

        public static void Toggle()
        {
            bool light = !IsLight;
            string temp = Path.Combine(Profile, Guid.NewGuid().ToString("N") + ".tmp");
            try {
                File.WriteAllText(temp, light ? "light" : "dark");
                // Atomic replacement also notifies the other open Latchport windows.
                if (!MoveFileEx(temp, Path.Combine(Profile, Preference), 9))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            } finally { File.Delete(temp); }
            Apply(light);
        }

        private static void Apply(bool light)
        {
            if (light == IsLight) return;
            var app = Application.Current;
            app.Resources.MergedDictionaries[0] = Palette(light);
            IsLight = light;
            foreach (Window open in app.Windows) SetTitle(open);
            if (Changed != null) Changed();
        }

        public static void AttachTitle(Window window)
        {
            window.SourceInitialized += delegate { SetTitle(window); };
        }

        private static void SetTitle(Window window)
        {
            IntPtr handle = new WindowInteropHelper(window).Handle;
            if (handle == IntPtr.Zero) return;
            int dark = IsLight ? 0 : 1;
            DwmSetWindowAttribute(handle, 20, ref dark, sizeof(int));
            // Windows 11 accepts COLORREF for the caption. Older DWM versions use the mode above.
            int caption = IsLight ? 0xF6F5F1 : 0x1D1912;
            DwmSetWindowAttribute(handle, 35, ref caption, sizeof(int));
            int ink = IsLight ? 0x31281A : 0xF3F0EA;
            DwmSetWindowAttribute(handle, 36, ref ink, sizeof(int));
        }
    }
}
