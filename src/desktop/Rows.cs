using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using Message = System.Collections.Generic.Dictionary<string, object>;

namespace Latchport
{
    internal class FileRow : INotifyPropertyChanged
    {
        private long size;
        public event PropertyChangedEventHandler PropertyChanged;
        public string Name { get; set; }
        public string FullPath { get; set; }
        public bool Directory { get; set; }
        public long Size {
            get { return size; }
            set {
                if (size == value) return;
                size = value;
                if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs("SizeText"));
            }
        }
        public string Kind {
            get {
                if (Directory) return "文件夹";
                string ext = Path.GetExtension(Name).TrimStart('.');
                return ext.Length > 0 && ext.Length <= 7 ? ext.ToUpperInvariant() : "文件";
            }
        }
        public string SizeText { get { return Directory ? "—" : FormatBytes(Size); } }
        public string Icon { get { return Directory ? "\uE8B7" : "\uE7C3"; } }
        public string Hint { get { return FullPath ?? Name; } }

        public static string FormatBytes(double number)
        {
            string[] units = { "B", "KiB", "MiB", "GiB", "TiB" };
            int unit = 0;
            while (number >= 1024 && unit < units.Length-1) { number /= 1024; unit++; }
            return number.ToString(unit == 0 ? "0" : "0.#", CultureInfo.InvariantCulture) + " " + units[unit];
        }
        public override string ToString() { return Name; }
    }

    internal sealed class JobRow : INotifyPropertyChanged
    {
        private Message values;
        public JobRow(Message values) { this.values = values; }
        private string Text(string key) { return Convert.ToString(values[key]); }
        public bool Upload { get { return Text("direction") == "upload"; } }
        public string Id { get { return Text("id"); } }
        public string Name { get { return Text("name"); } }
        public string State { get { return Text("state"); } }
        public string DirectionText { get { return Upload ? "↑  上传" : "↓  下载"; } }
        public double Percent {
            get {
                double total = Convert.ToDouble(values["size"]);
                return State == "done" ? 100 : total > 0 ? 100*Convert.ToDouble(values["current"])/total : 0;
            }
        }
        public string PercentText { get { return Percent.ToString("0") + "%"; } }
        public string SpeedText {
            get { double speed = Convert.ToDouble(values["speed"]); return speed > 0 && State == "running" ? FileRow.FormatBytes(speed) + "/s" : "—"; }
        }
        public string StatusText {
            get {
                switch (State) {
                    case "running": return Percent >= 100 ? "正在校验" : "传输中";
                    case "waiting": return "等待中";
                    case "done": return "已完成";
                    case "failed": return "失败 · " + Text("error");
                    case "paused": return "已暂停";
                    case "pausing": return "正在暂停";
                    case "cancelled": return "已取消";
                    case "cancelling": return "正在取消";
                    default: return State;
                }
            }
        }
        public string Hint { get { return StatusText + "  ·  " + Text("local"); } }
        public event PropertyChangedEventHandler PropertyChanged;
        public void Update(Message changed) {
            bool detailsChanged = Text("state") != Convert.ToString(changed["state"])
                || Text("id") != Convert.ToString(changed["id"])
                || Text("name") != Convert.ToString(changed["name"])
                || Text("local") != Convert.ToString(changed["local"])
                || Text("direction") != Convert.ToString(changed["direction"])
                || Text("error") != Convert.ToString(changed["error"])
                || !Object.Equals(values["size"], changed["size"]);
            bool progressChanged = !Object.Equals(values["current"], changed["current"]);
            bool speedChanged = !Object.Equals(values["speed"], changed["speed"]);
            bool wasVerifying = Percent >= 100;
            values = changed;
            var notify = PropertyChanged;
            if (notify == null) return;
            if (detailsChanged) {
                notify(this, new PropertyChangedEventArgs(null));
                return;
            }
            if (progressChanged) {
                notify(this, new PropertyChangedEventArgs("Percent"));
                notify(this, new PropertyChangedEventArgs("PercentText"));
                if (wasVerifying != (Percent >= 100)) {
                    notify(this, new PropertyChangedEventArgs("StatusText"));
                    notify(this, new PropertyChangedEventArgs("Hint"));
                }
            }
            if (speedChanged) notify(this, new PropertyChangedEventArgs("SpeedText"));
        }
        public override string ToString() { return Name; }
    }
}
