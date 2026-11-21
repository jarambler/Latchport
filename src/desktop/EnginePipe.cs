using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Threading;
using Message = System.Collections.Generic.Dictionary<string, object>;

namespace Latchport
{
    internal sealed class EnginePipe : IDisposable
    {
        private readonly Process process;
        private readonly StreamWriter input;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer();
        private readonly Dictionary<int, TaskCompletionSource<object>> pending = new Dictionary<int, TaskCompletionSource<object>>();
        private readonly Dispatcher dispatcher;
        private int sequence;
        private bool closed;
        public event Action<Message> Updated;
        public event Action<string> Stopped;

        public EnginePipe(Dispatcher dispatcher)
        {
            this.dispatcher = dispatcher;
            string executable = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "lib", "Latchport.Core.exe");
            if (!File.Exists(executable))
                throw new FileNotFoundException("缺少 lib 中的传输引擎，请完整复制 Latchport 文件夹。");
            var start = new ProcessStartInfo(executable) {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            process = new Process { StartInfo = start };
            process.Start();
            input = new StreamWriter(process.StandardInput.BaseStream, new UTF8Encoding(false)) { AutoFlush = true };
            Task<string> errors = process.StandardError.ReadToEndAsync();
            Task.Run(async delegate {
                string reason = "传输引擎已退出，请重新连接。";
                try {
                    string line;
                    while ((line = await process.StandardOutput.ReadLineAsync()) != null) {
                        string received = line;
                        if (dispatcher.HasShutdownStarted) break;
                        await dispatcher.InvokeAsync(new Action(delegate { Receive(received); }));
                    }
                    string detail = (await errors).Trim();
                    if (detail.Length > 0) {
                        int lastLine = detail.LastIndexOf('\n');
                        reason = detail.Substring(lastLine + 1);
                    }
                } catch (Exception e) { reason = e.Message; }
                if (!dispatcher.HasShutdownStarted)
                    await dispatcher.InvokeAsync(new Action(delegate { End(reason); }));
                process.Dispose();
            });
        }

        public Task<object> Send(string op, object args)
        {
            if (closed) throw new IOException("传输引擎已断开");
            int id = ++sequence;
            // A continuation can open a modal window; let the pipe keep reading its replies.
            var waiter = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
            pending.Add(id, waiter);
            try { input.WriteLine(json.Serialize(new { seq = id, op = op, args = args ?? new {} })); }
            catch { pending.Remove(id); throw; }
            return waiter.Task;
        }

        private void Receive(string line)
        {
            if (closed) return;
            Message message;
            try { message = json.Deserialize<Message>(line); }
            catch (Exception e) { End("传输引擎应答无效：" + e.Message); return; }
            object number;
            if (!message.TryGetValue("seq", out number)) {
                if (Updated != null) Updated(message);
                return;
            }
            var id = Convert.ToInt32(number);
            TaskCompletionSource<object> waiter;
            if (!pending.TryGetValue(id, out waiter)) return;
            pending.Remove(id);
            if (message.ContainsKey("error"))
                waiter.SetException(new IOException(Convert.ToString(message["error"])));
            else waiter.SetResult(message["result"]);
        }

        private void End(string reason)
        {
            if (closed) return;
            closed = true;
            try { input.Close(); } catch (IOException) { }
            var waiters = new List<TaskCompletionSource<object>>(pending.Values);
            pending.Clear();
            foreach (var waiter in waiters) waiter.TrySetException(new IOException(reason));
            if (Stopped != null) Stopped(reason);
        }

        public void Dispose() { End("窗口已关闭"); }
    }
}
