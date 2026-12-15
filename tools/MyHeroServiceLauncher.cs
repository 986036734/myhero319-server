using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// Small local front end. Service arguments and existing saves belong to the
// Python manager; the GUI never resets saves, stops services or edits Flash.
internal sealed class ServiceLauncher : Form
{
    private readonly string root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
    private readonly Label headline = new Label();
    private readonly Label gateway = new Label();
    private readonly Label http = new Label();
    private readonly TextBox details = new TextBox();
    private readonly Button client = new Button();
    private readonly Button register = new Button();
    private readonly Button check = new Button();
    private readonly JavaScriptSerializer json = new JavaScriptSerializer();
    private string clientPath;
    private string registerUrl;
    private bool busy;
    private readonly bool preview;
    private readonly string verificationDirectory;
    private static readonly Color Ink = Color.FromArgb(33, 47, 68);
    private static readonly Color Green = Color.FromArgb(29, 117, 74);

    public ServiceLauncher(bool previewOnly, string verifyDirectory)
    {
        preview = previewOnly;
        verificationDirectory = verifyDirectory;
        Text = "疯狂勇士 · 兼容服务端";
        Font = new Font("Microsoft YaHei UI", 9F);
        ForeColor = Ink;
        BackColor = Color.FromArgb(245, 247, 250);
        ClientSize = new Size(620, 470);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        Icon = SystemIcons.Application;

        Label title = LabelAt("疯狂勇士  兼容服务端", 26, 24, 565, 34);
        title.Font = new Font(Font.FontFamily, 18F, FontStyle.Bold);
        headline.SetBounds(28, 70, 565, 30);
        headline.Text = "正在检查本地服务……";
        headline.Font = new Font(Font.FontFamily, 11F, FontStyle.Bold);
        Controls.Add(headline);
        gateway.SetBounds(30, 111, 558, 25);
        gateway.Text = "○  登录与游戏服务   等待检查";
        http.SetBounds(30, 142, 558, 25);
        http.Text = "○  注册与更新服务   等待检查";
        Controls.Add(gateway);
        Controls.Add(http);

        client.Text = "打开原客户端";
        client.SetBounds(28, 187, 218, 43);
        client.BackColor = Color.FromArgb(37, 99, 175);
        client.ForeColor = Color.White;
        client.FlatStyle = FlatStyle.Flat;
        client.Font = new Font(Font.FontFamily, 11F, FontStyle.Bold);
        client.Enabled = false;
        client.Click += delegate { OpenClient(); };
        Controls.Add(client);
        register.Text = "注册账号";
        register.SetBounds(259, 187, 153, 43);
        register.Enabled = false;
        register.Click += delegate { OpenPath(registerUrl); };
        Controls.Add(register);
        check.Text = "重新检查";
        check.SetBounds(425, 187, 165, 43);
        check.Click += delegate { BeginStart(); };
        Controls.Add(check);

        details.SetBounds(28, 251, 562, 141);
        details.ReadOnly = true;
        details.Multiline = true;
        details.ScrollBars = ScrollBars.Vertical;
        details.BackColor = Color.White;
        details.ForeColor = Color.FromArgb(77, 89, 108);
        details.BorderStyle = BorderStyle.FixedSingle;
        Controls.Add(details);

        LabelAt("关闭此窗口后，兼容服务继续运行。", 28, 410, 401, 24);
        Button logs = new Button();
        logs.Text = "查看日志";
        logs.SetBounds(477, 405, 113, 32);
        logs.Click += delegate { OpenPath(Path.Combine(root, "artifacts", "runtime")); };
        Controls.Add(logs);
        Shown += delegate { if (!preview) BeginStart(); };
    }

    private Label LabelAt(string text, int x, int y, int width, int height)
    {
        Label label = new Label();
        label.Text = text;
        label.SetBounds(x, y, width, height);
        Controls.Add(label);
        return label;
    }

    private void OnUI(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke((MethodInvoker)delegate { if (!IsDisposed) action(); }); }
        catch (InvalidOperationException) { }
    }

    private void Log(string message)
    {
        details.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + message + Environment.NewLine);
    }

    // Windows argv escaping, with no command shell or interpolated script.
    internal static string Quote(string value)
    {
        StringBuilder text = new StringBuilder("\"");
        int slashes = 0;
        foreach (char ch in value)
        {
            if (ch == '\\') { slashes++; continue; }
            if (ch == '"') { text.Append('\\', slashes * 2 + 1); text.Append(ch); }
            else { text.Append('\\', slashes); text.Append(ch); }
            slashes = 0;
        }
        text.Append('\\', slashes * 2);
        return text.Append('"').ToString();
    }

    private void BeginStart()
    {
        if (busy) return;
        busy = true;
        check.Enabled = false;
        client.Enabled = register.Enabled = false;
        headline.ForeColor = Ink;
        headline.Text = "正在开启兼容服务……";
        gateway.Text = "○  登录与游戏服务   检查中";
        http.Text = "○  注册与更新服务   检查中";
        gateway.ForeColor = http.ForeColor = Ink;
        ThreadPool.QueueUserWorkItem(delegate { RunManager(); });
    }

    private void RunManager()
    {
        bool ready = false;
        string errorMessage = null;
        StringBuilder stderr = new StringBuilder();
        try
        {
            string configuration = Path.Combine(root, "artifacts", "runtime", "myhero_restart_commands.json");
            Dictionary<string, object> config = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(configuration, Encoding.UTF8));
            string python = (string)config["python_executable"];
            string script = Path.Combine(root, "tools", "myhero_service_manager.py");
            ProcessStartInfo start = new ProcessStartInfo(python,
                "-B " + Quote(script) + " --workspace " + Quote(root));
            start.WorkingDirectory = root;
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            start.RedirectStandardOutput = start.RedirectStandardError = true;
            start.StandardOutputEncoding = start.StandardErrorEncoding = Encoding.UTF8;
            using (Process manager = new Process())
            {
                manager.StartInfo = start;
                manager.OutputDataReceived += delegate(object sender, DataReceivedEventArgs args)
                {
                    if (String.IsNullOrWhiteSpace(args.Data)) return;
                    try
                    {
                        Dictionary<string, object> data = json.Deserialize<Dictionary<string, object>>(args.Data);
                        string kind = (string)data["event"];
                        string message = (string)data["message"];
                        if (kind == "error") errorMessage = message;
                        if (kind == "ready")
                        {
                            ready = true;
                            clientPath = (string)data["client_executable"];
                            registerUrl = (string)data["register_url"];
                        }
                        OnUI(delegate
                        {
                            Log(message);
                            if (kind == "service")
                            {
                                Dictionary<string, object> service = (Dictionary<string, object>)data["service"];
                                Label target = (string)service["key"] == "gateway" ? gateway : http;
                                target.Text = "●  " + (string)service["name"] + "   已就绪";
                                target.ForeColor = Green;
                            }
                        });
                    }
                    catch (Exception) { OnUI(delegate { Log(args.Data); }); }
                };
                manager.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs args)
                {
                    if (args.Data != null) lock (stderr) stderr.AppendLine(args.Data);
                };
                manager.Start();
                manager.BeginOutputReadLine();
                manager.BeginErrorReadLine();
                if (!manager.WaitForExit(70000))
                    throw new TimeoutException("服务检查时间较长，请查看日志后重新检查。");
                manager.WaitForExit(); // Drain async output before reading ready.
                if (manager.ExitCode != 0 && errorMessage == null)
                    errorMessage = stderr.Length > 0 ? stderr.ToString() : "服务未能启动，请查看日志。";
            }
        }
        catch (Exception error) { errorMessage = error.Message; }
        bool succeeded = ready && errorMessage == null;
        OnUI(delegate
        {
            busy = false;
            check.Enabled = true;
            client.Enabled = register.Enabled = succeeded;
            headline.Text = succeeded ? "服务已开启，可以进入游戏" : "服务尚未就绪，请查看下方提示";
            headline.ForeColor = succeeded ? Green : Color.FromArgb(170, 56, 44);
            if (errorMessage != null) Log(errorMessage);
            if (verificationDirectory != null)
            {
                Directory.CreateDirectory(verificationDirectory);
                using (Bitmap image = new Bitmap(Width, Height))
                {
                    DrawToBitmap(image, new Rectangle(0, 0, Width, Height));
                    image.Save(Path.Combine(verificationDirectory, "launcher.png"), System.Drawing.Imaging.ImageFormat.Png);
                }
                File.WriteAllText(Path.Combine(verificationDirectory, "result.json"), json.Serialize(new
                {
                    ready = succeeded, error = errorMessage, client_enabled = client.Enabled,
                    register_enabled = register.Enabled, headline = headline.Text,
                    gateway = gateway.Text, http = http.Text, log = details.Text
                }), Encoding.UTF8);
                Close();
            }
        });
    }

    private void OpenClient()
    {
        try
        {
            // The executable name is often MyHeroes.exe.bin after its loader.
            List<Process> candidates = new List<Process>();
            candidates.AddRange(Process.GetProcessesByName("MyHeroes"));
            candidates.AddRange(Process.GetProcessesByName("MyHeroes.exe"));
            foreach (Process process in candidates)
            {
                using (process)
                {
                    try
                    {
                        string path = process.MainModule.FileName;
                        if (!String.Equals(Path.GetDirectoryName(path), Path.GetDirectoryName(clientPath), StringComparison.OrdinalIgnoreCase)) continue;
                        if (process.MainWindowHandle != IntPtr.Zero)
                        {
                            ShowWindow(process.MainWindowHandle, 9);
                            SetForegroundWindow(process.MainWindowHandle);
                        }
                        Log("原客户端已经打开。");
                        return;
                    }
                    catch (System.ComponentModel.Win32Exception) { }
                    catch (InvalidOperationException) { }
                }
            }
            ProcessStartInfo start = new ProcessStartInfo(clientPath);
            start.WorkingDirectory = Path.GetDirectoryName(clientPath);
            start.UseShellExecute = true;
            Process.Start(start);
            Log("已打开原客户端。");
        }
        catch (Exception error) { MessageBox.Show(this, error.Message, "无法打开客户端", MessageBoxButtons.OK, MessageBoxIcon.Information); }
    }

    private void OpenPath(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
        catch (Exception error) { MessageBox.Show(this, error.Message, "打开失败", MessageBoxButtons.OK, MessageBoxIcon.Information); }
    }

    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hwnd, int command);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindow(string cls, string title);

    [STAThread]
    private static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        bool first;
        string identity;
        using (SHA256 sha = SHA256.Create())
            identity = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(AppDomain.CurrentDomain.BaseDirectory.ToUpperInvariant()))).Replace("-", "");
        string name = "Local\\MyHeroCompatibilityLauncher_" + identity.Substring(0, 20);
        using (Mutex instance = new Mutex(true, name, out first))
        {
            if (!first)
            {
                IntPtr existing = FindWindow(null, "疯狂勇士 · 兼容服务端");
                if (existing != IntPtr.Zero) { ShowWindow(existing, 9); SetForegroundWindow(existing); }
                return;
            }
            bool previewOnly = args.Length == 2 && args[0] == "--preview";
            string verifyDirectory = args.Length == 2 && args[0] == "--verify-launch" ? args[1] : null;
            using (ServiceLauncher form = new ServiceLauncher(previewOnly, verifyDirectory))
            {
                if (previewOnly)
                {
                    form.Show();
                    Application.DoEvents();
                    using (Bitmap image = new Bitmap(form.Width, form.Height))
                    {
                        form.DrawToBitmap(image, new Rectangle(0, 0, image.Width, image.Height));
                        image.Save(args[1], System.Drawing.Imaging.ImageFormat.Png);
                    }
                    form.Close();
                }
                else Application.Run(form);
            }
        }
    }
}
